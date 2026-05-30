"""
Ghidra MCP Server for Claude Code.

Exposes Ghidra's reverse engineering capabilities as MCP tools via PyGhidra.
No API key needed — Claude Code handles all the reasoning.

Usage:
    python ghidra_mcp_server.py
"""

import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import threading
from pathlib import Path

# Set up Ghidra/Java environment before importing pyghidra. Env vars are
# validated lazily in _ensure_ghidra so the MCP server can start (and report
# a useful tool-level error) even when they are missing.
GHIDRA_INSTALL_DIR = os.environ.get("GHIDRA_INSTALL_DIR")
JAVA_HOME = os.environ.get("JAVA_HOME")

# Symbol server configuration (optional env vars)
SYMBOL_SERVER_URL = os.environ.get("SYMBOL_SERVER_URL", "https://msdl.microsoft.com/download/symbols/")
SYMBOL_CACHE_DIR = os.environ.get("SYMBOL_CACHE_DIR", "")

# File-based logging (stdout/stderr are used by MCP stdio transport)
_log_path = Path(tempfile.gettempdir()) / "ghidra_mcp_server.log"
logging.basicConfig(
    filename=str(_log_path),
    level=logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("ghidra_mcp")
log.info("=" * 60)
log.info("Ghidra MCP Server starting")
log.info(f"Log file: {_log_path}")
log.info(f"GHIDRA_INSTALL_DIR: {GHIDRA_INSTALL_DIR}")
log.info(f"JAVA_HOME: {JAVA_HOME}")

from mcp.server.fastmcp import FastMCP

import pyghidra

mcp = FastMCP("Ghidra Analyst")

# State
_ghidra_started = False
_ghidra_lock = threading.Lock()
_projects: dict[str, object] = {}  # binary_path -> (project, program, consumer)
_project_dir = Path(tempfile.gettempdir()) / "ghidra_mcp_projects"
_project_dir.mkdir(exist_ok=True)

# Strips Ghidra's optional string-type prefix (u"...", L"...", s"...", U"...")
# and surrounding quotes from a default value representation. Module-level so
# new tools and the unit-test suite can share it.
_string_repr_re = re.compile(r'^[a-zA-Z]*"(.*)"[a-zA-Z]*$', re.DOTALL)


def _ensure_ghidra():
    """Start the Ghidra JVM if not already running."""
    global _ghidra_started
    if _ghidra_started:
        return
    with _ghidra_lock:
        if _ghidra_started:
            return
        missing = []
        if not GHIDRA_INSTALL_DIR:
            missing.append("GHIDRA_INSTALL_DIR")
        if not JAVA_HOME:
            missing.append("JAVA_HOME")
        if missing:
            err = (
                f"Cannot start Ghidra: missing environment variable(s): {', '.join(missing)}. "
                "Set these in your MCP host config."
            )
            log.error(err)
            raise RuntimeError(err)
        log.info("Starting Ghidra JVM (this may take a while)...")
        pyghidra.start(install_dir=Path(GHIDRA_INSTALL_DIR))
        _ghidra_started = True
        log.info("Ghidra JVM started successfully")


# Pre-start the JVM at import time so it's ready when the first tool call comes in
log.info("Pre-starting Ghidra JVM at server startup...")
try:
    _ensure_ghidra()
except Exception as e:
    log.error(f"Failed to pre-start Ghidra JVM: {e}", exc_info=True)


def _get_program(path: str):
    """Get an open program, or raise an error."""
    if path not in _projects:
        raise ValueError(
            f"Binary not loaded: {path}\n"
            f"Use open_binary first. Currently open: {list(_projects.keys()) or 'none'}"
        )
    return _projects[path]


def _find_function(program, identifier: str):
    """Find a function by name, "namespace::name", or hex address (hex requires 0x prefix)."""
    fm = program.getFunctionManager()

    # Try as hex address (require 0x prefix to avoid ambiguity with decimal-looking names)
    if re.match(r"^0x[0-9a-fA-F]+$", identifier):
        addr = program.getAddressFactory().getAddress(identifier)
        if addr is not None:
            func = fm.getFunctionAt(addr)
            if func is not None:
                return func
            # Also check if the address is inside a function
            func = fm.getFunctionContaining(addr)
            if func is not None:
                return func

    from ghidra.program.model.symbol import SymbolType
    sym_table = program.getSymbolTable()

    # Support "namespace::name" notation (PDB-imported names like
    # "ntdll::RtlAllocateHeap" or C++ class methods like "Foo::bar").
    if "::" in identifier:
        parts = identifier.split("::")
        name = parts[-1]
        ns = program.getGlobalNamespace()
        for part in parts[:-1]:
            child_ns = sym_table.getNamespace(part, ns)
            if child_ns is None:
                ns = None
                break
            ns = child_ns
        if ns is not None:
            for sym in sym_table.getSymbols(name, ns):
                if sym.getSymbolType() == SymbolType.FUNCTION:
                    func = fm.getFunctionAt(sym.getAddress())
                    if func is not None:
                        return func

    # Fast path: symbol table index across all namespaces (covers PDB-loaded
    # binaries where functions live under library namespaces, not global).
    for sym in sym_table.getSymbols(identifier):
        if sym.getSymbolType() == SymbolType.FUNCTION:
            func = fm.getFunctionAt(sym.getAddress())
            if func is not None:
                return func

    raise ValueError(f"Function not found: {identifier}")


def _get_decompiler(program):
    """Create and configure a decompiler interface."""
    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import TaskMonitor

    decomp = DecompInterface()
    decomp.openProgram(program)
    return decomp


@mcp.tool()
def open_binary(path: str) -> str:
    """Open a binary file in Ghidra for analysis. This may take a minute for large binaries.

    Args:
        path: Absolute path to the binary file.
    """
    log.info(f"open_binary called with path={path}")
    _ensure_ghidra()

    path = str(Path(path).resolve())
    log.info(f"Resolved path: {path}")

    if path in _projects:
        log.info("Binary already open, returning cached info")
        program = _projects[path]["program"]
        return json.dumps({
            "status": "already_open",
            "path": path,
            "language": str(program.getLanguage()),
            "compiler": str(program.getCompilerSpec()),
            "function_count": program.getFunctionManager().getFunctionCount(),
            "image_base": str(program.getImageBase()),
        })

    from java.lang import Object as JObject
    from java.io import File as JFile
    from ghidra.util.task import TaskMonitor
    from ghidra.app.util.importer import AutoImporter, MessageLog

    binary_path = Path(path)
    # Use a path-hash suffix so /a/foo.exe and /b/foo.exe get distinct projects.
    # Without this, both binaries would collide on the same project dir and the
    # second open would reopen the *first* binary from its cached DomainFile.
    path_hash = hashlib.sha1(str(binary_path).encode("utf-8")).hexdigest()[:12]
    proj_name = binary_path.stem + "_mcp"
    proj_location = _project_dir / f"{binary_path.stem}_{path_hash}"
    proj_location.mkdir(parents=True, exist_ok=True)
    log.info(f"Project: {proj_name} at {proj_location}")

    log.info("Opening/creating Ghidra project...")
    # Clean up orphaned project directories (e.g. .rep without .gpr from a prior crash)
    rep_dir = proj_location / (proj_name + ".rep")
    gpr_file = proj_location / (proj_name + ".gpr")
    if rep_dir.exists() and not gpr_file.exists():
        import shutil
        log.info(f"Cleaning orphaned project dir: {rep_dir}")
        shutil.rmtree(rep_dir, ignore_errors=True)
    project = pyghidra.open_project(str(proj_location), proj_name, create=True)
    project_data = project.getProjectData()
    root = project_data.getRootFolder()
    domain_file = root.getFile(binary_path.name)
    log.info(f"Existing domain file: {domain_file is not None}")

    consumer = JObject()

    if domain_file is not None:
        log.info("Reopening existing program from project...")
        program = domain_file.getDomainObject(consumer, True, False, TaskMonitor.DUMMY)
        log.info(f"Reopened: {program}")
    else:
        log.info("Importing fresh binary...")
        msg_log = MessageLog()
        load_results = AutoImporter.importByUsingBestGuess(
            JFile(str(binary_path)), project, str("/"),
            consumer, msg_log, TaskMonitor.DUMMY
        )
        log.info(f"Import done. load_results={load_results}, log={msg_log}")
        if load_results is None or load_results.size() == 0:
            project.close()
            raise ValueError(f"Ghidra failed to import: {path}")
        primary = load_results.getPrimaryDomainObject()
        if primary is None:
            project.close()
            raise ValueError(f"Ghidra imported but no program found: {path}")
        program = primary
        log.info(f"Imported program: {program}")

    log.info("Starting analysis (this may take a while)...")
    try:
        pyghidra.analyze(program)
    except Exception:
        program.release(consumer)
        project.close()
        raise
    log.info("Analysis complete")

    _projects[path] = {
        "project": project,
        "program": program,
        "consumer": consumer,
    }

    fm = program.getFunctionManager()
    result = json.dumps({
        "status": "opened",
        "path": path,
        "language": str(program.getLanguage()),
        "compiler": str(program.getCompilerSpec()),
        "function_count": fm.getFunctionCount(),
        "image_base": str(program.getImageBase()),
    })
    log.info(f"open_binary complete: {result}")
    return result


@mcp.tool()
def close_binary(path: str) -> str:
    """Close a previously opened binary.

    Args:
        path: Path to the binary file to close.
    """
    path = str(Path(path).resolve())
    if path not in _projects:
        return json.dumps({"status": "not_open", "path": path})

    # Pop first so a partial failure can't leave a stale entry that masks the
    # real binary on a future open_binary call.
    info = _projects.pop(path)
    errors = []
    try:
        info["program"].release(info["consumer"])
    except Exception as e:
        log.warning(f"program.release failed during close: {e}")
        errors.append(f"release: {e}")
    try:
        info["project"].close()
    except Exception as e:
        log.warning(f"project.close failed during close: {e}")
        errors.append(f"close: {e}")

    result = {"status": "closed", "path": path}
    if errors:
        result["warnings"] = errors
    return json.dumps(result)


@mcp.tool()
def list_open_binaries() -> str:
    """List all currently open binary files."""
    result = []
    for path, info in _projects.items():
        program = info["program"]
        result.append({
            "path": path,
            "language": str(program.getLanguage()),
            "function_count": program.getFunctionManager().getFunctionCount(),
        })
    return json.dumps({"count": len(result), "binaries": result})


@mcp.tool()
def list_functions(path: str, filter: str = "", offset: int = 0, limit: int = 100) -> str:
    """List functions in an open binary.

    Args:
        path: Path to the binary file (must be opened first).
        filter: Optional substring filter. Use "auto" for auto-named functions (FUN_XXXX).
        offset: Skip this many functions (for pagination).
        limit: Max functions to return (default 100, max 500).
    """
    info = _get_program(path)
    program = info["program"]
    fm = program.getFunctionManager()
    limit = min(limit, 500)

    funcs = []
    matched = 0
    for func in fm.getFunctions(True):
        name = func.getName()
        if filter == "auto":
            if not re.match(r"^FUN_[0-9a-fA-F]+$", name):
                continue
        elif filter and filter.lower() not in name.lower():
            continue
        if matched >= offset and len(funcs) < limit:
            funcs.append({
                "name": name,
                "address": str(func.getEntryPoint()),
                "size": func.getBody().getNumAddresses(),
            })
        matched += 1

    return json.dumps({
        "total_matching": matched,
        "offset": offset,
        "returned": len(funcs),
        "functions": funcs,
    })


@mcp.tool()
def get_function_info(path: str, function: str) -> str:
    """Get detailed info about a function.

    Args:
        path: Path to the binary file.
        function: Function name or hex address (e.g. "main" or "0x140001000").
    """
    info = _get_program(path)
    program = info["program"]
    func = _find_function(program, function)

    from ghidra.util.task import TaskMonitor

    sig = func.getSignature()
    params = [f"{p.getDataType()} {p.getName()}" for p in func.getParameters()]

    caller_limit = 30
    callers = []
    callers_truncated = False
    for ref in func.getCallingFunctions(TaskMonitor.DUMMY):
        if len(callers) >= caller_limit:
            callers_truncated = True
            break
        callers.append(ref.getName())

    callee_limit = 30
    callees = []
    callees_truncated = False
    for ref in func.getCalledFunctions(TaskMonitor.DUMMY):
        if len(callees) >= callee_limit:
            callees_truncated = True
            break
        callees.append(ref.getName())

    variables = []
    for var in func.getAllVariables():
        variables.append({
            "name": var.getName(),
            "type": str(var.getDataType()),
            "storage": str(var.getVariableStorage()),
        })

    return json.dumps({
        "name": func.getName(),
        "address": str(func.getEntryPoint()),
        "size": func.getBody().getNumAddresses(),
        "return_type": str(func.getReturnType()),
        "parameters": params,
        "calling_convention": func.getCallingConventionName(),
        "callers": callers,
        "callers_truncated": callers_truncated,
        "callees": callees,
        "callees_truncated": callees_truncated,
        "variables": variables,
        "is_auto_named": func.getName().startswith("FUN_"),
        "comment": func.getComment(),
    })


@mcp.tool()
def get_decompilation(path: str, function: str) -> str:
    """Get the decompiled C code for a function.

    Args:
        path: Path to the binary file.
        function: Function name or hex address.
    """
    info = _get_program(path)
    program = info["program"]
    func = _find_function(program, function)

    from ghidra.util.task import TaskMonitor

    decomp = _get_decompiler(program)
    try:
        result = decomp.decompileFunction(func, 60, TaskMonitor.DUMMY)
        if not result.decompileCompleted():
            return json.dumps({"error": f"Decompilation failed: {result.getErrorMessage()}"})

        decompiled = result.getDecompiledFunction()
        if decompiled is None:
            return json.dumps({
                "error": "Decompilation completed but no decompiled function available",
                "function": func.getName(),
            })

        c_code = decompiled.getC()
        return json.dumps({
            "function": func.getName(),
            "address": str(func.getEntryPoint()),
            "decompilation": c_code,
        })
    finally:
        decomp.dispose()


@mcp.tool()
def get_disassembly(path: str, function: str) -> str:
    """Get the disassembly of a function.

    Args:
        path: Path to the binary file.
        function: Function name or hex address.
    """
    info = _get_program(path)
    program = info["program"]
    func = _find_function(program, function)

    listing = program.getListing()
    lines = []
    addr_set = func.getBody()
    inst_iter = listing.getInstructions(addr_set, True)
    for inst in inst_iter:
        raw_bytes = " ".join(f"{b & 0xff:02x}" for b in inst.getBytes())
        lines.append(f"  {inst.getAddress()}  {raw_bytes:<24s}  {inst}")

    return json.dumps({
        "function": func.getName(),
        "address": str(func.getEntryPoint()),
        "disassembly": "\n".join(lines),
    })


@mcp.tool()
def rename_function(path: str, function: str, new_name: str) -> str:
    """Rename a function.

    Args:
        path: Path to the binary file.
        function: Current function name or hex address.
        new_name: New name for the function.
    """
    info = _get_program(path)
    program = info["program"]
    func = _find_function(program, function)

    old_name = func.getName()

    # First char may also be `~` so C++ destructors (e.g. ~Foo) are valid.
    if not re.match(r"^[A-Za-z_~][A-Za-z0-9_:~]*$", new_name):
        return json.dumps({"error": f"Invalid function name: {new_name!r}. Use alphanumeric, underscores, colons, or tildes."})

    from ghidra.program.model.symbol import SourceType

    tid = program.startTransaction("Rename function")
    try:
        func.setName(new_name, SourceType.USER_DEFINED)
        program.endTransaction(tid, True)
    except Exception:
        program.endTransaction(tid, False)
        raise

    return json.dumps({"old_name": old_name, "new_name": new_name, "address": str(func.getEntryPoint())})


@mcp.tool()
def set_function_comment(path: str, function: str, comment: str) -> str:
    """Set a comment on a function.

    Args:
        path: Path to the binary file.
        function: Function name or hex address.
        comment: Comment text.
    """
    info = _get_program(path)
    program = info["program"]
    func = _find_function(program, function)

    tid = program.startTransaction("Set function comment")
    try:
        func.setComment(comment)
        program.endTransaction(tid, True)
    except Exception:
        program.endTransaction(tid, False)
        raise

    return json.dumps({"function": func.getName(), "comment": comment})


@mcp.tool()
def set_inline_comment(path: str, address: str, comment: str) -> str:
    """Set an inline (EOL) comment at a specific address.

    Args:
        path: Path to the binary file.
        address: Hex address (e.g. "0x140001234").
        comment: Comment text.
    """
    info = _get_program(path)
    program = info["program"]

    from ghidra.program.model.listing import CodeUnit

    addr = program.getAddressFactory().getAddress(address)
    if addr is None:
        return json.dumps({"error": f"Invalid address: {address}"})
    listing = program.getListing()
    # Try exact start first, then fall back to containing unit so that a
    # mid-instruction address (e.g. second byte of a 5-byte MOV) still works.
    cu = listing.getCodeUnitAt(addr) or listing.getCodeUnitContaining(addr)
    if cu is None:
        return json.dumps({"error": f"No code unit at or containing {address}"})

    tid = program.startTransaction("Set inline comment")
    try:
        cu.setComment(CodeUnit.EOL_COMMENT, comment)
        program.endTransaction(tid, True)
    except Exception:
        program.endTransaction(tid, False)
        raise

    return json.dumps({"address": address, "applied_at": str(cu.getAddress()), "comment": comment})


@mcp.tool()
def get_strings(path: str, filter: str = "", min_length: int = 4, limit: int = 200) -> str:
    """List strings found in the binary.

    Args:
        path: Path to the binary file.
        filter: Optional substring filter.
        min_length: Minimum string length (default 4).
        limit: Max strings to return (default 200).
    """
    info = _get_program(path)
    program = info["program"]

    listing = program.getListing()

    strings = []
    for data in listing.getDefinedData(True):
        dt_name = data.getDataType().getName().lower()
        if "string" not in dt_name and "unicode" not in dt_name:
            continue
        byte_length = data.getLength()
        value = data.getDefaultValueRepresentation()
        m = _string_repr_re.match(value)
        if m:
            value = m.group(1)
        # Filter on character count of the rendered string, not the raw byte
        # length — for UTF-16 strings byte_length is ~2x the visible length.
        if len(value) < min_length:
            continue
        if filter and filter.lower() not in value.lower():
            continue
        strings.append({
            "address": str(data.getAddress()),
            "value": value,
            "length": len(value),
            "byte_length": byte_length,
        })
        if len(strings) >= limit:
            break

    return json.dumps({"count": len(strings), "strings": strings})


@mcp.tool()
def get_xrefs(path: str, address: str) -> str:
    """Get cross-references to a specific address. Returns all references.

    Args:
        path: Path to the binary file.
        address: Hex address to find references to.
    """
    info = _get_program(path)
    program = info["program"]

    addr = program.getAddressFactory().getAddress(address)
    if addr is None:
        return json.dumps({"error": f"Invalid address: {address}"})
    ref_mgr = program.getReferenceManager()
    fm = program.getFunctionManager()

    refs = []
    for ref in ref_mgr.getReferencesTo(addr):
        from_addr = ref.getFromAddress()
        func = fm.getFunctionContaining(from_addr)
        refs.append({
            "from_address": str(from_addr),
            "from_function": func.getName() if func else "unknown",
            "ref_type": str(ref.getReferenceType()),
        })

    return json.dumps({
        "address": address,
        "count": len(refs),
        "references": refs,
    })


@mcp.tool()
def get_xrefs_from(path: str, address: str) -> str:
    """Get cross-references from a specific address (outbound references).

    Args:
        path: Path to the binary file.
        address: Hex address to find references from.
    """
    info = _get_program(path)
    program = info["program"]

    addr = program.getAddressFactory().getAddress(address)
    if addr is None:
        return json.dumps({"error": f"Invalid address: {address}"})
    ref_mgr = program.getReferenceManager()
    fm = program.getFunctionManager()

    refs = []
    for ref in ref_mgr.getReferencesFrom(addr):
        to_addr = ref.getToAddress()
        func = fm.getFunctionContaining(to_addr)
        refs.append({
            "to_address": str(to_addr),
            "to_function": func.getName() if func else None,
            "ref_type": str(ref.getReferenceType()),
        })

    return json.dumps({
        "address": address,
        "count": len(refs),
        "references": refs,
    })


@mcp.tool()
def set_function_type(path: str, function: str, type_string: str) -> str:
    """Set the type/signature of a function.

    Args:
        path: Path to the binary file.
        function: Function name or hex address.
        type_string: C-style function signature (e.g. "int foo(char *buf, size_t len)").
    """
    info = _get_program(path)
    program = info["program"]
    func = _find_function(program, function)

    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
    from ghidra.app.util.parser import FunctionSignatureParser
    from ghidra.program.model.symbol import SourceType

    dtm = program.getDataTypeManager()
    parser = FunctionSignatureParser(dtm, None)
    # Parse fresh (no original sig) so the new text fully defines the type
    # and isn't constrained by params/return on the existing signature.
    sig = parser.parse(None, type_string)

    cmd = ApplyFunctionSignatureCmd(
        func.getEntryPoint(), sig, SourceType.USER_DEFINED
    )
    tid = program.startTransaction("Set function type")
    ok = False
    status_msg = ""
    try:
        ok = bool(cmd.applyTo(program))
        if not ok:
            status_msg = str(cmd.getStatusMsg() or "unknown")
    finally:
        program.endTransaction(tid, ok)

    if not ok:
        return json.dumps({
            "error": f"Failed to apply function signature: {status_msg}",
            "function": func.getName(),
        })

    return json.dumps({"function": func.getName(), "new_type": type_string})


@mcp.tool()
def load_pdb(path: str, pdb_path: str = "", symbol_server: str = "") -> str:
    """Load a PDB file for an open binary. Can auto-discover from Microsoft's symbol server
    or use an explicit local PDB path.

    Args:
        path: Path to the binary file (must be opened first).
        pdb_path: Optional explicit path to a .pdb file. If empty, auto-discovers from symbol server.
        symbol_server: Symbol server URL for auto-discovery. Defaults to SYMBOL_SERVER_URL env var, or Microsoft public symbols.
    """
    if not symbol_server:
        symbol_server = SYMBOL_SERVER_URL
    log.info(f"load_pdb called: path={path}, pdb_path={'<explicit>' if pdb_path else '<auto>'}")
    info = _get_program(path)
    program = info["program"]

    from java.io import File as JFile
    from java.net import URI as JURI
    from ghidra.util.task import TaskMonitor
    from ghidra.app.util.importer import MessageLog
    from ghidra.app.util.bin.format.pdb2.pdbreader import PdbParser, PdbReaderOptions
    from ghidra.app.util.pdb.pdbapplicator import DefaultPdbApplicator, PdbApplicatorOptions

    pdb_file = None

    if pdb_path:
        pdb_file = JFile(str(Path(pdb_path).resolve()))
        if not pdb_file.isFile():
            return json.dumps({"error": f"PDB file not found: {pdb_path}"})
        log.info(f"Using explicit PDB: {pdb_file}")
    else:
        # Auto-discover: configure symbol server and search
        log.info("Auto-discovering PDB from symbol server...")
        import jpype
        _pdb_pkg = jpype.JPackage("pdb")
        PdbPlugin = _pdb_pkg.PdbPlugin
        LocalSymbolStore = _pdb_pkg.symbolserver.LocalSymbolStore
        HttpSymbolServer = _pdb_pkg.symbolserver.HttpSymbolServer
        SymbolServerService = _pdb_pkg.symbolserver.SymbolServerService
        FindOption = _pdb_pkg.symbolserver.FindOption
        SymbolFileInfo = _pdb_pkg.symbolserver.SymbolFileInfo

        # Set up local cache directory
        symbol_cache = Path(SYMBOL_CACHE_DIR) if SYMBOL_CACHE_DIR else _project_dir / "symbols"
        symbol_cache.mkdir(parents=True, exist_ok=True)
        cache_file = JFile(str(symbol_cache))

        # Create the local store (needs to be a valid MS-style symbol store)
        if not (symbol_cache / "pingme.txt").exists():
            try:
                LocalSymbolStore.create(cache_file, 1)
            except Exception as e:
                log.warning(f"Failed to initialize symbol store at {symbol_cache}: {e}")

        from java.util import ArrayList as JArrayList

        local_store = LocalSymbolStore(cache_file)
        http_server = HttpSymbolServer(JURI.create(symbol_server), True)
        server_list = JArrayList()
        server_list.add(http_server)
        service = SymbolServerService(local_store, server_list)

        # Save config so PdbPlugin.findPdb picks it up
        PdbPlugin.saveSymbolServerServiceConfig(service)

        # Search for the PDB
        find_opts = FindOption.of(FindOption.ALLOW_UNTRUSTED)
        pdb_file = PdbPlugin.findPdb(program, find_opts, TaskMonitor.DUMMY)

        if pdb_file is None:
            # Report what the binary expects
            sym_info = SymbolFileInfo.fromProgramInfo(program)
            expected = str(sym_info) if sym_info else "unknown"
            return json.dumps({
                "error": "PDB not found on symbol server",
                "symbol_server": symbol_server,
                "expected_pdb_info": expected,
            })
        log.info(f"Auto-discovered PDB: {pdb_file}")

    # Apply the PDB to the program
    log.info("Parsing and applying PDB...")
    msg_log = MessageLog()
    reader_opts = PdbReaderOptions()
    applicator_opts = PdbApplicatorOptions()

    tid = program.startTransaction("Load PDB")
    pdb = None
    try:
        pdb = PdbParser.parse(pdb_file, reader_opts, TaskMonitor.DUMMY)
        pdb.deserialize()
        applicator = DefaultPdbApplicator(
            pdb, program, program.getDataTypeManager(),
            program.getImageBase(), applicator_opts,
            TaskMonitor.DUMMY, msg_log,
        )
        applicator.applyNoAnalysisState()
        program.endTransaction(tid, True)
    except Exception as e:
        program.endTransaction(tid, False)
        log.error(f"PDB apply failed: {e}", exc_info=True)
        return json.dumps({"error": f"PDB apply failed: {e}"})
    finally:
        if pdb is not None:
            pdb.close()

    # Count what we got
    fm = program.getFunctionManager()
    named_count = sum(1 for f in fm.getFunctions(True) if not f.getName().startswith("FUN_"))
    total_count = fm.getFunctionCount()

    result = {
        "status": "pdb_loaded",
        "pdb_file": str(pdb_file),
        "total_functions": total_count,
        "named_functions": named_count,
        "auto_named_remaining": total_count - named_count,
        "messages": str(msg_log) if str(msg_log).strip() else None,
    }
    log.info(f"PDB loaded: {result}")
    return json.dumps(result)


@mcp.tool()
def get_imports(path: str, filter: str = "") -> str:
    """List imported functions from external libraries. Returns all matches.

    Args:
        path: Path to the binary file.
        filter: Optional substring filter on function or library name.
    """
    info = _get_program(path)
    program = info["program"]
    fm = program.getFunctionManager()

    imports = []
    for func in fm.getExternalFunctions():
        ext_loc = func.getExternalLocation()
        # ext_loc itself can be None, and getLibraryName() can return a null
        # Java string (→ None) even when ext_loc is present (synthetic externals,
        # unparsed PE imports). Coalesce both cases to "unknown" so the filter
        # comparison below can't NPE on None.lower().
        raw_lib = ext_loc.getLibraryName() if ext_loc else None
        lib_name = raw_lib if raw_lib else "unknown"
        func_name = func.getName()
        if filter and filter.lower() not in func_name.lower() and filter.lower() not in lib_name.lower():
            continue
        imports.append({
            "name": func_name,
            "library": lib_name,
            "address": str(func.getEntryPoint()),
        })

    return json.dumps({"count": len(imports), "imports": imports})


@mcp.tool()
def get_exports(path: str, filter: str = "") -> str:
    """List exported functions/symbols from the binary. Returns all matches.

    Args:
        path: Path to the binary file.
        filter: Optional substring filter on export name.
    """
    info = _get_program(path)
    program = info["program"]
    sym_table = program.getSymbolTable()
    fm = program.getFunctionManager()

    from ghidra.program.model.symbol import SymbolType

    exports = []
    for sym in sym_table.getAllSymbols(True):
        if not sym.isExternalEntryPoint():
            continue
        name = sym.getName()
        if filter and filter.lower() not in name.lower():
            continue
        func = fm.getFunctionAt(sym.getAddress())
        exports.append({
            "name": name,
            "address": str(sym.getAddress()),
            "is_function": func is not None,
            "ordinal": None,
        })

    return json.dumps({"count": len(exports), "exports": exports})


@mcp.tool()
def get_memory_map(path: str) -> str:
    """Get the memory map (sections/segments) of the binary.

    Args:
        path: Path to the binary file.
    """
    info = _get_program(path)
    program = info["program"]

    blocks = []
    for block in program.getMemory().getBlocks():
        blocks.append({
            "name": block.getName(),
            "start": str(block.getStart()),
            "end": str(block.getEnd()),
            "size": block.getSize(),
            "permissions": (
                ("r" if block.isRead() else "-") +
                ("w" if block.isWrite() else "-") +
                ("x" if block.isExecute() else "-")
            ),
            "type": str(block.getType()),
            "initialized": block.isInitialized(),
        })

    return json.dumps({"count": len(blocks), "blocks": blocks})


@mcp.tool()
def read_memory(path: str, address: str, length: int = 256, format: str = "hex") -> str:
    """Read bytes from the binary at a given address.

    Args:
        path: Path to the binary file.
        address: Hex address to read from (e.g. "0x140001000").
        length: Number of bytes to read (default 256, max 4096).
        format: Output format - "hex" for hex dump, "bytes" for raw hex string.
    """
    info = _get_program(path)
    program = info["program"]

    addr = program.getAddressFactory().getAddress(address)
    if addr is None:
        return json.dumps({"error": f"Invalid address: {address}"})

    length = max(0, min(length, 4096))
    memory = program.getMemory()

    # Allocate a Java byte[] explicitly. Passing a Python bytearray into
    # Memory.getBytes(byte[]) does NOT write through JPype's auto-conversion:
    # JPype creates a fresh Java array, fills it, and discards it. The Python
    # bytearray stays zeroed and the caller sees all-zero hex dumps even when
    # the target memory is fully initialized. JArray(JByte) is a real Java
    # array that we can read back after the call.
    import jpype
    java_buf = jpype.JArray(jpype.JByte)(length)

    try:
        actual = int(memory.getBytes(addr, java_buf))
    except Exception as e:
        return json.dumps({"error": f"Failed to read memory at {address}: {e}"})

    # Java bytes are signed; mask back to unsigned for Python.
    buf = bytes((java_buf[i] & 0xff) for i in range(actual))

    if format == "bytes":
        return json.dumps({
            "address": address,
            "length": actual,
            "bytes": buf.hex(),
        })

    # Hex dump format
    lines = []
    for i in range(0, len(buf), 16):
        chunk = buf[i:i+16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        line_addr = addr.add(i)
        lines.append(f"  {line_addr}  {hex_part:<48s}  {ascii_part}")

    return json.dumps({
        "address": address,
        "length": actual,
        "dump": "\n".join(lines),
    })


@mcp.tool()
def list_data_types(path: str, filter: str = "", category: str = "", limit: int = 100) -> str:
    """List data types (structs, enums, typedefs) in the program's data type manager.

    Args:
        path: Path to the binary file.
        filter: Optional substring filter on type name.
        category: Optional category path filter (e.g. "/ntdll.pdb" or "/windows").
        limit: Max results to return (default 100, max 500).
    """
    info = _get_program(path)
    program = info["program"]
    dtm = program.getDataTypeManager()
    limit = min(limit, 500)

    results = []
    for dt in dtm.getAllDataTypes():
        name = dt.getName()
        cat_path = str(dt.getCategoryPath()) if dt.getCategoryPath() else ""
        if filter and filter.lower() not in name.lower():
            continue
        if category and category.lower() not in cat_path.lower():
            continue
        results.append({
            "name": name,
            "category": cat_path,
            "size": dt.getLength(),
            "kind": type(dt).__name__,
        })
        if len(results) >= limit:
            break

    return json.dumps({"count": len(results), "data_types": results})


@mcp.tool()
def get_data_type(path: str, name: str) -> str:
    """Get detailed layout of a struct, enum, or typedef.

    Args:
        path: Path to the binary file.
        name: Data type name (e.g. "_LIST_ENTRY", "NTSTATUS").
    """
    info = _get_program(path)
    program = info["program"]
    dtm = program.getDataTypeManager()

    # Search for the type by name
    found = None
    for dt in dtm.getAllDataTypes():
        if dt.getName() == name:
            found = dt
            break
    if found is None:
        return json.dumps({"error": f"Data type not found: {name}"})

    result = {
        "name": found.getName(),
        "category": str(found.getCategoryPath()),
        "size": found.getLength(),
        "kind": type(found).__name__,
    }

    # Struct/Union: show fields
    from ghidra.program.model.data import Structure, Union, Enum

    if isinstance(found, (Structure, Union)):
        fields = []
        for comp in found.getComponents():
            fields.append({
                "offset": comp.getOffset(),
                "name": comp.getFieldName(),
                "type": str(comp.getDataType()),
                "size": comp.getLength(),
                "comment": comp.getComment(),
            })
        result["fields"] = fields

    elif isinstance(found, Enum):
        members = {}
        for val_name in found.getNames():
            members[val_name] = found.getValue(val_name)
        result["members"] = members

    return json.dumps(result)


@mcp.tool()
def search_bytes(path: str, pattern: str, limit: int = 20) -> str:
    """Search for a byte pattern in the binary.

    Args:
        path: Path to the binary file.
        pattern: Hex byte pattern with spaces, use ?? for wildcards (e.g. "48 8b ?? 48 89 5c").
        limit: Max results to return (default 20, max 100).
    """
    info = _get_program(path)
    program = info["program"]
    limit = min(limit, 100)

    from ghidra.util.task import TaskMonitor

    memory = program.getMemory()
    addr_set = memory.getAllInitializedAddressSet()

    # Parse pattern: "48 8b ?? 48" -> bytes + mask
    parts = pattern.strip().split()
    search_bytes = bytearray()
    mask = bytearray()
    for part in parts:
        if part == "??":
            search_bytes.append(0)
            mask.append(0)
        else:
            search_bytes.append(int(part, 16))
            mask.append(0xFF)

    results = []
    search_addr = addr_set.getMinAddress()
    max_addr = addr_set.getMaxAddress()
    for _ in range(limit):
        found_addr = memory.findBytes(
            search_addr, max_addr,
            bytes(search_bytes), bytes(mask),
            True, TaskMonitor.DUMMY,
        )
        if found_addr is None:
            break
        func = program.getFunctionManager().getFunctionContaining(found_addr)
        results.append({
            "address": str(found_addr),
            "function": func.getName() if func else None,
        })
        search_addr = found_addr.add(1)

    return json.dumps({"pattern": pattern, "count": len(results), "matches": results})


@mcp.tool()
def save_binary(path: str) -> str:
    """Save the current analysis state for the binary.

    Args:
        path: Path to the binary file.
    """
    info = _get_program(path)
    program = info["program"]
    project = info["project"]

    from ghidra.util.task import TaskMonitor
    # Save the program (commits to its DomainFile in the project)
    program.save("Save from MCP", TaskMonitor.DUMMY)
    # Commit project-level state (folder listing, etc.) so the file is
    # discoverable on the next open even if the JVM is killed.
    try:
        project.save()
    except Exception as e:
        log.warning(f"project.save() failed (program data is still saved): {e}")

    return json.dumps({"saved": path, "project_location": str(_project_dir)})


# ---------------------------------------------------------------------------
# Malware analysis / red-team tools
# ---------------------------------------------------------------------------


@mcp.tool()
def get_program_info(path: str) -> str:
    """Triage starting point: format, architecture, entry, image base, hashes.

    Use this FIRST on any new binary to know what you're looking at before
    diving into functions. Reveals PE/ELF/Mach-O, 32 vs 64-bit, endianness,
    compiler, and binary hashes for IOC pivoting.

    Args:
        path: Path to the binary file.
    """
    info = _get_program(path)
    program = info["program"]

    language = program.getLanguage()
    if language is not None:
        endian = "big" if language.isBigEndian() else "little"
        addr_size = language.getLanguageDescription().getSize()
        processor = str(language.getProcessor())
        language_id = str(language.getLanguageID())
    else:
        endian = "unknown"
        addr_size = None
        processor = "unknown"
        language_id = None

    exec_format = program.getExecutableFormat() or "unknown"

    return json.dumps({
        "path": path,
        "format": str(exec_format),
        "language_id": language_id,
        "processor": processor,
        "endian": endian,
        "address_size_bits": addr_size,
        "compiler": str(program.getCompilerSpec()),
        "image_base": str(program.getImageBase()),
        "min_address": str(program.getMinAddress()),
        "max_address": str(program.getMaxAddress()),
        "function_count": program.getFunctionManager().getFunctionCount(),
        "symbol_count": program.getSymbolTable().getNumSymbols(),
        "creation_date": str(program.getCreationDate()),
        "executable_path": program.getExecutablePath(),
        "md5": program.getExecutableMD5(),
        "sha256": program.getExecutableSHA256(),
    })


@mcp.tool()
def get_entry_points(path: str) -> str:
    """List all entry points: main entry, exports, and TLS callbacks.

    TLS callbacks fire BEFORE main() via the PE TLS directory — a common
    malware anti-analysis vector. Always check for these when triaging an
    unknown PE.

    Args:
        path: Path to the binary file.
    """
    info = _get_program(path)
    program = info["program"]
    sym_table = program.getSymbolTable()
    fm = program.getFunctionManager()

    entries = []
    seen = set()

    # External entry points (main entry, exports). Iterator yields Address objects.
    for addr in sym_table.getExternalEntryPointIterator():
        key = str(addr)
        if key in seen:
            continue
        seen.add(key)
        sym = sym_table.getPrimarySymbol(addr)
        func = fm.getFunctionAt(addr)
        entries.append({
            "address": key,
            "name": sym.getName() if sym else None,
            "is_function": func is not None,
            "kind": "entry",
        })

    # TLS callbacks: Ghidra's PE loader labels them with names like
    # "tls_callback_0", "tls_callback_1", etc. in the symbol table.
    for sym in sym_table.getSymbolIterator("tls_callback*", True):
        addr = sym.getAddress()
        key = str(addr)
        if key in seen:
            # Re-tag entry that's also a TLS callback
            for e in entries:
                if e["address"] == key:
                    e["kind"] = "tls_callback"
            continue
        seen.add(key)
        func = fm.getFunctionAt(addr)
        entries.append({
            "address": key,
            "name": sym.getName(),
            "is_function": func is not None,
            "kind": "tls_callback",
        })

    return json.dumps({"count": len(entries), "entries": entries})


@mcp.tool()
def get_function_strings(path: str, function: str) -> str:
    """List all strings referenced from inside a function's body.

    Top malware-triage primitive: shows URLs, file paths, registry keys,
    error messages, or commands the function touches WITHOUT reading the
    decompiled C. Cheaper than get_decompilation for capability assessment.

    Args:
        path: Path to the binary file.
        function: Function name or hex address.
    """
    info = _get_program(path)
    program = info["program"]
    func = _find_function(program, function)

    listing = program.getListing()
    seen_targets = set()
    strings = []

    for inst in listing.getInstructions(func.getBody(), True):
        for ref in inst.getReferencesFrom():
            to_addr = ref.getToAddress()
            key = str(to_addr)
            if key in seen_targets:
                continue
            data = listing.getDataAt(to_addr)
            if data is None:
                # Could be a pointer to a string; follow one level if so.
                data = listing.getDataContaining(to_addr)
                if data is None:
                    continue
            dt_name = data.getDataType().getName().lower()
            if "string" not in dt_name and "unicode" not in dt_name:
                continue
            seen_targets.add(key)
            value = data.getDefaultValueRepresentation()
            m = _string_repr_re.match(value)
            if m:
                value = m.group(1)
            strings.append({
                "address": key,
                "value": value,
                "referenced_at": str(inst.getAddress()),
            })

    return json.dumps({
        "function": func.getName(),
        "count": len(strings),
        "strings": strings,
    })


@mcp.tool()
def get_function_calls(path: str, function: str) -> str:
    """List all calls and jumps out of a function — including external APIs.

    Reveals the function's "capability footprint": which OS APIs it invokes,
    which internal helpers it relies on. Each entry tagged with is_external
    + library so you can spot CreateFileA/InternetOpenA/etc. at a glance.

    Args:
        path: Path to the binary file.
        function: Function name or hex address.
    """
    info = _get_program(path)
    program = info["program"]
    func = _find_function(program, function)
    fm = program.getFunctionManager()
    listing = program.getListing()

    calls = []
    for inst in listing.getInstructions(func.getBody(), True):
        for ref in inst.getReferencesFrom():
            ref_type = ref.getReferenceType()
            if not (ref_type.isCall() or ref_type.isJump()):
                continue
            to_addr = ref.getToAddress()
            target = fm.getFunctionAt(to_addr) or fm.getFunctionContaining(to_addr)

            entry = {
                "from": str(inst.getAddress()),
                "to": str(to_addr),
                "kind": "call" if ref_type.isCall() else "jump",
            }

            if target is None:
                # Computed branch, jump table entry, or unresolved indirect.
                entry["target_name"] = None
                entry["is_external"] = False
                entry["library"] = None
            else:
                is_external = bool(target.isExternal())
                lib_name = None
                if is_external:
                    ext_loc = target.getExternalLocation()
                    if ext_loc is not None:
                        raw_lib = ext_loc.getLibraryName()
                        lib_name = raw_lib if raw_lib else None
                entry["target_name"] = target.getName()
                entry["is_external"] = is_external
                entry["library"] = lib_name

            calls.append(entry)

    return json.dumps({
        "function": func.getName(),
        "count": len(calls),
        "calls": calls,
    })


@mcp.tool()
def find_string(path: str, substring: str, case_sensitive: bool = False) -> str:
    """Find strings matching a substring and return them WITH their xrefs.

    Combines get_strings + get_xrefs into one call — the most common pivot
    when hunting IOCs ("find C2 domain → see who builds it"). Returns up to
    50 distinct strings.

    Args:
        path: Path to the binary file.
        substring: Substring to search for.
        case_sensitive: Match case (default False).
    """
    info = _get_program(path)
    program = info["program"]
    listing = program.getListing()
    ref_mgr = program.getReferenceManager()
    fm = program.getFunctionManager()

    needle = substring if case_sensitive else substring.lower()
    matches = []

    for data in listing.getDefinedData(True):
        dt_name = data.getDataType().getName().lower()
        if "string" not in dt_name and "unicode" not in dt_name:
            continue
        value = data.getDefaultValueRepresentation()
        m = _string_repr_re.match(value)
        if m:
            value = m.group(1)
        haystack = value if case_sensitive else value.lower()
        if needle not in haystack:
            continue

        addr = data.getAddress()
        xrefs = []
        for ref in ref_mgr.getReferencesTo(addr):
            from_addr = ref.getFromAddress()
            xfunc = fm.getFunctionContaining(from_addr)
            xrefs.append({
                "from": str(from_addr),
                "in_function": xfunc.getName() if xfunc else None,
            })

        matches.append({
            "address": str(addr),
            "value": value,
            "xref_count": len(xrefs),
            "xrefs": xrefs,
        })

        if len(matches) >= 50:
            break

    return json.dumps({"substring": substring, "count": len(matches), "matches": matches})


@mcp.tool()
def find_callers(path: str, symbol: str) -> str:
    """Find every function that calls a given symbol (internal OR import).

    Answers "who calls CreateFileA?" or "who uses this internal helper?".
    Works for unresolved imports too (their thunks). Groups multiple call
    sites under each calling function for cleaner output.

    Args:
        path: Path to the binary file.
        symbol: Function name, "namespace::name", or hex address.
    """
    info = _get_program(path)
    program = info["program"]
    ref_mgr = program.getReferenceManager()
    fm = program.getFunctionManager()

    target_addrs = []
    target_label = symbol
    target_kind = "function"

    # First try resolving as a real function (covers internal + thunk-backed externals).
    try:
        func = _find_function(program, symbol)
        target_addrs.append(func.getEntryPoint())
        target_label = func.getName()
    except ValueError:
        # Fall back to bare symbol lookup — covers data symbols, IAT entries.
        sym_table = program.getSymbolTable()
        for sym in sym_table.getSymbols(symbol):
            target_addrs.append(sym.getAddress())
        if not target_addrs:
            return json.dumps({"error": f"Symbol not found: {symbol}"})
        target_kind = "symbol"

    callers_by_func: dict[str, list[str]] = {}
    for target_addr in target_addrs:
        for ref in ref_mgr.getReferencesTo(target_addr):
            ref_type = ref.getReferenceType()
            # Only care about callable references (calls and direct jumps).
            if not (ref_type.isCall() or ref_type.isJump()):
                continue
            from_addr = ref.getFromAddress()
            caller = fm.getFunctionContaining(from_addr)
            if caller is None:
                continue
            callers_by_func.setdefault(caller.getName(), []).append(str(from_addr))

    callers = [
        {"function": name, "call_sites": sites, "call_count": len(sites)}
        for name, sites in callers_by_func.items()
    ]
    callers.sort(key=lambda c: c["call_count"], reverse=True)

    return json.dumps({
        "symbol": target_label,
        "kind": target_kind,
        "target_addresses": [str(a) for a in target_addrs],
        "caller_count": len(callers),
        "callers": callers,
    })


@mcp.tool()
def search_instructions(path: str, mnemonic: str, operand_pattern: str = "", limit: int = 200) -> str:
    """Find instructions by mnemonic, optionally narrowed by operand substring.

    Examples that come up constantly in RE:
      mnemonic="int", operand_pattern="3"          → INT 3 breakpoints
      mnemonic="rdtsc"                              → timing-based anti-debug
      mnemonic="syscall"                            → direct syscalls (EDR bypass)
      mnemonic="xor", operand_pattern="rax, rax"    → register zeroing
      mnemonic="cpuid"                              → fingerprinting / anti-VM

    Args:
        path: Path to the binary file.
        mnemonic: Instruction mnemonic (case-insensitive).
        operand_pattern: Optional substring of the operand text.
        limit: Max matches to return (default 200, max 1000).
    """
    info = _get_program(path)
    program = info["program"]
    listing = program.getListing()
    fm = program.getFunctionManager()
    limit = max(1, min(limit, 1000))

    target_mnemonic = mnemonic.lower()
    operand_needle = operand_pattern.lower() if operand_pattern else ""

    matches = []
    for inst in listing.getInstructions(True):
        if inst.getMnemonicString().lower() != target_mnemonic:
            continue
        inst_str = str(inst)
        if operand_needle and operand_needle not in inst_str.lower():
            continue
        addr = inst.getAddress()
        func = fm.getFunctionContaining(addr)
        matches.append({
            "address": str(addr),
            "instruction": inst_str,
            "in_function": func.getName() if func else None,
        })
        if len(matches) >= limit:
            break

    return json.dumps({
        "mnemonic": mnemonic,
        "operand_pattern": operand_pattern,
        "count": len(matches),
        "matches": matches,
    })


@mcp.tool()
def disassemble_range(path: str, start: str, length: int = 64) -> str:
    """Disassemble a raw address range — not bound to a function body.

    Use this for shellcode regions, code inside data sections (packers),
    or any address outside Ghidra's discovered functions. Returns at most
    256 instructions or `length` bytes of code, whichever comes first.

    Args:
        path: Path to the binary file.
        start: Hex start address (e.g. "0x140001234").
        length: Number of bytes to cover (default 64, max 4096).
    """
    info = _get_program(path)
    program = info["program"]

    start_addr = program.getAddressFactory().getAddress(start)
    if start_addr is None:
        return json.dumps({"error": f"Invalid address: {start}"})
    length = max(1, min(length, 4096))
    end_addr = start_addr.add(length - 1)

    from ghidra.program.model.address import AddressSet
    addr_set = AddressSet(start_addr, end_addr)

    listing = program.getListing()
    lines = []
    inst_count = 0
    for inst in listing.getInstructions(addr_set, True):
        raw_bytes = " ".join(f"{b & 0xff:02x}" for b in inst.getBytes())
        lines.append(f"  {inst.getAddress()}  {raw_bytes:<24s}  {inst}")
        inst_count += 1
        if inst_count >= 256:
            break

    return json.dumps({
        "start": start,
        "length_bytes": length,
        "instruction_count": inst_count,
        "disassembly": "\n".join(lines) if lines else "(no instructions in range)",
    })


if __name__ == "__main__":
    mcp.run()
