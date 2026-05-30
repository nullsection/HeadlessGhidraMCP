# ghidra_headless_mcp

An MCP server that exposes Ghidra's reverse-engineering capabilities to
Claude Code (or any MCP client). No GUI, no Ghidra scripting — just call
tools like `get_decompilation` or `find_callers` from your MCP host and
the server runs them against a headless Ghidra JVM via PyGhidra.

Built for malware triage and red-team work: tools are oriented around
"what does this binary do" rather than "browse the program tree."

## Requirements

- Ghidra 11.x or 12.x (tested on 12.0.4)
- JDK 21+ (tested on 26)
- Python 3.10+
- Two Python packages:
  - `pyghidra`
  - `mcp` (the official Python SDK; `pip install "mcp[cli]"`)

The server uses the JVM that Ghidra ships with; you don't need to
configure a classpath. PyGhidra handles the bridge.

## Install

```bash
pip install -r requirements.txt
```

Or directly:

```bash
pip install mcp pyghidra
```

`JPype1` is a direct dep of `pyghidra` so pip pulls it in automatically;
it's listed explicitly in `requirements.txt` because the server imports it
directly in `read_memory`.

Clone or copy this repo somewhere stable. The server is a single file
(`ghidra_mcp_server.py`); the `tests/` directory is optional.

## MCP host configuration

Add the server to your MCP host's config. For Claude Code that's
`.claude.json` (project-scoped) or `~/.claude.json` (user-scoped). Replace
`<USER>` with your username, and adjust the Ghidra and JDK paths to match
your install.

```json
{
  "mcpServers": {
    "ghidra": {
      "type": "stdio",
      "command": "python",
      "args": [
        "C:/Users/<USER>/source/repos/ghidra_headless_mcp/ghidra_mcp_server.py"
      ],
      "env": {
        "GHIDRA_INSTALL_DIR": "C:/Users/<USER>/Downloads/ghidra_12.0.4_PUBLIC/ghidra_12.0.4_PUBLIC",
        "JAVA_HOME": "C:/Program Files/Java/jdk-26",
        "SYMBOL_SERVER_URL": "https://msdl.microsoft.com/download/symbols/",
        "SYMBOL_CACHE_DIR": "C:/Symbols"
      }
    }
  }
}
```

### Required env vars

| Variable | Purpose |
|---|---|
| `GHIDRA_INSTALL_DIR` | Root of the Ghidra install (the directory that contains `Ghidra/`, `support/`, `ghidraRun`) |
| `JAVA_HOME` | JDK install root |

### Optional env vars

| Variable | Default | Purpose |
|---|---|---|
| `SYMBOL_SERVER_URL` | `https://msdl.microsoft.com/download/symbols/` | Symbol server consulted by `load_pdb` when auto-discovering |
| `SYMBOL_CACHE_DIR` | `<TMP>/ghidra_mcp_projects/symbols` | Local PDB cache, MS-style symbol-store layout |

The server writes its log to `<TMP>/ghidra_mcp_server.log`. On Windows that's
`%TEMP%\ghidra_mcp_server.log`. Ghidra project state for each opened binary
is persisted under `<TMP>/ghidra_mcp_projects/<stem>_<pathhash>/`.

## Tools

### State / lifecycle

| Tool | Purpose |
|---|---|
| `open_binary` | Open a binary, run auto-analysis, cache the program |
| `close_binary` | Release the program and close the project |
| `list_open_binaries` | Enumerate currently-open binaries |
| `save_binary` | Persist analysis state (renames, comments, types) to the project |

### Triage

| Tool | Purpose |
|---|---|
| `get_program_info` | Format, architecture, endian, image base, MD5/SHA256, counts |
| `get_entry_points` | Main entry plus TLS callbacks |
| `get_memory_map` | Section/segment list with permissions and types |
| `get_imports` | External-function imports with library names |
| `get_exports` | Exported symbols |
| `get_strings` | Defined strings (filter, min char length) |

### Function inspection

| Tool | Purpose |
|---|---|
| `list_functions` | Paginated function list with optional filter (`auto` selects `FUN_*`) |
| `get_function_info` | Signature, callers, callees, variables, comment |
| `get_decompilation` | Decompiled C |
| `get_disassembly` | Listing for the whole function body |
| `get_function_strings` | Strings referenced from inside a function |
| `get_function_calls` | Calls and jumps out of a function, tagged internal/external |

### Cross-references and search

| Tool | Purpose |
|---|---|
| `get_xrefs` | All references to an address (no truncation) |
| `get_xrefs_from` | All references from an address |
| `find_string` | Substring search across defined strings, with xrefs per match |
| `find_callers` | Every function that calls a given function or import, grouped by caller |
| `search_bytes` | Byte-pattern search with `??` wildcards |
| `search_instructions` | Mnemonic + optional operand substring (`int 3`, `rdtsc`, `syscall`, `xor reg,reg`, `cpuid`) |
| `disassemble_range` | Disassemble an arbitrary address range, not bound to a function |

### Memory / data types

| Tool | Purpose |
|---|---|
| `read_memory` | Raw bytes as hex dump or hex string (up to 4 KiB per call) |
| `list_data_types` | Filter by name or category path |
| `get_data_type` | Full struct/union/enum layout |

### Annotation

| Tool | Purpose |
|---|---|
| `rename_function` | Rename, supports C++ destructor names (`~Foo`) and namespaces (`Foo::bar`) |
| `set_function_comment` | Plate comment on a function |
| `set_inline_comment` | EOL comment at an address (falls back to the containing instruction) |
| `set_function_type` | Apply a C-style signature, validates `applyTo` result |

### Symbols

| Tool | Purpose |
|---|---|
| `load_pdb` | Apply a PDB — explicit path or auto-discover from `SYMBOL_SERVER_URL` |

## Conventions

- Function lookup accepts a name, `namespace::name`, or `0x`-prefixed hex
  address. Bare decimal-looking strings are treated as names, not addresses.
- Address strings returned by Ghidra (e.g. `00400000`) work as input to any
  tool that takes an address. Hex with `0x` works too.
- All tools return JSON strings. Errors return `{"error": "..."}` with
  context rather than raising, so the model can recover.
- Targeted queries (`get_xrefs`, `find_callers`, `get_imports`, `get_exports`)
  return complete results. Exploratory queries (`list_functions`,
  `get_strings`, `search_instructions`) paginate with explicit limits.
- Mutations are wrapped in Ghidra transactions and rolled back on failure.

## Testing

```bash
# Pure unit tests — no JVM required, runs in under a second.
python -m unittest tests.test_pure

# Integration tests — opens a real binary, exercises every tool.
# Set GHIDRA_INSTALL_DIR and JAVA_HOME first. Default test binary is
# C:/Windows/System32/notepad.exe; override with MCP_TEST_BINARY.
python -m unittest tests.test_integration
```

Integration tests take ~2 minutes the first time (Ghidra warmup + analysis)
and are near-instant on rerun because the project is cached in `TMP`. Clear
`<TMP>/ghidra_mcp_projects/` to force a fresh analysis.

## Notes

- Loading a 50+ MB binary takes 30-60 seconds on the first open; subsequent
  opens of the same path reuse the persisted project and are fast.
- `load_pdb` against the Microsoft symbol server caches resolved PDBs under
  `SYMBOL_CACHE_DIR`. The first lookup for a given binary downloads, later
  lookups hit the cache.
- The Ghidra JVM is pre-started at server boot to keep the first tool call
  fast. If env vars are missing the boot logs the error and the server
  still comes up so the host gets a clean tool-level error rather than a
  silent crash.
- Editing `ghidra_mcp_server.py` requires reconnecting the MCP server in
  the host (`/mcp` reconnect in Claude Code) for changes to take effect.
- Single-user only. Don't point two MCP hosts at the same project directory
  concurrently — Ghidra projects are exclusively locked.
