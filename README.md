# API Typer

Names and types the API pointers that a binary resolves at run time with
`GetProcAddress`-style calls, so that `pfn = GetProcAddress(h, "VirtualAlloc"); pfn(...)`
reads as `VirtualAlloc(...)` in the decompiler.

## What it does

For every call to a known (or declared) resolution API, API Typer works out which API is resolved
and where the returned pointer goes, then applies:

- **a name** to the destination: a global pointer slot (`data_140006000` becomes `VirtualAlloc`) or a
  local variable that holds the pointer (a register spilled to a stack variable names the stack
  variable, and the copies get the same type);
- **a type**: a pointer to the API's prototype from the platform's type libraries, or from the
  binary's own function of that name (`void*` when no prototype is known);
- **a call type** on indirect calls through pointers that cannot be named: a variable reused for
  several APIs, a structure field, a call result used directly;
- **a comment** at the call site, e.g. `api-typer: kernel32!VirtualAlloc via GetProcAddress, confidence 1.00`,
  and on resolver calls whose API could not be determined (with the reason);
- **tags** (`API Typer`, `API Typer: unresolved`), so that the Tags sidebar lists every call site;
- **structure types** for pointer tables and context structures (see below);
- for detected **wrappers** a function comment, a name if the function still has Binary Ninja's
  default name `sub_<address>` / `j_sub_<address>` (`GetProcAddress_wrapper`, `get_VirtualAlloc`,
  `get_ntdll_handle`) and a `char const*` / `wchar16 const*` type for the name parameter;
  **lazy-binding stubs** become `<API>_stub` with the API's prototype. Functions named by an
  export, an ELF symbol table, PDB/DWARF debug information or a signature match keep their name,
  and so do globals named by an export, a symbol table or debug information (only an address-derived
  default name such as `data_140006010` is replaced).

All changes of one run are made in one undo transaction. Names chosen by the user are never
overwritten, and neither are types the user gave to a global; names and types API Typer set
earlier (recorded in the view's metadata) are updated on later runs, and *Remove Annotations...*
takes them out again.

### Recognised APIs

| Role | APIs |
|---|---|
| resolve by name or ordinal | `GetProcAddress`, `GetProcAddressForCaller`, `LdrGetProcedureAddress(Ex/ForCaller)`, `RtlFindExportedRoutineByName`, `dlsym`, `dlvsym`, `MmGetSystemRoutineAddress` (module `ntoskrnl`), `FltGetRoutineAddress` (`fltmgr`), `NdisGetRoutineAddress` (`ndis`), `wglGetProcAddress`, `glXGetProcAddress(ARB)`, `eglGetProcAddress`, `SDL_GL_GetProcAddress`, `vkGetInstanceProcAddr`, `vkGetDeviceProcAddr`, `SDL_LoadFunction`, `g_module_symbol` (out-parameter), `uv_dlsym` (out-parameter), `lt_dlsym`, `CFBundleGetFunctionPointerForName` (`CFStringRef` name), `NSLookupSymbolInImage` / `NSLookupSymbolInModule` / `NSLookupAndBindSymbol` + `NSAddressOfSymbol` |
| load / find a module | `LoadLibraryA/W`, `LoadLibraryExA/W`, `LoadPackagedLibrary`, `GetModuleHandleA/W`, `GetModuleHandleExA/W`, `LdrLoadDll`, `LdrGetDllHandle(Ex/ByName)`, `dlopen`, `dlmopen`, `android_dlopen_ext`, `CoLoadLibrary`, `SDL_LoadObject`, `g_module_open`, `uv_dlopen`, `lt_dlopen(ext)`, `NSAddImage`, `CFBundleGetBundleWithIdentifier` |
| fill a counted string | `RtlInitAnsiString(Ex)`, `RtlInitString(Ex)`, `RtlInitUnicodeString(Ex)`, `RtlCreateUnicodeString`, `RtlCreateUnicodeStringFromAsciiz` |

Callee names are matched after removing decoration (`__imp_`, `_name@8`, `@name@8`, `name@@8`,
`KERNEL32!name`, ELF symbol versions, `@plt`). Pointers copied from an import slot
(`g_gpa = __imp_GetProcAddress`) and copies of resolved pointers are recognised too. The binary's
own resolvers are declared with *Treat Function as Resolver...* or the *Additional resolver
functions* setting (see below).

### How names and modules are found

- **Names** come from string constants: NUL-terminated ASCII or UTF-16 strings, `ANSI_STRING` /
  `UNICODE_STRING` structures (static, filled by `RtlInit*String`, or filled field by field on the
  stack as `RTL_CONSTANT_STRING` does), constant `CFString`s, **stack strings** built byte by byte or
  dword by dword (confidence x0.95), pointers to strings stored in initialised data (x0.8), string
  literals that Binary Ninja shows as constant data, and **name tables walked in a loop**
  (`for (i = 0; names[i]; i++) slots[i] = GetProcAddress(h, names[i]);`, parallel arrays or
  `{name, &slot}` records): every name of the table is resolved and its slot named (x0.85). A name
  that does not look like an export name (control characters, spaces, non-ASCII, no letter) is
  reported as unresolved instead of being applied.
- **Hashes**: a resolver declared with `role=hash` identifies the API by a hash of its name; the
  constant is matched (x0.9) against the export names of the view's own type libraries (the modules
  the binary imports) and of 33 common platform libraries: `kernel32`, `kernelbase`, `ntdll`,
  `user32`, `advapi32`, `ws2_32`, `wininet`, `winhttp`, `shell32`, `shlwapi`, `ole32`, `oleaut32`,
  `crypt32`, `bcrypt`, `psapi`, `dbghelp`, `iphlpapi`, `urlmon`, `msvcrt`, `ucrtbase`, `secur32`,
  `netapi32`, `wtsapi32`, `version`, `gdi32`, `rpcrt4`, `sechost`, `dnsapi`, `userenv`, `mpr`,
  `libc.so.6`, `libdl.so.2` and `libSystem.B.dylib`. Exports of other libraries (`amsi.dll`,
  `dbgcore.dll`, `ntoskrnl.exe`, ...) are only matched once the *Hash libraries* setting names them
  (`*` searches every type library of the platform, up to 512; the report warns when the platform has
  more). The report names the libraries searched.
  Algorithms:
  `ror13`, `ror13_nul`, `ror7`, `ror13_module` (Metasploit `block_api`), `crc32`, `djb2`,
  `djb2_xor`, `sdbm`, `fnv1_32`, `fnv1a_32`, `fnv1a_64`, `jenkins`; variations `case=upper|lower`,
  `wide=yes` (hash the UTF-16 name), `seed=` and `xor=` (a key the sample XORs its constants with); a
  separate module-hash argument (`module_hash=`) selects the module.
- **Ordinals**: `GetProcAddress(h, (LPCSTR)115)` and `LdrGetProcedureAddress(h, NULL, 115, ...)`.
  Ordinals are named from the *Additional ordinal names* file, then from the `ordinals` metadata of
  the view's and the platform's type libraries where Binary Ninja provides it (x0.9); no ordinal
  tables are bundled (see *Limitations*). Ordinals resolved in the main module
  (`GetModuleHandle(NULL)`) are named from the binary's own exports. An ordinal without a known name
  becomes `Ordinal_<module>_<n>` with a confidence of at most 0.5, so at the default *Minimum
  confidence* (0.6) it is only reported, not applied.
- **Modules** are traced from loader calls to the resolver: through call results, global variables,
  fields of context structures (`ctx->hK32 = LoadLibraryA(...)`, also across the init functions a
  caller passes the same object to), local variables and out-parameters (`LdrLoadDll(..., &h)`,
  `GetModuleHandleExA(..., &h)`, also when the handle is copied elsewhere afterwards). When a handle
  or a counted string is written on several paths, the control-flow graph decides which writes reach
  the call: different modules reaching it make the module ambiguous (x0.85) instead of picking one.
  `GetModuleHandleExA` with `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` is treated as an unknown module.
  `dlsym` pseudo-handles are understood: `RTLD_DEFAULT` (global symbol scope), `RTLD_NEXT`, and on
  macOS `RTLD_SELF` and `RTLD_MAIN_ONLY`.
- **Resolved resolvers**: a pointer resolved to `LoadLibraryA`, `GetProcAddress`, ... (in a global,
  a structure field, a local or a call result) is itself recognised as that API in a further pass,
  so bootstrap chains such as `api->pGetProcAddress(api->pLoadLibraryA("user32.dll"), "MessageBoxA")`
  resolve.

### Wrapper functions

A function that passes one of its own parameters to a resolver as the API name (or hash) is a
**wrapper**; calls of it are resolved through its parameter mapping. Detected forms:

- `resolve(HMODULE h, LPCSTR name) { return GetProcAddress(h, name); }` (also as a tail call / thunk);
- wrappers that take the module *name* (`GetProcAddress(LoadLibraryA(dll), name)`) or fix the module
  inside (`GetProcAddress(GetModuleHandleA("ntdll.dll"), name)`); a wrapper that falls back between
  modules (`GetProcAddress(k32, n) ?: GetProcAddress(ntdll, n)`) gives an ambiguous module;
- caching wrappers (`if (!cache[i]) cache[i] = GetProcAddress(h, name); return cache[i];`);
- wrappers that store the result through a pointer parameter (`*out = GetProcAddress(...)`, or the
  out-parameter of `LdrGetProcedureAddress`), and `RtlInitAnsiString(&s, name)` + `LdrGetProcedureAddress`;
- getters that always resolve one API (`return GetProcAddress(k32, "VirtualAlloc");` in a function
  with a single resolver call) and loader wrappers / handle getters around `LoadLibrary`/`GetModuleHandle`;
- wrappers of wrappers, level by level, up to the *Maximum wrapper depth* setting (default 4).

**Lazy-binding stubs** (`static FARPROC p; if (!p) p = GetProcAddress(k32, "X"); return p(args);`)
are reported separately and renamed `X_stub` with `X`'s prototype (with *Rename wrapper and stub
functions* on; when it is off, wrappers and stubs are only commented).

When the whole binary is scanned, the scan starts at the functions that reference a resolution API
and is widened to callers of detected wrappers, to functions that use resolved resolver pointers and
to the callers of functions that fill a parameter's fields. Afterwards, functions that walk an
export directory (e_lfanew, the export directory and its arrays) or the loaded-module list (likely
hand-written or hash resolvers) are listed in the report under *Possible custom resolvers*. A
module-list walker must read the PEB through the TEB (`gs:[0x60]`, `gs:[0x30]` + 0x60 on x64,
`fs:[0x30]` on x86) and go on to `PEB->Ldr` and one of its module lists, or follow a module list
from `Ldr` through its `Flink` links in a loop and read a module entry's `DllBase`, `FullDllName`
or `BaseDllName` through them; reading fields at the same offsets of any other object does not
count.

### Confidence

A name read directly from a string constant with a traced module scores 1.0. The score is multiplied
by 0.95 per wrapper level, 0.9 for an unknown module, 0.85 when several modules reach the handle,
0.8 for a name pointer loaded from data, 0.95 for a stack string, 0.95 when a counted-string
structure is reused, 0.85 for a table loop, 0.9 for a hash match, 0.9 for an ordinal named from a
table and 0.5 for an unnamed ordinal. Results below *Minimum confidence* (default 0.6) are reported
but not applied. Destinations that receive more than one different API (for example a reused
variable) are reported but not renamed; calls through them are typed instead.

### Pointer tables and context structures

Resolved pointers stored in consecutive global slots (up to *Pointer table gaps* unresolved slots
apart), or in fields of one object (`api->send = GetProcAddress(...)`, the object being a heap
allocation, a parameter, a local, a stack structure or a global), are grouped into structures. An
object filled by several init functions (`init_k32(ctx); init_ntdll(ctx);`) gives one structure. With
*Pointer tables* = `types` (default) the structure type (`api_table_<address>` /
`api_struct_<first call site>`) is defined; with `apply` it is also applied: to global tables (whose
base symbol becomes `g_api_table_<address>`), and to the globals, variables and parameters that point
to the object, so that the decompiler shows `ctx->VirtualAlloc(...)`.

## Installation

- **Extension Manager:** `Plugins > Manage Extensions`, search for `API Typer` and install it (once it
  is listed there).
- **Manually:** clone or unpack this repository into the Binary Ninja user plugin folder
  (`Plugins > Open Plugin Folder...`) and restart Binary Ninja:

  ```
  git clone https://github.com/y637F9QQ2x/api-typer
  ```

Requires Binary Ninja build 10601 or newer with Python 3. There are no Python dependencies outside the
standard library.

## Commands

All commands are in the **Plugins > API Typer** menu (and in the right-click menu where they apply).
Their work runs in a background task that can be cancelled in the status bar (their dialogs are shown
on the main thread); one task works on a view at a time, and a command started while another one works
on the same view is refused with a message.

| Command | What it does |
|---|---|
| Plugins > API Typer > Resolve APIs | Scan the binary (after Binary Ninja's analysis has finished), apply the results and show a report. Waiting for the analysis and annotating show progress and can be cancelled; a cancelled annotation pass keeps what it applied (still one undo step), marks the other resolutions `not applied (cancelled)` and says so in the report. |
| Plugins > API Typer > Resolve APIs in Current Function | The same for the calls in one function. Its callees are scanned too (up to the wrapper depth) so that wrappers it calls are recognised; its own call sites are annotated, and so are the wrappers they go through (comments, names). The stored results of earlier runs are updated with this function's entries, not replaced. |
| Plugins > API Typer > Name Pointer as API... | Fuzzy-search an API (`valloc` finds `VirtualAlloc`) and apply its name and prototype. On data the pointer slot is named; on an instruction the global it calls through, loads or stores, the variable it calls through or assigns, or -- for a call through a computed pointer -- the call's type. Code bytes are never turned into data. The choices show the module (`VirtualAlloc  (kernel32.dll)`), and the prototype comes from that module. |
| Plugins > API Typer > Treat Function as Resolver... | Declare the current function as a resolver by name (like `GetProcAddress`), by hash, or as a module loader: answer which arguments hold the name/hash and the module, and the entry is added to *Additional resolver functions* for this file (bound to the function's address, so a later rename does not break it; a function name longer than 256 characters is written as `sub_<address>`). Offers to run *Resolve APIs* right away. |
| Plugins > API Typer > Show Last Report | Show the results stored in the view: the same report as after the run, with its warnings (an incomplete scan, the round or time limits), its advice and its pointer tables (grouped with that run's table settings and merged objects). After *Resolve APIs in Current Function* the stored results combine the runs. |
| Plugins > API Typer > Export Results... | Save the stored results as JSON (to apply them elsewhere; the default name is `<binary>.api-typer.json`) or, with a `.csv` name, as a table (call site, function, module, API, confidence, destination, resolver, result, notes). |
| Plugins > API Typer > Apply Results from File... | Apply resolutions from such a JSON file. The file records the binary it was made for (SHA-256, size, image base): a file made for another binary is only applied after an explicit Yes, a rebased copy of the same binary is relocated by the base difference, and every import asks for confirmation. The report of the applied resolutions follows; the entries are merged into the stored results. |
| Plugins > API Typer > Remove Annotations... | Remove the comments, names, types, call types, structure types and tags that API Typer added (one undo step, after a confirmation). Names and types changed by the user since are kept: names are compared by text, and the types of globals, variables, parameters, call sites and structures with a fingerprint recorded when API Typer set them (records of earlier builds have no fingerprint: there the types of globals and structures are compared by kind, variables and parameters by name only, and call types are reset). Prototypes given to stub functions stay (Binary Ninja cannot restore the previous function type). The stored results stay available. |

### The report

Call sites, functions and global destinations are links (`binaryninja://?expr=...`): a click
navigates to them. The resolutions are split into the ones *written into the view* and the ones
*reported only*, and the **Result** column says what happened to each row: `named global X`,
`named variable X`, `applied as api_struct_....X`, `user name kept (...)`, `name from the binary
kept (...)` (an export, debug-information or symbol-table name on a global), `below the confidence
threshold (...)`, `comment only (...)` with the reason, `destination not found (...)`, or an error.
Further sections: wrapper functions, lazy-binding stubs, pointer tables (as C), unresolved resolver
calls with the reason, possible custom resolvers, and functions that could not be scanned (Binary
Ninja skipped them, no IL). Warnings say when a run was incomplete (the 20,000-function limit, the
250,000-call-site limit, the 6-round widening limit, the work and time limits of the custom-resolver
search, a function with more MLIL instructions than are scanned, a limit on symbols, code references,
type libraries or export names, or an annotation pass that was cancelled).
When the binary calls no
known resolution API, the report says so and explains how to declare the binary's own resolver.

Fuzzy ranking: exact match, then case-insensitive match, then same API family (`CreateFile` ~
`CreateFileW`, `ZwClose` ~ `NtClose`, `_sprintf@8` ~ `sprintf`), then subsequence matches scored by
word-start and contiguity bonuses with a length penalty.

## Settings

| Key | Title | Default | Meaning |
|---|---|---|---|
| `api_typer.minConfidence` | Minimum confidence | 0.6 | Minimum confidence for applying a result. |
| `api_typer.renameGlobals` | Name global pointers | true | Name and type global pointer slots. |
| `api_typer.renameLocals` | Name local variables | true | Name and type local variables holding a pointer. |
| `api_typer.applyTypes` | Apply prototypes | true | Apply prototypes from the type libraries. |
| `api_typer.typeCallSites` | Type indirect calls | true | Give the API's prototype to indirect calls through pointers that could not be named. |
| `api_typer.addComments` | Add comments | true | Comment call sites (resolved and unresolved) and wrapper functions. |
| `api_typer.addTags` | Add tags | true | Tag resolved and unresolved call sites. |
| `api_typer.renameWrappers` | Rename wrapper and stub functions | true | Rename wrappers and stubs that still have the default `sub_...` name, type wrapper name parameters and stub prototypes. |
| `api_typer.structMode` | Pointer tables | `types` | `off`, `types` or `apply` for pointer tables and context structures. |
| `api_typer.tableMaxGap` | Pointer table gaps | 2 | Unresolved slots allowed between two pointers of one global table. |
| `api_typer.tableMinEntries` | Minimum global table size | 2 | Fewest pointers that make a global table (fields of one object always make a structure). |
| `api_typer.maxWrapperDepth` | Maximum wrapper depth | 4 | Wrapper levels followed (0 disables wrapper detection). |
| `api_typer.namePrefix` | Name prefix | empty | Prefix for applied names (for example `p_`). |
| `api_typer.extraResolvers` | Additional resolver functions | empty | The binary's own resolvers, see below. Read at the start of each run. |
| `api_typer.ordinalFile` | Additional ordinal names | empty | JSON file `{"module.dll": {"ordinal": "Name", ...}}` with names for ordinals (MFC or Visual Basic runtimes, private DLLs, or any library whose type library has no ordinal names); takes precedence over the type libraries' ordinal metadata. A user setting only: a path stored in a project or in a database is ignored, and only a regular file of at most 16 MiB is read. |
| `api_typer.hashLibraries` | Hash libraries | empty | Further platform type libraries searched for hash matches (`amsi.dll`, `ntoskrnl.exe`, ...), or `*` for all. |
| `api_typer.detectCustomResolvers` | Look for hand-written resolvers | true | List likely hand-written resolvers in the report of a whole-binary run. |
| `api_typer.showReport` | Show report | true | Show a report after each run. |

### Additional resolver functions

One entry per function; *Treat Function as Resolver...* writes them for you. The name must match the
function's current name or symbol (rename an auto-named `sub_401000` first, or bind the entry with
`addr=`). Arguments are counted from 1 as the call's arguments; `-` means none.

- Short form `Name[:nameArg[:moduleArg[:encoding]]]`, a `GetProcAddress` look-alike (defaults: name
  in arg 2, module handle in arg 1, encoding `ascii`; also `utf16`, `ansi_string`,
  `unicode_string`, `cfstring`). Examples: `MyResolve`, `resolve_api:1:-` (name in arg 1, no
  module), `LdrLike:2:1:ansi_string`. With `ascii` a name argument below 0x10000 is an ordinal.
- Key=value form for everything else (pairs separated by `,` or `;`):
  - `name=Loader::Resolve, arg=2, module=1` -- C++ names with `::`;
  - `name=get_module, role=load, arg=1, enc=utf16` -- a module getter (a PEB walker taking a module
    name), so that handles it returns are traced;
  - `name=find_export, arg=2, module=1, module_enc=ascii` -- the module argument is a name, not a handle;
  - `name=dlsym_like, arg=2, module=1, out=3` -- the result is stored through an out-parameter;
  - `name=by_ordinal, arg=-, ordinal=2, module=1` -- an ordinal argument;
  - `name=ntapi, arg=1, module_name=ntdll` -- a fixed module;
  - `name=resolve_hash, role=hash, hash=1, algo=ror13` and
    `name=api_by_hash, role=hash, hash=2, module_hash=1, algo=crc32, case=lower, xor=0x5a5a5a5a` --
    hash resolvers;
  - `name=sub_401000, addr=0x401000, arg=1` -- bound to the function at that address.

## Limitations

- Names computed at run time (decrypted strings, names built by calls) are reported as unresolved
  with the reason. Stack strings are only assembled from constant stores that reach the call on
  every path.
- Hashes are only matched against the export names of the searched type libraries (see *Hashes*
  above and the *Hash libraries* setting); custom hash algorithms beyond the listed ones are not
  supported.
- Only variables whose every value is the resolved pointer are renamed; the order of the prototype
  lookup is: the module's type library, the view's type libraries, any platform library that has
  the name, then a function of the binary with that name.
- Very large functions (more than 20,000 basic blocks), and control flow too irregular for the
  reaching-definitions pass to settle within its work budget, are matched in address order instead of
  with the control-flow graph.
- A whole-binary run stops collecting call sites at 250,000 (the report says so) and resolves the ones
  collected.
- No ordinal tables are bundled. An ordinal gets a name only from the *Additional ordinal names*
  file, from the `ordinals` metadata of Binary Ninja's type libraries or from the binary's own
  exports; any other ordinal is reported as `Ordinal_<module>_<n>`. Earlier releases carried tables
  taken from the export directories of Windows DLLs; they were removed because the licence status of
  data extracted from those files is uncertain. A user file can supply such names where needed.
- For the same reason no list of export forwarders is bundled: a `kernel32` export that Windows
  forwards to `ntdll` (`HeapAlloc` and `RtlAllocateHeap`, for example) counts as a different API from
  its target. Only the `Zw*` / `Nt*` pairs, which Microsoft documents as the same routines, are treated
  as one API.

## Results format

Results are stored in the view's metadata (`api_typer.results`) as a versioned JSON document
(`"format": "api-typer-results", "version": 1`), the same format that *Export Results...* writes and
*Apply Results from File...* reads. Besides the resolutions, wrappers and unresolved calls it holds
what was applied per resolution, the function names, stubs, typed call sites, skipped functions,
custom-resolver candidates, the run's warnings and advice, the objects merged into one pointer table
and the identity of the binary. Input documents are size-, depth- and
type-checked; malformed documents are rejected with an error message.

## Prior art

Resolving and labelling dynamically resolved APIs is a long-established technique, and API Typer owes
much to the people who worked on it before and shared their work openly. With sincere thanks to them:

- [FLARE IDA](https://github.com/mandiant/flare-ida) by the Mandiant FLARE team (Apache-2.0) includes
  `shellcode_hashes`, an IDA Pro plugin that searches a database of precalculated API-name hashes.
- [HashDB](https://github.com/OALabs/hashdb) by OALabs (Apache-2.0) is a community collection of the
  hash algorithms that malware uses, behind a lookup service; [hashdb_bn](https://github.com/cxiao/hashdb_bn)
  by cxiao (BSD-3-Clause) brings that service to Binary Ninja. HashDB covers far more algorithms than
  the twelve API Typer implements, so it is the place to look for one that API Typer does not know.
- [ApiScout](https://github.com/danielplohmann/apiscout) by Daniel Plohmann (BSD-2-Clause) recovers
  Windows API references in memory dumps by matching addresses against a database of DLL exports.
- The `ror13` hash is described in skape's paper "Understanding Windows Shellcode" (2003), and
  `ror13_module` follows the `block_api` routine by Stephen Fewer in the
  [Metasploit Framework](https://github.com/rapid7/metasploit-framework) (Rapid7, BSD-3-Clause). The
  other hash functions (CRC-32; FNV by Glenn Fowler, Landon Curt Noll and Kiem-Phong Vo; Bob Jenkins'
  one-at-a-time hash; djb2; sdbm) are implemented from their published descriptions.
- Prototypes, export names and ordinal names come from the type libraries that ship with
  [Binary Ninja](https://binary.ninja/) (Vector35); API Typer reads them at run time and bundles none.

API Typer is a modest, independent helper that covers part of this ground inside Binary Ninja: it
works on the call sites of `GetProcAddress`-style resolvers in Binary Ninja's MLIL and names and types
the pointers they return, matching hash constants locally against the export names of the type
libraries. It is not affiliated with or endorsed by the authors or organisations named above.
No code from these projects is used; this implementation follows the public PE/ELF export and loader
documentation.

## Development

```
api-typer/
  __init__.py              entry point (registers the plugin inside Binary Ninja)
  api_typer/core/          pure Python 3.10+ standard library code, no Binary Ninja imports
  api_typer/bn_adapter.py  MLIL -> core models, core results -> annotations
  api_typer/plugin.py      settings, commands, background task
  tests/                   pytest suite; tests/fake_binaryninja is an offline stand-in for the API
```

Run the tests from the repository root (no Binary Ninja needed), as CI does:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The last command fails when the line and branch coverage of `api_typer/core/` drops below 90%. The
fake API's signatures are pinned by `tests/test_api_conformance.py`, which also compares them with the
Python sources of a local Binary Ninja when one is found (and is skipped otherwise, as on CI); every
parser is fuzzed with 2000+ seeded iterations in `tests/test_core_fuzz.py`; the hash algorithms are
checked against published test vectors.

| Variable | Effect |
|---|---|
| `BN_PYTHON_DIR` | The `python` directory of the Binary Ninja installation that `tests/test_api_conformance.py` compares the fake API with (default: the usual install locations). |
| `API_TYPER_PERF=1` | Runs the wall-clock benchmark of the JSON pre-check (no regular-expression call over 100 ms on a 16 MiB document). |

The tests use synthetic data only (generated by the tests themselves); the hash test vectors are values
of the published algorithms. The plugin does not use the network and collects no telemetry.

## License

The plugin bundles no third-party code or data. For its tests, `tests/fake_binaryninja` reproduces the
names, signatures and enum values of the parts of the Binary Ninja Python API
([binaryninja-api](https://github.com/Vector35/binaryninja-api), Vector35, MIT license) that the plugin
uses, so that the tests run without Binary Ninja; it is written for these tests and contains no code
from that API.

MIT, see [LICENSE](LICENSE).
