"""Known run-time resolution APIs: which argument carries what.

Four roles are distinguished:

* ``resolve`` -- returns (or stores through an out-pointer) the address of a
  named, numbered or hashed export: ``GetProcAddress``,
  ``LdrGetProcedureAddress``, ``dlsym``, ``MmGetSystemRoutineAddress``, ...
* ``load`` -- returns a module handle for a module name: ``LoadLibraryA``,
  ``GetModuleHandleW``, ``LdrLoadDll``, ``dlopen``, ...
* ``string_init`` -- fills a counted string structure that a later
  ``Ldr*``/``Mm*`` call reads its name from: ``RtlInitAnsiString``,
  ``RtlInitUnicodeString``, ...
* ``forward`` -- turns a symbol handle returned by a ``resolve`` API into
  the address (``NSAddressOfSymbol``).

Argument indexes are 0-based and follow the documented prototypes (Windows
SDK / WDK headers, POSIX ``dlfcn.h``, the GLib, libuv, libltdl, SDL, OpenGL,
EGL, Vulkan and Core Foundation headers).

User-defined resolvers (the ``api_typer.extraResolvers`` setting) are parsed
by :func:`parse_extra_resolver`, see its docstring for the two accepted forms.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

from .errors import ParseError
from .hashes import HashSpec, parse_hash_spec
from .normalizer import canonical_api_name, is_plausible_module_name, is_plausible_symbol_name

__all__ = [
    "BUILTIN_SPECS",
    "ENC_ANSI_STRING",
    "ENC_ASCII",
    "ENC_CFSTRING",
    "ENC_UNICODE_STRING",
    "ENC_UTF16",
    "ENCODINGS",
    "PSEUDO_DL",
    "RESULT_POINTER",
    "RESULT_SYMBOL",
    "ROLE_FORWARD",
    "ROLE_LOAD",
    "ROLE_RESOLVE",
    "ROLE_STRING_INIT",
    "ResolverSpec",
    "format_extra_resolver",
    "lookup_spec",
    "parse_extra_resolver",
    "parse_extra_resolvers",
]

ROLE_RESOLVE = "resolve"
ROLE_LOAD = "load"
ROLE_STRING_INIT = "string_init"
#: Returns the address behind a symbol handle that a ``resolve`` call returned (``NSAddressOfSymbol``).
ROLE_FORWARD = "forward"
ROLES = frozenset({ROLE_RESOLVE, ROLE_LOAD, ROLE_STRING_INIT, ROLE_FORWARD})

#: Pointer to a NUL-terminated 8-bit string.
ENC_ASCII = "ascii"
#: Pointer to a NUL-terminated UTF-16 string.
ENC_UTF16 = "utf16"
#: Pointer to an ``ANSI_STRING``/``STRING`` structure.
ENC_ANSI_STRING = "ansi_string"
#: Pointer to a ``UNICODE_STRING`` structure.
ENC_UNICODE_STRING = "unicode_string"
#: A constant ``CFStringRef`` (``CFSTR("...")``, a ``__cfstring`` record).
ENC_CFSTRING = "cfstring"
ENCODINGS = frozenset({ENC_ASCII, ENC_UTF16, ENC_ANSI_STRING, ENC_UNICODE_STRING, ENC_CFSTRING})
STRUCT_ENCODINGS = frozenset({ENC_ANSI_STRING, ENC_UNICODE_STRING})

#: The result is the API's address.
RESULT_POINTER = "pointer"
#: The result is a symbol handle that a ``forward`` API turns into the address (``NSLookupSymbolInImage``).
RESULT_SYMBOL = "symbol"
RESULTS = frozenset({RESULT_POINTER, RESULT_SYMBOL})
#: The module argument may be one of the ``dlfcn.h`` pseudo-handles (``RTLD_DEFAULT``, ``RTLD_NEXT``, ...).
PSEUDO_DL = "dl"
PSEUDO_HANDLES = frozenset({"", PSEUDO_DL})

#: ``GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS``: the "name" argument is an address inside the module.
GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS = 0x4
MAX_SPEC_PARAMS = 32
MAX_EXTRA_RESOLVERS = 256
MAX_ADDRESS = (1 << 64) - 1
MAX_DEFINITION = 512


@dataclass(frozen=True)
class ResolverSpec:
    """Argument layout of one resolution API (see the module docstring).

    Indexes are 0-based.  ``module_encoding`` is set when the module argument
    of a ``resolve`` API is a module *name* rather than a handle.
    ``hashing`` (with ``hash_index`` and optionally ``module_hash_index``)
    describes a hash-based resolver: the API is identified by a hash of its
    name.  ``address`` binds a user-defined resolver to a function address,
    so that it is recognised whatever the function is called.
    """

    name: str
    role: str
    name_index: Optional[int]
    module_index: Optional[int] = None
    ordinal_index: Optional[int] = None
    out_index: Optional[int] = None
    encoding: str = ENC_ASCII
    fixed_module: Optional[str] = None
    flags_index: Optional[int] = None
    dest_index: Optional[int] = None
    allows_ordinal: bool = False
    module_encoding: Optional[str] = None
    hash_index: Optional[int] = None
    module_hash_index: Optional[int] = None
    hashing: Optional[HashSpec] = None
    pseudo_handles: str = ""
    result: str = RESULT_POINTER
    address: Optional[int] = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not is_plausible_symbol_name(self.name):
            raise ValueError(f"invalid API name {self.name!r}")
        if self.role not in ROLES:
            raise ValueError(f"unknown role {self.role!r}")
        if self.encoding not in ENCODINGS:
            raise ValueError(f"unknown encoding {self.encoding!r}")
        if self.module_encoding is not None and self.module_encoding not in ENCODINGS:
            raise ValueError(f"unknown module encoding {self.module_encoding!r}")
        indexes = [self.name_index, self.module_index, self.ordinal_index, self.out_index, self.flags_index,
                   self.dest_index, self.hash_index, self.module_hash_index]
        used = [index for index in indexes if index is not None]
        for index in used:
            if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < MAX_SPEC_PARAMS:
                raise ValueError(f"argument index {index!r} is out of range")
        if len(used) != len(set(used)):
            raise ValueError("argument indexes must be distinct")
        if self.role == ROLE_STRING_INIT and (self.dest_index is None or self.name_index is None):
            raise ValueError("a string_init spec needs dest_index and name_index")
        if self.role == ROLE_FORWARD and self.name_index is None:
            raise ValueError("a forward spec needs the index of the symbol argument")
        if self.fixed_module is not None and not isinstance(self.fixed_module, str):
            raise ValueError("fixed_module must be a string")
        if not isinstance(self.allows_ordinal, bool):
            raise ValueError("allows_ordinal must be a bool")
        if self.hashing is not None:
            if not isinstance(self.hashing, HashSpec):
                raise ValueError("hashing must be a HashSpec")
            if self.role != ROLE_RESOLVE or self.hash_index is None:
                raise ValueError("a hash resolver is a resolve spec with a hash argument")
        elif self.hash_index is not None or self.module_hash_index is not None:
            raise ValueError("hash arguments need a hash algorithm")
        if self.role == ROLE_RESOLVE and self.name_index is None and self.hash_index is None \
                and self.ordinal_index is None:
            raise ValueError("a resolve spec needs a name, hash or ordinal argument")
        if self.pseudo_handles not in PSEUDO_HANDLES:
            raise ValueError(f"unknown pseudo-handle family {self.pseudo_handles!r}")
        if self.result not in RESULTS:
            raise ValueError(f"unknown result kind {self.result!r}")
        if self.address is not None and (not isinstance(self.address, int) or isinstance(self.address, bool)
                                         or not 0 <= self.address <= MAX_ADDRESS):
            raise ValueError("address must be a 64-bit address")

    @property
    def returns_result(self) -> bool:
        """True when the API returns the pointer/handle (rather than storing it through ``out_index``)."""
        return self.out_index is None


def _resolve(name: str, name_index: Optional[int], module_index: Optional[int] = None, **kw: object) -> ResolverSpec:
    return ResolverSpec(name, ROLE_RESOLVE, name_index, module_index, **kw)  # type: ignore[arg-type]


def _load(name: str, name_index: int, **kw: object) -> ResolverSpec:
    return ResolverSpec(name, ROLE_LOAD, name_index, **kw)  # type: ignore[arg-type]


def _init(name: str, encoding: str) -> ResolverSpec:
    return ResolverSpec(name, ROLE_STRING_INIT, 1, encoding=encoding, dest_index=0)


#: Every API the resolver knows, in a fixed order.
BUILTIN_SPECS: Tuple[ResolverSpec, ...] = (
    # FARPROC GetProcAddress(HMODULE hModule, LPCSTR lpProcName); a lpProcName whose high word is
    # zero is an ordinal (MAKEINTRESOURCE).
    _resolve("GetProcAddress", 1, 0, allows_ordinal=True),
    # FARPROC GetProcAddressForCaller(HMODULE, LPCSTR, PVOID Caller) (kernelbase)
    _resolve("GetProcAddressForCaller", 1, 0, allows_ordinal=True),
    # NTSTATUS LdrGetProcedureAddress(PVOID DllHandle, PANSI_STRING Name, ULONG Ordinal, PVOID *Address)
    _resolve("LdrGetProcedureAddress", 1, 0, ordinal_index=2, out_index=3, encoding=ENC_ANSI_STRING),
    _resolve("LdrGetProcedureAddressEx", 1, 0, ordinal_index=2, out_index=3, encoding=ENC_ANSI_STRING),
    _resolve("LdrGetProcedureAddressForCaller", 1, 0, ordinal_index=2, out_index=3, encoding=ENC_ANSI_STRING),
    # PVOID RtlFindExportedRoutineByName(PVOID ImageBase, PCSTR RoutineName)
    _resolve("RtlFindExportedRoutineByName", 1, 0),
    # void *dlsym(void *handle, const char *symbol); dlvsym(handle, symbol, version)
    _resolve("dlsym", 1, 0, pseudo_handles=PSEUDO_DL),
    _resolve("dlvsym", 1, 0, pseudo_handles=PSEUDO_DL),
    # PVOID MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName)
    _resolve("MmGetSystemRoutineAddress", 0, encoding=ENC_UNICODE_STRING, fixed_module="ntoskrnl"),
    # PVOID FltGetRoutineAddress(PCSTR FltMgrRoutineName)
    _resolve("FltGetRoutineAddress", 0, fixed_module="fltmgr"),
    # PVOID NdisGetRoutineAddress(PNDIS_STRING NdisRoutineName)
    _resolve("NdisGetRoutineAddress", 0, encoding=ENC_UNICODE_STRING, fixed_module="ndis"),
    # PROC wglGetProcAddress(LPCSTR); __GLXextFuncPtr glXGetProcAddress[ARB](const GLubyte *procName);
    # __eglMustCastToProperFunctionPointerType eglGetProcAddress(const char *procname);
    # void *SDL_GL_GetProcAddress(const char *proc)
    _resolve("wglGetProcAddress", 0, fixed_module="opengl32"),
    _resolve("glXGetProcAddress", 0, fixed_module="libgl"),
    _resolve("glXGetProcAddressARB", 0, fixed_module="libgl"),
    _resolve("eglGetProcAddress", 0, fixed_module="libegl"),
    _resolve("SDL_GL_GetProcAddress", 0, fixed_module="opengl"),
    # PFN_vkVoidFunction vkGetInstanceProcAddr(VkInstance instance, const char* pName); vkGetDeviceProcAddr
    _resolve("vkGetInstanceProcAddr", 1, fixed_module="vulkan"),
    _resolve("vkGetDeviceProcAddr", 1, fixed_module="vulkan"),
    # void *SDL_LoadFunction(void *handle, const char *name)
    _resolve("SDL_LoadFunction", 1, 0),
    # gboolean g_module_symbol(GModule *module, const gchar *symbol_name, gpointer *symbol)
    _resolve("g_module_symbol", 1, 0, out_index=2),
    # int uv_dlsym(uv_lib_t* lib, const char* name, void** ptr)
    _resolve("uv_dlsym", 1, 0, out_index=2),
    # void *lt_dlsym(lt_dlhandle handle, const char *name)
    _resolve("lt_dlsym", 1, 0),
    # void *CFBundleGetFunctionPointerForName(CFBundleRef bundle, CFStringRef functionName)
    _resolve("CFBundleGetFunctionPointerForName", 1, 0, encoding=ENC_CFSTRING),
    # NSSymbol NSLookupSymbolInImage(const struct mach_header *image, const char *symbolName, uint32_t options);
    # NSSymbol NSLookupSymbolInModule(NSModule module, const char *symbolName); NSLookupAndBindSymbol(name)
    _resolve("NSLookupSymbolInImage", 1, 0, result=RESULT_SYMBOL),
    _resolve("NSLookupSymbolInModule", 1, 0, result=RESULT_SYMBOL),
    _resolve("NSLookupAndBindSymbol", 0, result=RESULT_SYMBOL),
    # void *NSAddressOfSymbol(NSSymbol symbol)
    ResolverSpec("NSAddressOfSymbol", ROLE_FORWARD, 0),
    # HMODULE LoadLibraryA/W(LPCSTR/LPCWSTR lpLibFileName)
    _load("LoadLibraryA", 0),
    _load("LoadLibraryW", 0, encoding=ENC_UTF16),
    # HMODULE LoadLibraryExA/W(LPCSTR/LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags)
    _load("LoadLibraryExA", 0),
    _load("LoadLibraryExW", 0, encoding=ENC_UTF16),
    # HMODULE LoadPackagedLibrary(LPCWSTR lpwLibFileName, DWORD Reserved)
    _load("LoadPackagedLibrary", 0, encoding=ENC_UTF16),
    # HMODULE GetModuleHandleA/W(LPCSTR/LPCWSTR lpModuleName)
    _load("GetModuleHandleA", 0),
    _load("GetModuleHandleW", 0, encoding=ENC_UTF16),
    # BOOL GetModuleHandleExA/W(DWORD dwFlags, LPCSTR lpModuleName, HMODULE *phModule)
    _load("GetModuleHandleExA", 1, flags_index=0, out_index=2),
    _load("GetModuleHandleExW", 1, flags_index=0, out_index=2, encoding=ENC_UTF16),
    # NTSTATUS LdrLoadDll(PWSTR DllPath, PULONG DllCharacteristics, PUNICODE_STRING DllName, PVOID *DllHandle)
    _load("LdrLoadDll", 2, out_index=3, encoding=ENC_UNICODE_STRING),
    # NTSTATUS LdrGetDllHandle(PWSTR DllPath, PULONG DllCharacteristics, PUNICODE_STRING DllName, PVOID *DllHandle)
    _load("LdrGetDllHandle", 2, out_index=3, encoding=ENC_UNICODE_STRING),
    # NTSTATUS LdrGetDllHandleEx(ULONG Flags, PWSTR DllPath, PULONG DllCharacteristics, PUNICODE_STRING DllName,
    #                            PVOID *DllHandle)
    _load("LdrGetDllHandleEx", 3, out_index=4, encoding=ENC_UNICODE_STRING),
    # NTSTATUS LdrGetDllHandleByName(PUNICODE_STRING BaseDllName, PUNICODE_STRING FullDllName, PVOID *DllHandle)
    _load("LdrGetDllHandleByName", 0, out_index=2, encoding=ENC_UNICODE_STRING),
    # void *dlopen(const char *filename, int flags); void *dlmopen(Lmid_t lmid, const char *filename, int flags);
    # void *android_dlopen_ext(const char *filename, int flags, const android_dlextinfo *extinfo)
    _load("dlopen", 0),
    _load("dlmopen", 1),
    _load("android_dlopen_ext", 0),
    # HINSTANCE CoLoadLibrary(LPOLESTR lpszLibName, BOOL bAutoFree)
    _load("CoLoadLibrary", 0, encoding=ENC_UTF16),
    # void *SDL_LoadObject(const char *sofile)
    _load("SDL_LoadObject", 0),
    # GModule *g_module_open(const gchar *file_name, GModuleFlags flags)
    _load("g_module_open", 0),
    # int uv_dlopen(const char* filename, uv_lib_t* lib)
    _load("uv_dlopen", 0, out_index=1),
    # lt_dlhandle lt_dlopen(const char *filename); lt_dlhandle lt_dlopenext(const char *filename)
    _load("lt_dlopen", 0),
    _load("lt_dlopenext", 0),
    # const struct mach_header *NSAddImage(const char *image_name, uint32_t options)
    _load("NSAddImage", 0),
    # CFBundleRef CFBundleGetBundleWithIdentifier(CFStringRef bundleID)
    _load("CFBundleGetBundleWithIdentifier", 0, encoding=ENC_CFSTRING),
    # VOID RtlInitAnsiString(PANSI_STRING DestinationString, PCSZ SourceString) and friends
    _init("RtlInitAnsiString", ENC_ASCII),
    _init("RtlInitAnsiStringEx", ENC_ASCII),
    _init("RtlInitString", ENC_ASCII),
    _init("RtlInitStringEx", ENC_ASCII),
    _init("RtlInitUnicodeString", ENC_UTF16),
    _init("RtlInitUnicodeStringEx", ENC_UTF16),
    _init("RtlCreateUnicodeString", ENC_UTF16),
    _init("RtlCreateUnicodeStringFromAsciiz", ENC_ASCII),
)

_SPECS_BY_NAME: Mapping[str, ResolverSpec] = MappingProxyType({spec.name: spec for spec in BUILTIN_SPECS})


def lookup_spec(name: Optional[str], extra: Optional[Mapping[str, ResolverSpec]] = None) -> Optional[ResolverSpec]:
    """The spec for a (possibly decorated) callee name, or ``None``.

    ``"__imp__GetProcAddress@8"``, ``"KERNEL32!GetProcAddress"`` and
    ``"GetProcAddress"`` all find the ``GetProcAddress`` spec.  ``extra``
    (from :func:`parse_extra_resolvers`) is consulted first.
    """
    if not name or not isinstance(name, str):
        return None
    key = canonical_api_name(name)
    if not key:
        return None
    if extra:
        spec = extra.get(key) or extra.get(name)
        if spec is not None:
            return spec
    return _SPECS_BY_NAME.get(key)


# ---------------------------------------------------------------------- user-defined resolvers


def _parse_index(text: str, what: str, line: str) -> Optional[int]:
    text = text.strip()
    if text in ("", "-", "0"):
        return None
    if not (text.isascii() and text.isdigit()) or len(text) > 2:
        raise ParseError(f"{line!r}: {what} must be an argument number (1-{MAX_SPEC_PARAMS}) or '-'")
    number = int(text)
    if not 1 <= number <= MAX_SPEC_PARAMS:
        raise ParseError(f"{line!r}: {what} must be between 1 and {MAX_SPEC_PARAMS}")
    return number - 1


def _parse_legacy(line: str, text: str) -> ResolverSpec:
    parts = text.split(":")
    if len(parts) > 4:
        raise ParseError(f"{line!r}: expected Name[:nameArg[:moduleArg[:encoding]]] (use the key=value form, "
                         f"for example 'name=Loader::Resolve', for names that contain ':')")
    name = parts[0].strip()
    if not is_plausible_symbol_name(name):
        raise ParseError(f"{line!r}: {name!r} is not a valid function name")
    name_index: Optional[int] = 1
    module_index: Optional[int] = 0
    if len(parts) > 1:
        name_index = _parse_index(parts[1], "nameArg", line)
        if name_index is None:
            raise ParseError(f"{line!r}: nameArg is required")
    if len(parts) > 2:
        module_index = _parse_index(parts[2], "moduleArg", line)
    elif name_index == module_index:
        module_index = None
    encoding = parts[3].strip().lower() if len(parts) > 3 else ENC_ASCII
    if encoding not in ENCODINGS:
        raise ParseError(f"{line!r}: unknown encoding {encoding!r}")
    if module_index is not None and module_index == name_index:
        raise ParseError(f"{line!r}: nameArg and moduleArg must differ")
    return ResolverSpec(name, ROLE_RESOLVE, name_index, module_index, encoding=encoding,
                        allows_ordinal=encoding == ENC_ASCII)


# key=value form: canonical key -> accepted spellings (compared without '_' and '-', case-insensitively)
_KEYS = MappingProxyType({
    "name": ("name", "function", "func"),
    "role": ("role", "kind"),
    "arg": ("arg", "namearg", "nameindex"),
    "module": ("module", "modulearg", "handle", "handlearg"),
    "module_enc": ("moduleenc", "moduleencoding"),
    "out": ("out", "outarg"),
    "ordinal": ("ordinal", "ordinalarg"),
    "enc": ("enc", "encoding"),
    "module_name": ("modulename", "fixedmodule", "modulefixed"),
    "hash": ("hash", "hasharg"),
    "module_hash": ("modulehash", "modulehasharg"),
    "algo": ("algo", "algorithm"),
    "case": ("case",),
    "wide": ("wide", "utf16"),
    "seed": ("seed",),
    "xor": ("xor",),
    "addr": ("addr", "address"),
})
_KEY_LOOKUP = MappingProxyType({spelling: key for key, spellings in _KEYS.items() for spelling in spellings})
_ROLE_WORDS = MappingProxyType({"resolve": ROLE_RESOLVE, "resolver": ROLE_RESOLVE, "load": ROLE_LOAD,
                                "loader": ROLE_LOAD, "hash": "hash"})
_TRUE = frozenset({"1", "yes", "true", "on"})
_FALSE = frozenset({"0", "no", "false", "off", ""})


def _split_items(line: str, text: str) -> List[str]:
    items: List[str] = []
    current: List[str] = []
    quoted = False
    for ch in text:
        if ch == '"':
            quoted = not quoted
            current.append(ch)
        elif ch in ",;" and not quoted:
            items.append("".join(current))
            current = []
        else:
            current.append(ch)
    if quoted:
        raise ParseError(f"{line!r}: unbalanced quotes")
    items.append("".join(current))
    return [item.strip() for item in items if item.strip()]


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def _parse_keyed(line: str, text: str) -> ResolverSpec:
    values: Dict[str, str] = {}
    for item in _split_items(line, text):
        key_text, sep, value = item.partition("=")
        if not sep:
            raise ParseError(f"{line!r}: {item!r} is not a key=value pair")
        key = _KEY_LOOKUP.get(key_text.strip().lower().replace("_", "").replace("-", ""))
        if key is None:
            raise ParseError(f"{line!r}: unknown key {key_text.strip()!r} (known: {', '.join(_KEYS)})")
        if key in values:
            raise ParseError(f"{line!r}: {key_text.strip()!r} is given twice")
        values[key] = _unquote(value)
    name = values.get("name", "").strip()
    if not name:
        raise ParseError(f"{line!r}: name=... is required")
    if not is_plausible_symbol_name(name):
        raise ParseError(f"{line!r}: {name!r} is not a valid function name")
    role_text = values.get("role", "").strip().lower()
    if role_text:
        role = _ROLE_WORDS.get(role_text)
        if role is None:
            raise ParseError(f"{line!r}: role must be resolve, load or hash")
    else:
        role = "hash" if ("hash" in values or "algo" in values) else ROLE_RESOLVE

    def index(key: str, default: Optional[int]) -> Optional[int]:
        return _parse_index(values[key], key, line) if key in values else default

    encoding = values.get("enc", ENC_ASCII).strip().lower() or ENC_ASCII
    if encoding not in ENCODINGS:
        raise ParseError(f"{line!r}: unknown encoding {encoding!r}")
    module_encoding = values.get("module_enc", "").strip().lower() or None
    if module_encoding is not None and module_encoding not in ENCODINGS:
        raise ParseError(f"{line!r}: unknown module encoding {module_encoding!r}")
    fixed_module = values.get("module_name", "").strip() or None
    if fixed_module is not None and not is_plausible_module_name(fixed_module.lower()):
        raise ParseError(f"{line!r}: {fixed_module!r} is not a valid module name")
    address: Optional[int] = None
    if "addr" in values:
        raw = values["addr"].strip().lower()
        try:
            address = int(raw, 16) if raw.startswith("0x") else int(raw, 10)
        except ValueError:
            raise ParseError(f"{line!r}: addr must be an address such as 0x401000") from None
        if not 0 <= address <= MAX_ADDRESS:
            raise ParseError(f"{line!r}: addr is outside the 64-bit address space")
    hashing: Optional[HashSpec] = None
    hash_index = module_hash_index = None
    ordinal_index = index("ordinal", None)
    out_index = index("out", None)
    if role == "hash":
        algorithm = values.get("algo", "").strip()
        if not algorithm:
            raise ParseError(f"{line!r}: a hash resolver needs algo=... (for example algo=ror13)")
        wide_text = values.get("wide", "").strip().lower()
        if wide_text not in _TRUE | _FALSE:
            raise ParseError(f"{line!r}: wide must be yes or no")
        hashing = parse_hash_spec(algorithm, case=values.get("case", "none") or "none",
                                  wide=wide_text in _TRUE, seed=values.get("seed"), xor=values.get("xor"))
        hash_index = index("hash", 0)
        if hash_index is None:
            raise ParseError(f"{line!r}: hash must be an argument number")
        module_hash_index = index("module_hash", None)
        name_index = index("arg", None)
        module_index = index("module", None)
        role = ROLE_RESOLVE
    else:
        for key in ("algo", "hash", "module_hash", "case", "wide", "seed", "xor"):
            if key in values:
                raise ParseError(f"{line!r}: {key}= is only valid for role=hash")
        if role == ROLE_LOAD:
            name_index = index("arg", 0)
            module_index = None
            if "module" in values or "module_enc" in values:
                raise ParseError(f"{line!r}: a loader has no module argument (arg= is the module name)")
            if name_index is None:
                raise ParseError(f"{line!r}: a loader needs arg=... (the module name argument)")
        else:
            name_index = index("arg", 1)
            module_index = index("module", None if name_index == 0 or fixed_module else 0)
            if name_index is None and ordinal_index is None:
                raise ParseError(f"{line!r}: a resolver needs arg=... (the name argument) or ordinal=...")
    try:
        return ResolverSpec(name, role, name_index, module_index, ordinal_index=ordinal_index, out_index=out_index,
                            encoding=encoding, fixed_module=fixed_module,
                            allows_ordinal=role == ROLE_RESOLVE and encoding == ENC_ASCII and name_index is not None,
                            module_encoding=module_encoding if role == ROLE_RESOLVE else None,
                            hash_index=hash_index, module_hash_index=module_hash_index, hashing=hashing,
                            address=address)
    except ValueError as exc:
        raise ParseError(f"{line!r}: {exc}") from None


def parse_extra_resolver(line: str) -> ResolverSpec:
    """Parse one user-defined resolver definition.

    Two forms are accepted.  The short form ``Name[:nameArg[:moduleArg
    [:encoding]]]`` declares a ``GetProcAddress`` look-alike: arguments are
    numbered from 1 like Binary Ninja's ``arg1``, ``arg2``; ``-`` (or ``0``)
    means "no such argument"; the defaults are ``nameArg`` 2, ``moduleArg``
    1 and encoding ``ascii`` (also ``utf16``, ``ansi_string``,
    ``unicode_string``, ``cfstring``).  With ``ascii`` a name argument below
    0x10000 is an ordinal, as for ``GetProcAddress``.  Example:
    ``my_resolve:1:-`` resolves the name in ``arg1`` without a module.

    The key=value form (pairs separated by ``,`` or ``;``, values optionally
    in double quotes) can describe every role::

        name=Loader::Resolve, arg=2, module=1
        name=get_module, role=load, arg=1, enc=utf16
        name=find_export, arg=2, module=1, module_enc=ascii   (module NAME, not handle)
        name=uv_like_dlsym, arg=2, module=1, out=3
        name=by_ordinal, ordinal=2, module=1
        name=ntapi, arg=1, module_name=ntdll
        name=resolve_hash, role=hash, hash=1, algo=ror13, module=-
        name=api_by_hash, hash=2, module_hash=1, algo=crc32, case=lower, xor=0x5a5a5a5a
        name=sub_401000, addr=0x401000, arg=1

    Keys: ``name`` (required), ``role`` (``resolve`` -- the default --,
    ``load`` or ``hash``), ``arg`` (the name argument; for a loader the module
    name), ``module`` (the module handle argument), ``module_enc``, ``out``,
    ``ordinal``, ``enc``, ``module_name`` (a fixed module), ``hash``,
    ``module_hash``, ``algo``, ``case`` (``upper``/``lower``), ``wide``,
    ``seed``, ``xor`` and ``addr`` (match the function at this address,
    whatever it is called).
    """
    if not isinstance(line, str):
        raise ParseError("resolver definitions must be strings")
    text = line.strip()
    if not text or len(text) > MAX_DEFINITION:
        raise ParseError("empty or overlong resolver definition")
    if "=" in text:
        return _parse_keyed(line, text)
    return _parse_legacy(line, text)


def format_extra_resolver(spec: ResolverSpec) -> str:
    """The key=value definition of ``spec`` (the inverse of :func:`parse_extra_resolver` for user specs)."""
    def number(index: Optional[int]) -> str:
        return "-" if index is None else str(index + 1)

    parts = [f"name={spec.name}"]  # valid names never contain the separators , ; = or quotes
    if spec.hashing is not None:
        parts += ["role=hash", f"hash={number(spec.hash_index)}", f"algo={spec.hashing.algorithm}"]
        if spec.module_hash_index is not None:
            parts.append(f"module_hash={number(spec.module_hash_index)}")
        if spec.hashing.case != "none":
            parts.append(f"case={spec.hashing.case}")
        if spec.hashing.wide:
            parts.append("wide=yes")
        if spec.hashing.seed is not None:
            parts.append(f"seed={spec.hashing.seed:#x}")
        if spec.hashing.xor:
            parts.append(f"xor={spec.hashing.xor:#x}")
        if spec.name_index is not None:
            parts.append(f"arg={number(spec.name_index)}")
        parts.append(f"module={number(spec.module_index)}")
        if spec.module_encoding:
            parts.append(f"module_enc={spec.module_encoding}")
        if spec.ordinal_index is not None:
            parts.append(f"ordinal={number(spec.ordinal_index)}")
    elif spec.role == ROLE_LOAD:
        parts += ["role=load", f"arg={number(spec.name_index)}"]
        if spec.ordinal_index is not None:  # accepted by the grammar, so written back too
            parts.append(f"ordinal={number(spec.ordinal_index)}")
    else:
        parts += [f"arg={number(spec.name_index)}", f"module={number(spec.module_index)}"]
        if spec.module_encoding:
            parts.append(f"module_enc={spec.module_encoding}")
        if spec.ordinal_index is not None:
            parts.append(f"ordinal={number(spec.ordinal_index)}")
    if spec.out_index is not None:
        parts.append(f"out={number(spec.out_index)}")
    if spec.encoding != ENC_ASCII:
        parts.append(f"enc={spec.encoding}")
    if spec.fixed_module:
        parts.append(f"module_name={spec.fixed_module}")
    if spec.address is not None:
        parts.append(f"addr={spec.address:#x}")
    return ", ".join(parts)


def parse_extra_resolvers(lines: Iterable[str]) -> Tuple[Dict[str, ResolverSpec], List[str]]:
    """Parse several definitions; returns ``(specs by canonical name, error messages)``.

    Invalid lines are reported in the error list and skipped, so one typo does
    not disable the others.
    """
    specs: Dict[str, ResolverSpec] = {}
    errors: List[str] = []
    for count, line in enumerate(lines):
        if count >= MAX_EXTRA_RESOLVERS:
            errors.append(f"only the first {MAX_EXTRA_RESOLVERS} resolver definitions are used")
            break
        if isinstance(line, str) and not line.strip():
            continue
        try:
            spec = parse_extra_resolver(line)
        except ParseError as exc:
            errors.append(str(exc))
            continue
        key = canonical_api_name(spec.name)
        previous = specs.get(key)
        if previous is not None and spec.address is not None and previous.address is not None and \
                previous.address != spec.address:
            # two functions with the same name, each bound by its address: keep both (name lookups still find
            # the first under the plain key; the address-bound engine and resolver seeds use every value)
            key = f"{key}@{spec.address:x}"
        elif previous is not None and previous != spec:
            errors.append(f"the later definition of {spec.name} replaces an earlier one")
        specs[key] = spec
    return specs, errors
