"""Canonical spellings of API and module names.

Three levels of canonicalisation are provided:

* :func:`undecorate` removes linker decoration: import prefixes
  (``__imp_``), ``MODULE!`` qualifiers, leading underscores and the
  ``@N`` suffixes of ``__stdcall``/``__fastcall``/``__vectorcall`` names
  (Microsoft, "Format of a C decorated name"), as well as ELF symbol
  versions and ``@plt``-style suffixes.  MSVC C++ names (``?name@@...``)
  are kept verbatim.
* :func:`canonical_api_name` additionally maps exact aliases of the same
  function to one spelling: ``Zw*`` system-call stubs to ``Nt*`` (Microsoft,
  "Using Nt and Zw Versions of the Native System Services Routines"; the
  frequently resolved ones are listed in :data:`ALIAS_TABLE`, every other
  ``Zw`` name is mapped by rule).
* :func:`normalize_api_name` produces a *family key* for matching: it also
  drops character-set suffixes (``A``/``W``/``_A``/``_W``/``_UTF8``) and the
  ``Ex`` suffix, so ``CreateFileW``, ``_CreateFileA@28`` and
  ``CreateFile`` share one key.  It is idempotent.

:func:`canonical_module` reduces a module name or path to its lower-case base
name (``C:\\Windows\\System32\\KERNEL32.DLL`` -> ``kernel32``).
"""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import FrozenSet, Mapping, Optional, Tuple, Union

__all__ = [
    "ALIAS_TABLE",
    "MAX_NAME_LEN",
    "c_identifier",
    "canonical_api_name",
    "canonical_module",
    "is_plausible_api_name",
    "is_plausible_module_name",
    "is_plausible_symbol_name",
    "normalize_api_name",
    "split_qualified_name",
    "strip_charset_suffix",
    "strip_ex_suffix",
    "undecorate",
    "zw_to_nt",
]

#: Longest name that is processed; longer inputs are only stripped of whitespace.
MAX_NAME_LEN = 1024
MAX_MODULE_LEN = 1024
#: Longest name :func:`is_plausible_api_name` accepts.
MAX_API_NAME_LEN = 1024
MAX_MODULE_NAME_LEN = 255

_UPPER = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_LOWER = frozenset("abcdefghijklmnopqrstuvwxyz")
_DIGITS = frozenset("0123456789")
_ALNUM = _UPPER | _LOWER | _DIGITS
_IDENT = _ALNUM | {"_"}

_IMPORT_PREFIXES = ("__imp__", "__imp_", "_imp__", "_imp_")
_FASTCALL = re.compile(r"@([^@]+)@[0-9]+")
_VECTORCALL = re.compile(r"([^@]+)@@[0-9]+")
_STDCALL = re.compile(r"([^@]+)@[0-9]+")
_VERSIONED = re.compile(r"([^@]+)@@?[A-Za-z_][A-Za-z0-9_.]*")
_MODULE_TOKEN = re.compile(r"[A-Za-z0-9_.\-]{1,255}")
# a run of module qualifiers, each with text after its "!" and the whitespace strip() would remove
_QUALIFIERS = re.compile(r"(?:[A-Za-z0-9_.\-]{1,255}!(?=.)\s*)+", re.DOTALL)
# what follows the first "@" when _VECTORCALL, _STDCALL or _VERSIONED match (their group never holds an "@")
_AT_TAIL = re.compile(r"@@[0-9]+|@[0-9]+|@@?[A-Za-z_][A-Za-z0-9_.]*")
_CHARSET_SUFFIXES = ("_UTF8", "_A", "_W", "A", "W")
_MODULE_EXTENSIONS = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl", ".efi", ".scr", ".dylib")
_SO_SUFFIX = re.compile(r"\.so(?:\.[0-9]+)*\Z")
_API_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_?@$.")
_API_FIRST_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_?@.$")
_MODULE_BAD_CHARS = frozenset('<>:"|?*')

_C_KEYWORDS = frozenset((
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum", "extern",
    "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return", "short", "signed",
    "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while",
    "_Bool", "_Complex", "_Imaginary", "bool", "true", "false",
))

# ---------------------------------------------------------------------- alias table

# Nt*/Zw* system-call stubs export the same code under both prefixes; the table
# lists the frequently resolved ones explicitly (every other Zw name is mapped by rule).
_NT_ZW_NAMES = (
    "AllocateVirtualMemory", "Close", "CreateFile", "CreateKey", "CreateProcessEx", "CreateSection",
    "CreateThreadEx", "CreateUserProcess", "DelayExecution", "DeleteKey", "DeviceIoControlFile",
    "DuplicateObject", "FreeVirtualMemory", "GetContextThread", "LoadDriver", "MapViewOfSection", "OpenFile",
    "OpenKey", "OpenProcess", "OpenThread", "ProtectVirtualMemory", "QueryInformationProcess",
    "QueryInformationThread", "QueryObject", "QuerySystemInformation", "QueryValueKey", "QueryVirtualMemory",
    "QueueApcThread", "ReadFile", "ReadVirtualMemory", "ResumeThread", "SetContextThread",
    "SetInformationThread", "SetValueKey", "SuspendThread", "TerminateProcess", "UnmapViewOfSection",
    "WaitForSingleObject", "WriteFile", "WriteVirtualMemory",
)

# Identity entries pin names: normalize_api_name() returns them unchanged.
_PINNED_NAMES = (
    "RtlInitUnicodeString", "RtlInitAnsiString", "RtlInitString",
)


def _build_alias_table() -> Mapping[str, str]:
    table = {}
    for base in _NT_ZW_NAMES:
        table["Zw" + base] = "Nt" + base
    for name in _PINNED_NAMES:
        table[name] = name
    return MappingProxyType(dict(sorted(table.items())))


#: Exact aliases of one function, mapped to the canonical spelling (read-only).
#: Identity entries pin names that the suffix rules must leave alone.
ALIAS_TABLE: Mapping[str, str] = _build_alias_table()
_PINNED: FrozenSet[str] = frozenset(key for key, value in ALIAS_TABLE.items() if key == value)
_MAX_ALIAS_KEY_LEN = max(len(key) for key in ALIAS_TABLE)


# ---------------------------------------------------------------------- helpers


def _coerce(name: Union[str, bytes, bytearray]) -> str:
    if isinstance(name, str):
        return name
    if isinstance(name, (bytes, bytearray)):
        return bytes(name).decode("latin-1")
    raise TypeError(f"expected a str or bytes name, got {type(name).__name__}")


def _strip_qualifier(name: str) -> str:
    module, sep, rest = name.partition("!")
    if sep and rest and _MODULE_TOKEN.fullmatch(module):
        return rest
    return name


def split_qualified_name(name: Union[str, bytes]) -> Tuple[Optional[str], str]:
    """Split ``"KERNEL32!GetProcAddress"`` into ``("kernel32", "GetProcAddress")``.

    Names without a module qualifier come back as ``(None, name)``.
    """
    text = _coerce(name).strip()
    module, sep, rest = text.partition("!")
    if sep and rest and _MODULE_TOKEN.fullmatch(module):
        canonical = canonical_module(module)
        return (canonical or None), rest
    return None, text


def _undecorate_once(name: str) -> str:
    unqualified = _strip_qualifier(name)
    if unqualified != name:
        return unqualified
    for prefix in _IMPORT_PREFIXES:
        if name.startswith(prefix) and len(name) > len(prefix):
            return name[len(prefix):]
    if name.startswith("?"):
        return name  # MSVC C++ decorated name: meaningful as is
    for pattern in (_FASTCALL, _VECTORCALL, _STDCALL, _VERSIONED):
        match = pattern.fullmatch(name)
        if match:
            return match.group(1)
    if name.startswith("_"):
        stripped = name.lstrip("_")
        if stripped:
            return stripped
    return name


def _strip_front(text: str) -> str:
    """Apply the leading rules of :func:`_undecorate_once` (module qualifier, import prefix, leading
    underscores, each followed by ``strip()``) in one left-to-right scan.

    The result is exactly where repeated ``_undecorate_once(text).strip()`` steps of those rules would
    arrive, but a hostile name such as ``"K!" * 511 + "x"`` costs one pass instead of one copy per step.
    ``text`` has no leading or trailing whitespace; the rules only consume characters from the front.
    """
    size = len(text)
    at = text.find("@")
    # an "@"-suffix rule outranks the underscore rule while the first "@" is still ahead
    at_rule = at > 0 and _AT_TAIL.fullmatch(text, at) is not None
    start = 0
    while start < size:
        if start == at:
            break  # a fastcall name: left to _undecorate_once
        match = _QUALIFIERS.match(text, start)
        end = -1
        if match is not None and match.end() < size:
            end = match.end()
        else:
            for prefix in _IMPORT_PREFIXES:
                if text.startswith(prefix, start) and size - start > len(prefix):
                    end = start + len(prefix)
                    break
            else:
                if text[start] != "_" or at_rule:
                    break
                end = start
                while end < size and text[end] == "_":
                    end += 1
        while end < size and text[end].isspace():
            end += 1
        if end >= size:
            break  # the step would leave nothing: undecorate() keeps the current text
        start = end
    return text[start:]


def undecorate(name: Union[str, bytes]) -> str:
    """Remove linker decoration (see the module docstring); never raises for str/bytes input."""
    text = _coerce(name).strip()
    if not text or len(text) > MAX_NAME_LEN:
        return text
    for _ in range(len(text) + 1):
        text = _strip_front(text)
        stripped = _undecorate_once(text).strip()
        if not stripped or stripped == text:
            break
        text = stripped
    return text


def zw_to_nt(name: str) -> str:
    """``ZwXxx`` -> ``NtXxx`` (the two prefixes export the same system-call stub)."""
    if len(name) > 2 and name.startswith("Zw") and name[2] in _UPPER:
        return "Nt" + name[2:]
    return name


def strip_charset_suffix(name: str) -> str:
    """Drop an ``A``/``W``/``_A``/``_W``/``_UTF8`` character-set suffix (``CreateFileW`` -> ``CreateFile``).

    The remaining base must have at least three characters and end in a
    letter or digit; after an upper-case letter the suffix is only removed
    from mixed-case names, so acronyms such as ``WSA`` stay intact.
    """
    for suffix in _CHARSET_SUFFIXES:
        if name.endswith(suffix) and len(name) > len(suffix):
            base = name[:-len(suffix)]
            break
    else:
        return name
    if len(base) < 3 or base[-1] not in _ALNUM:
        return name
    if base[-1] in _UPPER and not any(ch in _LOWER for ch in base):
        return name
    return base


def strip_ex_suffix(name: str) -> str:
    """Drop an ``Ex`` suffix (``VirtualAllocEx`` -> ``VirtualAlloc``); ``GetIndex`` is left alone."""
    if not name.endswith("Ex"):
        return name
    base = name[:-2]
    if len(base) < 3 or base[-1] not in _ALNUM:
        return name
    return base


def canonical_api_name(name: Union[str, bytes]) -> str:
    """Undecorated name with exact aliases resolved.

    ``ZwClose`` -> ``NtClose``, ``__imp__GetProcAddress@8`` -> ``GetProcAddress``; charset and ``Ex``
    suffixes are kept.
    """
    text = undecorate(name)
    if not text or len(text) > MAX_NAME_LEN or text.startswith("?"):
        return text
    return ALIAS_TABLE.get(text) or zw_to_nt(text)


def normalize_api_name(name: Union[str, bytes]) -> str:
    """Family key of an API name (see the module docstring).

    ``normalize_api_name("_sprintf@8") == "sprintf"``,
    ``normalize_api_name("ZwCreateFile") == "NtCreateFile"``,
    ``normalize_api_name("LoadLibraryExW") == "LoadLibrary"``.
    The function is total for ``str``/``bytes`` input and idempotent.
    """
    text = undecorate(name)
    if not text or len(text) > MAX_NAME_LEN or text.startswith("?"):
        return text
    if len(text) > _MAX_ALIAS_KEY_LEN:
        text = _strip_suffix_run(text)
    for _ in range(2 * len(text) + 8):
        if text in _PINNED:
            return text
        candidate = ALIAS_TABLE.get(text, text)
        if candidate == text:
            candidate = undecorate(strip_ex_suffix(strip_charset_suffix(zw_to_nt(text))))
        if candidate == text or not candidate:
            break
        text = candidate
    return text


def _strip_suffix_run(text: str) -> str:
    """The loop of :func:`normalize_api_name` for an undecorated name longer than every alias key.

    Each step there copies the name and runs undecorate() to strip one suffix, so a hostile
    ``"foo" + "W" * 1000`` costs a quadratic amount of work.  While the name is longer than every
    alias key, neither the alias table nor the pinned names can match, and undecorate() is a no-op
    unless a suffix exposes an ``@`` decoration (``foo@8W``); the run stops before such a step (or
    once the name is short enough) and hands the rest back to the normal loop.
    """
    text = zw_to_nt(text)  # touches only the first two characters, which the suffix rules never inspect
    first_lower = next((index for index, ch in enumerate(text) if ch in _LOWER), len(text))
    at = text.find("@")
    end = len(text)
    while end > _MAX_ALIAS_KEY_LEN:
        new_end = end
        for suffix in _CHARSET_SUFFIXES:  # strip_charset_suffix on text[:end]
            if text.endswith(suffix, 0, end) and end > len(suffix):
                base = end - len(suffix)
                if base >= 3 and text[base - 1] in _ALNUM and \
                        not (text[base - 1] in _UPPER and first_lower >= base):
                    new_end = base
                break
        if text.endswith("Ex", 0, new_end) and new_end - 2 >= 3 and text[new_end - 3] in _ALNUM:
            new_end -= 2  # strip_ex_suffix
        if new_end == end:
            break
        if at == 0 and _FASTCALL.fullmatch(text, 0, new_end) or \
                at > 0 and _AT_TAIL.fullmatch(text, at, new_end):
            break  # the next step needs undecorate(): left to the normal loop
        end = new_end
    return text[:end]


# ---------------------------------------------------------------------- modules


def canonical_module(name: Union[str, bytes]) -> str:
    """Lower-case base name of a module: directories, ``.dll``-style extensions and
    ``.so`` versions removed (``"C:\\\\Windows\\\\System32\\\\KERNEL32.DLL"`` -> ``"kernel32"``,
    ``"libc.so.6"`` -> ``"libc"``).  Idempotent; never raises for str/bytes input.
    """
    text = _coerce(name)
    if len(text) > MAX_MODULE_LEN:
        text = text[-MAX_MODULE_LEN:]
    for _ in range(2 * len(text) + 4):
        before = text
        text = text.replace("\\", "/").rsplit("/", 1)[-1]
        text = text.strip().strip("\"'").strip().lower().rstrip(". ")
        for extension in _MODULE_EXTENSIONS:
            if text.endswith(extension) and len(text) > len(extension):
                text = text[:-len(extension)]
                break
        else:
            match = _SO_SUFFIX.search(text)
            if match and match.start() > 0:
                text = text[:match.start()]
        if text == before:
            break
    return text


def is_plausible_module_name(name: str) -> bool:
    """True for a canonical module name that could name a real file."""
    if not isinstance(name, str) or not 0 < len(name) <= MAX_MODULE_NAME_LEN:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _MODULE_BAD_CHARS for ch in name):
        return False
    return any(ch.isalnum() for ch in name)


def is_plausible_api_name(name: str) -> bool:
    """True for strings that look like an export name (identifiers, C++ decorated names).

    Rejects empty or over-long strings, whitespace, control and non-ASCII
    characters, names starting with a digit and names without a letter --
    typical of encrypted or garbage strings.
    """
    if not isinstance(name, str) or not 0 < len(name) <= MAX_API_NAME_LEN:
        return False
    if name[0] not in _API_FIRST_CHARS:
        return False
    if any(ch not in _API_NAME_CHARS for ch in name):
        return False
    return any(ch in _UPPER or ch in _LOWER for ch in name)


_SYMBOL_EXTRA_CHARS = frozenset("<>~")


def is_plausible_symbol_name(name: str) -> bool:
    """True for export names (see :func:`is_plausible_api_name`) and C++ names as Binary Ninja shows them.

    ``Loader::Resolve``, ``ns::Api<int>::get`` and ``~Holder`` are accepted;
    a single ``:`` (as in ``a:b``) is not.
    """
    if not isinstance(name, str) or not 0 < len(name) <= MAX_API_NAME_LEN:
        return False
    if is_plausible_api_name(name):
        return True
    parts = name.split("::")
    if any(not part for part in parts):
        return False
    for part in parts:
        if ":" in part:
            return False
        if any(ch not in _API_NAME_CHARS and ch not in _SYMBOL_EXTRA_CHARS for ch in part):
            return False
    return name[0] in _API_FIRST_CHARS or name[0] == "~"


def c_identifier(name: str, *, default: str = "_", max_len: int = 255) -> str:
    """A valid C identifier derived from ``name`` (invalid characters become ``_``)."""
    if not isinstance(name, str):
        raise TypeError("name must be a string")
    if max_len < 2:
        raise ValueError("max_len must be at least 2")
    out = "".join(ch if ch in _IDENT else "_" for ch in name[:max_len])
    if not out:
        out = default
    if out[0] in _DIGITS:
        out = "_" + out
    if out in _C_KEYWORDS:
        out += "_"
    return out[:max_len]
