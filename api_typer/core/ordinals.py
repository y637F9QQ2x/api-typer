"""Ordinal -> name lookup for ``GetProcAddress(module, (LPCSTR)115)``-style calls.

An ordinal resolves export number 115 of a module.  The number is turned into a
name only from tables the caller passes in: the ``ordinals`` metadata of the
platform's type libraries, a user file (see :func:`parse_ordinal_file`) or the
analysed binary's own export directory.  Ordinals without a known name get a
placeholder identifier (:func:`ordinal_placeholder`).

No ordinal tables are bundled: earlier builds carried tables taken from the
export directories of Windows system DLLs, and they were removed because the
licence status of data extracted from those files is uncertain.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping, Optional

from .errors import LimitError, ParseError
from .normalizer import c_identifier, canonical_module, is_plausible_api_name

__all__ = [
    "KNOWN_ORDINALS",
    "MAX_ORDINAL",
    "lookup_ordinal",
    "ordinal_placeholder",
    "parse_ordinal_file",
    "parse_ordinal_table",
]

MAX_ORDINAL = 0xFFFF
MAX_TABLE_ENTRIES = 0x10000

#: Built-in canonical module -> {ordinal: export name} tables: none are bundled (see the module docstring).
#: The empty, read-only mapping stays for callers that list the built-in modules.
KNOWN_ORDINALS: Mapping[str, Mapping[int, str]] = MappingProxyType({})


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def lookup_ordinal(module: Optional[str], ordinal: int,
                   tables: Optional[Mapping[str, Mapping[int, str]]] = None) -> Optional[str]:
    """Export name of ``ordinal`` in ``module`` from ``tables``, or ``None`` when unknown.

    ``tables`` maps canonical module names to ``{ordinal: name}`` (for example
    read from the type libraries of the analysed binary or from a user file).
    """
    if not module or not tables or not _is_int(ordinal) or not 0 < ordinal <= MAX_ORDINAL:
        return None
    table = tables.get(canonical_module(module))
    if table:
        name = table.get(ordinal)
        if isinstance(name, str) and name:
            return name
    return None


def ordinal_placeholder(module: Optional[str], ordinal: int) -> str:
    """Identifier for an ordinal whose name is unknown: ``Ordinal_ws2_32_200`` or ``Ordinal_200``."""
    if not _is_int(ordinal) or not 0 <= ordinal <= MAX_ORDINAL:
        raise ValueError("ordinal must be in [0, 0xFFFF]")
    canonical = canonical_module(module) if module else ""
    if canonical:
        return f"Ordinal_{c_identifier(canonical)}_{ordinal}"
    return f"Ordinal_{ordinal}"


def parse_ordinal_table(obj: object) -> dict:
    """Validate an ordinal table from an untrusted source.

    Accepts a mapping of ordinals (``int`` or decimal ``str`` such as the
    ``{"9": "htons"}`` tables in Binary Ninja type-library metadata) to export
    names.  Entries with an invalid ordinal or an implausible name are
    skipped; a non-mapping raises :class:`ParseError` and an oversized table
    :class:`LimitError`.
    """
    if not isinstance(obj, Mapping):
        raise ParseError(f"an ordinal table must be a mapping, not {type(obj).__name__}")
    if len(obj) > MAX_TABLE_ENTRIES:
        raise LimitError(f"ordinal table has more than {MAX_TABLE_ENTRIES} entries")
    table = {}
    for key, name in obj.items():
        if _is_int(key):
            ordinal = key
        elif isinstance(key, str) and 0 < len(key) <= 5 and key.isascii() and key.isdigit():
            ordinal = int(key)
        else:
            continue
        if not 0 < ordinal <= MAX_ORDINAL or not isinstance(name, str) or not is_plausible_api_name(name):
            continue
        table[ordinal] = name
    return dict(sorted(table.items()))


MAX_ORDINAL_MODULES = 512


def parse_ordinal_file(data: object) -> dict:
    """Validate a user ordinal file: ``{"module.dll": {"115": "Name", ...}, ...}`` (JSON text or a mapping).

    Module names are canonicalised (``"MFC42.DLL"`` -> ``"mfc42"``); each
    table is checked with :func:`parse_ordinal_table`.  Raises
    :class:`ParseError` for malformed input.
    """
    if isinstance(data, (str, bytes, bytearray)):
        from .serialize import parse_json

        data = parse_json(data)
    if not isinstance(data, Mapping):
        raise ParseError("an ordinal file must map module names to ordinal tables")
    if len(data) > MAX_ORDINAL_MODULES:
        raise LimitError(f"more than {MAX_ORDINAL_MODULES} modules in the ordinal file")
    tables = {}
    for module, table in data.items():
        if not isinstance(module, str):
            raise ParseError("module names must be strings")
        key = canonical_module(module)
        if not key:
            raise ParseError(f"{module!r} is not a module name")
        try:
            tables[key] = parse_ordinal_table(table)
        except ParseError as exc:
            raise ParseError(f"{module}: {exc}") from None
    return tables
