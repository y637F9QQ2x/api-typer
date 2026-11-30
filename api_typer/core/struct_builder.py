"""Group resolved API pointers that are stored side by side into structure layouts.

Malware and packers often resolve their imports into a table: consecutive
global pointer slots, or fields of one heap/stack object
(``api->VirtualAlloc = GetProcAddress(...)``).  :func:`detect_pointer_table`
finds such tables in a list of :class:`~.models.ResolvedAPI` and returns one
:class:`PointerTable` per table, ready to be rendered as a C structure.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .errors import LimitError
from .models import (
    ADDR_OF,
    CALL,
    CONST,
    DEST_FIELD,
    DEST_GLOBAL,
    FIELD,
    LOAD,
    LOCAL,
    PARAM,
    ResolutionCall,
    ResolvedAPI,
    Value,
)
from .normalizer import c_identifier

__all__ = [
    "KIND_FIELD",
    "KIND_GLOBAL",
    "MAX_TABLE_ENTRIES",
    "ObjectAliases",
    "PointerTable",
    "TableEntry",
    "detect_pointer_table",
    "table_aliases",
]

KIND_GLOBAL = "global"
KIND_FIELD = "field"
MAX_RESOLUTIONS = 1_000_000
#: Larger tables are split into chunks of this many entries.
MAX_TABLE_ENTRIES = 4096
MAX_GAP_SLOTS = 16
#: Largest field offset considered (1 MiB): bigger offsets are not structure fields.
MAX_FIELD_OFFSET = 1 << 20
#: How many caller levels are followed to find the object a parameter points to.
MAX_ALIAS_DEPTH = 4
_FUNCTION_SCOPED = frozenset({PARAM, LOCAL, ADDR_OF})
_Base = Tuple[Optional[int], Value]


def _is_scoped(value: Value) -> bool:
    if value.kind in _FUNCTION_SCOPED:
        return True
    if value.kind == FIELD and value.base is not None:
        return _is_scoped(value.base)
    return False


@dataclass(frozen=True)
class TableEntry:
    """One pointer slot of a table."""

    offset: int
    name: str
    module: Optional[str]
    call_site: int
    confidence: float
    address: Optional[int] = None

    @property
    def origin(self) -> str:
        return f"{self.module}!{self.name}" if self.module else self.name


@dataclass(frozen=True)
class PointerTable:
    """Pointers stored at fixed offsets from one base.

    ``kind`` is ``"global"`` (``base`` is the absolute address of the first
    slot) or ``"field"`` (``base_value`` is the base pointer, ``function`` the
    function it belongs to when it is a parameter or local).  ``conflicts``
    lists slots that receive more than one API; the most confident one is in
    ``entries``.  ``aliases`` lists the other ``(function, base)`` pairs that
    denote the same object: the parameters of the init functions that a
    caller passes the object to.
    """

    kind: str
    pointer_size: int
    entries: Tuple[TableEntry, ...]
    base: Optional[int] = None
    base_value: Optional[Value] = None
    function: Optional[int] = None
    conflicts: Tuple[TableEntry, ...] = ()
    aliases: Tuple[_Base, ...] = ()

    def __post_init__(self) -> None:
        if self.kind not in (KIND_GLOBAL, KIND_FIELD):
            raise ValueError(f"unknown table kind {self.kind!r}")
        if self.pointer_size not in (4, 8):
            raise ValueError("pointer_size must be 4 or 8")
        if not self.entries:
            raise ValueError("a table needs at least one entry")
        offsets = [entry.offset for entry in self.entries]
        if offsets != sorted(offsets) or len(set(offsets)) != len(offsets) or offsets[0] < 0:
            raise ValueError("entry offsets must be unique, sorted and non-negative")
        if self.kind == KIND_GLOBAL and self.base is None:
            raise ValueError("a global table needs a base address")
        if self.kind == KIND_FIELD and self.base_value is None:
            raise ValueError("a field table needs a base value")

    @property
    def size(self) -> int:
        """Bytes from the base to the end of the last pointer."""
        return self.entries[-1].offset + self.pointer_size

    @property
    def default_name(self) -> str:
        if self.kind == KIND_GLOBAL:
            return f"api_table_{self.base:x}"
        return f"api_struct_{min(entry.call_site for entry in self.entries):x}"

    def member_names(self) -> List[str]:
        """Unique C member names, one per entry, in entry order."""
        used = set()
        names = []
        for entry in self.entries:
            base = c_identifier(entry.name, max_len=200)
            name, suffix = base, 2
            while name in used:
                name = f"{base}_{suffix}"
                suffix += 1
            used.add(name)
            names.append(name)
        return names

    def layout(self) -> List[Tuple[int, int, Optional[TableEntry], str]]:
        """``(offset, size, entry or None, member name)`` for every member including padding."""
        items: List[Tuple[int, int, Optional[TableEntry], str]] = []
        position = 0
        for entry, member in zip(self.entries, self.member_names()):
            gap = entry.offset - position
            if gap > 0:
                if self.kind == KIND_GLOBAL and gap % self.pointer_size == 0 and position % self.pointer_size == 0:
                    for slot in range(position, entry.offset, self.pointer_size):
                        items.append((slot, self.pointer_size, None, f"unknown_{slot:x}"))
                else:
                    items.append((position, gap, None, f"_pad_{position:x}"))
            items.append((entry.offset, self.pointer_size, entry, member))
            position = entry.offset + self.pointer_size
        return items

    def to_c(self, name: Optional[str] = None) -> str:
        """The table as a C structure declaration (members are ``void*``)."""
        struct_name = c_identifier(name or self.default_name)
        lines = [f"struct {struct_name}", "{"]
        for offset, size, entry, member in self.layout():
            if entry is not None:
                origin = "".join(ch if ch.isascii() and ch.isprintable() and ch != "`" else "?" for ch in entry.origin)
                lines.append(f"    void* {member};  /* +{offset:#x} {origin.replace('*/', '*?')} */")
            elif member.startswith("unknown_"):
                lines.append(f"    void* {member};  /* +{offset:#x} not resolved */")
            else:
                lines.append(f"    char {member}[{size:#x}];  /* +{offset:#x} */")
        lines.append("};")
        return "\n".join(lines)


def _entry(item: ResolvedAPI, offset: int, address: Optional[int]) -> TableEntry:
    return TableEntry(offset, item.name, item.module, item.call_site, item.confidence, address)


def _best_per_slot(
        items: Iterable[Tuple[int, ResolvedAPI]]) -> Tuple[Dict[int, ResolvedAPI], Dict[int, List[ResolvedAPI]]]:
    """Most confident resolution per slot, and the other APIs written to the same slot."""
    by_slot: Dict[int, List[ResolvedAPI]] = {}
    for slot, item in items:
        by_slot.setdefault(slot, []).append(item)
    best: Dict[int, ResolvedAPI] = {}
    conflicts: Dict[int, List[ResolvedAPI]] = {}
    for slot, candidates in by_slot.items():
        ranked = sorted(candidates, key=lambda item: (-item.confidence, item.call_site, item.name))
        best[slot] = ranked[0]
        others: Dict[str, ResolvedAPI] = {}
        for item in ranked[1:]:
            if item.name != ranked[0].name:
                others.setdefault(item.name, item)
        if others:
            conflicts[slot] = sorted(others.values(), key=lambda item: item.call_site)
    return best, conflicts


def _chunks(items: Sequence[int]) -> List[Sequence[int]]:
    return [items[i:i + MAX_TABLE_ENTRIES] for i in range(0, len(items), MAX_TABLE_ENTRIES)]


def _check_count(value: object, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= MAX_TABLE_ENTRIES:
        raise ValueError(f"{what} must be in [1, {MAX_TABLE_ENTRIES}]")
    return value


class ObjectAliases:
    """Find the object a parameter points to by looking at the callers (``init_k32(ctx); init_ntdll(ctx);``)."""

    def __init__(self, calls: Iterable[ResolutionCall]) -> None:
        self._cache: Dict[Tuple[Optional[int], Value, int], _Base] = {}
        self._callers: Dict[int, List[ResolutionCall]] = {}
        for call in calls:
            if not isinstance(call, ResolutionCall):
                raise TypeError(f"expected ResolutionCall, got {type(call).__name__}")
            if call.target is not None:
                self._callers.setdefault(call.target, []).append(call)

    def canonical(self, scope: Optional[int], base: Value, depth: int = 0) -> _Base:
        """The ``(function, base)`` that ``base`` (seen in ``scope``) denotes in the outermost caller that agrees."""
        key = (scope, base, depth)
        found = self._cache.get(key)
        if found is None:
            found = self._canonical(scope, base, depth)
            self._cache[key] = found
        return found

    def _canonical(self, scope: Optional[int], base: Value, depth: int) -> _Base:
        if base.kind in (CALL, LOAD, CONST):
            return (None, base)
        if base.kind != PARAM or scope is None or depth >= MAX_ALIAS_DEPTH:
            return (scope if _is_scoped(base) else None, base)
        found = set()
        for call in self._callers.get(scope, []):
            value = call.arg(base.data)  # type: ignore[arg-type]
            if value is None or value.kind not in (PARAM, LOCAL, ADDR_OF, CALL, LOAD, CONST):
                return (scope, base)
            found.add(self.canonical(call.function, value, depth + 1))
            if len(found) > 1:
                return (scope, base)
        return found.pop() if found else (scope, base)


def detect_pointer_table(resolutions: Iterable[ResolvedAPI], *, pointer_size: int = 8, min_entries: int = 2,
                         max_gap: int = 0, min_field_entries: Optional[int] = None,
                         calls: Optional[Iterable[ResolutionCall]] = None,
                         aliases: Optional[Mapping[_Base, _Base]] = None) -> List[PointerTable]:
    """Find tables of resolved pointers.

    *Global* tables are runs of global destinations spaced exactly
    ``pointer_size`` apart; ``max_gap`` empty slots may separate two entries
    of one run.  Global tables with fewer than ``min_entries`` entries are
    dropped.  *Field* tables collect the field destinations that share a
    base pointer; ``min_field_entries`` (default: ``min_entries``) is their
    minimum size -- 1 gives lone fields a one-member structure.  With
    ``calls`` (the call sites of the binary), the fields that several init
    functions store through a parameter are merged into one table when every
    caller passes the same object.  ``aliases`` -- ``(function, base)`` ->
    ``(function, base)``, as :func:`table_aliases` returns it for earlier
    tables -- applies such merges without the call sites (a stored report).
    Global tables come first (by address), then field tables (by first call
    site).
    """
    if pointer_size not in (4, 8):
        raise ValueError("pointer_size must be 4 or 8")
    _check_count(min_entries, "min_entries")
    field_minimum = _check_count(min_entries if min_field_entries is None else min_field_entries,
                                 "min_field_entries")
    if not isinstance(max_gap, int) or isinstance(max_gap, bool) or not 0 <= max_gap <= MAX_GAP_SLOTS:
        raise ValueError(f"max_gap must be in [0, {MAX_GAP_SLOTS}]")
    if isinstance(resolutions, (str, bytes)) or not hasattr(resolutions, "__iter__"):
        raise TypeError("resolutions must be an iterable of ResolvedAPI")
    known = _check_alias_map(aliases)
    finder = ObjectAliases(calls) if calls is not None else None
    globals_: List[Tuple[int, ResolvedAPI]] = []
    fields: Dict[_Base, List[Tuple[int, ResolvedAPI]]] = {}
    members: Dict[_Base, List[_Base]] = {}
    count = 0
    for item in resolutions:
        if not isinstance(item, ResolvedAPI):
            raise TypeError(f"expected ResolvedAPI, got {type(item).__name__}")
        count += 1
        if count > MAX_RESOLUTIONS:
            raise LimitError(f"more than {MAX_RESOLUTIONS} resolutions")
        dest = item.dest
        if dest.kind == DEST_GLOBAL:
            globals_.append((dest.address, item))  # type: ignore[arg-type]
        elif dest.kind == DEST_FIELD and dest.base is not None and not dest.base.is_unknown \
                and 0 <= dest.offset < MAX_FIELD_OFFSET:
            scope = item.function if _is_scoped(dest.base) else None
            original: _Base = (scope, dest.base)
            if original in known:
                key = known[original]
            else:
                key = finder.canonical(scope, dest.base) if finder is not None else original
            fields.setdefault(key, []).append((dest.offset, item))
            merged = members.setdefault(key, [])
            if original != key and original not in merged:
                merged.append(original)
    tables = _global_tables(globals_, pointer_size, min_entries, max_gap)
    tables += _field_tables(fields, pointer_size, field_minimum, members)
    return tables


def _check_alias_map(aliases: Optional[Mapping[_Base, _Base]]) -> Dict[_Base, _Base]:
    if aliases is None:
        return {}
    if not isinstance(aliases, Mapping):
        raise TypeError("aliases must map (function, base) to (function, base)")
    for pair in list(aliases.keys()) + list(aliases.values()):
        valid = isinstance(pair, tuple) and len(pair) == 2 and isinstance(pair[1], Value) and (
            pair[0] is None or (isinstance(pair[0], int) and not isinstance(pair[0], bool)))
        if not valid:
            raise TypeError("aliases must map (function, base) to (function, base)")
    return dict(aliases)


def table_aliases(tables: Iterable[PointerTable]) -> Dict[_Base, _Base]:
    """``(function, base)`` -> the ``(function, base)`` of the field table it was merged into."""
    found: Dict[_Base, _Base] = {}
    for table in tables:
        if table.kind == KIND_FIELD and table.base_value is not None:
            for original in table.aliases:
                found[original] = (table.function, table.base_value)
    return found


def _global_tables(items: List[Tuple[int, ResolvedAPI]], pointer_size: int, min_entries: int,
                   max_gap: int) -> List[PointerTable]:
    best, conflicts = _best_per_slot(items)
    runs: List[List[int]] = []
    limit = pointer_size * (max_gap + 1)
    for address in sorted(best):
        if runs:
            delta = address - runs[-1][-1]
            if delta % pointer_size == 0 and pointer_size <= delta <= limit:
                runs[-1].append(address)
                continue
        runs.append([address])
    tables = []
    for run in runs:
        for chunk in _chunks(run):
            if len(chunk) < min_entries:
                continue
            base = chunk[0]
            entries = tuple(_entry(best[address], address - base, address) for address in chunk)
            clashes = tuple(_entry(other, address - base, address)
                            for address in chunk for other in conflicts.get(address, ()))
            tables.append(PointerTable(KIND_GLOBAL, pointer_size, entries, base=base, conflicts=clashes))
    return tables


def _field_tables(groups: Dict[_Base, List[Tuple[int, ResolvedAPI]]], pointer_size: int,
                  min_entries: int, members: Optional[Dict[_Base, List[_Base]]] = None) -> List[PointerTable]:
    tables = []
    for (scope, base_value), items in groups.items():
        best, conflicts = _best_per_slot(items)
        kept: List[int] = []
        overlapping: List[ResolvedAPI] = []
        for offset in sorted(best):
            if kept and offset - kept[-1] < pointer_size:
                overlapping.append(best[offset])
                continue
            kept.append(offset)
        for chunk in _chunks(kept):
            if len(chunk) < min_entries:
                continue
            entries = tuple(_entry(best[offset], offset, None) for offset in chunk)
            clashes = [_entry(other, offset, None) for offset in chunk for other in conflicts.get(offset, ())]
            clashes += [_entry(item, item.dest.offset, None) for item in overlapping
                        if chunk[0] <= item.dest.offset <= chunk[-1] + pointer_size]
            alias_list = tuple((members or {}).get((scope, base_value), ()))
            tables.append(PointerTable(KIND_FIELD, pointer_size, entries, base_value=base_value, function=scope,
                                       conflicts=tuple(sorted(clashes, key=lambda e: (e.offset, e.call_site))),
                                       aliases=alias_list))
    tables.sort(key=lambda table: min(entry.call_site for entry in table.entries))
    return tables
