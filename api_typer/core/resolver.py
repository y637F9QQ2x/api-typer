"""Resolve the APIs behind ``GetProcAddress``-style calls.

:class:`ResolutionEngine` takes the call sites of a binary
(:class:`~.models.ResolutionCall`), optional per-function facts
(:class:`~.models.FunctionFacts`: control flow, returned values, pointer
copies) plus read access to its constant data and

1. classifies calls: resolvers (``GetProcAddress``, ``LdrGetProcedureAddress``,
   ``dlsym``, hash resolvers, ...), module loaders (``LoadLibraryA``,
   ``GetModuleHandleW``, ``LdrLoadDll``, ``dlopen``, ...), counted-string
   initialisers (``RtlInitAnsiString``, ...), calls of detected wrapper
   functions and calls through pointers that an earlier step resolved to one
   of those APIs (in a global, a field of a context structure, a local or a
   call result);
2. tracks module handles from loader calls to the resolver calls that use
   them -- through call results, global variables, structure fields, local
   variables and out-parameters.  Values written to a local in several
   places are matched with the control-flow graph (reaching definitions):
   when different modules can reach a call, the module is ambiguous;
3. detects wrapper functions: a function that passes one of its own
   parameters to a resolver as the name (or hash) is a wrapper, calls of it
   are resolved through its parameter mapping, and wrappers of wrappers are
   found level by level (up to ``max_wrapper_depth``);
4. reads the API names from string constants (ASCII, UTF-16,
   ``ANSI_STRING``/``UNICODE_STRING``, ``CFString``), stack strings and
   counted strings filled field by field, pointer tables walked in a loop,
   ordinals or hashes and produces one :class:`~.models.ResolvedAPI` (or
   :class:`~.models.Unresolved` with the reason) per resolver call (one per
   table element for table loops).

The analysis is repeated until nothing changes, so that pointers resolved in
one pass (``pLoadLibraryA = GetProcAddress(k32, "LoadLibraryA")``) are
recognised as loaders/resolvers in the next.  The engine keeps no state
between calls of :meth:`ResolutionEngine.resolve`; equal input gives equal
output.
"""

from __future__ import annotations

import dataclasses
from bisect import bisect_left
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, Union

from .errors import AnalysisCancelled, LimitError, ParseError
from .hashes import HashIndex, HashSpec
from .models import (
    ADDR_OF,
    CALL,
    CONST,
    DEST_FIELD,
    DEST_GLOBAL,
    DEST_LOCAL,
    DEST_NONE,
    DEST_RETURN,
    DEST_TABLE,
    FIELD,
    LOAD,
    LOCAL,
    MAX_FIELD_OFFSET,
    MAX_VALUE_DEPTH,
    MAX_VIA,
    NOTE_SHARED_DEST,
    PARAM,
    ROLE_LOAD,
    ROLE_RESOLVE,
    STRING,
    TABLE,
    CallTarget,
    Dest,
    FunctionFacts,
    ResolutionCall,
    ResolvedAPI,
    StackArg,
    StubFunc,
    Unresolved,
    Value,
    WrapperFunc,
)
from .normalizer import canonical_module, is_plausible_api_name, is_plausible_module_name
from .ordinals import MAX_ORDINAL, lookup_ordinal, ordinal_placeholder
from .reader import (
    MemoryImage,
    MemorySource,
    counted_buffer_offset,
    decode_counted_string,
    read_c_string,
    read_cfstring,
    read_counted_string,
    read_pointer,
    read_wide_string,
    safe_read,
)
from .struct_builder import ObjectAliases
from .specs import (
    ENC_ASCII,
    ENC_CFSTRING,
    ENC_UNICODE_STRING,
    ENC_UTF16,
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    PSEUDO_DL,
    RESULT_SYMBOL,
    ROLE_FORWARD,
    ROLE_STRING_INIT,
    STRUCT_ENCODINGS,
    ResolverSpec,
    lookup_spec,
)

__all__ = [
    "AMBIGUOUS_MODULE_FACTOR",
    "HASH_FACTOR",
    "LOADED_NAME_FACTOR",
    "ORDINAL_FACTOR",
    "STACK_STRING_FACTOR",
    "TABLE_FACTOR",
    "UNKNOWN_MODULE_FACTOR",
    "UNNAMED_ORDINAL_FACTOR",
    "WRAPPER_FACTOR",
    "EngineLimits",
    "ResolutionEngine",
    "ResolutionResult",
    "resolve_calls",
]

#: Confidence multiplier per wrapper level a resolution went through.
WRAPPER_FACTOR = 0.95
#: The name pointer was loaded from initialised data (the program could change it).
LOADED_NAME_FACTOR = 0.8
#: The counted-string structure is filled several times in the function.
REUSED_STRUCT_FACTOR = 0.95
#: The module handle could not be traced to a loader call.
UNKNOWN_MODULE_FACTOR = 0.9
#: Several different modules reach the handle.
AMBIGUOUS_MODULE_FACTOR = 0.85
#: The API was resolved by ordinal and the ordinal table supplied the name.
ORDINAL_FACTOR = 0.9
#: The API was resolved by an ordinal with no known name.
UNNAMED_ORDINAL_FACTOR = 0.5
#: The name was assembled from constant bytes stored into a stack buffer.
STACK_STRING_FACTOR = 0.95
#: The name is one element of a name table read in a loop.
TABLE_FACTOR = 0.85
#: The name was found by matching a hash against the known export names.
HASH_FACTOR = 0.9

#: Most elements read from one name table.
MAX_TABLE_ELEMENTS = 1024
#: Largest control-flow graph used for reaching definitions (bigger graphs fall back to address order).
MAX_CFG_BLOCKS = 20_000
#: Block visits allowed per block in one reaching-definitions fixpoint (beyond: address order is used).
REACHING_VISITS_PER_BLOCK = 64
#: Most block entries kept in the reaching-definitions cache of one run (the cache is emptied beyond).
MAX_REACHING_CACHE_BLOCKS = 1 << 20
#: Most callee names whose resolver spec one engine memoises (the cache is emptied beyond).
MAX_SPEC_CACHE = 1 << 16
#: Call sites classified between two polls of the cancellation callback.
CANCEL_POLL_CALLS = 1024
#: ``"freebsd"`` and ``"android"`` only change the meaning of ``dlsym`` pseudo-handles.
PLATFORMS = frozenset({"windows", "linux", "darwin", "freebsd", "android"})

_KNOWN = "known"
_UNKNOWN = "unknown"
_AMBIGUOUS = "ambiguous"
_MAIN = "main"
_GLOBAL_SCOPE = "global scope"
_NEXT = "next"
_SELF = "self"
_STATUS_NOTES = MappingProxyType({
    _MAIN: "main module",
    _GLOBAL_SCOPE: "global symbol scope (RTLD_DEFAULT)",
    _NEXT: "next object in the search order (RTLD_NEXT)",
    _SELF: "the calling image (RTLD_SELF)",
})
_ENCODING_LABELS = MappingProxyType({
    ENC_ASCII: "NUL-terminated string",
    ENC_UTF16: "NUL-terminated UTF-16 string",
    "ansi_string": "ANSI_STRING structure",
    ENC_UNICODE_STRING: "UNICODE_STRING structure",
    ENC_CFSTRING: "CFString",
})


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _quote(text: str, limit: int = 48) -> str:
    shown = text if len(text) <= limit else text[:limit] + "..."
    return repr(shown.encode("unicode_escape").decode("ascii"))


@dataclass(frozen=True)
class EngineLimits:
    """Hard limits of one :meth:`ResolutionEngine.resolve` run."""

    max_calls: int = 250_000
    max_wrapper_depth: int = 4
    max_iterations: int = 6
    max_name_bytes: int = 1024
    max_module_chars: int = 520
    #: Most resolutions of one pass (table loops included); the default equals the largest results document.
    max_resolved: int = 200_000

    def __post_init__(self) -> None:
        bounds = (("max_calls", 1, 10_000_000), ("max_wrapper_depth", 0, 16), ("max_iterations", 1, 32),
                  ("max_name_bytes", 1, 4095), ("max_module_chars", 1, 2047), ("max_resolved", 1, 10_000_000))
        for name, low, high in bounds:
            value = getattr(self, name)
            if not _is_int(value) or not low <= value <= high:
                raise ValueError(f"{name} must be an integer in [{low}, {high}]")


@dataclass(frozen=True)
class ResolutionResult:
    """Output of :meth:`ResolutionEngine.resolve` (every tuple sorted by address).

    ``call_targets`` lists indirect calls through pointers that hold one
    resolved API, ``stubs`` the lazy-binding stub functions, and
    ``pointer_slots`` the global slots that hold a resolution or module
    loading API (from a resolution or a pointer copy).
    """

    resolved: Tuple[ResolvedAPI, ...] = ()
    wrappers: Tuple[WrapperFunc, ...] = ()
    unresolved: Tuple[Unresolved, ...] = ()
    #: ``(call site, module or None)`` for every module-loader call.
    module_loads: Tuple[Tuple[int, Optional[str]], ...] = ()
    iterations: int = 0
    warnings: Tuple[str, ...] = ()
    call_targets: Tuple[CallTarget, ...] = ()
    stubs: Tuple[StubFunc, ...] = ()
    pointer_slots: Tuple[Tuple[int, str], ...] = ()

    def by_call_site(self) -> Dict[int, ResolvedAPI]:
        """Call site -> its (first) resolution."""
        found: Dict[int, ResolvedAPI] = {}
        for item in self.resolved:
            found.setdefault(item.call_site, item)
        return found

    def slot_names(self) -> Dict[int, str]:
        """Global pointer slot -> API name, for slots that receive exactly one API."""
        slots: Dict[int, str] = {}
        for item in self.resolved:
            if item.dest.kind == DEST_GLOBAL and NOTE_SHARED_DEST not in item.notes:
                slots.setdefault(item.dest.address, item.name)  # type: ignore[arg-type]
        return slots


# ---------------------------------------------------------------------- internal records


@dataclass(frozen=True)
class _Role:
    kind: str
    spec: Optional[ResolverSpec] = None
    wrapper: Optional[WrapperFunc] = None


@dataclass(frozen=True)
class _Inputs:
    """What one resolver/loader call feeds into the resolution, after applying its spec or wrapper mapping."""

    name: Optional[Value]
    name_stack: Optional[StackArg]
    ordinal: Optional[Value]
    module: Optional[Value]
    module_stack: Optional[StackArg]
    module_encoding: Optional[str]
    fixed_module: Optional[str]
    module_status: str
    fixed_api: Optional[str]
    encoding: str
    dest: Dest
    local_dest: Optional[Dest]
    returns: bool
    flags: Optional[Value]
    hash: Optional[Value]
    module_hash: Optional[Value]
    hashing: Optional[HashSpec]
    pseudo: str
    result: str


@dataclass(frozen=True)
class _Text:
    text: Optional[str] = None
    ordinal: Optional[int] = None
    factor: float = 1.0
    reason: str = ""
    notes: Tuple[str, ...] = ()
    module: Optional[str] = None


@dataclass(frozen=True)
class _Init:
    text: _Text
    source: Optional[Value]
    encoding: str


@dataclass(frozen=True)
class _Module:
    name: Optional[str] = None
    status: str = _UNKNOWN


@dataclass(frozen=True)
class _Api:
    name: str
    module: Optional[str]
    confidence: float


@dataclass(frozen=True)
class _Write:
    """A value written to a local slot at one position of a function."""

    addr: int
    block: Optional[int]
    order: Optional[int]
    payload: object


@dataclass(frozen=True)
class _Pos:
    addr: int
    block: Optional[int] = None
    order: Optional[int] = None


_LocalKey = Tuple[Optional[int], str, int]
_SlotKey = tuple


class _Cfg:
    """Predecessor lists of one function's control-flow graph.

    ``rpo`` lists every block in reverse post-order of a depth-first search from the entry block, continued
    from the blocks it did not reach in their original order (an unreachable predecessor still feeds the
    reaching-definitions fixpoint).  Most edges then point forward, so a fixpoint over ``rpo`` settles in a
    few rounds whatever the block layout.
    """

    def __init__(self, facts: FunctionFacts) -> None:
        successors = facts.successors()
        self.blocks: FrozenSet[int] = frozenset(successors)
        preds: Dict[int, List[int]] = {block: [] for block in successors}
        for block, items in successors.items():
            for item in items:
                preds[item].append(block)
        self.preds = preds
        self.order = [block for block, _succ in facts.blocks]
        self.rpo = self._reverse_post_order(successors)

    def _reverse_post_order(self, successors: Mapping[int, Sequence[int]]) -> List[int]:
        post: List[int] = []
        seen: Set[int] = set()
        for root in self.order:  # the entry block first, then every block it did not reach
            if root in seen:
                continue
            seen.add(root)
            stack = [(root, iter(successors[root]))]
            while stack:
                block, following = stack[-1]
                child = next(following, None)
                if child is None:
                    stack.pop()
                    post.append(block)
                elif child not in seen:
                    seen.add(child)
                    stack.append((child, iter(successors[child])))
        post.reverse()
        return post


class _Context:
    """State of one ``resolve()`` run (never shared between runs)."""

    def __init__(self, calls: Tuple[ResolutionCall, ...], facts: Mapping[int, FunctionFacts]) -> None:
        self.calls = calls
        self.by_addr: Dict[int, ResolutionCall] = {call.addr: call for call in calls}
        self.function_names: Dict[int, str] = {}
        for call in calls:
            if call.target is not None and call.func_name:
                self.function_names.setdefault(call.target, call.func_name)
        self.facts = dict(facts)
        self.aliases = ObjectAliases(calls)
        self._cfgs: Dict[int, Optional[_Cfg]] = {}
        # (function, write positions) -> reaching definitions out of every block, or None when the fixpoint
        # exceeded its budget.  The key determines the answer, so the cache is kept from one iteration to the next.
        self.reaching_cache: Dict[tuple, Optional[Dict[int, FrozenSet[int]]]] = {}
        self.reaching_cached_blocks = 0
        self.text_cache: Dict[Tuple[int, str], _Text] = {}
        # the engine's cancellation poll (set by resolve(); the phases call it every CANCEL_POLL_CALLS items)
        self.poll: Optional[Callable[[], None]] = None
        # (id(writes), function) -> (writes, len(writes), per-list facts computed once; see _write_info)
        self.write_info: Dict[Tuple[int, Optional[int]], tuple] = {}
        # carried from one iteration to the next
        self.call_apis: Dict[int, _Api] = {}
        self.symbol_apis: Dict[int, _Api] = {}
        self.slot_apis: Dict[_SlotKey, List[_Api]] = {}
        self.local_apis: Dict[_LocalKey, List[_Write]] = {}
        self.pointer_slots: Dict[int, Set[str]] = {}
        self.reset()

    def reset(self) -> None:
        self.wrappers: Dict[int, WrapperFunc] = {}
        self.wrappers_by_name: Dict[str, WrapperFunc] = {}
        self.string_inits: Dict[tuple, List[_Write]] = {}
        self.call_modules: Dict[int, _Module] = {}
        self.slot_modules: Dict[_SlotKey, Set[_Module]] = {}
        self.local_modules: Dict[_LocalKey, List[_Write]] = {}
        self.module_loads: Dict[int, Optional[str]] = {}
        # this pass stopped at EngineLimits.max_resolved with resolver calls or table names left
        self.resolution_limit_hit = False
        # table base -> warning, for name tables with names left beyond MAX_TABLE_ELEMENTS in this pass
        self.table_limit_notes: Dict[int, str] = {}
        self.write_info = {}

    def tick(self, index: int) -> None:
        """Poll for cancellation every :data:`CANCEL_POLL_CALLS` items of a phase."""
        if self.poll is not None and not index % CANCEL_POLL_CALLS:
            self.poll()

    def remember_reaching(self, key: tuple, out: Optional[Dict[int, FrozenSet[int]]], blocks: int) -> None:
        """Cache a reaching-definitions answer (bounded by :data:`MAX_REACHING_CACHE_BLOCKS`)."""
        if self.reaching_cached_blocks + blocks > MAX_REACHING_CACHE_BLOCKS:
            self.reaching_cache.clear()
            self.reaching_cached_blocks = 0
        self.reaching_cache[key] = out
        self.reaching_cached_blocks += blocks

    def cfg(self, function: Optional[int]) -> Optional[_Cfg]:
        if function is None:
            return None
        if function not in self._cfgs:
            facts = self.facts.get(function)
            self._cfgs[function] = _Cfg(facts) if facts and 0 < len(facts.blocks) <= MAX_CFG_BLOCKS else None
        return self._cfgs[function]

    def add_wrappers(self, found: Mapping[int, WrapperFunc]) -> None:
        self.wrappers.update(found)
        names: Dict[str, List[WrapperFunc]] = {}
        for wrapper in self.wrappers.values():
            if wrapper.name:
                names.setdefault(wrapper.name, []).append(wrapper)
        self.wrappers_by_name = {name: items[0] for name, items in names.items() if len(items) == 1}


def _single_api(apis: Optional[Sequence[_Api]]) -> Optional[_Api]:
    """The one API in ``apis`` (module kept only when every entry agrees), else ``None``."""
    if not apis:
        return None
    names = {api.name for api in apis}
    if len(names) != 1:
        return None
    modules = {api.module for api in apis}
    module = next(iter(modules)) if len(modules) == 1 else None
    return _Api(next(iter(names)), module, min(api.confidence for api in apis))


def _merge_modules(modules: Iterable[_Module]) -> _Module:
    items = set(modules)
    if not items:
        return _Module()
    if len(items) == 1:
        return next(iter(items))
    return _Module(None, _AMBIGUOUS)


def _scoped(value: Value) -> bool:
    """True when ``value`` only means something inside its function (parameters, locals)."""
    if value.kind in (PARAM, LOCAL, ADDR_OF):
        return True
    if value.kind == FIELD and value.base is not None:
        return _scoped(value.base)
    return False


# ---------------------------------------------------------------------- engine


class ResolutionEngine:
    """Resolve API names for a set of call sites (see the module docstring).

    :param memory: the binary's constant data: a :class:`~.reader.MemorySource`
        (``read(address, size) -> bytes``), raw ``bytes`` mapped at address 0,
        or ``None`` (no string constants can then be read).
    :param pointer_size: 4 or 8.
    :param big_endian: byte order of pointers and UTF-16 text.
    :param ordinal_tables: canonical module -> {ordinal: name}, the names
        given to ordinals (no tables are built in).
    :param extra_specs: additional resolver specs by canonical name (see
        :func:`~.specs.parse_extra_resolvers`).
    :param limits: :class:`EngineLimits`.
    :param platform: ``"windows"``, ``"linux"``, ``"darwin"``, ``"freebsd"``, ``"android"`` or ``None``;
        selects the meaning of ``dlsym`` pseudo-handles.
    :param export_names: module file name -> export names, matched against
        the constants passed to hash resolvers.
    :param own_exports: ordinal -> name of the analysed binary's own exports
        (ordinals resolved in the main module).
    :param cancelled: polled by :meth:`resolve`; returning true stops it with
        :class:`~.errors.AnalysisCancelled`.
    """

    def __init__(self, memory: Union[MemorySource, bytes, bytearray, None] = None, *, pointer_size: int = 8,
                 big_endian: bool = False, ordinal_tables: Optional[Mapping[str, Mapping[int, str]]] = None,
                 extra_specs: Optional[Mapping[str, ResolverSpec]] = None,
                 limits: Optional[EngineLimits] = None, platform: Optional[str] = None,
                 export_names: Optional[Mapping[str, Sequence[str]]] = None,
                 own_exports: Optional[Mapping[int, str]] = None,
                 cancelled: Optional[Callable[[], bool]] = None) -> None:
        if memory is None:
            memory = MemoryImage()
        elif isinstance(memory, (bytes, bytearray, memoryview)):
            memory = MemoryImage.from_bytes(memory)
        elif not callable(getattr(memory, "read", None)):
            raise TypeError("memory must provide read(address, size)")
        if pointer_size not in (4, 8):
            raise ValueError("pointer_size must be 4 or 8")
        if limits is not None and not isinstance(limits, EngineLimits):
            raise TypeError("limits must be an EngineLimits")
        if platform is not None and platform not in PLATFORMS:
            raise ValueError(f"platform must be one of {sorted(PLATFORMS)} or None")
        self._memory: MemorySource = memory  # type: ignore[assignment]
        self._psize = pointer_size
        self._mask = (1 << (8 * pointer_size)) - 1
        self._big = bool(big_endian)
        tables: Dict[str, Dict[int, str]] = {}
        for module, table in (ordinal_tables or {}).items():
            key = canonical_module(module)
            if key and isinstance(table, Mapping):
                tables[key] = {k: v for k, v in table.items() if _is_int(k) and isinstance(v, str)}
        self._ordinals = tables
        self._own_exports = {k: v for k, v in (own_exports or {}).items()
                             if _is_int(k) and isinstance(v, str) and is_plausible_api_name(v)}
        self._extra = dict(extra_specs or {})
        for spec in self._extra.values():
            if not isinstance(spec, ResolverSpec):
                raise TypeError("extra_specs values must be ResolverSpec objects")
        self._by_address = {spec.address: spec for spec in self._extra.values() if spec.address is not None}
        self._limits = limits or EngineLimits()
        self._platform = platform
        names: Dict[str, Tuple[str, ...]] = {}
        for module, items in (export_names or {}).items():
            if isinstance(module, str) and module and not isinstance(items, (str, bytes)):
                names[module] = tuple(item for item in items if isinstance(item, str))
        self._export_names = names
        self._cancelled = cancelled
        # export_names is fixed for the engine, so one index per hash spec serves every resolve() call
        self._hash_indexes: Dict[HashSpec, HashIndex] = {}
        # callee name -> spec (canonical_api_name is far from free on hostile names; see _lookup_spec)
        self._spec_cache: Dict[str, Optional[ResolverSpec]] = {}

    @property
    def pointer_size(self) -> int:
        return self._psize

    @property
    def limits(self) -> EngineLimits:
        return self._limits

    # ------------------------------------------------------------------ public API

    def detect_wrappers(self, calls: Iterable[ResolutionCall]) -> List[WrapperFunc]:
        """The wrapper functions among ``calls`` (see :class:`~.models.WrapperFunc`)."""
        return list(self.resolve(calls).wrappers)

    def resolve(self, calls: Iterable[ResolutionCall], facts: Iterable[FunctionFacts] = ()) -> ResolutionResult:
        """Resolve every resolver call in ``calls`` (``facts`` add control flow, returns and pointer copies).

        The engine's ``cancelled`` callback is polled between the phases of every pass and while call sites
        are classified; when it returns true the run stops with :class:`~.errors.AnalysisCancelled`.
        """
        cancelled = self._cancelled
        prepared, warnings = self._prepare(calls)
        ctx = _Context(prepared, self._prepare_facts(facts))
        previous: Optional[tuple] = None
        resolved: List[ResolvedAPI] = []
        unresolved: List[Unresolved] = []
        roles: Dict[int, _Role] = {}
        iterations = 0
        converged = False

        def poll() -> None:
            if cancelled is not None and cancelled():
                raise AnalysisCancelled("resolution cancelled")

        ctx.poll = poll if cancelled is not None else None
        for iterations in range(1, self._limits.max_iterations + 1):
            poll()
            ctx.reset()
            self._detect_wrappers(ctx)
            poll()
            roles = self._classify_all(ctx, poll)
            self._scan_string_inits(ctx, roles)
            poll()
            self._scan_loaders(ctx, roles)
            poll()
            resolved, unresolved, returned, extra_locals = self._resolve_all(ctx, roles)
            signature = (tuple(resolved), tuple(sorted(ctx.wrappers.items())), tuple(unresolved))
            self._update_pointers(ctx, resolved, returned, extra_locals)
            if signature == previous:
                converged = True
                break
            previous = signature
        if not converged:
            warnings.append(f"analysis did not settle after {iterations} passes; results of the last pass are used")
        if ctx.resolution_limit_hit:
            warnings.append(f"more than {self._limits.max_resolved} resolutions; the remaining resolver calls and "
                            f"table elements were not resolved")
        warnings.extend(note for _base, note in sorted(ctx.table_limit_notes.items()))
        return ResolutionResult(
            resolved=tuple(resolved),
            wrappers=tuple(wrapper for _addr, wrapper in sorted(ctx.wrappers.items())),
            unresolved=tuple(unresolved),
            module_loads=tuple(sorted(ctx.module_loads.items())),
            iterations=iterations,
            warnings=tuple(warnings),
            call_targets=tuple(self._call_targets(ctx, roles)),
            stubs=tuple(self._detect_stubs(ctx, roles, resolved)),
            pointer_slots=tuple(sorted((address, name) for address, names in ctx.pointer_slots.items()
                                       for name in sorted(names))),
        )

    # ------------------------------------------------------------------ preparation

    def _prepare(self, calls: Iterable[ResolutionCall]) -> Tuple[Tuple[ResolutionCall, ...], List[str]]:
        if isinstance(calls, (str, bytes, bytearray)) or not hasattr(calls, "__iter__"):
            raise TypeError("calls must be an iterable of ResolutionCall")
        items: List[ResolutionCall] = []
        for call in calls:
            if not isinstance(call, ResolutionCall):
                raise TypeError(f"expected ResolutionCall, got {type(call).__name__}")
            items.append(call)
            if len(items) > self._limits.max_calls:
                raise LimitError(f"more than {self._limits.max_calls} call sites")
        items.sort(key=lambda call: call.addr)
        unique: List[ResolutionCall] = []
        duplicates = 0
        for call in items:
            if unique and unique[-1].addr == call.addr:
                duplicates += 1 if unique[-1] != call else 0
                continue
            unique.append(call)
        warnings = []
        if duplicates:
            warnings.append(f"{duplicates} conflicting duplicate call site(s) ignored (the first record is used)")
        return tuple(unique), warnings

    @staticmethod
    def _prepare_facts(facts: Iterable[FunctionFacts]) -> Dict[int, FunctionFacts]:
        if isinstance(facts, (str, bytes)) or not hasattr(facts, "__iter__"):
            raise TypeError("facts must be an iterable of FunctionFacts")
        found: Dict[int, FunctionFacts] = {}
        for item in facts:
            if not isinstance(item, FunctionFacts):
                raise TypeError(f"expected FunctionFacts, got {type(item).__name__}")
            found[item.start] = item
        return found

    # ------------------------------------------------------------------ keys and control flow

    def _local_key(self, value: Optional[Value], function: Optional[int]) -> Optional[_LocalKey]:
        if value is None:
            return None
        if value.kind in (LOCAL, ADDR_OF):
            return (function, value.data, value.offset)  # type: ignore[return-value]
        if value.kind == FIELD and value.base is not None and value.base.kind == ADDR_OF:
            return (function, value.base.data, value.base.offset + value.offset)  # type: ignore[return-value]
        return None

    def _slot_key(self, value: Optional[Value], function: Optional[int],
                  ctx: Optional[_Context] = None) -> Optional[_SlotKey]:
        """Key of the memory slot a value is loaded from (globals and fields of non-stack objects).

        A field reached through a parameter belongs to the object every
        caller passes (``init_k32(ctx); init_ntdll(ctx);``), so that the
        fields an init function fills are found again in its callers.
        """
        if value is None:
            return None
        if value.kind == LOAD:
            return ("g", value.data & self._mask)  # type: ignore[operator]
        if value.kind == FIELD and value.base is not None:
            base = value.base
            if base.kind == CONST:
                return ("g", (base.data + value.offset) & self._mask)  # type: ignore[operator]
            if base.kind == ADDR_OF:
                return None  # a stack object: a local key
            scope = function if _scoped(base) else None
            if ctx is not None and base.kind == PARAM:
                scope, base = ctx.aliases.canonical(scope, base)
                if base.kind == CONST:
                    return ("g", (base.data + value.offset) & self._mask)  # type: ignore[operator]
            return ("f", scope, base, value.offset)
        return None

    def _dest_value(self, dest: Dest) -> Optional[Value]:
        """The value that reads back what is stored at ``dest``."""
        if dest.kind == DEST_GLOBAL:
            return Value.load(dest.address)  # type: ignore[arg-type]
        if dest.kind == DEST_LOCAL:
            return Value.local(dest.var)  # type: ignore[arg-type]
        if dest.kind == DEST_FIELD and dest.base is not None and not dest.base.is_unknown \
                and dest.base.depth < MAX_VALUE_DEPTH:
            return Value.field(dest.base, dest.offset)
        return None

    def _reaching(self, ctx: _Context, function: Optional[int], writes: Sequence[_Write],
                  at: object) -> List[_Write]:
        """The writes whose value may still be in place at ``at`` (a call or :class:`_Pos`).

        With a control-flow graph this is the classic reaching-definitions
        analysis; without one the last write before ``at`` in address order
        is taken.
        """
        if not writes:
            return []
        block, order, addr = getattr(at, "block", None), getattr(at, "order", None), getattr(at, "addr", 0)
        cfg = ctx.cfg(function)
        key, in_cfg, by_block, addrs = self._write_info(ctx, function, writes, cfg)
        usable = cfg is not None and block in cfg.blocks and order is not None and in_cfg
        if not usable:
            if addrs is not None:  # sorted by address: the last write before ``addr`` by bisection
                position = bisect_left(addrs, addr)
                return [writes[position - 1]] if position else []
            return self._last_before(writes, addr)
        assert cfg is not None
        same = by_block.get(block)
        if same is not None:
            position = bisect_left(same[0], order)
            if position:  # the latest write of the block before ``at`` (the first one listed on a tie)
                return [same[1][position - 1]]
        if key in ctx.reaching_cache:
            out = ctx.reaching_cache[key]
        else:
            out = self._reaching_out(cfg, writes)
            ctx.remember_reaching(key, out, len(cfg.blocks))
        if out is None:  # the fixpoint exceeded its budget: address order, as for graphs that are too large
            return self._last_before(writes, addr)
        preds = cfg.preds[block]  # type: ignore[index]
        incoming = frozenset().union(*(out[pred] for pred in preds)) if preds else frozenset()
        return [write for index, write in enumerate(writes) if index in incoming]

    @staticmethod
    def _write_info(ctx: _Context, function: Optional[int], writes: Sequence[_Write], cfg: Optional[_Cfg]) \
            -> Tuple[tuple, bool, Dict[int, Tuple[List[int], List[_Write]]], Optional[List[int]]]:
        """Facts about one list of writes that every :meth:`_reaching` query on it needs, computed once.

        Returns the reaching-definitions cache key, whether every write lies in ``cfg``, the writes of each block
        by order (the first write listed for an order, as ``max`` picks it) and the addresses when the list is
        sorted by address (else ``None``).  The entry holds the list itself, so its ``id`` is not reused, and its
        length, so that an append is noticed; the phases that sort lists in place clear ``ctx.write_info``.
        """
        memo = (id(writes), function)
        entry = ctx.write_info.get(memo)
        if entry is not None and entry[0] is writes and entry[1] == len(writes):
            return entry[2]
        key = (function, tuple((write.addr, write.block, write.order) for write in writes))
        in_cfg = cfg is not None and \
            all(write.block in cfg.blocks and write.order is not None for write in writes)
        by_block: Dict[int, Tuple[List[int], List[_Write]]] = {}
        if in_cfg:
            firsts: Dict[int, Dict[int, _Write]] = {}
            for write in writes:
                firsts.setdefault(write.block, {}).setdefault(write.order, write)  # type: ignore[arg-type]
            for block, items in firsts.items():
                orders = sorted(items)
                by_block[block] = (orders, [items[item] for item in orders])
        addrs: Optional[List[int]] = [write.addr for write in writes]
        if any(addrs[index] > addrs[index + 1] for index in range(len(addrs) - 1)):  # type: ignore[index]
            addrs = None
        info = (key, in_cfg, by_block, addrs)
        ctx.write_info[memo] = (writes, len(writes), info)
        return info

    @staticmethod
    def _last_before(writes: Sequence[_Write], addr: int) -> List[_Write]:
        """The last write before ``addr`` in address order (without usable control flow)."""
        before = [write for write in writes if write.addr < addr]
        return [before[-1]] if before else []

    @staticmethod
    def _reaching_out(cfg: _Cfg, writes: Sequence[_Write]) -> Optional[Dict[int, FrozenSet[int]]]:
        """Block -> indexes of the ``writes`` that may reach its end (the least fixpoint).

        The blocks are visited in reverse post-order, so that reducible graphs settle in a few rounds whatever
        their layout.  ``None`` when the fixpoint needs more than :data:`REACHING_VISITS_PER_BLOCK` visits per
        block.
        """
        last: Dict[int, int] = {}
        for index, write in enumerate(writes):
            current = last.get(write.block)  # type: ignore[arg-type]
            if current is None or write.order > writes[current].order:  # type: ignore[operator]
                last[write.block] = index  # type: ignore[index]
        out: Dict[int, FrozenSet[int]] = {block: frozenset({last[block]}) if block in last else frozenset()
                                          for block in cfg.blocks}
        shared: Dict[FrozenSet[int], FrozenSet[int]] = {}  # one object per distinct set keeps the cache small
        budget = REACHING_VISITS_PER_BLOCK * len(cfg.blocks)
        visits = 0
        changed = True
        rounds = 0
        while changed and rounds <= len(cfg.blocks) + 2:
            changed = False
            rounds += 1
            for block in cfg.rpo:
                if block in last:
                    continue
                visits += 1
                if visits > budget:
                    return None
                incoming = frozenset().union(*(out[pred] for pred in cfg.preds[block])) if cfg.preds[block] \
                    else frozenset()
                if incoming != out[block]:
                    out[block] = shared.setdefault(incoming, incoming)
                    changed = True
        return out

    # ------------------------------------------------------------------ classification

    def _pointer_api(self, value: Optional[Value], function: Optional[int], ctx: _Context,
                     at: object = None) -> Optional[_Api]:
        if value is None:
            return None
        if value.kind == CALL:
            return ctx.call_apis.get(value.data)  # type: ignore[arg-type]
        slot = self._slot_key(value, function, ctx)
        if slot is not None:
            return _single_api(ctx.slot_apis.get(slot))
        local = self._local_key(value, function)
        if local is not None:
            writes = ctx.local_apis.get(local)
            if not writes:
                return None
            reaching = self._reaching(ctx, function, writes, at) if at is not None else list(writes)
            return _single_api([write.payload for write in reaching])  # type: ignore[misc]
        return None

    def _spec_for(self, name: Optional[str], target: Optional[int] = None) -> Optional[ResolverSpec]:
        if target is not None and target in self._by_address:
            return self._by_address[target]
        return self._lookup_spec(name) if name else None

    def _lookup_spec(self, name: Optional[str]) -> Optional[ResolverSpec]:
        """:func:`~.specs.lookup_spec` memoised per engine: every pass classifies every call again, and
        undecorating a hostile 1 KiB name costs far more than a dictionary lookup."""
        if not name or not isinstance(name, str):
            return None
        try:
            return self._spec_cache[name]
        except KeyError:
            pass
        spec = lookup_spec(name, self._extra)
        if len(self._spec_cache) >= MAX_SPEC_CACHE:
            self._spec_cache.clear()
        self._spec_cache[name] = spec
        return spec

    def _classify(self, call: ResolutionCall, ctx: _Context) -> Optional[_Role]:
        spec = self._spec_for(call.func_name, call.target)
        if spec is None:
            wrapper = ctx.wrappers.get(call.target) if call.target is not None else None
            if wrapper is None and call.func_name:
                wrapper = ctx.wrappers_by_name.get(call.func_name)
            if wrapper is not None:
                return _Role(wrapper.role, wrapper=wrapper)
            api = self._pointer_api(call.target_value, call.function, ctx, call)
            if api:
                spec = self._lookup_spec(api.name)
        if spec is None:
            return None
        return _Role(spec.role, spec=spec)

    def _classify_all(self, ctx: _Context, poll: Optional[Callable[[], None]] = None) -> Dict[int, _Role]:
        roles = {}
        for index, call in enumerate(ctx.calls):
            if poll is not None and not index % CANCEL_POLL_CALLS:
                poll()
            role = self._classify(call, ctx)
            if role is not None:
                roles[call.addr] = role
        return roles

    def _role_label(self, role: _Role) -> str:
        if role.spec is not None:
            return role.spec.name
        return role.wrapper.label  # type: ignore[union-attr]

    def _chain(self, role: _Role, ctx: _Context) -> Tuple[Tuple[int, ...], str]:
        """Wrapper addresses (outermost first) and the innermost API name."""
        if role.spec is not None:
            return (), role.spec.name
        chain: List[int] = []
        wrapper: Optional[WrapperFunc] = role.wrapper
        label = role.wrapper.inner_func  # type: ignore[union-attr]
        while wrapper is not None and wrapper.addr not in chain and len(chain) < MAX_VIA:
            chain.append(wrapper.addr)
            label = wrapper.inner_func
            wrapper = ctx.wrappers.get(wrapper.inner_addr) if wrapper.inner_addr is not None else None
        return tuple(chain), label

    def _inner_spec(self, role: _Role, ctx: _Context) -> Optional[ResolverSpec]:
        if role.spec is not None:
            return role.spec
        _chain, label = self._chain(role, ctx)
        return self._lookup_spec(label)

    # ------------------------------------------------------------------ inputs

    def _out_dest(self, call: ResolutionCall, index: Optional[int]) -> Tuple[Dest, Optional[Dest]]:
        """``(destination, local out variable when the value is forwarded elsewhere)`` of an out-pointer."""
        value = call.arg(index)
        if value is None:
            return Dest.none(), None
        if value.kind == ADDR_OF:
            local = self._normalize_dest(Dest.field(Value.addr_of(value.data), value.offset))  # type: ignore[arg-type]
            info = call.stack_arg(index)
            forward = info.forward if info is not None else None
            if forward is not None and forward.kind != DEST_NONE:
                return self._normalize_dest(forward), local
            return local, None
        if value.kind == CONST:
            address = value.data & self._mask  # type: ignore[operator]
            return (Dest.global_(address) if address else Dest.none()), None
        if value.kind in (CALL, LOAD, LOCAL, PARAM, FIELD) and value.depth < MAX_VALUE_DEPTH:
            return Dest.field(value, 0), None
        return Dest.none(), None

    def _normalize_dest(self, dest: Dest) -> Dest:
        if dest.kind == DEST_FIELD and dest.base is not None:
            base = dest.base
            if base.kind == CONST:
                address = (base.data + dest.offset) & self._mask  # type: ignore[operator]
                return Dest.global_(address) if address else Dest.none()
            if base.kind == ADDR_OF:
                offset = base.offset + dest.offset
                if not -MAX_FIELD_OFFSET <= offset < MAX_FIELD_OFFSET:
                    return Dest.none()  # two valid offsets that add up past the representable range
                if offset == 0:
                    return Dest.local(base.data)  # type: ignore[arg-type]
                return Dest.field(Value.addr_of(base.data), offset)  # type: ignore[arg-type]
        return dest

    def _inputs(self, call: ResolutionCall, role: _Role, ctx: _Context) -> _Inputs:
        if role.spec is not None:
            spec = role.spec
            name = call.name_arg if call.name_arg is not None else call.arg(spec.name_index)
            name_stack = call.stack_arg(spec.name_index) if call.name_arg is None else None
            module = call.module_arg if call.module_arg is not None else call.arg(spec.module_index)
            module_stack = call.stack_arg(spec.module_index) if call.module_arg is None else None
            if spec.out_index is None:
                dest, local_dest = call.dest_var, None
            else:
                dest, local_dest = self._out_dest(call, spec.out_index)
            return _Inputs(name, name_stack, call.arg(spec.ordinal_index), module, module_stack,
                           spec.module_encoding, spec.fixed_module, "", None, spec.encoding, dest, local_dest,
                           spec.out_index is None, call.arg(spec.flags_index), call.arg(spec.hash_index),
                           call.arg(spec.module_hash_index), spec.hashing, spec.pseudo_handles, spec.result)
        wrapper = role.wrapper
        assert wrapper is not None
        mapping = wrapper.param_mapping
        inner = self._inner_spec(role, ctx)

        def mapped(key: str) -> Tuple[Optional[Value], Optional[StackArg]]:
            if key not in mapping:
                return None, None
            return call.arg(mapping[key]), call.stack_arg(mapping[key])

        name, name_stack = mapped("name")
        module, module_stack = mapped("module")
        module_encoding = wrapper.module_encoding if "module" in mapping else None
        local_dest: Optional[Dest] = None
        if "out" in mapping:
            dest, local_dest = self._out_dest(call, mapping["out"])
        elif wrapper.returns:
            dest = call.dest_var
        else:
            dest = Dest.none()
        returns = wrapper.returns and "out" not in mapping
        return _Inputs(name, name_stack, mapped("ordinal")[0], module, module_stack, module_encoding, wrapper.module,
                       wrapper.module_status, wrapper.api, wrapper.name_encoding, dest, local_dest, returns, None,
                       mapped("hash")[0], mapped("module_hash")[0], inner.hashing if inner else None,
                       inner.pseudo_handles if inner else "", inner.result if inner else "pointer")

    def _allows_ordinal(self, role: _Role, ctx: _Context) -> bool:
        spec = self._inner_spec(role, ctx)
        return bool(spec and spec.allows_ordinal)

    # ------------------------------------------------------------------ strings

    def _read_text(self, address: int, encoding: str, ctx: _Context) -> _Text:
        key = (address, encoding)
        cached = ctx.text_cache.get(key)
        if cached is not None:
            return cached
        limits = self._limits
        try:
            if encoding == ENC_ASCII:
                text = read_c_string(self._memory, address, max_len=limits.max_name_bytes).decode("latin-1")
            elif encoding == ENC_UTF16:
                text = read_wide_string(self._memory, address, max_chars=limits.max_module_chars,
                                        big_endian=self._big)
            elif encoding == ENC_CFSTRING:
                text = read_cfstring(self._memory, address, pointer_size=self._psize, big_endian=self._big,
                                     max_bytes=min(0xFFFF, 2 * limits.max_module_chars))
            else:
                text = read_counted_string(self._memory, address, pointer_size=self._psize,
                                           wide=encoding == ENC_UNICODE_STRING, big_endian=self._big,
                                           max_bytes=min(0xFFFF, 2 * limits.max_module_chars)).text
            result = _Text(text=text)
        except ParseError as exc:
            result = _Text(reason=f"no {_ENCODING_LABELS[encoding]} at {address:#x}: {exc}")
        ctx.text_cache[key] = result
        return result

    def _is_string_start(self, address: int, encoding: str, ctx: _Context) -> bool:
        """A small "pointer" is still a string when it starts a plausible name right after a NUL (or unmapped) byte.

        ``GetProcAddress`` treats any value below 0x10000 as an ordinal at run
        time, but in a view of position-independent code mapped at a low base
        such constants are offsets of string literals.
        """
        if encoding != ENC_ASCII:
            return False
        text = self._read_text(address, encoding, ctx)
        if text.text is None or not is_plausible_api_name(text.text):
            return False
        try:  # address >= 1 here: NULL is rejected before
            before = safe_read(self._memory, address - 1, 1)
        except ParseError:
            return True  # a failing source counts as unmapped
        return not before or before == b"\0"

    def _init_key(self, value: Value, function: Optional[int]) -> Optional[tuple]:
        if value.kind == ADDR_OF:
            return ("local", function, value.data, value.offset)
        if value.kind == CONST and value.data & self._mask:  # type: ignore[operator]
            return ("global", value.data & self._mask)  # type: ignore[operator]
        return None

    def _reaching_inits(self, ctx: _Context, key: tuple, at: object) -> Tuple[List[_Init], int]:
        """The string-initialiser calls for ``key`` that may reach ``at`` and how many writes there are in all."""
        writes = ctx.string_inits.get(key)
        if not writes:
            return [], 0
        if key[0] == "local":
            reaching = self._reaching(ctx, key[1], writes, at)
            return [write.payload for write in reaching], len(writes)  # type: ignore[misc]
        return [writes[-1].payload], len(writes)  # type: ignore[list-item]

    def _init_text(self, ctx: _Context, key: tuple, at: object) -> Optional[_Text]:
        inits, count = self._reaching_inits(ctx, key, at)
        if not inits:
            return None
        if key[0] == "global":
            texts = {write.payload.text.text for write in ctx.string_inits[key]}  # type: ignore[attr-defined]
            if len(texts) > 1:
                return _Text(reason="different strings are stored in this structure")
        texts = {init.text.text for init in inits}
        if len(texts) > 1:
            return _Text(reason="different strings reach this structure on different paths")
        text = inits[-1].text
        if text.text is None or count <= 1:
            return text
        return _Text(text=text.text, factor=text.factor * REUSED_STRUCT_FACTOR,
                     notes=text.notes + ("string structure is filled several times",))

    def _stack_text(self, stack: Optional[StackArg], encoding: str, value: Value) -> _Text:
        """A name assembled from the constant bytes stored into a stack object before the call."""
        where = value.describe()
        if stack is None or not stack.segments:
            if encoding in STRUCT_ENCODINGS:
                return _Text(reason=f"no string is stored in {value.data} before this call")
            return _Text(reason=f"the name is built in a stack buffer ({where})")
        if encoding in STRUCT_ENCODINGS:
            return self._stack_counted(stack, encoding, where)
        data = stack.known_prefix()
        if not data and encoding in (ENC_ASCII, ENC_UTF16):
            return _Text(reason=f"the name is built in a stack buffer ({where}) whose first bytes are not constants")
        if encoding == ENC_UTF16:
            end = 0
            while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
                end += 2
            if end + 1 >= len(data):
                return _Text(reason=f"the UTF-16 name in {where} is not completely known before this call")
            try:
                text = data[:end].decode("utf-16-be" if self._big else "utf-16-le")
            except UnicodeDecodeError:
                return _Text(reason=f"the UTF-16 name in {where} is not valid UTF-16")
        elif encoding == ENC_ASCII:
            nul = data.find(b"\0")
            if nul < 0:
                return _Text(reason=f"the name in {where} is not completely known before this call "
                                    f"({len(data)} constant bytes, no terminating NUL)")
            text = data[:nul].decode("latin-1")
        else:
            return _Text(reason=f"a {_ENCODING_LABELS[encoding]} cannot be built in a stack buffer")
        if not text:
            return _Text(reason=f"the name stored in {where} is empty")
        return _Text(text=text, factor=STACK_STRING_FACTOR, notes=(f"name built on the stack in {where}",))

    def _stack_counted(self, stack: StackArg, encoding: str, where: str) -> _Text:
        label = _ENCODING_LABELS[encoding]
        offset = counted_buffer_offset(self._psize)
        fields = (stack.read(0, 2), stack.read(2, 2), stack.read(offset, self._psize))
        if any(item is None for item in fields):
            return _Text(reason=f"the {label} in {where} is not filled with constants before this call")
        order = "big" if self._big else "little"
        length, maximum, buffer = (int.from_bytes(item, order) for item in fields)  # type: ignore[arg-type]
        try:
            text = decode_counted_string(self._memory, length, maximum, buffer, wide=encoding == ENC_UNICODE_STRING,
                                         big_endian=self._big, max_bytes=min(0xFFFF, 2 * self._limits.max_module_chars),
                                         where=where).text
        except ParseError as exc:
            return _Text(reason=f"the {label} filled in {where} is invalid: {exc}")
        return _Text(text=text, notes=(f"{label} filled field by field in {where}",))

    def _eval_text(self, value: Optional[Value], encoding: str, function: Optional[int], at: object, ctx: _Context,
                   *, ordinal_ok: bool, stack: Optional[StackArg] = None) -> _Text:
        if value is None:
            return _Text(reason="the call has no such argument")
        kind = value.kind
        if kind == STRING:
            return _Text(text=value.data)  # type: ignore[arg-type]
        if kind == CONST:
            address = value.data & self._mask  # type: ignore[operator]
            if address == 0:
                return _Text(reason="the name pointer is NULL")
            if ordinal_ok and address <= MAX_ORDINAL and not self._is_string_start(address, encoding, ctx):
                return _Text(ordinal=address)
            if encoding in STRUCT_ENCODINGS:
                initialised = self._init_text(ctx, ("global", address), at)
                if initialised is not None:
                    return initialised
            return self._read_text(address, encoding, ctx)
        if kind == LOAD:
            slot = value.data
            try:
                pointer = read_pointer(self._memory, slot, self._psize, big_endian=self._big)  # type: ignore[arg-type]
            except ParseError as exc:
                return _Text(reason=f"cannot read the name pointer at {slot:#x}: {exc}")
            if pointer == 0:
                return _Text(reason=f"the name pointer at {slot:#x} is NULL in the file")
            note = (f"name pointer loaded from [{slot:#x}]",)
            if ordinal_ok and pointer <= MAX_ORDINAL and not self._is_string_start(pointer, encoding, ctx):
                return _Text(ordinal=pointer, factor=LOADED_NAME_FACTOR, notes=note)
            inner = self._read_text(pointer, encoding, ctx)
            if inner.text is None:
                return inner
            return _Text(text=inner.text, factor=LOADED_NAME_FACTOR, notes=note)
        if kind == ADDR_OF:
            if encoding in STRUCT_ENCODINGS:
                initialised = self._init_text(ctx, ("local", function, value.data, value.offset), at)
                if initialised is not None:
                    return initialised
            return self._stack_text(stack, encoding, value)
        if kind == PARAM:
            return _Text(reason=f"the name is the caller's {value.describe()}")
        if kind == CALL:
            return _Text(reason=f"the name is computed by the call at {value.data:#x}")
        if kind == LOCAL:
            return _Text(reason=f"the name is held in variable {value.data}")
        if kind == FIELD:
            return _Text(reason=f"the name pointer is loaded from {value.describe()} at run time")
        if kind == TABLE:
            return _Text(reason=f"the name comes from a table read in a loop ({value.describe()})")
        return _Text(reason="the name is not a constant")

    def _scan_string_inits(self, ctx: _Context, roles: Mapping[int, _Role]) -> None:
        ctx.string_inits = {}
        for position, call in enumerate(ctx.calls):
            ctx.tick(position)
            role = roles.get(call.addr)
            if role is None or role.kind != ROLE_STRING_INIT or role.spec is None:
                continue
            spec = role.spec
            target = call.arg(spec.dest_index)
            source = call.name_arg if call.name_arg is not None else call.arg(spec.name_index)
            if target is None:
                continue
            key = self._init_key(target, call.function)
            if key is None:
                continue
            text = self._eval_text(source, spec.encoding, call.function, call, ctx, ordinal_ok=False,
                                   stack=call.stack_arg(spec.name_index))
            ctx.string_inits.setdefault(key, []).append(
                _Write(call.addr, call.block, call.order, _Init(text, source, spec.encoding)))
        for writes in ctx.string_inits.values():
            writes.sort(key=lambda write: write.addr)
        ctx.write_info.clear()  # the lists were reordered in place

    # ------------------------------------------------------------------ modules

    def _module_from_text(self, text: _Text) -> _Module:
        if text.text is None:
            return _Module()
        name = canonical_module(text.text)
        if not is_plausible_module_name(name):
            return _Module()
        return _Module(name, _KNOWN)

    def _eval_module_name(self, value: Optional[Value], encoding: str, function: Optional[int], at: object,
                          ctx: _Context, stack: Optional[StackArg] = None) -> _Module:
        if value is None:
            return _Module()
        if value.kind == CONST and not value.data & self._mask:  # type: ignore[operator]
            return _Module(None, _MAIN)
        if value.kind in (CALL, LOAD, LOCAL, FIELD) and encoding not in STRUCT_ENCODINGS:
            handle = self._eval_module_handle(value, function, at, ctx)
            if handle.status != _UNKNOWN:
                return handle
        return self._module_from_text(self._eval_text(value, encoding, function, at, ctx, ordinal_ok=False,
                                                      stack=stack))

    def _pseudo_handle(self, value: int, pseudo: str) -> Optional[_Module]:
        if pseudo != PSEUDO_DL:
            return _Module(None, _MAIN) if value == 0 else None
        if self._platform == "freebsd":
            # FreeBSD <dlfcn.h>: RTLD_NEXT -1, RTLD_DEFAULT -2, RTLD_SELF -3; a NULL handle is the caller
            special = {0: _SELF, self._mask: _NEXT, self._mask - 1: _GLOBAL_SCOPE, self._mask - 2: _SELF}
            return _Module(None, special[value]) if value in special else None
        if self._platform == "android" and self._psize == 4:
            # 32-bit bionic <dlfcn.h>: RTLD_DEFAULT 0xffffffff, RTLD_NEXT 0xfffffffe
            if value == self._mask:
                return _Module(None, _GLOBAL_SCOPE)
            if value == self._mask - 1:
                return _Module(None, _NEXT)
        if value == 0:
            return _Module(None, _GLOBAL_SCOPE)
        if value == self._mask:
            return _Module(None, _NEXT)
        if self._platform == "darwin":
            special = {self._mask - 1: _GLOBAL_SCOPE, self._mask - 2: _SELF, self._mask - 4: _MAIN}
            if value in special:
                return _Module(None, special[value])
        return None

    def _eval_module_handle(self, value: Optional[Value], function: Optional[int], at: object,
                            ctx: _Context, pseudo: str = "") -> _Module:
        if value is None:
            return _Module()
        kind = value.kind
        if kind == CALL:
            return ctx.call_modules.get(value.data, _Module())  # type: ignore[arg-type]
        slot = self._slot_key(value, function, ctx)
        if slot is not None:
            return _merge_modules(ctx.slot_modules.get(slot, ()))
        local = self._local_key(value, function)
        if local is not None:
            writes = ctx.local_modules.get(local)
            if writes:
                reaching = self._reaching(ctx, function, writes, at)
                if reaching:
                    return _merge_modules(write.payload for write in reaching)  # type: ignore[misc]
            return _Module()
        if kind == CONST:
            special = self._pseudo_handle(value.data & self._mask, pseudo)  # type: ignore[operator]
            return special if special is not None else _Module()
        if kind == STRING:
            return self._module_from_text(_Text(text=value.data))  # type: ignore[arg-type]
        return _Module()

    def _loader_module(self, call: ResolutionCall, inputs: _Inputs, ctx: _Context) -> _Module:
        if inputs.fixed_module:
            return _Module(canonical_module(inputs.fixed_module) or None, _KNOWN)
        flags = inputs.flags
        if flags is not None and flags.kind == CONST and flags.data & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS:
            return _Module()  # the "name" is an address inside the module
        return self._eval_module_name(inputs.name, inputs.encoding, call.function, call, ctx, inputs.name_stack)

    def _record_module(self, ctx: _Context, dest: Dest, function: Optional[int], at: object,
                       module: _Module) -> None:
        dest = self._normalize_dest(dest)
        value = self._dest_value(dest)
        local = self._local_key(value, function)
        if local is not None:
            ctx.local_modules.setdefault(local, []).append(
                _Write(getattr(at, "addr", 0), getattr(at, "block", None), getattr(at, "order", None), module))
            return
        slot = self._slot_key(value, function, ctx)
        if slot is not None:
            ctx.slot_modules.setdefault(slot, set()).add(module)

    def _scan_loaders(self, ctx: _Context, roles: Mapping[int, _Role]) -> None:
        ctx.call_modules = {}
        ctx.slot_modules = {}
        ctx.local_modules = {}
        ctx.module_loads = {}
        for position, call in enumerate(ctx.calls):
            ctx.tick(position)
            role = roles.get(call.addr)
            if role is None or role.kind != ROLE_LOAD:
                continue
            inputs = self._inputs(call, role, ctx)
            module = self._loader_module(call, inputs, ctx)
            ctx.module_loads[call.addr] = module.name
            if inputs.returns:
                ctx.call_modules[call.addr] = module
            self._record_module(ctx, inputs.dest, call.function, call, module)
            if inputs.local_dest is not None:
                self._record_module(ctx, inputs.local_dest, call.function, call, module)
        position = 0
        for facts in ctx.facts.values():
            for copy in facts.copies:
                ctx.tick(position)
                position += 1
                module = self._eval_module_handle(copy.source, facts.start, copy, ctx)
                if module.status != _UNKNOWN:
                    self._record_module(ctx, copy.dest, facts.start, copy, module)
        for writes in ctx.local_modules.values():
            writes.sort(key=lambda write: write.addr)
        ctx.write_info.clear()  # the lists were reordered in place

    # ------------------------------------------------------------------ wrappers

    def _name_param(self, inputs: _Inputs, call: ResolutionCall, ctx: _Context) -> Optional[Tuple[int, str]]:
        """``(parameter index, encoding)`` when the call's name comes from a parameter of its function."""
        value = inputs.name
        if value is None or inputs.fixed_api:
            return None
        if value.kind == PARAM:
            return value.data, inputs.encoding  # type: ignore[return-value]
        if value.kind == ADDR_OF and inputs.encoding in STRUCT_ENCODINGS:
            inits, _count = self._reaching_inits(ctx, ("local", call.function, value.data, value.offset), call)
            sources = {init.source for init in inits}
            if len(sources) == 1 and inits[0].source is not None and inits[0].source.kind == PARAM:
                return inits[0].source.data, inits[0].encoding  # type: ignore[return-value]
        return None

    def _module_param(self, inputs: _Inputs, call: ResolutionCall, ctx: _Context,
                      roles: Mapping[int, _Role]) -> Optional[Tuple[int, Optional[str]]]:
        """``(parameter index, encoding or None for a handle)`` when the module comes from a parameter."""
        value = inputs.module
        if value is None or inputs.fixed_module:
            return None
        if value.kind == PARAM:
            return value.data, inputs.module_encoding  # type: ignore[return-value]
        loader_site: Optional[int] = None
        if value.kind == CALL:
            loader_site = value.data  # type: ignore[assignment]
        else:
            local = self._local_key(value, call.function)
            if local is not None:
                reaching = self._reaching(ctx, call.function, ctx.local_modules.get(local) or [], call)
                loader_site = reaching[0].addr if len(reaching) == 1 else None
        if loader_site is None:
            return None
        loader = ctx.by_addr.get(loader_site)
        if loader is None or loader.function != call.function:
            return None
        role = roles.get(loader.addr)
        if role is None or role.kind != ROLE_LOAD:
            return None
        return self._name_param(self._inputs(loader, role, ctx), loader, ctx)

    def _out_param(self, call: ResolutionCall, role: _Role) -> Optional[int]:
        """Parameter index of a caller-supplied pointer that receives the result."""
        value: Optional[Value] = None
        if role.spec is not None and role.spec.out_index is not None:
            value = call.arg(role.spec.out_index)
        elif role.wrapper is not None and "out" in role.wrapper.param_mapping:
            value = call.arg(role.wrapper.param_mapping["out"])
        else:
            dest = call.dest_var
            if dest.kind == DEST_FIELD and dest.offset == 0 and dest.base is not None:
                value = dest.base
        if value is not None and value.kind == PARAM:
            return value.data  # type: ignore[return-value]
        return None

    def _returns_result(self, call: ResolutionCall, inputs: _Inputs, ctx: _Context) -> bool:
        """True when the function containing ``call`` hands the result to its caller (directly or via a cache)."""
        if not inputs.returns:
            return False
        dest = self._normalize_dest(call.dest_var)
        if dest.kind == DEST_RETURN:
            return True
        facts = ctx.facts.get(call.function) if call.function is not None else None
        if facts is None or not facts.returns:
            return False
        value = self._dest_value(dest)
        key = self._slot_key(value, call.function, ctx) or self._local_key(value, call.function)
        if key is None:
            return False
        returned = {self._slot_key(item, call.function, ctx) or self._local_key(item, call.function)
                    for item in facts.returns}
        return key in returned

    def _module_fixed_in(self, inputs: _Inputs, call: ResolutionCall, ctx: _Context) -> Tuple[Optional[str], str]:
        """``(module, module_status)`` that a wrapper fixes for the resolver call ``call``."""
        if inputs.fixed_module:
            return canonical_module(inputs.fixed_module) or None, ""
        if inputs.module_status:
            return None, inputs.module_status
        if inputs.module_encoding is not None:
            module = self._eval_module_name(inputs.module, inputs.module_encoding, call.function, call, ctx,
                                            inputs.module_stack)
        else:
            module = self._eval_module_handle(inputs.module, call.function, call, ctx, inputs.pseudo)
        if module.status == _KNOWN:
            return module.name, ""
        if module.status in (_AMBIGUOUS, _MAIN):
            return None, module.status
        return None, ""

    def _wrapper_candidate(self, call: ResolutionCall, role: _Role, ctx: _Context, depth: int,
                           roles: Mapping[int, _Role], counts: Mapping[Tuple[str, int], int]) -> Optional[WrapperFunc]:
        function = call.function
        assert function is not None
        inputs = self._inputs(call, role, ctx)
        mapping: Dict[str, int] = {}
        name_encoding = inputs.encoding
        name_param = self._name_param(inputs, call, ctx)
        if name_param is not None:
            mapping["name"], name_encoding = name_param
        if role.kind == ROLE_RESOLVE:
            for key, value in (("ordinal", inputs.ordinal), ("hash", inputs.hash),
                               ("module_hash", inputs.module_hash)):
                if value is not None and value.kind == PARAM and value.data not in mapping.values():
                    mapping[key] = value.data  # type: ignore[assignment]
        out_param = self._out_param(call, role)
        if out_param is not None and out_param not in mapping.values():
            mapping["out"] = out_param
        returns = self._returns_result(call, inputs, ctx)
        if not (returns or "out" in mapping):
            if role.kind == ROLE_LOAD or not mapping:
                return None
        fixed_module: Optional[str] = None
        module_status = ""
        module_encoding: Optional[str] = None
        api: Optional[str] = None
        if role.kind == ROLE_RESOLVE:
            module_param = self._module_param(inputs, call, ctx, roles)
            if module_param is not None and module_param[0] not in mapping.values():
                mapping["module"], module_encoding = module_param
            else:
                fixed_module, module_status = self._module_fixed_in(inputs, call, ctx)
            if not {"name", "ordinal", "hash"} & set(mapping):
                # A getter: one fixed API handed to the caller.
                if counts.get((ROLE_RESOLVE, function), 0) != 1:
                    return None
                outcome = self._resolve_call(call, role, ctx)
                if not isinstance(outcome, ResolvedAPI):
                    return None
                api, fixed_module, module_status = outcome.name, outcome.module, ""
        else:
            if "name" not in mapping:
                # A handle getter: HMODULE get_ntdll(void) { return GetModuleHandleA("ntdll.dll"); }
                if counts.get((ROLE_LOAD, function), 0) != 1:
                    return None
                module = self._loader_module(call, inputs, ctx)
                if module.status != _KNOWN:
                    return None
                fixed_module = module.name
        return WrapperFunc(
            addr=function,
            inner_func=self._role_label(role),
            param_mapping=mapping,
            name=ctx.function_names.get(function),
            role=role.kind,
            depth=depth,
            module=fixed_module,
            api=api,
            returns=returns,
            name_encoding=name_encoding,
            module_encoding=module_encoding,
            call_site=call.addr,
            inner_addr=role.wrapper.addr if role.wrapper is not None else None,
            module_status=module_status,
        )

    @staticmethod
    def _merge_candidates(candidates: Sequence[WrapperFunc]) -> WrapperFunc:
        """One wrapper for a function with several forwarding calls (``GetProcAddress(k32, n) ?: GetProcAddress(ntdll, n)``)."""
        first = candidates[0]
        if len(candidates) == 1:
            return first

        def signature(item: WrapperFunc) -> tuple:
            return (item.role, tuple(item.param_mapping.items()), item.returns, item.name_encoding,
                    item.module_encoding, item.api, item.inner_func, item.inner_addr)

        if any(signature(item) != signature(first) for item in candidates[1:]):
            return first
        modules = {(item.module, item.module_status) for item in candidates}
        if len(modules) == 1:
            return first
        return dataclasses.replace(first, module=None, module_status="ambiguous")

    def _detect_wrappers(self, ctx: _Context) -> None:
        for depth in range(1, self._limits.max_wrapper_depth + 1):
            roles = self._classify_all(ctx, ctx.poll)
            self._scan_string_inits(ctx, roles)
            self._scan_loaders(ctx, roles)
            counts: Dict[Tuple[str, int], int] = {}
            for call in ctx.calls:
                role = roles.get(call.addr)
                if role is not None and call.function is not None:
                    key = (role.kind, call.function)
                    counts[key] = counts.get(key, 0) + 1
            candidates: Dict[int, List[WrapperFunc]] = {}
            for position, call in enumerate(ctx.calls):
                ctx.tick(position)
                function = call.function
                if function is None or function in ctx.wrappers:
                    continue
                role = roles.get(call.addr)
                if role is None or role.kind in (ROLE_STRING_INIT, ROLE_FORWARD):
                    continue
                inner_depth = role.wrapper.depth if role.wrapper is not None else 0
                if inner_depth != depth - 1 or (role.wrapper is not None and role.wrapper.addr == function):
                    continue
                candidate = self._wrapper_candidate(call, role, ctx, depth, roles, counts)
                if candidate is not None:
                    candidates.setdefault(function, []).append(candidate)
            if not candidates:
                break
            ctx.add_wrappers({function: self._merge_candidates(items) for function, items in candidates.items()})

    # ------------------------------------------------------------------ resolution

    def _hash_index(self, ctx: _Context, spec: HashSpec) -> HashIndex:
        index = self._hash_indexes.get(spec)
        if index is None:
            index = HashIndex(spec, self._export_names)
            self._hash_indexes[spec] = index
        return index

    def _hash_text(self, inputs: _Inputs, module: _Module, ctx: _Context) -> _Text:
        spec = inputs.hashing
        assert spec is not None
        value = inputs.hash
        if value is None or value.kind != CONST:
            shown = value.describe() if value is not None else "missing"
            return _Text(reason=f"the hash is not a constant ({shown})")
        if not self._export_names:
            return _Text(reason="no export names are known to match the hash against (the platform's type "
                                "libraries are not available)")
        index = self._hash_index(ctx, spec)
        number = value.data & spec.mask  # type: ignore[operator]
        notes = [f"by hash {number:#x} ({spec.describe()})"]
        modules: List[str] = []
        if module.status == _KNOWN and module.name:
            modules = [module.name]
        module_hash = inputs.module_hash
        if module_hash is not None and module_hash.kind == CONST:
            found = index.lookup_module(module_hash.data & spec.mask)  # type: ignore[operator]
            if found:
                modules = found
            else:
                notes.append(f"module hash {module_hash.data & spec.mask:#x} matches no known module")  # type: ignore
        matches, truncated = index.lookup_names(number, modules) if modules else ([], False)
        if not matches:
            matches, truncated = index.lookup_names(number)
            if matches and modules:
                notes.append(f"not exported by {', '.join(sorted(modules))} as far as the type libraries know")
        names = sorted({name for _module, name in matches})
        if not names:
            searched = len(self._export_names)
            return _Text(reason=f"no export of the {searched} searched librar{'y' if searched == 1 else 'ies'} has "
                                f"the hash {number:#x} ({spec.describe()})")
        if len(names) > 1 or truncated:
            # a truncated lookup may hide another name with the same hash, so it never resolves as unique
            shown = ", ".join(names[:6]) + (", ..." if len(names) > 6 or truncated else "")
            # len(matches) counts (module, name) pairs, so the lower bound names that unit
            capped = f" (at least {len(matches)} module exports; the lookup stops there)" if truncated else ""
            return _Text(reason=f"the hash {number:#x} matches several exports: {shown}{capped}")
        owners = sorted({canonical_module(owner) for owner, name in matches})
        return _Text(text=names[0], factor=HASH_FACTOR, notes=tuple(notes),
                     module=owners[0] if len(owners) == 1 else None)

    def _evaluate_module(self, call: ResolutionCall, inputs: _Inputs, ctx: _Context) -> Tuple[_Module, List[str]]:
        notes: List[str] = []
        function = call.function
        if inputs.fixed_module:
            return _Module(canonical_module(inputs.fixed_module) or None, _KNOWN), notes
        if inputs.module_status == "ambiguous":
            notes.append("the wrapper falls back between several modules")
            return _Module(None, _AMBIGUOUS), notes
        if inputs.module_status == "main":
            return _Module(None, _MAIN), notes
        if inputs.module_encoding is not None:
            return self._eval_module_name(inputs.module, inputs.module_encoding, function, call, ctx,
                                          inputs.module_stack), notes
        return self._eval_module_handle(inputs.module, function, call, ctx, inputs.pseudo), notes

    def _name_text(self, call: ResolutionCall, role: _Role, inputs: _Inputs, ctx: _Context) -> _Text:
        if inputs.fixed_api:
            return _Text(text=inputs.fixed_api)
        text = self._eval_text(inputs.name, inputs.encoding, call.function, call, ctx,
                               ordinal_ok=self._allows_ordinal(role, ctx), stack=inputs.name_stack)
        ordinal = inputs.ordinal
        if text.text is None and text.ordinal is None and ordinal is not None and ordinal.kind == CONST:
            name_value = inputs.name
            name_is_null = name_value is None or (name_value.kind == CONST
                                                  and not name_value.data & self._mask)  # type: ignore
            if name_is_null and 0 < ordinal.data <= MAX_ORDINAL:  # type: ignore[operator]
                text = _Text(ordinal=ordinal.data)  # type: ignore[arg-type]
        return text

    def _finish(self, call: ResolutionCall, role: _Role, inputs: _Inputs, ctx: _Context, text: _Text,
                module: _Module, module_notes: Sequence[str], dest: Dest, *, extra_factor: float = 1.0,
                extra_notes: Sequence[str] = (), index: Optional[int] = None) -> Union[ResolvedAPI, Unresolved]:
        via, label = self._chain(role, ctx)
        function = call.function
        if text.module and module.status != _KNOWN:
            module = _Module(text.module, _KNOWN)
        factor = text.factor * extra_factor * WRAPPER_FACTOR ** len(via)
        notes = list(extra_notes) + list(text.notes) + list(module_notes)
        if via:
            notes.append(f"through {len(via)} wrapper level(s)")
        if module.status == _UNKNOWN:
            factor *= UNKNOWN_MODULE_FACTOR
            notes.append("module unknown")
        elif module.status == _AMBIGUOUS:
            factor *= AMBIGUOUS_MODULE_FACTOR
            if not module_notes:
                notes.append("several modules reach this handle")
        elif module.status in _STATUS_NOTES:
            notes.append(_STATUS_NOTES[module.status])
        ordinal_number: Optional[int] = None
        if text.ordinal is not None:
            ordinal_number = text.ordinal
            known = None
            if module.status == _MAIN:
                known = self._own_exports.get(ordinal_number)
            if known is None:
                known = lookup_ordinal(module.name, ordinal_number, self._ordinals)
            if known and is_plausible_api_name(known):
                name = known
                factor *= ORDINAL_FACTOR
                notes.append(f"by ordinal {ordinal_number}")
            else:
                name = ordinal_placeholder(module.name, ordinal_number)
                factor *= UNNAMED_ORDINAL_FACTOR
                notes.append(f"ordinal {ordinal_number} has no known name")
        else:
            name = text.text  # type: ignore[assignment]
            if not is_plausible_api_name(name):
                return Unresolved(call.addr, label, f"{_quote(name)} is not a plausible API name", function)
        if inputs.result == RESULT_SYMBOL:
            dest = Dest.none()
            notes.append("the result is a symbol handle; its address is taken by a later call")
        confidence = round(min(1.0, max(0.0, factor)), 4)
        return ResolvedAPI(call.addr, name, module.name, confidence, self._normalize_dest(dest), ordinal_number,
                           label, function, via, tuple(notes[:32]), index)

    def _resolve_call(self, call: ResolutionCall, role: _Role, ctx: _Context) -> Union[ResolvedAPI, Unresolved]:
        """The resolution of one call (the first element for a table loop)."""
        outcomes = self._resolve_outcomes(call, role, ctx)
        return outcomes[0]

    def _resolve_outcomes(self, call: ResolutionCall, role: _Role, ctx: _Context,
                          budget: Optional[int] = None) -> List[Union[ResolvedAPI, Unresolved]]:
        """The resolutions of one call: one, or one per element for a table loop (at most ``budget`` of them)."""
        inputs = self._inputs(call, role, ctx)
        _via, label = self._chain(role, ctx)
        module, module_notes = self._evaluate_module(call, inputs, ctx)
        if inputs.hashing is not None and not inputs.fixed_api and inputs.hash is not None:
            text = self._hash_text(inputs, module, ctx)
        elif inputs.name is not None and inputs.name.kind == TABLE and not inputs.fixed_api:
            return self._resolve_table(call, role, inputs, module, module_notes, ctx, budget)
        else:
            text = self._name_text(call, role, inputs, ctx)
        if text.text is None and text.ordinal is None:
            return [Unresolved(call.addr, label, text.reason or "the name is unknown", call.function)]
        return [self._finish(call, role, inputs, ctx, text, module, module_notes, inputs.dest)]

    def _table_name(self, base: int, stride: int, index: int, inputs: _Inputs, ctx: _Context) -> Optional[_Text]:
        """The name of element ``index`` of a name table, or ``None`` where the table ends."""
        try:
            pointer = read_pointer(self._memory, (base + index * stride) & self._mask, self._psize,
                                   big_endian=self._big)
        except ParseError:
            return None
        if pointer == 0:
            return None
        text = self._read_text(pointer, inputs.encoding, ctx)
        if text.text is None or not is_plausible_api_name(text.text):
            return None
        return text

    def _resolve_table(self, call: ResolutionCall, role: _Role, inputs: _Inputs, module: _Module,
                       module_notes: Sequence[str], ctx: _Context,
                       budget: Optional[int] = None) -> List[Union[ResolvedAPI, Unresolved]]:
        """Every name of a ``for (i = 0; names[i]; i++) slots[i] = GetProcAddress(h, names[i]);`` loop (at most
        ``budget`` of them; stopping on it with names left marks the pass in ``ctx``)."""
        _via, label = self._chain(role, ctx)
        table = inputs.name
        assert table is not None and table.kind == TABLE
        base, stride = table.data, table.offset
        dest = self._normalize_dest(inputs.dest)
        outcomes: List[Union[ResolvedAPI, Unresolved]] = []
        limit = MAX_TABLE_ELEMENTS if budget is None else min(MAX_TABLE_ELEMENTS, budget)
        for index in range(limit):
            text = self._table_name(base, stride, index, inputs, ctx)  # type: ignore[arg-type]
            if text is None:
                break
            element_dest = dest
            if dest.kind == DEST_TABLE:
                slot = (dest.address + index * dest.offset) & self._mask  # type: ignore[operator]
                if dest.indirect:
                    try:
                        slot = read_pointer(self._memory, slot, self._psize, big_endian=self._big)
                    except ParseError:
                        slot = 0
                element_dest = Dest.global_(slot) if slot else Dest.none()
            note = f"name {index + 1} of the table at {base:#x} resolved in a loop"
            outcome = self._finish(call, role, inputs, ctx, text, module, module_notes, element_dest,
                                   extra_factor=TABLE_FACTOR, extra_notes=(note,), index=index)
            outcomes.append(outcome)
        else:
            if self._table_name(base, stride, limit, inputs, ctx) is not None:  # type: ignore[arg-type]
                if limit < MAX_TABLE_ELEMENTS:
                    ctx.resolution_limit_hit = True  # stopped by the budget with names left
                else:  # stopped by the per-table cap with names left
                    ctx.table_limit_notes[base] = (  # type: ignore[index]
                        f"name table at {base:#x}: at least {limit + 1} names, only the first {limit} resolved")
        resolved = [item for item in outcomes if isinstance(item, ResolvedAPI)]
        if not resolved:
            return [Unresolved(call.addr, label, f"the name table at {base:#x} read in a loop holds no plausible "
                                                 f"names", call.function)]
        return resolved  # type: ignore[return-value]

    def _resolve_forward(self, call: ResolutionCall, role: _Role, ctx: _Context) -> Union[ResolvedAPI, Unresolved]:
        spec = role.spec
        assert spec is not None
        value = call.arg(spec.name_index)
        api = ctx.symbol_apis.get(value.data) if value is not None and value.kind == CALL else None  # type: ignore
        if api is None:
            return Unresolved(call.addr, spec.name, "the symbol handle does not come from a resolved lookup",
                              call.function)
        return ResolvedAPI(call.addr, api.name, api.module, round(api.confidence, 4),
                           self._normalize_dest(call.dest_var), None, spec.name, call.function, (),
                           (f"address of the symbol looked up at {value.data:#x}",))  # type: ignore[union-attr]

    def _resolve_all(self, ctx: _Context, roles: Mapping[int, _Role]) \
            -> Tuple[List[ResolvedAPI], List[Unresolved], Dict[int, str],
                     List[Tuple[ResolvedAPI, Dest, ResolutionCall]]]:
        resolved: List[ResolvedAPI] = []
        unresolved: List[Unresolved] = []
        returned: Dict[int, str] = {}
        extra_locals: List[Tuple[ResolvedAPI, Dest, ResolutionCall]] = []
        inner_sites = {wrapper.call_site for wrapper in ctx.wrappers.values() if wrapper.api is None}
        for position, call in enumerate(ctx.calls):
            ctx.tick(position)
            role = roles.get(call.addr)
            if role is None:
                continue
            if role.kind != ROLE_FORWARD and role.kind != ROLE_RESOLVE:
                continue
            if role.kind == ROLE_RESOLVE and call.addr in inner_sites:
                continue  # the forwarding call inside a wrapper: resolved at each call of the wrapper
            budget = self._limits.max_resolved - len(resolved)
            if budget <= 0:  # the calls are in address order: the same ones are left out every time
                ctx.resolution_limit_hit = True
                break
            if role.kind == ROLE_FORWARD:
                outcome = self._resolve_forward(call, role, ctx)
                if isinstance(outcome, ResolvedAPI):
                    resolved.append(outcome)
                    returned[call.addr] = "pointer"
                else:
                    unresolved.append(outcome)
                continue
            inputs = self._inputs(call, role, ctx)
            for outcome in self._resolve_outcomes(call, role, ctx, budget):
                if isinstance(outcome, ResolvedAPI):
                    resolved.append(outcome)
                    if inputs.returns and outcome.index is None:
                        returned[call.addr] = inputs.result
                    if inputs.local_dest is not None:
                        extra_locals.append((outcome, inputs.local_dest, call))
                else:
                    unresolved.append(outcome)
        return self._mark_shared(resolved), unresolved, returned, extra_locals

    @staticmethod
    def _mark_shared(resolved: List[ResolvedAPI]) -> List[ResolvedAPI]:
        names: Dict[tuple, Set[str]] = {}
        for item in resolved:
            key = _dest_key(item)
            if key is not None:
                names.setdefault(key, set()).add(item.name)
        shared = {key for key, values in names.items() if len(values) > 1}
        marked = []
        for item in resolved:
            reused = item.dest.kind == DEST_LOCAL and item.dest.shared
            if (reused or _dest_key(item) in shared) and NOTE_SHARED_DEST not in item.notes:
                item = dataclasses.replace(item, notes=item.notes + (NOTE_SHARED_DEST,))
            marked.append(item)
        return marked

    def _update_pointers(self, ctx: _Context, resolved: List[ResolvedAPI], returned: Mapping[int, str],
                         extra_locals: Sequence[Tuple[ResolvedAPI, Dest, ResolutionCall]]) -> None:
        call_apis: Dict[int, _Api] = {}
        symbol_apis: Dict[int, _Api] = {}
        slot_apis: Dict[_SlotKey, List[_Api]] = {}
        local_apis: Dict[_LocalKey, List[_Write]] = {}
        pointer_slots: Dict[int, Set[str]] = {}

        def record(dest: Dest, function: Optional[int], at: object, api: _Api) -> None:
            value = self._dest_value(self._normalize_dest(dest))
            local = self._local_key(value, function)
            if local is not None:
                local_apis.setdefault(local, []).append(
                    _Write(getattr(at, "addr", 0), getattr(at, "block", None), getattr(at, "order", None), api))
                return
            slot = self._slot_key(value, function, ctx)
            if slot is not None:
                slot_apis.setdefault(slot, []).append(api)
                spec = self._lookup_spec(api.name)
                if slot[0] == "g" and spec is not None and spec.role in (ROLE_RESOLVE, ROLE_LOAD):
                    pointer_slots.setdefault(slot[1], set()).add(api.name)

        for item in resolved:
            api = _Api(item.name, item.module, item.confidence)
            call = ctx.by_addr.get(item.call_site)
            kind = returned.get(item.call_site) if item.index is None else None
            if kind == RESULT_SYMBOL:
                symbol_apis[item.call_site] = api
            elif kind is not None:
                call_apis[item.call_site] = api
            record(item.dest, item.function, call or _Pos(item.call_site), api)
        for item, dest, call in extra_locals:
            record(dest, item.function, call, _Api(item.name, item.module, item.confidence))
        ctx.call_apis, ctx.symbol_apis, ctx.slot_apis, ctx.local_apis = call_apis, symbol_apis, slot_apis, local_apis
        copied: Set[Tuple[int, int]] = set()
        for _round in range(2):  # a copy of a copy is found in the second round
            for facts in ctx.facts.values():
                for position, copy in enumerate(facts.copies):
                    if (facts.start, position) in copied:
                        continue
                    spec = self._lookup_spec(copy.source_name) if copy.source_name else None
                    if spec is not None and spec.role in (ROLE_RESOLVE, ROLE_LOAD):
                        api: Optional[_Api] = _Api(spec.name, None, 1.0)
                    else:
                        api = self._pointer_api(copy.source, facts.start, ctx, copy)
                    if api is not None:
                        record(copy.dest, facts.start, copy, api)
                        copied.add((facts.start, position))
        ctx.pointer_slots = pointer_slots

    # ------------------------------------------------------------------ indirect calls and stubs

    def _call_targets(self, ctx: _Context, roles: Mapping[int, _Role]) -> List[CallTarget]:
        targets: List[CallTarget] = []
        for call in ctx.calls:
            if call.target_value is None or call.target is not None:
                continue
            api = self._pointer_api(call.target_value, call.function, ctx, call)
            if api is None:
                continue
            targets.append(CallTarget(call.addr, api.name, api.module, round(api.confidence, 4), call.target_value,
                                      call.function))
        return targets

    def _detect_stubs(self, ctx: _Context, roles: Mapping[int, _Role],
                      resolved: Sequence[ResolvedAPI]) -> List[StubFunc]:
        """``static FARPROC p; if (!p) p = GetProcAddress(k32, "X"); return p(args...);``."""
        by_function: Dict[int, List[ResolvedAPI]] = {}
        for item in resolved:
            if item.function is not None and item.index is None and not item.via:
                by_function.setdefault(item.function, []).append(item)
        # the indirect calls of each of those functions, in address order (ctx.calls is sorted by address)
        by_caller: Dict[int, List[ResolutionCall]] = {}
        for call in ctx.calls:
            if call.target_value is not None and call.function in by_function:
                by_caller.setdefault(call.function, []).append(call)  # type: ignore[arg-type]
        stubs: List[StubFunc] = []
        for function, items in sorted(by_function.items()):
            if len(items) != 1 or function in ctx.wrappers:
                continue
            item = items[0]
            value = self._dest_value(item.dest)
            slot = self._slot_key(value, function, ctx) or self._local_key(value, function)
            for call in by_caller.get(function, ()):
                if call.addr == item.call_site:
                    continue
                target = call.target_value
                through = (target.kind == CALL and target.data == item.call_site) or \
                    (slot is not None and (self._slot_key(target, function, ctx) or self._local_key(target, function))
                     == slot)
                forwards = all(arg == Value.param(position) for position, arg in enumerate(call.args))
                if through and forwards and self._normalize_dest(call.dest_var).kind == DEST_RETURN:
                    stubs.append(StubFunc(function, item.name, item.module, item.confidence, item.call_site,
                                          ctx.function_names.get(function)))
                    break
        return stubs


def _dest_key(item: ResolvedAPI) -> Optional[tuple]:
    dest = item.dest
    if dest.kind == DEST_GLOBAL:
        return ("global", dest.address)
    if dest.kind == DEST_LOCAL:
        return ("local", item.function, dest.var)
    return None


def resolve_calls(calls: Iterable[ResolutionCall], memory: Union[MemorySource, bytes, None] = None,
                  **options: object) -> ResolutionResult:
    """Shortcut for ``ResolutionEngine(memory, **options).resolve(calls)``."""
    return ResolutionEngine(memory, **options).resolve(calls)  # type: ignore[arg-type]
