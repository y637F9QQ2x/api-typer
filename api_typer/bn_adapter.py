"""Binary Ninja glue: turn MLIL call sites into core models and write core results back.

Reading (BN -> core):

* :func:`resolver_seeds` finds the symbols (and functions) of known and
  user-declared resolution APIs, :func:`functions_referencing` the functions
  that reference them;
* :func:`scan_function` walks a function's MLIL and turns every call into a
  :class:`~.core.models.ResolutionCall` (arguments as
  :class:`~.core.models.Value` -- including fields of context structures,
  table elements read in loops and the constant bytes of stack objects --,
  the result's destination as :class:`~.core.models.Dest`) and collects the
  function's :class:`~.core.models.FunctionFacts` (basic blocks, returned
  values, pointer copies);
* :func:`analyze` drives the core :class:`~.core.resolver.ResolutionEngine`,
  widening the set of scanned functions to callers of detected wrappers and
  to users of resolved resolver pointers.

Writing (core -> BN): :func:`apply_results` names and types pointer slots and
local variables, types indirect call sites, comments and tags call sites and
wrappers and defines (and optionally applies) structure types for pointer
tables, inside one undo transaction; it records what it did per resolution
(:attr:`ApplySummary.outcomes`) and in the view's metadata, so that
:func:`remove_annotations` can undo it later.  User-chosen names are never
overwritten.
"""

from __future__ import annotations

import bisect
import dataclasses
import hashlib
import itertools
import json
import re
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import PurePath
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

import binaryninja as bn

from .core.errors import AnalysisCancelled, LimitError, ParseError
from .core.models import (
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
    MAX_ARGS,
    MAX_PARAMS,
    MAX_STACK_OBJECT,
    MAX_STRIDE,
    MAX_VALUE_DEPTH,
    NOTE_SHARED_DEST,
    PARAM,
    TABLE,
    UNKNOWN,
    Dest,
    FunctionFacts,
    PointerCopy,
    ResolutionCall,
    ResolvedAPI,
    StackArg,
    StubFunc,
    Value,
    WrapperFunc,
)
from .core.normalizer import c_identifier, canonical_api_name, canonical_module
from .core.ordinals import parse_ordinal_table
from .core.report import (
    format_comment,
    merge_comment,
    stub_comment,
    strip_comment,
    table_comment,
    unresolved_comment,
    wrapper_comment,
)
from .core.resolver import EngineLimits, ResolutionEngine, ResolutionResult
from .core.serialize import ResultDocument, dump_document, loads, parse_json
from .core.specs import BUILTIN_SPECS, ENC_ASCII, ENC_UTF16, ROLE_LOAD, ResolverSpec, lookup_spec
from .core.struct_builder import KIND_GLOBAL, PointerTable, detect_pointer_table, table_aliases

__all__ = [
    "LOGGER_NAME",
    "METADATA_APPLIED",
    "METADATA_RESULTS",
    "Analysis",
    "AnalysisOptions",
    "ApplyOptions",
    "ApplySummary",
    "PointerTarget",
    "PrototypeCache",
    "RemovalSummary",
    "VariableRegistry",
    "ViewMemory",
    "analyze",
    "api_candidate_sources",
    "api_candidates",
    "apply_manual_name",
    "apply_results",
    "compare_identity",
    "detect_custom_resolvers",
    "document_from_analysis",
    "export_names",
    "hash_libraries",
    "functions_referencing",
    "load_results",
    "log",
    "ordinal_tables",
    "pointer_target",
    "remove_annotations",
    "resolver_seeds",
    "scan_function",
    "store_document",
    "store_results",
    "view_identity",
]

LOGGER_NAME = "API Typer"
METADATA_RESULTS = "api_typer.results"
METADATA_APPLIED = "api_typer.applied"
APPLIED_FORMAT = "api-typer-applied"
APPLIED_VERSION = 3
TAG_RESOLVED = "API Typer"
TAG_UNRESOLVED = "API Typer: unresolved"
TAG_ICONS = {TAG_RESOLVED: "AT", TAG_UNRESOLVED: "A?"}
MAX_FUNCTIONS = 20_000
MAX_ROUNDS = 6
MAX_REFS_PER_ADDRESS = 50_000
MAX_SYMBOLS = 2_000_000
MAX_INSTRUCTIONS = 200_000
#: MLIL instructions considered at one address by Name Pointer as API.
MAX_INSTRUCTIONS_PER_ADDRESS = 256
MAX_EXPR_DEPTH = 12
MAX_COPY_DEPTH = 4
MAX_TYPE_LIBRARIES = 512
MAX_CANDIDATES = 100_000
MAX_APPLIED = 200_000
#: Largest record of applied changes (written and read; it may be bigger than a results document).
MAX_APPLIED_BYTES = 128 << 20
MAX_BLOCKS = 20_000
#: Block visits allowed per block in one reaching-definitions fixpoint (beyond: address order is used).
REACHING_VISITS_PER_BLOCK = 64
#: Block visits and dominator-tree steps allowed per block while the dominators of a function are computed
#: (beyond: the stack bytes in place at a call are taken in address order).
FLOW_STEPS_PER_BLOCK = 64
#: Calls of :meth:`_FunctionScanner.result_dest` per function after which copies are no longer followed.
MAX_COPY_VISITS = 4096
MAX_COPIES_PER_FUNCTION = 2_000
MAX_EXPORT_NAMES = 500_000
MAX_HASHED_BYTES = 512 << 20
MAX_WALKER_FUNCTIONS = 20_000
MAX_WALKER_INSTRUCTIONS = 600
#: Largest function (in basic blocks) inspected by the custom-resolver search.
MAX_WALKER_BLOCKS = 64
#: Time budget of the custom-resolver search (seconds); a back-stop behind :data:`WALKER_WORK`.
WALKER_BUDGET = 15.0
#: MLIL instructions the custom-resolver search examines in all (the deterministic limit: the same binary
#: gives the same candidates whatever the machine load).
WALKER_WORK = 1_000_000
#: Seconds between two looks at Binary Ninja's analysis state while a resolution waits for it.
ANALYSIS_POLL = 0.25
#: Items annotated between two progress updates of :func:`apply_results`.
APPLY_PROGRESS_EVERY = 64
STRUCT_MODES = ("off", "types", "apply")
#: Platform type libraries offered by the API picker in addition to the view's own libraries.
PICKER_LIBRARIES = (
    "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "advapi32.dll", "ws2_32.dll", "wininet.dll",
    "winhttp.dll", "shell32.dll", "shlwapi.dll", "ole32.dll", "oleaut32.dll", "crypt32.dll", "bcrypt.dll",
    "psapi.dll", "dbghelp.dll", "iphlpapi.dll", "urlmon.dll", "msvcrt.dll", "ucrtbase.dll", "secur32.dll",
    "netapi32.dll", "wtsapi32.dll", "version.dll", "gdi32.dll", "rpcrt4.dll", "sechost.dll", "dnsapi.dll",
    "userenv.dll", "mpr.dll", "libc.so.6", "libdl.so.2", "libSystem.B.dylib",
)

_CALL_OPS = frozenset({"MLIL_CALL", "MLIL_CALL_UNTYPED", "MLIL_TAILCALL", "MLIL_TAILCALL_UNTYPED"})
_TAIL_OPS = frozenset({"MLIL_TAILCALL", "MLIL_TAILCALL_UNTYPED"})
_CONST_OPS = frozenset({"MLIL_CONST", "MLIL_CONST_PTR", "MLIL_IMPORT"})
_CAST_OPS = frozenset({"MLIL_ZX", "MLIL_SX", "MLIL_LOW_PART"})
_CONSTANT_VALUE_TYPES = frozenset({"ConstantValue", "ConstantPointerValue", "ImportedAddressValue"})
_NO_RENAME_SYMBOLS = frozenset({"ImportAddressSymbol", "ImportedFunctionSymbol", "ImportedDataSymbol",
                                "ExternalSymbol"})
_STACK = "StackVariableSourceType"


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # never let a UI probe break a command
        return False


def _text(value: object) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", errors="replace")
    text = str(value).strip()
    return text or None


def ask_text(prompt: str, title: str) -> Optional[str]:
    return _text(bn.get_text_line_input(prompt, title))


def ask_choice(prompt: str, title: str, choices: Sequence[str]) -> Optional[int]:
    answer = bn.get_choice_input(prompt, title, list(choices))
    if isinstance(answer, int) and not isinstance(answer, bool) and 0 <= answer < len(choices):
        return answer
    return None


def ask_open_path(prompt: str, ext: str = "") -> Optional[str]:
    return _text(bn.get_open_filename_input(prompt, ext))


def ask_save_path(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _text(bn.get_save_filename_input(prompt, ext, default_name))


def ask_yes_no(title: str, text: str) -> bool:
    """A Yes/No question; ``True`` only for an explicit Yes."""
    answer = bn.show_message_box(title, text, bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
    return answer == bn.MessageBoxButtonResult.YesButton


def show_message(title: str, text: str, *, error: bool = False) -> None:
    icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- view facts


def pointer_size(bv: Any) -> int:
    """4 or 8: the view's address size (falls back to its architecture, then 8)."""
    for source in (bv, getattr(bv, "arch", None)):
        size = getattr(source, "address_size", None)
        if isinstance(size, int) and size in (4, 8):
            return size
    return 8


def big_endian(bv: Any) -> bool:
    endianness = getattr(bv, "endianness", None)
    return getattr(endianness, "name", "") == "BigEndian"


def platform_family(bv: Any) -> Optional[str]:
    """``"windows"``, ``"linux"``, ``"darwin"``, ``"freebsd"``, ``"android"`` or ``None`` from the view's
    platform name (a Linux view whose ELF interpreter is bionic's linker counts as Android)."""
    name = str(getattr(getattr(bv, "platform", None), "name", "") or "").lower()
    if name.startswith("windows") or name.startswith("efi"):
        return "windows"
    if name.startswith(("mac", "ios", "darwin")):
        return "darwin"
    if name.startswith("freebsd"):
        return "freebsd"
    if name.startswith("android"):
        return "android"
    if name.startswith("linux"):
        return "android" if _android_interpreter(bv) else "linux"
    return None


def _android_interpreter(bv: Any) -> bool:
    """True when the ELF ``.interp`` section names bionic's dynamic linker (``/system/bin/linker``)."""
    try:
        section = (getattr(bv, "sections", None) or {}).get(".interp")
        if section is None:
            return False
        length = min(int(section.end) - int(section.start), 64)
        if length <= 0:
            return False
        data = bytes(bv.read(int(section.start), length) or b"")
    except Exception:
        return False
    return data.split(b"\0", 1)[0].startswith(b"/system/bin/linker")


class ViewMemory:
    """A :class:`~.core.reader.MemorySource` over ``bv.read`` (errors read as unmapped)."""

    def __init__(self, bv: Any) -> None:
        self._bv = bv

    def read(self, address: int, size: int) -> bytes:
        try:
            data = self._bv.read(address, size)
        except Exception:  # BN raises for invalid addresses: treat as unmapped
            return b""
        return bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""


def _symbol_text(symbol: Any) -> str:
    for attribute in ("short_name", "name", "full_name", "raw_name"):
        value = getattr(symbol, attribute, None)
        if isinstance(value, str) and value:
            return value
    return ""


def _symbol_type_name(symbol: Any) -> str:
    return getattr(getattr(symbol, "type", None), "name", "")


def _symbol_name_at(bv: Any, address: Optional[int]) -> str:
    if address is None:
        return ""
    try:
        symbol = bv.get_symbol_at(address)
    except Exception:
        symbol = None
    name = _symbol_text(symbol) if symbol is not None else ""
    if not name:
        try:
            func = bv.get_function_at(address)
        except Exception:
            func = None
        name = getattr(func, "name", "") if func is not None else ""
    return name[:1024] if isinstance(name, str) else ""


def view_identity(bv: Any) -> Dict[str, Any]:
    """What identifies the analysed file: name, SHA-256 and size of its bytes, image base and architecture."""
    identity: Dict[str, Any] = {}
    filename = str(getattr(getattr(bv, "file", None), "filename", "") or "")
    if filename:
        identity["file"] = PurePath(filename.replace("\\", "/")).name[:255]
    start = getattr(bv, "start", None)
    if isinstance(start, int):
        identity["image_base"] = start
    arch = getattr(getattr(bv, "arch", None), "name", None)
    if isinstance(arch, str) and arch:
        identity["arch"] = arch
    raw = getattr(getattr(bv, "file", None), "raw", None) or getattr(bv, "parent_view", None)
    try:
        length = int(getattr(raw, "length", 0) or len(raw)) if raw is not None else 0  # type: ignore[arg-type]
    except Exception:
        length = 0
    if raw is not None and 0 < length <= MAX_HASHED_BYTES:
        digest = hashlib.sha256()
        base = getattr(raw, "start", 0) or 0
        try:
            for offset in range(0, length, 1 << 20):
                chunk = raw.read(base + offset, min(1 << 20, length - offset))
                digest.update(bytes(chunk or b""))
            identity["sha256"] = digest.hexdigest()
            identity["file_size"] = length
        except Exception as exc:
            log("debug", f"cannot hash the file: {exc}")
    return identity


def compare_identity(meta: Mapping[str, Any], current: Mapping[str, Any]) -> Tuple[str, str, int]:
    """``(verdict, explanation, base delta)`` for applying a results file with ``meta`` to the view ``current``.

    Verdicts: ``"same"``, ``"rebased"`` (same file, other image base: the
    addresses must be moved by the delta), ``"different"`` (another file) and
    ``"unknown"`` (the results file carries no identity).
    """
    theirs, ours = meta.get("sha256"), current.get("sha256")
    their_base, our_base = meta.get("image_base"), current.get("image_base")
    name = meta.get("file") or "an unnamed file"
    if not isinstance(theirs, str) or not theirs:
        return "unknown", "The results file does not say which binary it was made for.", 0
    if isinstance(ours, str) and ours and ours != theirs:
        return "different", (f"The results file was made for {name} (SHA-256 {theirs[:16]}...), "
                             f"not for this binary (SHA-256 {ours[:16]}...)."), 0
    if not isinstance(ours, str) or not ours:
        if meta.get("file") and current.get("file") and meta.get("file") != current.get("file"):
            return "different", f"The results file was made for {name}, not for {current.get('file')}.", 0
        if isinstance(their_base, int) and isinstance(our_base, int) and their_base != our_base:
            return "rebased", (f"The results were made with the image base {their_base:#x}; this view uses "
                               f"{our_base:#x}."), our_base - their_base
        return "unknown", "This view's file contents cannot be compared with the results file.", 0
    if isinstance(their_base, int) and isinstance(our_base, int) and their_base != our_base:
        return "rebased", (f"Same file, but the results were made with the image base {their_base:#x} and this "
                           f"view uses {our_base:#x}."), our_base - their_base
    return "same", f"The results file was made for this binary ({name}).", 0


# --------------------------------------------------------------------------- waiting for analysis


#: Analysis states in which there is nothing to wait for.
_SETTLED_STATES = ("IdleState", "HoldState")


def _analysis_state(bv: Any) -> Tuple[str, Optional[int], Optional[int]]:
    """``(state name, count, total)`` of Binary Ninja's analysis (``IdleState`` when unknown)."""
    try:
        progress = getattr(bv, "analysis_progress", None)
        name = getattr(getattr(progress, "state", None), "name", None)
        count, total = getattr(progress, "count", None), getattr(progress, "total", None)
    except Exception:
        return "IdleState", None, None
    numbers = [value if isinstance(value, int) and not isinstance(value, bool) else None for value in (count, total)]
    return (name if isinstance(name, str) and name else "IdleState"), numbers[0], numbers[1]


def wait_for_analysis(bv: Any, progress: Optional[Callable[[str], None]] = None,
                      cancelled: Optional[Callable[[], bool]] = None) -> bool:
    """Wait until Binary Ninja's analysis of ``bv`` is idle; ``False`` when the user cancelled first.

    The update is started with ``update_analysis`` and its state polled every :data:`ANALYSIS_POLL` seconds
    (with progress, cancellable).  A view without ``update_analysis`` falls back to the blocking
    ``update_analysis_and_wait``.
    """
    if _analysis_state(bv)[0] in _SETTLED_STATES:
        return True
    text = "waiting for Binary Ninja's analysis to finish"
    if progress is not None:
        progress(text)
    starter = getattr(bv, "update_analysis", None)
    if not callable(starter):
        waiter = getattr(bv, "update_analysis_and_wait", None)
        if callable(waiter):
            waiter()
        return True
    starter()
    while True:
        if cancelled is not None and cancelled():
            return False
        state, count, total = _analysis_state(bv)
        if state in _SETTLED_STATES:
            return True
        if progress is not None:
            phase = state[:-len("State")] if state.endswith("State") else state
            step = f", {count} of {total}" if count is not None and total else ""
            progress(f"{text} ({phase}{step})")
        time.sleep(ANALYSIS_POLL)


# --------------------------------------------------------------------------- finding functions


def _cap_notice(notices: Optional[List[str]], text: str) -> None:
    """Report that a limit dropped data: logged at warn level and added to ``notices`` (once)."""
    if notices is not None:
        if text in notices:
            return
        notices.append(text)
    log("warn", text)


def _capped_symbols(bv: Any, notices: Optional[List[str]], purpose: str) -> List[Any]:
    """The view's symbols, at most :data:`MAX_SYMBOLS` (a note says so when there are more)."""
    try:
        symbols = bv.get_symbols()
    except Exception as exc:
        log("warn", f"cannot list symbols: {exc}")
        return []
    listed = list(itertools.islice(symbols or (), MAX_SYMBOLS + 1))
    if len(listed) > MAX_SYMBOLS:
        del listed[MAX_SYMBOLS:]
        _cap_notice(notices, f"the view has more than {MAX_SYMBOLS} symbols; only the first {MAX_SYMBOLS} were "
                             f"checked for {purpose}")
    return listed


def resolver_seeds(bv: Any, extra: Optional[Mapping[str, ResolverSpec]] = None,
                   notices: Optional[List[str]] = None) -> Dict[int, str]:
    """Address -> name of every symbol or function that names a known (or user-declared) resolution API."""
    seeds: Dict[int, str] = {}
    for symbol in _capped_symbols(bv, notices, "resolution APIs"):
        name = _symbol_text(symbol)
        address = getattr(symbol, "address", None)
        if name and isinstance(address, int) and lookup_spec(name, extra) is not None:
            seeds.setdefault(address, name)
    for spec in (extra or {}).values():
        if spec.address is not None:
            seeds.setdefault(spec.address, spec.name)
            continue
        finder = getattr(bv, "get_functions_by_name", None)
        try:
            found = list(finder(spec.name) or []) if callable(finder) else []
        except Exception:
            found = []
        for func in found:
            if isinstance(getattr(func, "start", None), int):
                seeds.setdefault(func.start, spec.name)
    return seeds


def functions_referencing(bv: Any, addresses: Iterable[int], notices: Optional[List[str]] = None) -> Dict[int, Any]:
    """Start address -> function for every function with a code reference to one of ``addresses``.

    At most :data:`MAX_REFS_PER_ADDRESS` references are followed per address; one more is read to tell
    whether any were left out, which is noted in ``notices``.
    """
    found: Dict[int, Any] = {}
    for address in sorted(set(addresses)):
        try:
            refs = list(itertools.islice(bv.get_code_refs(address, max_items=MAX_REFS_PER_ADDRESS + 1),
                                         MAX_REFS_PER_ADDRESS + 1))
        except Exception as exc:
            log("debug", f"no code references for {address:#x}: {exc}")
            continue
        if len(refs) > MAX_REFS_PER_ADDRESS:
            _cap_notice(notices, f"at least {MAX_REFS_PER_ADDRESS} code references to {address:#x}; only the first "
                                 f"{MAX_REFS_PER_ADDRESS} were followed")
            del refs[MAX_REFS_PER_ADDRESS:]
        for ref in refs:
            func = getattr(ref, "function", None)
            start = getattr(func, "start", None)
            if func is not None and isinstance(start, int):
                found.setdefault(start, func)
    return found


# --------------------------------------------------------------------------- MLIL -> core


@dataclass
class VariableRegistry:
    """BN objects behind the names used in core models (needed to rename and retype them).

    ``holders`` maps a call site to the ``(function, variable)`` pairs that
    hold its result; ``aliases`` maps a named variable to the other variables
    that hold the same pointer (a register spilled to the stack).
    """

    variables: Dict[Tuple[int, str], Any] = field(default_factory=dict)
    functions: Dict[int, Any] = field(default_factory=dict)
    holders: Dict[int, List[Tuple[int, Any]]] = field(default_factory=dict)
    aliases: Dict[Tuple[int, str], List[Any]] = field(default_factory=dict)
    facts: Dict[int, FunctionFacts] = field(default_factory=dict)

    def hold(self, site: int, start: int, var: Any) -> None:
        holders = self.holders.setdefault(site, [])
        if not any(owner == start and _same_var(item, var) for owner, item in holders) and len(holders) < 64:
            holders.append((start, var))


def _op(expr: Any) -> str:
    operation = getattr(expr, "operation", None)
    return getattr(operation, "name", "") if operation is not None else ""


def _var_name(var: Any) -> Optional[str]:
    name = getattr(var, "name", None)
    if isinstance(name, str) and 0 < len(name) <= 256:
        return name
    return None


def _var_ident(var: Any) -> Optional[int]:
    ident = getattr(var, "identifier", None)
    if isinstance(ident, int) and not isinstance(ident, bool) and 0 <= ident < 1 << 64:
        return ident
    return None


def _is_stack(var: Any) -> bool:
    return getattr(getattr(var, "source_type", None), "name", "") == _STACK


def _same_var(left: Any, right: Any) -> bool:
    try:
        return bool(left == right)
    except Exception:
        return False


def _index(instr: Any) -> Optional[int]:
    index = getattr(instr, "instr_index", None)
    return index if isinstance(index, int) and not isinstance(index, bool) and index >= 0 else None


def _constant_data_bytes(expr: Any) -> Optional[bytes]:
    constant = getattr(expr, "constant_data", None) or getattr(expr, "constant", None)
    data = getattr(constant, "data", None)
    try:
        return bytes(data)[:4096] if data is not None else None
    except Exception:
        return None


def _constant_data_text(expr: Any) -> Optional[str]:
    """Text of an ``MLIL_CONST_DATA`` operand (a string literal built in place), if it is one."""
    raw = _constant_data_bytes(expr) or b""
    text_part, _sep, rest = raw.partition(b"\0")
    if text_part and not rest.strip(b"\0") and all(0x20 <= byte < 0x7F for byte in text_part):
        return text_part.decode("ascii")
    if raw and len(raw) % 2 == 0:
        try:
            wide = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
        text, _sep, tail = wide.partition("\0")
        if text and not tail.strip("\0") and text.isprintable():
            return text
    return None


class _Flow:
    """The basic blocks of one MLIL function: block of an instruction, predecessors, dominators, reachability."""

    def __init__(self, mlil: Any) -> None:
        self.ok = False
        self.starts: List[int] = []
        self.ends: List[int] = []
        self.succ: Dict[int, List[int]] = {}
        self.preds: Dict[int, List[int]] = {}
        self._rpo: Optional[List[int]] = None
        # dominator tree (computed on first use; None: not yet): immediate dominators, depth, pre/post numbers
        self._dom_ok: Optional[bool] = None
        self._idom: Dict[int, int] = {}
        self._dom_depth: Dict[int, int] = {}
        self._dom_in: Dict[int, int] = {}
        self._dom_out: Dict[int, int] = {}
        # reachability (computed on first use): strongly connected component of every block, and per component
        # the set of blocks that reach it as a bit mask (bit n: block n)
        self._scc_of: Optional[Dict[int, int]] = None
        self._reach: List[int] = []
        try:
            blocks = list(itertools.islice(getattr(mlil, "basic_blocks", None) or [], MAX_BLOCKS + 1))
        except Exception:
            blocks = []
        if not blocks or len(blocks) > MAX_BLOCKS:
            return
        try:
            ordered = sorted(blocks, key=lambda block: int(block.start))
            position = {id(block): number for number, block in enumerate(ordered)}
            by_index = {getattr(block, "index", None): number for number, block in enumerate(ordered)}
            for number, block in enumerate(ordered):
                self.starts.append(int(block.start))
                self.ends.append(int(block.end))
                targets = []
                for edge in getattr(block, "outgoing_edges", None) or []:
                    target = getattr(edge, "target", None)
                    found = position.get(id(target), by_index.get(getattr(target, "index", None)))
                    if found is not None and found not in targets:
                        targets.append(found)
                self.succ[number] = targets
        except Exception as exc:
            log("debug", f"ignoring the basic blocks: {exc}")
            self.starts, self.ends, self.succ = [], [], {}
            return
        self.preds = {number: [] for number in self.succ}
        for number, targets in self.succ.items():
            for target in targets:
                self.preds[target].append(number)
        self.ok = True

    def block_of(self, index: Optional[int]) -> Optional[int]:
        if not self.ok or index is None:
            return None
        number = bisect.bisect_right(self.starts, index) - 1
        if number >= 0 and index < self.ends[number]:
            return number
        return None

    def facts_blocks(self) -> Tuple[Tuple[int, Tuple[int, ...]], ...]:
        return tuple((number, tuple(self.succ[number])) for number in sorted(self.succ))

    def has_dominators(self) -> bool:
        """Whether the dominator tree is known (``False`` when computing it exceeded its budget)."""
        if self._dom_ok is None:
            self._dom_ok = self._compute_dominators()
        return self._dom_ok

    def dominators(self, block: int) -> List[int]:
        """``block`` and the blocks that dominate it, entry first (Cooper-Harvey-Kennedy).

        Only ``[block]`` for a block the entry does not reach, or when the dominator tree is not known."""
        if not self.has_dominators() or block not in self._dom_depth:
            return [block]
        chain = [block]
        while chain[-1] != 0:  # the blocks of the tree lead to the entry in ``depth`` steps
            chain.append(self._idom[chain[-1]])
        chain.reverse()
        return chain

    def dominates(self, first: int, second: int) -> bool:
        """Whether ``first`` is ``second`` or dominates it (``False`` when the dominator tree is not known)."""
        if first == second:
            return True
        if not self.has_dominators() or first not in self._dom_in or second not in self._dom_in:
            return False
        return self._dom_in[first] <= self._dom_in[second] and self._dom_out[second] <= self._dom_out[first]

    def dom_depth(self, block: int) -> int:
        """Depth of ``block`` in the dominator tree (the entry: 0; a block the entry does not reach: 0)."""
        return self._dom_depth.get(block, 0) if self.has_dominators() else 0

    def _post_order(self, root: int, seen: Set[int]) -> List[int]:
        """Depth-first post-order of the blocks reachable from ``root`` that are not in ``seen`` (updated)."""
        order: List[int] = []
        stack: List[Tuple[int, Iterator[int]]] = [(root, iter(self.succ.get(root, [])))]
        seen.add(root)
        while stack:
            node, children = stack[-1]
            child = next(children, None)
            if child is None:
                stack.pop()
                order.append(node)
            elif child not in seen:
                seen.add(child)
                stack.append((child, iter(self.succ.get(child, []))))
        return order

    @property
    def rpo(self) -> List[int]:
        """Every block in reverse post-order: a depth-first search from the entry block, continued from the
        blocks it did not reach (in block order).  A fixpoint over this order settles in a few rounds."""
        if self._rpo is None:
            seen: Set[int] = set()
            post: List[int] = []
            for number in sorted(self.succ):
                if number not in seen:
                    post += self._post_order(number, seen)
            post.reverse()
            self._rpo = post
        return self._rpo

    def _compute_dominators(self) -> bool:
        """The immediate dominators (Cooper-Harvey-Kennedy), then the depth and the pre/post numbers of every block
        in the dominator tree.  ``False`` when the block visits and intersection steps exceed
        :data:`FLOW_STEPS_PER_BLOCK` per block (the tree is then unknown)."""
        order = self._post_order(0, set())
        order.reverse()
        rank = {node: number for number, node in enumerate(order)}
        budget = FLOW_STEPS_PER_BLOCK * len(order)
        steps = 0
        idom: Dict[int, int] = {0: 0}
        changed = True
        while changed:
            changed = False
            for node in order[1:]:
                steps += 1
                if steps > budget:
                    return False
                candidates = [pred for pred in self.preds.get(node, []) if pred in idom]
                if not candidates:
                    continue
                # The intersection does not depend on the order; deepest first keeps a block that many checks
                # jump to (``if (!p) goto fail;``) linear instead of walking every check up to the first one.
                candidates.sort(key=rank.__getitem__, reverse=True)
                new = candidates[0]
                for pred in candidates[1:]:
                    if new == 0:
                        break  # the entry dominates every block
                    left, right = new, pred
                    while left != right:
                        while rank[left] > rank[right]:
                            left = idom[left]
                            steps += 1
                        while rank[right] > rank[left]:
                            right = idom[right]
                            steps += 1
                        if steps > budget:
                            return False
                    new = left
                if idom.get(node) != new:
                    idom[node] = new
                    changed = True
        children: Dict[int, List[int]] = {}
        for node in order[1:]:
            if node in idom:
                children.setdefault(idom[node], []).append(node)
        depth, enter, leave = {0: 0}, {0: 0}, {}
        counter = 1
        stack: List[Tuple[int, Iterator[int]]] = [(0, iter(children.get(0, [])))]
        while stack:  # pre/post numbers: ``a`` dominates ``b`` when a's interval contains b's
            node, kids = stack[-1]
            child = next(kids, None)
            if child is None:
                stack.pop()
                leave[node] = counter
            else:
                depth[child] = depth[node] + 1
                enter[child] = counter
                stack.append((child, iter(children.get(child, []))))
            counter += 1
        self._idom, self._dom_depth, self._dom_in, self._dom_out = idom, depth, enter, leave
        return True

    def _reachability(self) -> Tuple[Dict[int, int], List[int]]:
        """Component of every block and, per component, the blocks that reach it (a bit mask).

        Tarjan's strongly connected components (iterative), then one pass over the components in topological
        order; the masks take at most (components x blocks) / 8 bytes."""
        if self._scc_of is not None:
            return self._scc_of, self._reach
        number: Dict[int, int] = {}
        low: Dict[int, int] = {}
        pending: List[int] = []
        on_pending: Set[int] = set()
        scc_of: Dict[int, int] = {}
        components: List[List[int]] = []  # sinks first (reverse topological order)
        for root in sorted(self.succ):
            if root in number:
                continue
            number[root] = low[root] = len(number)
            pending.append(root)
            on_pending.add(root)
            work: List[Tuple[int, Iterator[int]]] = [(root, iter(self.succ.get(root, [])))]
            while work:
                node, children = work[-1]
                child = next(children, None)
                if child is not None:
                    if child not in number:
                        number[child] = low[child] = len(number)
                        pending.append(child)
                        on_pending.add(child)
                        work.append((child, iter(self.succ.get(child, []))))
                    elif child in on_pending:
                        low[node] = min(low[node], number[child])
                    continue
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] == number[node]:
                    component: List[int] = []
                    while True:
                        member = pending.pop()
                        on_pending.discard(member)
                        scc_of[member] = len(components)
                        component.append(member)
                        if member == node:
                            break
                    components.append(component)
        reach = [0] * len(components)
        for index in range(len(components) - 1, -1, -1):  # every predecessor component comes first
            component = components[index]
            bits = 0
            for member in component:
                for pred in self.preds.get(member, []):
                    other = scc_of[pred]
                    if other != index:
                        # the mask of a component in a loop already holds all of its own blocks
                        bits |= reach[other] | (1 << pred)
            if len(component) > 1 or component[0] in self.succ.get(component[0], []):
                for member in component:  # in a loop: every block of it reaches every other one, and itself
                    bits |= 1 << member
            reach[index] = bits
        self._scc_of, self._reach = scc_of, reach
        return scc_of, reach

    def reaches(self, source: int, target: int) -> bool:
        """Whether a path of at least one edge leads from block ``source`` to block ``target``."""
        if source not in self.succ:
            return False
        scc_of, reach = self._reachability()
        component = scc_of.get(target)
        return component is not None and bool(reach[component] >> source & 1)

    def ancestors(self, block: int) -> Set[int]:
        """Blocks from which ``block`` can be reached (``block`` itself only when it is in a loop)."""
        scc_of, reach = self._reachability()
        component = scc_of.get(block)
        if component is None:
            return set()
        bits = bin(reach[component])[:1:-1]  # bit n is character n
        return {position for position, digit in enumerate(bits) if digit == "1"}


_NO_INDEXES: FrozenSet[int] = frozenset()


class _DefLayout:
    """The definitions of one variable as instruction indexes (see :meth:`_FunctionScanner._def_layout`)."""

    __slots__ = ("indexes", "every", "by_block")

    def __init__(self, indexes: List[int], every: FrozenSet[int], by_block: Optional[Dict[int, List[int]]]) -> None:
        self.indexes = indexes
        self.every = every
        self.by_block = by_block

    def last_before(self, use_index: int) -> FrozenSet[int]:
        """The last definition before ``use_index`` in address order (all of them when none is before it)."""
        position = bisect.bisect_left(self.indexes, use_index)
        return frozenset((self.indexes[position - 1],)) if position else self.every


class _FunctionScanner:
    """Turn the MLIL calls of one function into :class:`ResolutionCall` records and :class:`FunctionFacts`."""

    def __init__(self, bv: Any, func: Any, registry: VariableRegistry, size: int,
                 address_names: Optional[Mapping[int, str]] = None,
                 cancelled: Optional[Callable[[], bool]] = None) -> None:
        self.bv = bv
        self.func = func
        self.registry = registry
        self.size = size
        self.mask = (1 << (8 * size)) - 1
        self.big = big_endian(bv)
        self.start = func.start
        self.address_names = dict(address_names or {})
        self._cancelled = cancelled
        #: The task was cancelled: the scan stopped early (see :meth:`_stopping`).
        self.stopped = False
        self.mlil = None
        self.error: Optional[str] = None
        try:
            self.mlil = func.mlil
        except Exception as exc:
            self.error = f"no MLIL: {exc}"
            log("debug", f"no MLIL for {self.start:#x}: {exc}")
        if self.mlil is None and self.error is None:
            self.error = "no MLIL is available"
        try:
            self.params = list(func.parameter_vars or [])
        except Exception:
            self.params = []
        self._flow: Optional[_Flow] = None
        self._instructions: Optional[List[Any]] = None
        self._stack_writes: Optional[List[Tuple[int, Optional[int], int, bytes]]] = None
        self._returned_loads: Optional[Set[Any]] = None
        # variable -> reaching definitions per block, or None when the fixpoint exceeded its budget
        self._reaching_cache: Dict[Any, Optional[Dict[int, FrozenSet[int]]]] = {}
        # variable identifier -> its definitions: sorted indexes, as a set, and per block (None: one has no block)
        self._def_layouts: Dict[int, _DefLayout] = {}
        self._copy_visits = 0
        self._copy_limit_logged = False
        #: The function has more than :data:`MAX_INSTRUCTIONS` MLIL instructions (the rest were not scanned).
        self.instructions_capped = False

    def _stopping(self) -> bool:
        """Whether the task was cancelled (asked until it says so; the scan then stops early)."""
        if not self.stopped and self._cancelled is not None and self._cancelled():
            self.stopped = True
        return self.stopped

    # -- function-wide facts
    @property
    def instructions(self) -> List[Any]:
        if self._instructions is None:
            try:
                self._instructions = list(itertools.islice(self.mlil.instructions, MAX_INSTRUCTIONS + 1)) \
                    if self.mlil is not None else []
            except Exception as exc:
                log("warn", f"stopped scanning {self.start:#x}: {exc}")
                self._instructions = []
            if len(self._instructions) > MAX_INSTRUCTIONS:
                del self._instructions[MAX_INSTRUCTIONS:]
                self.instructions_capped = True
                log("warn", f"{self.start:#x} has more than {MAX_INSTRUCTIONS} MLIL instructions; only the first "
                            f"{MAX_INSTRUCTIONS} were scanned")
        return self._instructions

    @property
    def flow(self) -> _Flow:
        if self._flow is None:
            self._flow = _Flow(self.mlil)
        return self._flow

    # -- variable facts
    def _defs(self, var: Any) -> List[Any]:
        try:
            return list(self.mlil.get_var_definitions(var) or [])  # type: ignore[union-attr]
        except Exception:
            return []

    def _uses(self, var: Any) -> List[Any]:
        try:
            return list(self.mlil.get_var_uses(var) or [])  # type: ignore[union-attr]
        except Exception:
            return []

    def _param_index(self, var: Any) -> Optional[int]:
        for index, param in enumerate(self.params[:MAX_PARAMS]):
            if _same_var(param, var):
                return index
        return None

    def _def_layout(self, var: Any, defs: Sequence[Any]) -> _DefLayout:
        """The instruction indexes of ``defs`` (the definitions of ``var``): sorted, as a set, and per block in
        ascending order (``None`` when one of them is in no block); kept per variable identifier."""
        key = _var_ident(var)
        if key is not None and key in self._def_layouts:
            return self._def_layouts[key]
        indexes = sorted(index for index in (_index(item) for item in defs) if index is not None)
        flow = self.flow
        by_block: Optional[Dict[int, List[int]]] = {}
        for index in indexes:
            block = flow.block_of(index)
            if block is None:
                by_block = None
                break
            by_block.setdefault(block, []).append(index)  # type: ignore[union-attr]
        layout = _DefLayout(indexes, frozenset(indexes), by_block)
        if key is not None:
            self._def_layouts[key] = layout
        return layout

    def _reaching_defs(self, var: Any, defs: Sequence[Any], use_index: Optional[int]) -> AbstractSet[int]:
        """Instruction indexes of the definitions of ``var`` that may reach the instruction ``use_index``."""
        layout = self._def_layout(var, defs)
        indexes = layout.indexes
        if use_index is None or not indexes:
            return layout.every
        flow = self.flow
        block = flow.block_of(use_index)
        if block is None or layout.by_block is None:
            return layout.last_before(use_index)
        same = layout.by_block.get(block, [])
        position = bisect.bisect_left(same, use_index)
        if position:
            return frozenset((same[position - 1],))
        key = _var_ident(var) if _var_ident(var) is not None else id(var)
        if key in self._reaching_cache:
            incoming = self._reaching_cache[key]
        else:
            found = self._reaching_fixpoint(flow, indexes)
            incoming = None if found is None else {number: frozenset(items) for number, items in found.items()}
            self._reaching_cache[key] = incoming
        if incoming is None:  # the fixpoint exceeded its budget: address order, as without basic blocks
            return layout.last_before(use_index)
        return incoming.get(block, _NO_INDEXES)

    @staticmethod
    def _reaching_fixpoint(flow: _Flow, indexes: Sequence[int]) -> Optional[Dict[int, Set[int]]]:
        """Block -> definitions (instruction indexes) that may reach its start, or ``None`` when the fixpoint
        needs more than :data:`REACHING_VISITS_PER_BLOCK` block visits per block."""
        last: Dict[int, int] = {}
        for index in indexes:
            owner = flow.block_of(index)
            if owner is not None:
                last[owner] = max(index, last.get(owner, -1))
        out: Dict[int, Set[int]] = {number: ({last[number]} if number in last else set()) for number in flow.succ}
        budget = REACHING_VISITS_PER_BLOCK * len(flow.succ)
        visits = 0
        changed, rounds = True, 0
        while changed and rounds <= len(flow.succ) + 2:
            changed, rounds = False, rounds + 1
            for number in flow.rpo:
                if number in last:
                    continue
                visits += 1
                if visits > budget:
                    return None
                merged: Set[int] = set()
                for pred in flow.preds.get(number, []):
                    merged |= out[pred]
                if merged != out[number]:
                    out[number], changed = merged, True
        incoming: Dict[int, Set[int]] = {}
        for number in flow.succ:
            merged = set()
            for pred in flow.preds.get(number, []):
                merged |= out[pred]
            incoming[number] = merged
        return incoming

    def _induction(self, var: Any) -> Optional[Tuple[int, int]]:
        """``(initial value, step)`` of a loop variable ``v = c; ... v = v + step``."""
        defs = self._defs(var)
        if len(defs) != 2 or any(_op(item) != "MLIL_SET_VAR" for item in defs):
            return None
        initial = step = None
        for item in defs:
            src = getattr(item, "src", None)
            constant = self._constant(src)
            if constant is not None:
                initial = constant
                continue
            if _op(src) == "MLIL_ADD":
                for left, right in ((src.left, src.right), (src.right, src.left)):
                    amount = self._constant(right)
                    if amount is not None and _op(left) == "MLIL_VAR" and _same_var(left.src, var):
                        step = self._signed(amount)
        if initial is None or step is None or not 1 <= step <= MAX_STRIDE:
            return None
        return initial, step

    # -- expressions
    def _constant(self, expr: Any) -> Optional[int]:
        op = _op(expr)
        try:
            if op in _CONST_OPS:
                return int(expr.constant) & self.mask
            if op == "MLIL_EXTERN_PTR":
                return (int(expr.constant) + int(expr.offset)) & self.mask
        except Exception:
            return None
        return None

    def _signed(self, value: int) -> int:
        top = (self.mask + 1) >> 1
        return value - (self.mask + 1) if value >= top else value

    def value(self, expr: Any, depth: int = 0) -> Value:
        if expr is None or depth > MAX_EXPR_DEPTH:
            return Value()
        op = _op(expr)
        try:
            constant = self._constant(expr)
            if constant is not None:
                return Value.const(constant)
            if op == "MLIL_CONST_DATA":
                text = _constant_data_text(expr)
                return Value.string(text) if text is not None else Value()
            if op in _CAST_OPS:
                return self.value(expr.src, depth + 1)
            if op == "MLIL_ADDRESS_OF":
                name = _var_name(expr.src)
                return Value.addr_of(name) if name else Value()
            if op == "MLIL_ADDRESS_OF_FIELD":
                name = _var_name(expr.src)
                return Value.addr_of(name, int(expr.offset)) if name else Value()
            if op in ("MLIL_LOAD", "MLIL_LOAD_STRUCT"):
                extra = int(expr.offset) if op == "MLIL_LOAD_STRUCT" else 0
                return self._loaded(self._address(expr.src, extra, depth + 1))
            if op == "MLIL_VAR":
                return self.var_value(expr.src, depth + 1)
            if op == "MLIL_VAR_FIELD":
                var, offset = expr.src, int(expr.offset)
                name = _var_name(var)
                if _is_stack(var) and name:
                    return Value.field(Value.addr_of(name), offset)
                return self.var_value(var, depth + 1) if offset == 0 else Value()
        except Exception:  # an IL shape this code does not know: unknown
            return Value()
        return self._fallback(expr)

    def _loaded(self, address: Optional[tuple]) -> Value:
        """The value loaded from an address descriptor (see :meth:`_address`)."""
        if address is None:
            return Value()
        if address[0] == "const":
            return Value.load(address[1])
        if address[0] == "table":
            return Value.table(address[1], address[2])
        base, offset = address[1], address[2]
        if base.depth >= MAX_VALUE_DEPTH or not -(1 << 31) <= offset < (1 << 31):
            return Value()
        return Value.field(base, offset)

    def _fallback(self, expr: Any) -> Value:
        try:
            register_value = expr.value
            kind = getattr(getattr(register_value, "type", None), "name", "")
            if kind in _CONSTANT_VALUE_TYPES:
                return Value.const(int(register_value.value) & self.mask)
        except Exception:
            pass
        return Value()

    def var_value(self, var: Any, depth: int) -> Value:
        definitions = self._defs(var)
        index = self._param_index(var)
        if index is not None and not definitions:
            return Value.param(index)
        if len(definitions) == 1 and depth <= MAX_EXPR_DEPTH:
            definition = definitions[0]
            op = _op(definition)
            if op == "MLIL_SET_VAR":
                found = self.value(definition.src, depth + 1)
                if found.kind == CALL:
                    self.registry.hold(found.data, self.start, var)  # type: ignore[arg-type]
                return found
            if op in _CALL_OPS and op not in _TAIL_OPS:
                outputs = list(getattr(definition, "output", None) or [])
                if any(_same_var(output, var) for output in outputs):
                    site = int(definition.address) & self.mask
                    self.registry.hold(site, self.start, var)
                    return Value.call(site)
        name = _var_name(var)
        return Value.local(name) if name else Value()

    def _is_var(self, expr: Any, var: Any) -> bool:
        op = _op(expr)
        if op in _CAST_OPS:
            return self._is_var(getattr(expr, "src", None), var)
        return op == "MLIL_VAR" and _same_var(getattr(expr, "src", None), var)

    def _scaled_index(self, expr: Any, depth: int = 0) -> Optional[Tuple[int, int]]:
        """``(initial, step)`` in bytes of ``i * size`` / ``i << k`` / ``j`` for a loop variable."""
        if depth > MAX_EXPR_DEPTH:
            return None  # a copy cycle (``v1 = v2; v2 = v1``) or a very long copy chain
        op = _op(expr)
        if op == "MLIL_VAR":
            found = self._induction(expr.src)
            if found is not None:
                return found
            defs = self._defs(expr.src)
            if len(defs) == 1 and _op(defs[0]) == "MLIL_SET_VAR":
                return self._scaled_index(defs[0].src, depth + 1)
            return None
        if op in ("MLIL_MUL", "MLIL_LSL"):
            pairs = [(expr.left, expr.right)] + ([(expr.right, expr.left)] if op == "MLIL_MUL" else [])
            for var_expr, amount_expr in pairs:
                amount = self._constant(amount_expr)
                if amount is None or _op(var_expr) != "MLIL_VAR":
                    continue
                found = self._induction(var_expr.src)
                if found is None:
                    continue
                scale = amount if op == "MLIL_MUL" else (1 << amount if amount < 16 else 0)
                return found[0] * scale, found[1] * scale
        return None

    def _address(self, expr: Any, extra: int = 0, depth: int = 0) -> Optional[tuple]:
        """A memory address as ``("const", a)``, ``("field", base Value, offset)`` or ``("table", a, stride)``."""
        if expr is None or depth > MAX_EXPR_DEPTH:
            return None
        constant = self._constant(expr)
        if constant is not None:
            return ("const", (constant + extra) & self.mask)
        op = _op(expr)
        if op in _CAST_OPS:
            return self._address(expr.src, extra, depth + 1)
        if op in ("MLIL_ADD", "MLIL_SUB"):
            left, right = expr.left, expr.right
            pairs = [(left, right)] + ([(right, left)] if op == "MLIL_ADD" else [])
            if op == "MLIL_ADD":
                for base_expr, index_expr in pairs:
                    base = self._constant(base_expr)
                    scaled = self._scaled_index(index_expr) if base is not None else None
                    if scaled is not None and 1 <= scaled[1] <= MAX_STRIDE:
                        return ("table", (base + scaled[0] + extra) & self.mask, scaled[1])  # type: ignore
            for base_expr, offset_expr in pairs:
                offset = self._constant(offset_expr)
                if offset is None:
                    continue
                offset = self._signed(offset)
                return self._address(base_expr, extra + (-offset if op == "MLIL_SUB" else offset), depth + 1)
            return None
        if op in ("MLIL_ADDRESS_OF", "MLIL_ADDRESS_OF_FIELD"):
            name = _var_name(expr.src)
            if not name:
                return None
            inner = int(expr.offset) if op == "MLIL_ADDRESS_OF_FIELD" else 0
            return ("field", Value.addr_of(name), inner + extra)
        if op == "MLIL_VAR":
            found = self._induction(expr.src)
            if found is not None:
                return ("table", (found[0] + extra) & self.mask, found[1])
        base = self.value(expr, depth + 1)
        if base.is_unknown:
            return None
        if base.kind == CONST:
            return ("const", (base.data + extra) & self.mask)  # type: ignore[operator]
        return ("field", base, extra)

    def _store_dest(self, address_expr: Any, extra: int) -> Dest:
        found = self._address(address_expr, extra)
        if found is None:
            return Dest.none()
        if found[0] == "const":
            return Dest.global_(found[1]) if found[1] else Dest.none()
        if found[0] == "table":
            return Dest.table(found[1], found[2])
        return self._field(found[1], found[2])

    def _field(self, base: Value, offset: int) -> Dest:
        if base.kind == UNKNOWN or not -(1 << 31) <= offset < (1 << 31):
            return Dest.none()
        if base.kind == CONST:
            address = (base.data + offset) & self.mask  # type: ignore[operator]
            return Dest.global_(address) if address else Dest.none()
        if base.kind == TABLE:
            return Dest.table(base.data, base.offset, indirect=True) if offset == 0 else Dest.none()  # type: ignore
        if base.depth >= MAX_VALUE_DEPTH:
            return Dest.none()
        return Dest.field(base, offset)

    def _var_field_dest(self, var: Any, offset: int) -> Dest:
        name = _var_name(var)
        if not name or not _is_stack(var):
            return Dest.none()
        return Dest.field(Value.addr_of(name), offset) if offset else Dest.local(name, ident=_var_ident(var))

    def _expr_key(self, expr: Any, depth: int = 0) -> Any:
        """A structural key of an expression (equal keys: the same address computation)."""
        if depth > MAX_EXPR_DEPTH:
            return None
        op = _op(expr)
        constant = self._constant(expr)
        if constant is not None:
            return ("const", constant)
        if op in ("MLIL_VAR", "MLIL_ADDRESS_OF"):
            ident = _var_ident(expr.src)
            return (op, ident if ident is not None else _var_name(expr.src))
        parts = []
        for operand in getattr(expr, "operands", None) or []:
            if hasattr(operand, "operation"):
                parts.append(self._expr_key(operand, depth + 1))
            elif isinstance(operand, int):
                parts.append(operand)
        return (op, tuple(parts))

    @property
    def returned_loads(self) -> Set[Any]:
        """Keys of the addresses whose contents the function returns (``return cache[i];``)."""
        if self._returned_loads is None:
            keys: Set[Any] = set()
            for instr in self.instructions:
                if _op(instr) != "MLIL_RET":
                    continue
                for item in getattr(instr, "src", None) or []:
                    expr = item
                    if _op(expr) == "MLIL_VAR":
                        defs = self._defs(expr.src)
                        expr = defs[0].src if len(defs) == 1 and _op(defs[0]) == "MLIL_SET_VAR" else None
                    if _op(expr) == "MLIL_LOAD":
                        keys.add(self._expr_key(expr.src))
            self._returned_loads = keys
        return self._returned_loads

    def result_dest(self, var: Any, definition: Any = None, depth: int = 0) -> Dest:
        """Where the value that ``definition`` (a call or copy) gives ``var`` is stored."""
        self._copy_visits += 1
        defs = self._defs(var)
        single = len(defs) <= 1
        def_index = _index(definition) if definition is not None else None
        stored: Optional[Dest] = None
        returned = False
        copies = []
        for count, use in enumerate(self._uses(var)):
            if count & 1023 == 1023 and self._stopping():
                break
            if not single and def_index is not None and \
                    def_index not in self._reaching_defs(var, defs, _index(use)):
                continue  # this use sees another definition of the variable
            op = _op(use)
            try:
                if op in ("MLIL_STORE", "MLIL_STORE_STRUCT") and self._is_var(use.src, var):
                    extra = int(use.offset) if op == "MLIL_STORE_STRUCT" else 0
                    candidate = self._store_dest(use.dest, extra)
                    if candidate.kind == DEST_NONE and extra == 0 and \
                            self._expr_key(use.dest) in self.returned_loads:
                        returned = True
                        continue
                elif op == "MLIL_SET_VAR_FIELD" and self._is_var(use.src, var):
                    candidate = self._var_field_dest(use.dest, int(use.offset))
                elif op == "MLIL_RET" and any(self._is_var(item, var) for item in (use.src or [])):
                    returned = True
                    continue
                elif op == "MLIL_SET_VAR" and self._is_var(use.src, var) and not _same_var(use.dest, var):
                    copies.append(use)
                    continue
                else:
                    continue
            except Exception:
                continue
            if candidate.kind == DEST_GLOBAL:
                return candidate
            if stored is None and candidate.kind != DEST_NONE:
                stored = candidate
        if stored is not None:
            return stored
        follow = depth < MAX_COPY_DEPTH and not self.stopped
        if follow and copies and self._copy_visits > MAX_COPY_VISITS:
            follow = False  # copies that fan out: stop following them in this function, as at the depth limit
            if not self._copy_limit_logged:
                self._copy_limit_logged = True
                log("debug", f"{self.start:#x}: more than {MAX_COPY_VISITS} variable copies followed; "
                             f"further copies are not followed")
        if follow:
            local_copies: List[Tuple[Any, Dest]] = []
            for copy in copies:
                followed = self.result_dest(copy.dest, copy, depth + 1)
                if followed.kind in (DEST_GLOBAL, DEST_FIELD, DEST_RETURN, DEST_TABLE):
                    return followed
                if followed.kind == DEST_LOCAL and not followed.shared:
                    local_copies.append((copy.dest, followed))
            if local_copies and not returned:
                return self._prefer_spill(var, local_copies)
        if returned:
            return Dest.returned()
        name = _var_name(var)
        if name is None:
            return Dest.none()
        self.registry.variables[(self.start, name)] = var
        return Dest.local(name, ident=_var_ident(var), shared=not single)

    def _prefer_spill(self, var: Any, copies: Sequence[Tuple[Any, Dest]]) -> Dest:
        """The variable to name among ``var`` and its single-definition copies: a stack spill first.

        ``rax = GetProcAddress(...); var_18 = rax; ... rax_2 = var_18; rax_2(...)``: the decompiler shows
        ``var_18``, so it gets the name; ``rax`` and the deeper copies are recorded as aliases and typed too.
        """
        ranked = sorted(copies, key=lambda pair: not _is_stack(pair[0]))
        target, followed = ranked[0]
        chosen_var = target if _is_stack(target) and len(self._defs(target)) == 1 else None
        if chosen_var is not None and _var_name(chosen_var):
            name = _var_name(chosen_var)
            self.registry.variables[(self.start, name)] = chosen_var  # type: ignore[index]
            dest = Dest.local(name, ident=_var_ident(chosen_var))  # type: ignore[arg-type]
            deeper = self.registry.variables.get((self.start, followed.var))  # type: ignore[arg-type]
            extra = [deeper] if deeper is not None and not _same_var(deeper, chosen_var) else []
            extra += self.registry.aliases.pop((self.start, followed.var), [])  # type: ignore[arg-type]
        else:
            dest, extra = followed, []
        aliases = self.registry.aliases.setdefault((self.start, dest.var), [])  # type: ignore[arg-type]
        for item in [var] + extra:
            named = self.registry.variables.get((self.start, dest.var))  # type: ignore[arg-type]
            if not any(_same_var(item, other) for other in aliases) and not _same_var(item, named):
                aliases.append(item)
        return dest

    # -- stack objects
    @property
    def stack_writes(self) -> List[Tuple[int, Optional[int], int, bytes]]:
        """``(instruction index, block, frame offset, bytes)`` of every constant store to the stack."""
        if self._stack_writes is None:
            writes = []
            for instr in self.instructions:
                found = self._stack_write(instr)
                if found is not None:
                    index = _index(instr)
                    writes.append((index if index is not None else 0, self.flow.block_of(index)) + found)
            self._stack_writes = writes
        return self._stack_writes

    def _constant_bytes(self, expr: Any, size: int) -> Optional[bytes]:
        if _op(expr) == "MLIL_CONST_DATA":
            data = _constant_data_bytes(expr)
            return data[:size] if data and len(data) >= size else None
        constant = self._constant(expr)
        if constant is None or not 1 <= size <= 8:
            return None
        return (constant & ((1 << (8 * size)) - 1)).to_bytes(size, "big" if self.big else "little")

    def _stack_write(self, instr: Any) -> Optional[Tuple[int, bytes]]:
        op = _op(instr)
        try:
            size = int(getattr(instr, "size", 0) or 0)
            if op in ("MLIL_SET_VAR", "MLIL_SET_VAR_FIELD"):
                var = instr.dest
                if not _is_stack(var):
                    return None
                offset = int(var.storage) + (int(instr.offset) if op == "MLIL_SET_VAR_FIELD" else 0)
            elif op in ("MLIL_STORE", "MLIL_STORE_STRUCT"):
                found = self._address(instr.dest, int(instr.offset) if op == "MLIL_STORE_STRUCT" else 0)
                if found is None or found[0] != "field" or found[1].kind != ADDR_OF:
                    return None
                var = self._stack_var_named(found[1].data)
                if var is None:
                    return None
                offset = int(var.storage) + found[1].offset + found[2]
            else:
                return None
            data = self._constant_bytes(instr.src, size or int(getattr(instr.src, "size", 0) or 0))
        except Exception:
            return None
        return (offset, data) if data else None

    def _stack_var_named(self, name: object) -> Any:
        getter = getattr(self.func, "get_variable_by_name", None)
        try:
            var = getter(name) if callable(getter) else None
        except Exception:
            var = None
        return var if var is not None and _is_stack(var) else None

    def _stack_contents(self, call_index: Optional[int], start: int) -> Tuple[Tuple[int, bytes], ...]:
        """Constant bytes in ``[start, start + MAX_STACK_OBJECT)`` of the frame that are in place at the call."""
        writes = [item for item in self.stack_writes
                  if item[2] < start + MAX_STACK_OBJECT and item[2] + len(item[3]) > start]
        if not writes or call_index is None:
            return ()
        flow = self.flow
        block = flow.block_of(call_index)
        known: Dict[int, int] = {}
        uncertain: Set[int] = set()
        if block is None or any(item[1] is None for item in writes) or not flow.has_dominators():
            ordered = sorted((item for item in writes if item[0] < call_index), key=lambda item: item[0])
        else:
            ordered = []
            for item in writes:
                index, owner = item[0], item[1]
                if owner == block and index < call_index:
                    ordered.append(item)
                elif owner != block and flow.dominates(owner, block):  # type: ignore[arg-type]
                    ordered.append(item)
                elif flow.reaches(owner, block):  # type: ignore[arg-type]
                    for position in range(item[2], item[2] + len(item[3])):
                        uncertain.add(position)
            # outer dominators first, then address order (the call's own block is the deepest one)
            ordered.sort(key=lambda item: (flow.dom_depth(item[1]), item[0]))  # type: ignore[arg-type]
        for _index_value, _owner, offset, data in ordered:
            for position, byte in enumerate(data):
                known[offset + position] = byte
        segments: List[Tuple[int, bytes]] = []
        current = bytearray()
        current_start = 0
        for relative in range(MAX_STACK_OBJECT):
            position = start + relative
            byte = known.get(position) if position not in uncertain else None
            if byte is None:
                if current:
                    segments.append((current_start, bytes(current)))
                    current = bytearray()
                continue
            if not current:
                current_start = relative
            current.append(byte)
        if current:
            segments.append((current_start, bytes(current)))
        return tuple(segments)

    def _forward(self, var: Any, call_index: Optional[int]) -> Optional[Dest]:
        """Where the value a callee stores into the stack variable ``var`` is copied after the call."""
        if call_index is None:
            return None
        for use in sorted(self._uses(var), key=lambda item: _index(item) or 0):
            index = _index(use)
            if index is None or index <= call_index:
                continue
            op = _op(use)
            try:
                if op in ("MLIL_STORE", "MLIL_STORE_STRUCT") and self._is_var(use.src, var):
                    dest = self._store_dest(use.dest, int(use.offset) if op == "MLIL_STORE_STRUCT" else 0)
                elif op == "MLIL_SET_VAR_FIELD" and self._is_var(use.src, var):
                    dest = self._var_field_dest(use.dest, int(use.offset))
                elif op == "MLIL_SET_VAR" and self._is_var(use.src, var):
                    dest = self.result_dest(use.dest, use, 1)
                elif op == "MLIL_RET" and any(self._is_var(item, var) for item in (use.src or [])):
                    dest = Dest.returned()
                else:
                    continue
            except Exception:
                continue
            if dest.kind in (DEST_GLOBAL, DEST_FIELD, DEST_RETURN, DEST_TABLE):
                return dest
        return None

    def _stack_arg(self, param: Any, call_index: Optional[int]) -> Optional[StackArg]:
        op = _op(param)
        if op not in ("MLIL_ADDRESS_OF", "MLIL_ADDRESS_OF_FIELD"):
            return None
        var = getattr(param, "src", None)
        if not _is_stack(var):
            return None
        try:
            offset = int(param.offset) if op == "MLIL_ADDRESS_OF_FIELD" else 0
            segments = self._stack_contents(call_index, int(var.storage) + offset)
        except Exception:
            segments = ()
        forward = self._forward(var, call_index) if op == "MLIL_ADDRESS_OF" else None
        if not segments and forward is None:
            return None
        return StackArg(segments, forward)

    # -- calls
    def _target(self, expr: Any) -> Tuple[Optional[int], str, Optional[Value]]:
        op = _op(expr)
        constant = self._constant(expr)
        if constant is not None:
            name = self.address_names.get(constant) or _symbol_name_at(self.bv, constant)
            if op == "MLIL_IMPORT":
                return None, name, Value.load(constant)
            return constant, name, None
        if op == "MLIL_LOAD":
            address = self._constant(expr.src)
            if address is not None:
                return None, _symbol_name_at(self.bv, address), Value.load(address)
        if op in ("MLIL_LOAD", "MLIL_LOAD_STRUCT", "MLIL_VAR_FIELD"):
            value = self.value(expr)
            return None, "", (None if value.is_unknown else value)
        if op == "MLIL_VAR":
            value = self.var_value(expr.src, 1)
            if value.kind == CONST:
                return value.data, self.address_names.get(value.data) or \
                    _symbol_name_at(self.bv, value.data), None  # type: ignore[return-value, arg-type]
            if value.kind == LOAD:
                return None, _symbol_name_at(self.bv, value.data), value  # type: ignore[arg-type]
            return None, "", value
        return None, "", None

    def record(self, instr: Any) -> Optional[ResolutionCall]:
        op = _op(instr)
        target, name, target_value = self._target(instr.dest)
        params = list(itertools.islice(instr.params or [], MAX_ARGS))
        args = tuple(self.value(param) for param in params)
        index = _index(instr)
        if op in _TAIL_OPS:
            dest = Dest.returned()
        else:
            outputs = list(getattr(instr, "output", None) or [])
            dest = self.result_dest(outputs[0], instr) if outputs else Dest.none()
            if outputs:
                self.registry.hold(int(instr.address) & self.mask, self.start, outputs[0])
        stack_args = []
        for position, param in enumerate(params):
            try:
                info = self._stack_arg(param, index)
            except Exception as exc:
                log("debug", f"no stack facts for argument {position + 1} at {getattr(instr, 'address', 0):#x}: {exc}")
                info = None
            if info is not None:
                stack_args.append((position, info))
        return ResolutionCall(addr=int(instr.address) & self.mask, func_name=name, args=args, dest_var=dest,
                              function=self.start, target=target, target_value=target_value,
                              block=self.flow.block_of(index), order=index, stack_args=tuple(stack_args))

    def _copy(self, instr: Any) -> Optional[PointerCopy]:
        """A pointer copy into a global or a field (``g_gpa = __imp_GetProcAddress``, ``api->x = g_x``)."""
        op = _op(instr)
        try:
            if op in ("MLIL_STORE", "MLIL_STORE_STRUCT"):
                dest = self._store_dest(instr.dest, int(instr.offset) if op == "MLIL_STORE_STRUCT" else 0)
            elif op == "MLIL_SET_VAR_FIELD":
                dest = self._var_field_dest(instr.dest, int(instr.offset))
            else:
                return None
            if dest.kind not in (DEST_GLOBAL, DEST_FIELD):
                return None
            src = instr.src
            while _op(src) in _CAST_OPS:
                src = src.src
            name = ""
            if _op(src) == "MLIL_IMPORT":
                address = self._constant(src)
                source = Value.load(address)  # type: ignore[arg-type]
                name = _symbol_name_at(self.bv, address)
            else:
                source = self.value(src)
                if source.kind == LOAD:
                    name = _symbol_name_at(self.bv, source.data)  # type: ignore[arg-type]
                elif source.kind != FIELD:
                    return None
            index = _index(instr)
            return PointerCopy(dest, source, name, int(instr.address) & self.mask, self.flow.block_of(index), index)
        except Exception:
            return None

    def facts(self) -> FunctionFacts:
        returns: List[Value] = []
        copies: List[PointerCopy] = []
        for instr in self.instructions:
            op = _op(instr)
            if op == "MLIL_RET":
                for item in getattr(instr, "src", None) or []:
                    value = self.value(item)
                    if not value.is_unknown and value not in returns and len(returns) < 64:
                        returns.append(value)
            elif op in ("MLIL_STORE", "MLIL_STORE_STRUCT", "MLIL_SET_VAR_FIELD") and \
                    len(copies) < MAX_COPIES_PER_FUNCTION:
                copy = self._copy(instr)
                if copy is not None:
                    copies.append(copy)
        blocks = self.flow.facts_blocks() if self.flow.ok else ()
        return FunctionFacts(self.start, blocks, tuple(returns), tuple(copies))

    def calls(self) -> List[ResolutionCall]:
        if self.mlil is None:
            return []
        self.registry.functions[self.start] = self.func
        records: List[ResolutionCall] = []
        for instr in self.instructions:
            if _op(instr) not in _CALL_OPS:
                continue
            if self._stopping():
                return records  # cancelled: what was found so far
            try:
                record = self.record(instr)
            except Exception as exc:
                log("debug", f"skipped the call at {getattr(instr, 'address', 0):#x}: {exc}")
                continue
            if record is not None:
                records.append(record)
        if self.stopped:
            return records
        try:
            self.registry.facts[self.start] = self.facts()
        except Exception as exc:
            log("debug", f"no function facts for {self.start:#x}: {exc}")
        return records


def scan_function(bv: Any, func: Any, registry: Optional[VariableRegistry] = None,
                  address_names: Optional[Mapping[int, str]] = None) -> List[ResolutionCall]:
    """Every call in ``func``'s MLIL as a :class:`ResolutionCall` (its facts go to ``registry.facts``)."""
    return _FunctionScanner(bv, func, registry if registry is not None else VariableRegistry(),
                            pointer_size(bv), address_names).calls()


# --------------------------------------------------------------------------- type libraries


def _library_cap_text(purpose: str) -> str:
    return f"more than {MAX_TYPE_LIBRARIES} type libraries; only the first {MAX_TYPE_LIBRARIES} were used for {purpose}"


def _type_libraries(bv: Any, notices: Optional[List[str]] = None) -> List[Any]:
    libraries: List[Any] = []
    seen = set()
    sources = [getattr(bv, "type_libraries", None), getattr(getattr(bv, "platform", None), "type_libraries", None)]
    for source in sources:
        try:
            items = list(source or [])
        except Exception:
            continue
        for library in items:
            name = getattr(library, "name", None)
            if isinstance(name, str) and name not in seen:
                if len(libraries) >= MAX_TYPE_LIBRARIES:
                    _cap_notice(notices, _library_cap_text("prototypes and ordinal tables"))
                    return libraries
                seen.add(name)
                libraries.append(library)
    return libraries


def _query_metadata(library: Any, key: str) -> Any:
    try:
        return library.query_metadata(key)
    except Exception:  # KeyError when absent
        return None


def ordinal_tables(bv: Any, problems: Optional[List[str]] = None,
                   notices: Optional[List[str]] = None) -> Dict[str, Dict[int, str]]:
    """Module -> {ordinal: name} from the ``ordinals`` metadata of the view's type libraries.

    The metadata is either the table itself or the name of another metadata
    key holding it (``"ordinals" -> "ordinals_10_0"``).  Entries the tables
    skip are logged at warn level and described in ``problems`` when given.
    """
    tables: Dict[str, Dict[int, str]] = {}
    for library in _type_libraries(bv, notices):
        module = canonical_module(getattr(library, "name", "") or "")
        if not module or module in tables:
            continue
        metadata = _query_metadata(library, "ordinals")
        if isinstance(metadata, str):
            metadata = _query_metadata(library, metadata)
        if metadata is None:
            continue
        found: List[str] = []
        try:
            table = parse_ordinal_table(metadata, found)
        except ParseError as exc:
            log("debug", f"ignoring the ordinal table of {library.name}: {exc}")
            continue
        for message in found:
            note = f"the ordinal table of the type library {module}: {message}"
            log("warn", note)
            if problems is not None:
                problems.append(note)
        if table:
            tables[module] = table
    return tables


def own_exports(bv: Any, notices: Optional[List[str]] = None) -> Dict[int, str]:
    """Ordinal -> name of the analysed binary's own exports (for ordinals resolved in the main module)."""
    found: Dict[int, str] = {}
    for symbol in _capped_symbols(bv, notices, "exports"):
        ordinal = getattr(symbol, "ordinal", 0)
        binding = getattr(getattr(symbol, "binding", None), "name", "")
        if isinstance(ordinal, int) and 0 < ordinal <= 0xFFFF and binding in ("GlobalBinding", "WeakBinding") \
                and _symbol_type_name(symbol) in ("FunctionSymbol", "DataSymbol"):
            name = _symbol_text(symbol)
            if name:
                found.setdefault(ordinal, name)
    return found


#: ``hashLibraries`` entry that selects every type library of the platform.
ALL_LIBRARIES = "*"


def hash_libraries(bv: Any, extra: Sequence[str] = (), notices: Optional[List[str]] = None) -> List[Any]:
    """The type libraries whose export names API hashes are matched against.

    These are the view's own libraries, the platform's libraries named in :data:`PICKER_LIBRARIES`, and the
    platform's libraries named in ``extra`` (the *Hash libraries* setting; ``*`` adds all of them).  At most
    :data:`MAX_TYPE_LIBRARIES` are used; ``notices`` says so when more were selected.
    """
    purpose = "matching API hashes"
    libraries = _picker_libraries(bv, notices, purpose)
    wanted = [str(name).strip() for name in extra if str(name).strip()]
    if not wanted:
        return libraries
    seen = {str(getattr(library, "name", "")) for library in libraries}
    platform = getattr(bv, "platform", None)
    found: List[Any] = []
    if ALL_LIBRARIES in wanted:
        try:
            found = list(itertools.islice(getattr(platform, "type_libraries", None) or [], MAX_TYPE_LIBRARIES + 1))
        except Exception:
            found = []
        if len(found) > MAX_TYPE_LIBRARIES:
            del found[MAX_TYPE_LIBRARIES:]
            _cap_notice(notices, f"the platform has more than {MAX_TYPE_LIBRARIES} type libraries; '*' in Hash "
                                 f"libraries selected only the first {MAX_TYPE_LIBRARIES}")
    finder = getattr(platform, "get_type_libraries_by_name", None)
    if callable(finder):
        for name in wanted:
            if name == ALL_LIBRARIES:
                continue
            matches: List[Any] = []
            for candidate in dict.fromkeys((name, name.lower(), f"{name}.dll", f"{name.lower()}.dll")):
                try:
                    matches = list(finder(candidate) or [])
                except Exception:
                    matches = []
                if matches:
                    break
            if not matches:
                log("warn", f"hash libraries: the platform has no type library named {name}")
            found += matches
    for library in found:
        name = getattr(library, "name", None)
        if isinstance(name, str) and name not in seen:
            if len(libraries) >= MAX_TYPE_LIBRARIES:
                _cap_notice(notices, _library_cap_text(purpose))
                break
            seen.add(name)
            libraries.append(library)
    return libraries


def export_names(bv: Any, extra: Sequence[str] = (), notices: Optional[List[str]] = None) -> Dict[str, List[str]]:
    """Module file name -> export names from the type libraries of :func:`hash_libraries` (matched against
    API hashes).  The limits that drop names are noted in ``notices``."""
    names: Dict[str, List[str]] = {}
    total = 0
    for library in hash_libraries(bv, extra, notices):
        module = str(getattr(library, "name", "") or "")
        if not module:
            continue
        try:
            objects = [str(name) for name in itertools.islice(getattr(library, "named_objects", None) or {},
                                                              MAX_CANDIDATES + 1)]
        except Exception:
            continue
        if len(objects) > MAX_CANDIDATES:
            del objects[MAX_CANDIDATES:]
            _cap_notice(notices, f"hash libraries: {module} has more than {MAX_CANDIDATES} named objects; only the "
                                 f"first {MAX_CANDIDATES} were matched against API hashes")
        total += len(objects)
        if total > MAX_EXPORT_NAMES:
            _cap_notice(notices, f"hash libraries: more than {MAX_EXPORT_NAMES} export names; {module} and the "
                                 f"libraries after it are not searched")
            break
        names[module] = objects
    return names


def _named_object(library: Any, name: str) -> Any:
    try:
        return library.get_named_object(name)
    except Exception:
        return None


class PrototypeCache:
    """Function types of APIs, looked up in the type libraries of the view's platform."""

    def __init__(self, bv: Any) -> None:
        self.bv = bv
        self._cache: Dict[Tuple[str, Optional[str]], Any] = {}
        self._libraries: Optional[List[Any]] = None

    def _platform_libraries(self, module: Optional[str]) -> List[Any]:
        platform = getattr(self.bv, "platform", None)
        finder = getattr(platform, "get_type_libraries_by_name", None)
        found: List[Any] = []
        if module and callable(finder):
            for candidate in (f"{module}.dll", module):
                try:
                    found += list(finder(candidate) or [])
                except Exception:
                    continue
        return found

    def _import(self, library: Any, name: str) -> Any:
        bv = self.bv
        try:
            if library is not None and bv.get_type_library(library.name) is None:
                bv.add_type_library(library)
        except Exception:
            pass
        try:
            imported = bv.import_library_object(name, library) if library is not None else \
                bv.import_library_object(name)
        except Exception:
            imported = None
        if isinstance(imported, tuple):  # older API versions return (library, type)
            imported = imported[-1] if imported else None
        return imported

    def lookup(self, name: str, module: Optional[str] = None) -> Any:
        key = (name, module)
        if key in self._cache:
            return self._cache[key]
        spellings = [name]
        canonical = canonical_api_name(name)
        if canonical and canonical != name:
            spellings.append(canonical)
        # Types are falsy when their width is 0 (function types are): compare with None, never use "or".
        result = self._from_libraries(self._platform_libraries(module), spellings)
        if result is None:
            for spelling in spellings:
                result = self._import(None, spelling)
                if result is not None:
                    break
        if result is None:
            if self._libraries is None:
                self._libraries = sorted(_type_libraries(self.bv), key=lambda lib: str(getattr(lib, "name", "")))
            result = self._from_libraries(self._libraries, spellings)
        if result is None:
            result = self._own_function_type(spellings)
        self._cache[key] = result
        return result

    def _own_function_type(self, spellings: Sequence[str]) -> Any:
        """The type of a function of the analysed binary with that name (its own exports, resolved in the
        main module)."""
        finder = getattr(self.bv, "get_functions_by_name", None)
        if not callable(finder):
            return None
        for spelling in spellings:
            try:
                functions = list(finder(spelling) or [])
            except Exception:
                continue
            for func in functions:
                func_type = getattr(func, "type", None)
                if _is_function_type(func_type):
                    return func_type
        return None

    def _from_libraries(self, libraries: Iterable[Any], spellings: Sequence[str]) -> Any:
        for library in libraries:
            for spelling in spellings:
                found = _named_object(library, spelling)
                if found is not None:
                    imported = self._import(library, spelling)
                    return imported if imported is not None else found
        return None


def _pointer_to(bv: Any, target: Any) -> Any:
    target = target if target is not None else bn.Type.void()
    arch = getattr(bv, "arch", None)
    if arch is not None:
        return bn.Type.pointer(arch, target)
    return bn.Type.pointer(None, target, width=pointer_size(bv))


def _is_function_type(value: Any) -> bool:
    return getattr(getattr(value, "type_class", None), "name", "") == "FunctionTypeClass"


# --------------------------------------------------------------------------- custom resolver detection


def _walk(expr: Any, depth: int = 0) -> Iterator[Any]:
    if depth > MAX_EXPR_DEPTH or not hasattr(expr, "operation"):
        return
    yield expr
    for operand in getattr(expr, "operands", None) or []:
        if isinstance(operand, list):
            for item in operand:
                yield from _walk(item, depth + 1)
        else:
            yield from _walk(operand, depth + 1)


#: Windows loader structures per pointer size: (TEB.ProcessEnvironmentBlock, TEB.NtTib.Self, PEB.Ldr,
#: {offset of a list head in PEB_LDR_DATA: its name}).
_LOADER_LAYOUTS: Dict[int, Tuple[int, int, int, Dict[int, str]]] = {
    8: (0x60, 0x30, 0x18, {0x10: "InLoadOrderModuleList", 0x20: "InMemoryOrderModuleList",
                           0x30: "InInitializationOrderModuleList"}),
    4: (0x30, 0x18, 0x0C, {0x0C: "InLoadOrderModuleList", 0x14: "InMemoryOrderModuleList",
                           0x1C: "InInitializationOrderModuleList"}),
}
#: LDR_DATA_TABLE_ENTRY per pointer size: ({list name: offset of its links in the entry},
#: offsets of the fields a module walk reads: DllBase, FullDllName (+ .Buffer), BaseDllName (+ .Buffer)).
_ENTRY_LAYOUTS: Dict[int, Tuple[Dict[str, int], Tuple[int, ...]]] = {
    8: ({"InLoadOrderModuleList": 0x00, "InMemoryOrderModuleList": 0x10,
         "InInitializationOrderModuleList": 0x20}, (0x30, 0x48, 0x50, 0x58, 0x60)),
    4: ({"InLoadOrderModuleList": 0x00, "InMemoryOrderModuleList": 0x08,
         "InInitializationOrderModuleList": 0x10}, (0x18, 0x24, 0x28, 0x2C, 0x30)),
}
#: Segment base registers that hold the user-mode TEB (Binary Ninja lifts gs:[x] as [gsbase + x]).
_TEB_SEGMENTS = {"gsbase": 8, "gs": 8, "fsbase": 4, "fs": 4}
#: Value kinds followed by :class:`_LoaderWalk` (``_FIELD``: a module entry's DllBase or name, read
#: through a list link).
_SEG, _TEB, _PEB, _LDR, _HEAD, _LINK, _NEXT, _FIELD = range(8)


def _entry_field(size: int, name: str, offset: int) -> bool:
    """Whether ``offset`` past a link of the module list ``name`` is a module entry's DllBase or name."""
    links, fields = _ENTRY_LAYOUTS[size]
    return name in links and offset + links[name] in fields
#: Expression evaluations allowed per function (bounds the def-use walk of :class:`_LoaderWalk`).
MAX_WALK_STEPS = 100_000
#: Deepest expression / variable-definition chain followed by :class:`_LoaderWalk`.
MAX_WALK_DEPTH = 32
_Tag = Tuple[int, int, str, str]  # (kind, pointer size, how the PEB was reached or "", list name or "")


def _walk_key(var: Any) -> Any:
    ident = _var_ident(var)
    name = _var_name(var)
    return (ident, name) if ident is not None or name is not None else None


class _LoaderWalk:
    """Follows the values of one function's MLIL to see whether it walks the loader's module list.

    A value is tagged with what it holds: a TEB segment base (``gsbase``/``fsbase``), the TEB, the PEB read
    through it, ``PEB->Ldr``, a list link of ``PEB_LDR_DATA`` and a link reached by following ``Flink``.
    Variables carry the tags of all their definitions (non-SSA MLIL), so ``e = e->Flink`` loops are followed.
    """

    def __init__(self, instructions: Iterable[Any], size: Optional[int]) -> None:
        self.defs: Dict[Any, List[Any]] = {}
        self.nodes: List[Any] = []
        self.sizes = (size,) if size in _LOADER_LAYOUTS else tuple(_LOADER_LAYOUTS)
        self.steps = 0
        self._var_tags: Dict[Any, Set[_Tag]] = {}
        for instr in instructions:
            if _op(instr) == "MLIL_SET_VAR":
                key = _walk_key(getattr(instr, "dest", None))
                if key is not None:
                    self.defs.setdefault(key, []).append(instr.src)
            for node in _walk(instr):
                if _op(node) in ("MLIL_LOAD", "MLIL_LOAD_STRUCT", "MLIL_ADD"):
                    self.nodes.append(node)

    @staticmethod
    def _split(expr: Any) -> Optional[Tuple[Any, int]]:
        """``(base, offset)`` of an address expression ``base + constant`` (or ``base``)."""
        while _op(expr) in _CAST_OPS:
            expr = expr.src
        if _op(expr) == "MLIL_ADD":
            for base, other in ((expr.left, expr.right), (expr.right, expr.left)):
                if _op(other) in ("MLIL_CONST", "MLIL_CONST_PTR"):
                    return base, int(other.constant)
            return None
        return (expr, 0) if expr is not None else None

    def _step(self, tag: _Tag, offset: int) -> Iterator[_Tag]:
        """The tags of a value loaded from ``offset`` past a value tagged ``tag``."""
        kind, size, origin, name = tag
        peb, self_pointer, ldr, lists = _LOADER_LAYOUTS[size]
        segment = "gs" if size == 8 else "fs"
        if kind == _SEG and offset == peb:
            yield (_PEB, size, f"{segment}:[{peb:#x}]", "")
        elif kind == _SEG and offset == self_pointer:
            yield (_TEB, size, "", "")
        elif kind == _TEB and offset == peb:
            yield (_PEB, size, f"{segment}:[{self_pointer:#x}]->ProcessEnvironmentBlock", "")
        elif kind == _PEB and offset == ldr:
            yield (_LDR, size, origin, "")
        elif kind == _LDR and offset in lists:
            yield (_LINK, size, origin, lists[offset])
        elif kind == _HEAD and offset == 0:
            yield (_LINK, size, origin, name)
        elif kind in (_LINK, _NEXT) and offset == 0:
            yield (_NEXT, size, origin, name)
        elif kind in (_LINK, _NEXT) and _entry_field(size, name, offset):
            yield (_FIELD, size, origin, name)

    def tags(self, expr: Any, depth: int = 0, visiting: frozenset = frozenset()) -> Set[_Tag]:
        self.steps += 1
        if depth > MAX_WALK_DEPTH or self.steps > MAX_WALK_STEPS:
            return set()
        op = _op(expr)
        if op == "MLIL_VAR":
            var = getattr(expr, "src", None)
            segment = _TEB_SEGMENTS.get((_var_name(var) or "").lower())
            if segment is not None:
                return {(_SEG, segment, "", "")}
            key = _walk_key(var)
            if key is None or key in visiting:
                return set()
            if key in self._var_tags:
                return self._var_tags[key]
            found: Set[_Tag] = set()
            for src in self.defs.get(key, [])[:64]:
                found |= self.tags(src, depth + 1, visiting | {key})
            if not visiting:  # inside a cycle the result may still be partial
                self._var_tags[key] = found
            return found
        if op in _CAST_OPS:
            return self.tags(expr.src, depth + 1, visiting)
        if op in ("MLIL_LOAD", "MLIL_LOAD_STRUCT"):
            split = (expr.src, int(expr.offset)) if op == "MLIL_LOAD_STRUCT" else self._split(expr.src)
            if split is None:
                return set()
            base, offset = split
            found = {result for tag in self.tags(base, depth + 1, visiting) for result in self._step(tag, offset)}
            for size in self.sizes:  # PEB->Ldr of a PEB obtained elsewhere (a parameter, a call)
                if offset == _LOADER_LAYOUTS[size][2]:
                    found.add((_LDR, size, "", ""))
            return found
        if op == "MLIL_ADD":
            split = self._split(expr)
            if split is None or split[0] is expr:
                return set()
            base, offset = split
            found = set()
            for kind, size, origin, name in self.tags(base, depth + 1, visiting):
                if kind == _LDR and offset in _LOADER_LAYOUTS[size][3]:
                    found.add((_HEAD, size, origin, _LOADER_LAYOUTS[size][3][offset]))
                elif kind in (_LINK, _NEXT) and _entry_field(size, name, offset):  # &entry->BaseDllName
                    found.add((_FIELD, size, origin, name))
            return found
        return set()

    def verdict(self, has_loop: bool) -> Optional[str]:
        """Why the function looks like a loaded-module walker, or ``None``.

        Reading ``PEB->Ldr`` through the TEB is specific enough on its own.  Without the TEB (the PEB or
        ``Ldr`` comes from a parameter or a call), the ``Ldr`` offset is an ordinary structure offset, so the
        walk must also loop over the ``Flink`` links and read a module entry's ``DllBase`` or name through
        them: a plain linked-list walk at the same offsets reads other fields.
        """
        nexts: Set[str] = set()
        fields: Set[str] = set()
        for node in self.nodes:
            for kind, _size, origin, name in sorted(self.tags(node)):
                if kind not in (_HEAD, _LINK, _NEXT, _FIELD):
                    continue
                if origin:
                    return (f"reads the PEB through the TEB ({origin}) and walks the loader's module list "
                            f"(PEB->Ldr->{name})")
                if kind == _NEXT:
                    nexts.add(name)
                elif kind == _FIELD:
                    fields.add(name)
        chained = sorted(nexts & fields) if has_loop else []
        if chained:
            return f"follows the Flink links of the loader's module list (Ldr->{chained[0]}) in a loop"
        return None


def _has_loop(mlil: Any) -> bool:
    """Whether the MLIL has a back edge (an edge to a block that does not come later)."""
    try:
        for block in itertools.islice(mlil.basic_blocks, MAX_WALKER_BLOCKS + 1):
            for edge in block.outgoing_edges:
                back = getattr(edge, "back_edge", None)
                if back is True or (back is None and edge.target.start <= block.start):
                    return True
    except Exception:
        return False
    return False


def _walker_reason(func: Any) -> Optional[str]:
    """Why ``func`` looks like a hand-written resolver (export directory or loaded-module walk), or ``None``.

    An export-directory walker reads e_lfanew, the export directory and two of its arrays.  A module walker
    must read ``PEB->Ldr`` from a PEB it reads through the TEB (``gs:[0x60]``, ``fs:[0x30]``) and go on to one
    of the loader's module lists, or -- without the TEB read -- follow a module list from ``Ldr`` through its
    ``Flink`` links in a loop; plain reads of fields at the same offsets do not count.  Resolvers are small;
    bigger functions are skipped, and IL that Binary Ninja has not generated yet is only generated for them.
    """
    return _walker_check(func)[0]


def _walker_check(func: Any) -> Tuple[Optional[str], int]:
    """``(reason, instructions examined)``: :func:`_walker_reason` with the work it took (for the search's
    deterministic budget)."""
    try:
        blocks = len(func.basic_blocks)
    except Exception:
        blocks = 0
    if blocks > MAX_WALKER_BLOCKS:
        return None, 0
    mlil = getattr(func, "mlil_if_available", None)
    if mlil is None:
        try:
            mlil = func.mlil
        except Exception:
            return None, 0
    offsets: Set[int] = set()
    instructions: List[Any] = []
    try:
        instructions = list(itertools.islice(mlil.instructions, MAX_WALKER_INSTRUCTIONS))
        for instr in instructions:
            for node in _walk(instr):
                if _op(node) not in ("MLIL_LOAD", "MLIL_LOAD_STRUCT"):
                    continue
                if _op(node) == "MLIL_LOAD_STRUCT":
                    offsets.add(int(node.offset))
                src = getattr(node, "src", None)
                if _op(src) == "MLIL_ADD":
                    for side in (src.left, src.right):
                        if _op(side) in ("MLIL_CONST", "MLIL_CONST_PTR"):
                            offsets.add(int(side.constant))
    except Exception:
        return None, len(instructions)
    work = len(instructions)
    pe_header = 0x3C in offsets
    export_directory = bool(offsets & {0x78, 0x88})
    export_fields = len(offsets & {0x18, 0x1C, 0x20, 0x24}) >= 2
    if pe_header and export_directory and export_fields:
        return ("reads e_lfanew (+0x3C), the export directory (+0x78/+0x88) and its name/ordinal/function arrays",
                work)
    size = getattr(getattr(func, "arch", None), "address_size", None)
    try:
        return _LoaderWalk(instructions, size if isinstance(size, int) else None).verdict(_has_loop(mlil)), work
    except Exception:
        return None, work


def detect_custom_resolvers(bv: Any, exclude: Iterable[int] = (), limit: int = MAX_WALKER_FUNCTIONS,
                            cancelled: Optional[Callable[[], bool]] = None,
                            notices: Optional[List[str]] = None) -> List[Tuple[int, str, str]]:
    """``(address, name, reason)`` of functions that look like hand-written resolvers (see :func:`_walker_reason`).

    The search stops once it has examined :data:`WALKER_WORK` MLIL instructions (the same binary always gives
    the same candidates), or after :data:`WALKER_BUDGET` seconds as a back-stop; a note is added to ``notices``
    when it stops early.
    """
    skip = set(exclude)
    found: List[Tuple[int, str, str]] = []
    try:
        functions = list(itertools.islice(bv.functions or [], limit))
    except Exception:
        return found
    deadline = time.monotonic() + WALKER_BUDGET
    work = 0
    for checked, func in enumerate(functions):
        if cancelled is not None and cancelled():
            break
        if work >= WALKER_WORK:
            if notices is not None:
                notices.append(f"the search for hand-written resolvers stopped after examining {work} MLIL "
                               f"instructions (its work limit is {WALKER_WORK}; {checked} of {len(functions)} "
                               f"functions checked)")
            break
        if time.monotonic() > deadline:
            if notices is not None:
                notices.append(f"the search for hand-written resolvers stopped after {WALKER_BUDGET:.0f} s "
                               f"({checked} of {len(functions)} functions checked)")
            break
        start = getattr(func, "start", None)
        if not isinstance(start, int) or start in skip:
            continue
        reason, spent = _walker_check(func)
        work += spent
        if reason:
            found.append((start, str(getattr(func, "name", "") or f"sub_{start:x}"), reason))
    return found


# --------------------------------------------------------------------------- analysis


@dataclass(frozen=True)
class AnalysisOptions:
    max_wrapper_depth: int = 4
    extra_specs: Mapping[str, ResolverSpec] = field(default_factory=dict)
    max_functions: int = MAX_FUNCTIONS
    table_min_entries: int = 2
    table_max_gap: int = 2
    user_ordinals: Mapping[str, Mapping[int, str]] = field(default_factory=dict)
    detect_custom_resolvers: bool = True
    #: Further platform type libraries searched for hash matches (``*``: all of them).
    hash_libraries: Tuple[str, ...] = ()


@dataclass
class Analysis:
    result: ResolutionResult
    tables: List[PointerTable]
    registry: VariableRegistry
    functions: int = 0
    calls: int = 0
    rounds: int = 0
    truncated: bool = False
    cancelled: bool = False
    function_names: Dict[int, str] = field(default_factory=dict)
    seeds: int = 0
    skipped: List[Tuple[int, str, str]] = field(default_factory=list)
    candidates: List[Tuple[int, str, str]] = field(default_factory=list)
    notices: List[str] = field(default_factory=list)
    round_limit_hit: bool = False
    #: The scan stopped because the call sites reached :attr:`EngineLimits.max_calls`.
    call_limit_hit: bool = False
    #: Type libraries whose export names hashes were matched against (empty: no hash resolver).
    hash_libraries: List[str] = field(default_factory=list)


def _callees(func: Any) -> List[Any]:
    try:
        return [callee for callee in (func.callees or []) if isinstance(getattr(callee, "start", None), int)]
    except Exception:
        return []


def _with_callees(functions: Mapping[int, Any], depth: int, limit: int) -> Dict[int, Any]:
    """``functions`` plus their callees, ``depth`` levels deep (at most ``limit`` functions)."""
    selected = dict(functions)
    frontier = list(functions.values())
    for _level in range(depth):
        following = []
        for func in frontier:
            for callee in _callees(func):
                if callee.start not in selected and len(selected) < limit:
                    selected[callee.start] = callee
                    following.append(callee)
        frontier = following
    return selected


def _skip_reason(func: Any, scanner: _FunctionScanner) -> Optional[str]:
    for attribute, reason in (("too_large", "Binary Ninja skipped it as too large"),
                              ("analysis_skipped", "Binary Ninja skipped its analysis")):
        try:
            if getattr(func, attribute, False) is True:
                return reason + " (Function > Analysis can enable it)"
        except Exception:
            continue
    return scanner.error


def _engine(bv: Any, options: AnalysisOptions, size: int, names: Optional[Dict[str, List[str]]] = None,
            cancelled: Optional[Callable[[], bool]] = None, notices: Optional[List[str]] = None) -> ResolutionEngine:
    tables = ordinal_tables(bv, notices=notices)
    for module, table in options.user_ordinals.items():
        merged = dict(tables.get(module, {}))
        merged.update(table)
        tables[module] = merged
    return ResolutionEngine(ViewMemory(bv), pointer_size=size, big_endian=big_endian(bv), ordinal_tables=tables,
                            extra_specs=options.extra_specs,
                            limits=EngineLimits(max_wrapper_depth=options.max_wrapper_depth),
                            platform=platform_family(bv), export_names=names, own_exports=own_exports(bv, notices),
                            cancelled=cancelled)


def analyze(bv: Any, *, functions: Optional[Sequence[Any]] = None, options: Optional[AnalysisOptions] = None,
            progress: Optional[Callable[[str], None]] = None,
            cancelled: Optional[Callable[[], bool]] = None) -> Analysis:
    """Find and resolve run-time API resolution in ``bv``.

    Without ``functions`` the scan starts at the functions that reference a
    known resolution API and widens to the callers of detected wrappers and
    the users of resolved resolver pointers.  With ``functions`` those are
    scanned together with their callees (up to ``max_wrapper_depth`` levels,
    so that wrappers they call are recognised), and only call sites inside
    the given functions -- and the wrappers and stubs they use -- are
    reported.
    """
    options = options or AnalysisOptions()
    size = pointer_size(bv)
    notices: List[str] = []  # limits that dropped data (the analysis' notices start with them)
    hashing = any(spec.hashing is not None for spec in options.extra_specs.values())
    names = export_names(bv, options.hash_libraries, notices) if hashing else None
    engine = _engine(bv, options, size, names, cancelled, notices)
    address_names = {spec.address: spec.name for spec in options.extra_specs.values() if spec.address is not None}
    registry = VariableRegistry()
    calls: List[ResolutionCall] = []
    scanned: Dict[int, Any] = {}
    expand = functions is None
    requested: Optional[Dict[int, Any]] = None
    seeds: Dict[int, str] = {}
    if expand:
        seeds = resolver_seeds(bv, options.extra_specs, notices)
        pending = functions_referencing(bv, seeds, notices)
    else:
        requested = {func.start: func for func in functions or ()}
        pending = _with_callees(requested, options.max_wrapper_depth, options.max_functions)
    result = ResolutionResult()
    analysis = Analysis(result, [], registry, seeds=len(seeds), hash_libraries=sorted(names or {}), notices=notices)
    followed: Set[int] = set(seeds)
    capped: List[str] = []  # functions with more MLIL instructions than were scanned
    while pending and analysis.rounds < MAX_ROUNDS:
        analysis.rounds += 1
        for start in sorted(pending):
            if start in scanned:
                continue
            if len(scanned) >= options.max_functions:
                analysis.truncated = True
                break
            if cancelled is not None and cancelled():
                analysis.cancelled = True
                break
            func = pending[start]
            if progress is not None:
                progress(f"scanning {getattr(func, 'name', hex(start))} ({len(scanned) + 1} functions)")
            scanner = _FunctionScanner(bv, func, registry, size, address_names, cancelled=cancelled)
            found = scanner.calls()
            if scanner.instructions_capped:
                capped.append(f"{getattr(func, 'name', '') or f'sub_{start:x}'} at {start:#x}")
            reason = _skip_reason(func, scanner)
            if reason and not found:
                analysis.skipped.append((start, str(getattr(func, "name", "") or f"sub_{start:x}"), reason))
            if len(calls) + len(found) > engine.limits.max_calls:
                analysis.truncated = True
                analysis.call_limit_hit = True
                break
            calls.extend(found)
            scanned[start] = func
        if analysis.cancelled or (cancelled is not None and cancelled()):
            analysis.cancelled = True
            break
        try:
            result = engine.resolve(calls, registry.facts.values())
        except AnalysisCancelled:
            analysis.cancelled = True
            break
        if not expand or analysis.truncated or analysis.cancelled:
            break
        follow = {wrapper.addr for wrapper in result.wrappers}
        follow |= {address for address, _name in result.pointer_slots}
        for item in result.resolved:
            if item.dest.kind == DEST_FIELD and item.dest.base is not None and item.dest.base.kind == PARAM \
                    and item.function is not None:
                follow.add(item.function)  # the callers pass the object whose fields are filled here
            spec = lookup_spec(item.name, options.extra_specs)
            if spec is None:
                continue
            if item.dest.kind == DEST_GLOBAL:
                follow.add(item.dest.address)  # type: ignore[arg-type]
            elif item.dest.kind == DEST_FIELD and item.dest.base is not None and item.dest.base.kind == LOAD:
                follow.add(item.dest.base.data)  # type: ignore[arg-type]
        follow -= followed
        followed |= follow
        pending = {start: func for start, func in functions_referencing(bv, follow, notices).items()
                   if start not in scanned}
        if pending and analysis.rounds >= MAX_ROUNDS:
            analysis.round_limit_hit = True
    if cancelled is not None and cancelled():
        analysis.cancelled = True
    if analysis.call_limit_hit:
        analysis.notices.append(f"the scan stopped at {len(calls)} call sites (limit reached: "
                                f"{engine.limits.max_calls}); the results are incomplete")
    elif analysis.truncated:
        analysis.notices.append(f"the scan stopped after {len(scanned)} functions (limit reached: "
                                f"{options.max_functions}); the results are incomplete")
    if analysis.round_limit_hit:
        analysis.notices.append(f"widening stopped after {MAX_ROUNDS} rounds; callers of the wrappers and pointers "
                                f"found in the last round were not scanned")
    if capped:
        shown = ", ".join(capped[:5]) + (", ..." if len(capped) > 5 else "")
        analysis.notices.append(f"{len(capped)} function(s) have more than {MAX_INSTRUCTIONS} MLIL instructions; only "
                                f"the first {MAX_INSTRUCTIONS} of each were scanned ({shown})")
    if requested is not None:
        kept = tuple(item for item in result.resolved if item.function in requested)
        used = {address for item in kept for address in item.via}
        result = dataclasses.replace(
            result,
            resolved=kept,
            unresolved=tuple(item for item in result.unresolved if item.function in requested),
            wrappers=tuple(item for item in result.wrappers if item.addr in used or item.addr in requested),
            stubs=tuple(item for item in result.stubs if item.addr in requested),
            call_targets=tuple(item for item in result.call_targets if item.function in requested))
    analysis.result = result
    try:
        # the caller discards a cancelled run, so the table search is skipped
        analysis.tables = [] if analysis.cancelled else detect_pointer_table(
            result.resolved, pointer_size=size, min_entries=options.table_min_entries,
            max_gap=options.table_max_gap, min_field_entries=1, calls=calls)
    except LimitError as exc:  # too many resolutions to group: keep them, without pointer tables
        analysis.tables = []
        analysis.notices.append(f"no pointer tables were detected: {exc}")
    analysis.functions = len(scanned)
    analysis.calls = len(calls)
    analysis.function_names = {start: str(getattr(func, "name", "")) for start, func in scanned.items()}
    if expand and options.detect_custom_resolvers and not analysis.cancelled:
        known = set(seeds) | {wrapper.addr for wrapper in result.wrappers}
        if progress is not None:
            progress("looking for hand-written resolvers")
        analysis.candidates = detect_custom_resolvers(bv, known, cancelled=cancelled, notices=analysis.notices)
        if cancelled is not None and cancelled():
            analysis.cancelled = True
    return analysis


# --------------------------------------------------------------------------- applying results


@dataclass(frozen=True)
class ApplyOptions:
    min_confidence: float = 0.6
    rename_globals: bool = True
    rename_locals: bool = True
    apply_types: bool = True
    comments: bool = True
    struct_mode: str = "types"
    name_prefix: str = ""
    tags: bool = True
    rename_wrappers: bool = True
    type_call_sites: bool = True

    def __post_init__(self) -> None:
        if self.struct_mode not in STRUCT_MODES:
            raise ValueError(f"struct_mode must be one of {STRUCT_MODES}")


@dataclass
class ApplySummary:
    comments: int = 0
    globals_named: int = 0
    locals_named: int = 0
    typed: int = 0
    typed_void: int = 0
    kept_user_names: int = 0
    shared_skipped: int = 0
    below_threshold: int = 0
    wrappers_commented: int = 0
    wrappers_renamed: int = 0
    stubs_applied: int = 0
    structs_defined: int = 0
    structs_applied: int = 0
    calls_typed: int = 0
    unresolved_commented: int = 0
    tags: int = 0
    not_found: int = 0
    errors: int = 0
    outcomes: Dict[Tuple[int, int], str] = field(default_factory=dict)
    #: Items handled before the user cancelled (``None``: not cancelled) and the items there were in all.
    cancelled_after: Optional[int] = None
    planned: int = 0

    @property
    def cancel_notice(self) -> Optional[str]:
        """The run notice of a cancelled annotation pass (``None`` when it was not cancelled)."""
        if self.cancelled_after is None:
            return None
        return (f"annotating was cancelled after {self.cancelled_after} of {self.planned} items; the rest were not "
                f"applied (their outcome says 'not applied (cancelled)')")

    def describe(self) -> str:
        """The non-zero counters in words (errors first), or a note that nothing changed."""
        parts: List[str] = []
        if self.errors:
            parts.append(f"{self.errors} error(s) (details in the log)")
        named = []
        if self.globals_named:
            named.append(f"{self.globals_named} global(s)")
        if self.locals_named:
            named.append(f"{self.locals_named} variable(s)")
        if named:
            parts.append(" and ".join(named) + " named")
        if self.typed:
            parts.append(f"{self.typed} typed with a prototype")
        if self.typed_void:
            parts.append(f"{self.typed_void} typed as void* (no prototype known)")
        for count, text in ((self.calls_typed, "indirect call(s) typed"), (self.comments, "comment(s)"),
                            (self.unresolved_commented, "unresolved call(s) commented"),
                            (self.tags, "tag(s)"),
                            (self.wrappers_commented, "wrapper(s) commented"),
                            (self.wrappers_renamed, "wrapper(s) renamed"),
                            (self.stubs_applied, "stub(s) renamed and typed")):
            if count:
                parts.append(f"{count} {text}")
        if self.structs_defined:
            applied = f" ({self.structs_applied} applied)" if self.structs_applied else ""
            parts.append(f"{self.structs_defined} structure(s) defined{applied}")
        for count, text in ((self.kept_user_names, "user name(s) kept"),
                            (self.shared_skipped, "reused destination(s) not named"),
                            (self.below_threshold, "below the confidence threshold"),
                            (self.not_found, "destination(s) not found")):
            if count:
                parts.append(f"{count} {text}")
        text = ", ".join(parts) if parts else "nothing was changed"
        if self.cancelled_after is not None:
            text += f" (cancelled after {self.cancelled_after} of {self.planned} items)"
        return text


@contextmanager
def undo_group(bv: Any) -> Iterator[None]:
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    state = begin() if callable(begin) else None
    try:
        yield
    finally:
        commit = getattr(bv, "commit_undo_actions", None)
        if callable(commit):
            commit(state)


_APPLIED_SECTIONS = ("globals", "locals", "types", "data", "calls", "functions", "params", "tags", "local_types",
                     "param_types", "call_types")


class _AppliedRecord(dict):
    """The sections of the record of applied changes (``section -> {key: value}``).

    ``carried`` holds what a newer API Typer stored beyond the sections this build knows (its higher
    ``version`` and any further keys).  :func:`_store_applied` writes it back unchanged, so opening a database
    in an older build never discards the newer build's record of its own changes.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.carried: Dict[str, Any] = {}


def _applied_names(bv: Any) -> _AppliedRecord:
    """What this plugin applied earlier (so that re-runs may update it and the removal command can undo it).

    Missing or malformed records read as empty; a record written by a newer build (a higher ``version``)
    is read section by section as far as this build understands it (see :class:`_AppliedRecord`).
    """
    empty = _AppliedRecord({section: {} for section in _APPLIED_SECTIONS})
    try:
        raw = bv.query_metadata(METADATA_APPLIED)
    except Exception:
        return empty
    try:
        document = parse_json(raw, max_bytes=MAX_APPLIED_BYTES) if isinstance(raw, (str, bytes)) else None
    except ParseError as exc:
        log("warn", f"ignoring malformed {METADATA_APPLIED} metadata: {exc}")
        return empty
    if not isinstance(document, dict) or document.get("format") != APPLIED_FORMAT:
        return empty
    version = document.get("version")
    if isinstance(version, int) and not isinstance(version, bool) and version > APPLIED_VERSION:
        empty.carried = {key: value for key, value in document.items()
                         if key != "format" and key not in _APPLIED_SECTIONS}
        log("info", f"{METADATA_APPLIED} was written by a newer API Typer (version {version}); the parts this "
                    f"build does not know are kept as they are")
    for section in _APPLIED_SECTIONS:
        items = document.get(section)
        if isinstance(items, dict):
            empty[section] = {key: value for key, value in itertools.islice(items.items(), MAX_APPLIED)
                              if isinstance(key, str) and isinstance(value, str) and len(value) <= 1024}
    return empty


def _store_applied(bv: Any, applied: Mapping[str, Mapping[str, str]],
                   carried: Optional[Mapping[str, Any]] = None) -> None:
    """Record ``applied`` (plus what a newer build stored beyond the known sections: ``carried``, by default
    ``applied.carried``)."""
    document: Dict[str, Any] = {"format": APPLIED_FORMAT, "version": APPLIED_VERSION}
    document.update(carried if carried is not None else getattr(applied, "carried", None) or {})
    for section in _APPLIED_SECTIONS:
        items = applied.get(section, {})
        if len(items) > MAX_APPLIED:
            log("warn", f"{METADATA_APPLIED}: {len(items)} {section} entries; only the first {MAX_APPLIED} are "
                        f"recorded (Remove Annotations cannot undo the others)")
        document[section] = dict(itertools.islice(sorted(items.items()), MAX_APPLIED))
    text = json.dumps(document, sort_keys=True, separators=(",", ":"))
    if len(text) > MAX_APPLIED_BYTES:
        # the reader would reject the record and forget every earlier change: keep the previous one instead
        log("warn", f"{METADATA_APPLIED}: the record of the applied changes would exceed {MAX_APPLIED_BYTES} "
                    f"bytes; the previous record is kept (Remove Annotations cannot undo this run's changes)")
        return
    bv.store_metadata(METADATA_APPLIED, text)


def _type_fingerprint(value: Any) -> Optional[str]:
    """A short, stable digest of a type (members included for structures), ``None`` without a type.

    Recorded next to every type API Typer sets, so that a later removal or re-run can tell whether the type is
    still the one it set or was changed by the user since.
    """
    if value is None:
        return None
    try:
        parts = [str(value)]
        members = getattr(value, "members", None)
        if members is not None:
            parts.append(f"width={getattr(value, 'width', '')}")
            parts += [f"{getattr(member, 'offset', '')}:{getattr(member, 'name', '')}:{getattr(member, 'type', '')}"
                      for member in itertools.islice(members, 4096)]
    except Exception:
        return None
    return "t:" + hashlib.sha256("\n".join(parts).encode("utf-8", errors="replace")).hexdigest()[:32]


def _still_ours(recorded: Optional[str], current: Any) -> bool:
    """Whether ``current`` is still the type API Typer recorded as ``recorded``.

    Records of earlier versions hold a kind word instead of a fingerprint: ``pointer`` and ``structure``
    then only check the kind of type.
    """
    if recorded is None or current is None:
        return False
    if recorded.startswith("t:"):
        return _type_fingerprint(current) == recorded
    kind = getattr(getattr(current, "type_class", None), "name", "")
    if recorded == "pointer":
        return kind == "PointerTypeClass"
    if recorded == "structure":
        return kind in ("StructureTypeClass", "NamedTypeReferenceClass")
    return False


def _data_type(bv: Any, address: int) -> Any:
    try:
        variable = bv.get_data_var_at(address)
    except Exception:
        return None
    return getattr(variable, "type", None) if variable is not None else None


def _ours_data(bv: Any, applied: Mapping[str, Mapping[str, str]], address: int) -> bool:
    """Whether the data variable at ``address`` still has the type API Typer gave it."""
    recorded = applied["data"].get(f"{address:x}")
    return recorded is not None and _still_ours(recorded, _data_type(bv, address))


def _may_type_data(bv: Any, applied: Mapping[str, Mapping[str, str]], address: int) -> bool:
    """Whether API Typer may (re)type the data at ``address``: no variable, an automatic one, or its own type."""
    variable = bv.get_data_var_at(address)
    return variable is None or getattr(variable, "auto_discovered", True) or _ours_data(bv, applied, address)


def _define_data(bv: Any, address: int, var_type: Any, applied: Dict[str, Dict[str, str]]) -> None:
    bv.define_user_data_var(address, var_type)
    current = _data_type(bv, address)
    applied["data"][f"{address:x}"] = _type_fingerprint(current if current is not None else var_type) or "pointer"


def _record_local(func: Any, name: str, var_type: Any, applied: Dict[str, Dict[str, str]],
                  section: str = "locals", key: Optional[str] = None) -> None:
    """Record a variable (or parameter) that API Typer named and typed, with the type's fingerprint."""
    key = key or f"{func.start:x}:{name}"
    applied[section][key] = name
    fingerprint = _type_fingerprint(var_type)
    types = "local_types" if section == "locals" else "param_types"
    if fingerprint is not None:
        applied[types][key] = fingerprint
    else:
        applied[types].pop(key, None)


def _ours_local(func: Any, var: Any, key: str, applied: Mapping[str, Mapping[str, str]],
                section: str = "locals") -> bool:
    """Whether the user variable ``var`` is still named (and typed) as API Typer left it."""
    if key not in applied[section] or _var_name(var) != applied[section][key]:
        return False
    recorded = applied["local_types" if section == "locals" else "param_types"].get(key)
    return recorded is None or _still_ours(recorded, getattr(var, "type", None))  # no record: older version


def _call_type(func: Any, address: int) -> Any:
    getter = getattr(func, "get_call_type_adjustment", None)
    try:
        return getter(address) if callable(getter) else None
    except Exception:
        return None


def _set_call_type(func: Any, address: int, prototype: Any, name: str, applied: Dict[str, Dict[str, str]]) -> None:
    func.set_call_type_adjustment(address, prototype)
    key = f"{func.start:x}:{address:x}"
    applied["calls"][key] = name
    current = _call_type(func, address)
    fingerprint = _type_fingerprint(current if current is not None else prototype)
    if fingerprint is not None:
        applied["call_types"][key] = fingerprint


def _function_at(bv: Any, address: Optional[int], registry: Optional[VariableRegistry] = None) -> Any:
    if address is None:
        return None
    func = registry.functions.get(address) if registry is not None else None
    if func is None:
        try:
            func = bv.get_function_at(address)
        except Exception:
            func = None
    return func


def _functions_for(bv: Any, function: Optional[int], call_site: int,
                   registry: Optional[VariableRegistry]) -> List[Any]:
    func = _function_at(bv, function, registry)
    if func is not None:
        return [func]
    try:
        return list(bv.get_functions_containing(call_site) or [])
    except Exception:
        return []


def _comment_at(bv: Any, call_site: int, function: Optional[int], registry: Optional[VariableRegistry],
                line: str) -> None:
    functions = _functions_for(bv, function, call_site, registry)
    for func in functions:
        func.set_comment_at(call_site, merge_comment(func.get_comment_at(call_site), line))
    if not functions:
        bv.set_comment_at(call_site, merge_comment(bv.get_comment_at(call_site), line))


def _tag_at(bv: Any, call_site: int, function: Optional[int], registry: Optional[VariableRegistry], kind: str,
            data: str, applied: Dict[str, Dict[str, str]]) -> bool:
    if bv.get_tag_type(kind) is None:
        bv.create_tag_type(kind, TAG_ICONS[kind])
    done = False
    for func in _functions_for(bv, function, call_site, registry):
        remover = getattr(func, "remove_user_address_tags_of_type", None)
        if callable(remover):
            for other in TAG_ICONS:
                remover(call_site, other)
        func.add_tag(kind, data[:400], call_site)
        applied["tags"][f"{func.start:x}:{call_site:x}"] = kind
        done = True
    return done


def _target_name(item_name: str, options: ApplyOptions) -> str:
    prefix = c_identifier(options.name_prefix, default="") if options.name_prefix else ""
    return f"{prefix}{item_name}"


def _unique_symbol_name(bv: Any, name: str, address: int) -> str:
    try:
        existing = list(bv.get_symbols_by_name(name) or [])
    except Exception:
        existing = []
    if any(getattr(symbol, "address", address) != address for symbol in existing):
        return f"{name}_{address:x}"
    return name


def _type_note(prototype: Any, summary: ApplySummary, applied_type: bool) -> str:
    if not applied_type:
        return "type kept"
    if prototype is not None:
        summary.typed += 1
        return "prototype applied"
    summary.typed_void += 1
    return "typed void*: no prototype known"


#: Names Binary Ninja derives for data from its address (``data_140006010``, ``str_140003000``,
#: ``jump_table_401000``, ...): an identifier ending in ``_<address in hex>``.
_ADDRESS_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*?_([0-9a-fA-F]+)")


def _default_data_name(symbol: Any, address: int) -> bool:
    """Whether ``symbol`` is only an address-derived name for the data at ``address``.

    An auto symbol may carry any such name (analysis and loaders derive them); a user symbol only counts
    when it is the data's own default name ``data_<address>`` (the user reset it): a user's own name that
    happens to end in the address is kept.
    """
    text = _symbol_text(symbol)
    if not getattr(symbol, "auto", True):
        return text.lower() == f"data_{address:x}"
    match = _ADDRESS_NAME.fullmatch(text)
    return match is not None and int(match.group(1), 16) == address


def _replaceable_data_symbol(symbol: Any, address: int, *ours: Optional[str]) -> bool:
    """Whether the name of the data at ``address`` may be replaced.

    Like :func:`_auto_named` for functions, the ``auto`` flag is not enough: names from exports, PDB or
    DWARF debug information and ELF symbol tables are auto symbols too, and they are meaningful.  Only no
    name, an address-derived default name (auto, or set by the user) or one of ``ours`` may be replaced.
    """
    if symbol is None:
        return True
    if _symbol_type_name(symbol) in _NO_RENAME_SYMBOLS:
        return False
    current = _symbol_text(symbol)
    return (bool(current) and current in ours) or _default_data_name(symbol, address)


def _name_global(bv: Any, item: ResolvedAPI, options: ApplyOptions, prototypes: PrototypeCache,
                 applied: Dict[str, Dict[str, str]], summary: ApplySummary, *, force: bool = False) -> str:
    address = item.dest.address
    assert address is not None
    key = f"{address:x}"
    target = _target_name(item.name, options)
    symbol = bv.get_symbol_at(address)
    current = _symbol_text(symbol) if symbol is not None else None
    ours = applied["globals"].get(key)
    if not force and not _replaceable_data_symbol(symbol, address, target, ours):
        summary.kept_user_names += 1
        if getattr(symbol, "auto", False) and _symbol_type_name(symbol) not in _NO_RENAME_SYMBOLS:
            return f"name from the binary kept ({current})"  # export, debug information, symbol table
        return f"user name kept ({current})"
    name = target if current == target else _unique_symbol_name(bv, target, address)
    if current != name:
        bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, address, name))
        summary.globals_named += 1
    applied["globals"][key] = name
    note = "type kept"
    if options.apply_types:
        prototype = prototypes.lookup(item.name, item.module)
        variable = bv.get_data_var_at(address)
        retype = force or variable is None or getattr(variable, "auto_discovered", True) or \
            _ours_data(bv, applied, address)
        if retype:
            _define_data(bv, address, _pointer_to(bv, prototype), applied)
        note = _type_note(prototype, summary, retype)
    return f"named global {name} ({note})"


def _function_variables(func: Any) -> List[Any]:
    try:
        return list(func.vars or [])
    except Exception:
        return []


def _find_variable(func: Any, dest: Dest, registry: Optional[VariableRegistry], function: int) -> Any:
    variable = registry.variables.get((function, dest.var)) if registry is not None else None  # type: ignore
    if variable is not None:
        return variable
    if dest.ident is not None:
        for candidate in _function_variables(func):
            if _var_ident(candidate) == dest.ident:
                return candidate
    getter = getattr(func, "get_variable_by_name", None)
    try:
        return getter(dest.var) if callable(getter) else None
    except Exception:
        return None


def _set_variable(func: Any, variable: Any, var_type: Any, name: str) -> None:
    func.create_user_var(variable, var_type, name)


def _name_local(bv: Any, item: ResolvedAPI, options: ApplyOptions, prototypes: PrototypeCache,
                registry: Optional[VariableRegistry], applied: Dict[str, Dict[str, str]],
                summary: ApplySummary, *, force: bool = False) -> str:
    if item.function is None or item.dest.var is None:
        summary.not_found += 1
        return "destination not found (no function)"
    func = _function_at(bv, item.function, registry)
    variable = _find_variable(func, item.dest, registry, item.function) if func is not None else None
    if func is None or variable is None:
        summary.not_found += 1
        return f"destination not found (variable {item.dest.var})"
    target = c_identifier(_target_name(item.name, options))
    current = _var_name(variable) or ""
    ours = applied["locals"].get(f"{item.function:x}:{current}")
    try:
        user_defined = bool(func.is_var_user_defined(variable))
    except Exception:
        user_defined = False
    if user_defined and current not in (target, ours) and not force:
        summary.kept_user_names += 1
        return f"user name kept ({current})"
    taken = {_var_name(var) for var in _function_variables(func) if not _same_var(var, variable)}
    name, suffix = target, 2
    while name in taken:
        name = f"{target}_{suffix}"
        suffix += 1
    var_type = None
    note = "type kept"
    if options.apply_types:
        prototype = prototypes.lookup(item.name, item.module)
        var_type = _pointer_to(bv, prototype)
        note = _type_note(prototype, summary, True)
    if var_type is None:
        var_type = getattr(variable, "type", None)
    if var_type is None:
        var_type = _pointer_to(bv, None)
    _set_variable(func, variable, var_type, name)
    _record_local(func, name, var_type, applied)
    summary.locals_named += 1
    if options.apply_types and registry is not None:
        for alias in registry.aliases.get((item.function, item.dest.var), []):  # type: ignore[arg-type]
            try:
                if not func.is_var_user_defined(alias):
                    alias_name = _var_name(alias) or name
                    _set_variable(func, alias, var_type, alias_name)
                    _record_local(func, alias_name, var_type, applied)
            except Exception as exc:
                log("debug", f"could not type the copy of {name}: {exc}")
    return f"named variable {name} ({note})"


def _unique_function_name(bv: Any, name: str, address: int, taken: Optional[Dict[str, int]] = None) -> str:
    """``name``, or the first of ``name_2``, ``name_3``, ... that no other function uses.

    ``taken`` (name -> start of the function that has it) caches the names given earlier in the same run, so
    that renaming many functions to the same name does not query Binary Ninja for every candidate again.
    """
    candidate, suffix = name, 2
    while True:
        owner = taken.get(candidate) if taken is not None else None
        if owner is not None:
            clash = owner != address
        else:
            try:
                clash = any(getattr(item, "start", address) != address
                            for item in bv.get_functions_by_name(candidate))
            except Exception:
                clash = False
        if not clash:
            return candidate
        candidate = f"{name}_{suffix}"
        suffix += 1


#: Binary Ninja's default function names (``sub_401000``, and ``j_sub_401000`` for a thunk to one).
_DEFAULT_FUNCTION_NAME = re.compile(r"(?:j_)?sub_[0-9a-fA-F]+")


def _auto_named(func: Any) -> bool:
    """Whether ``func`` still has Binary Ninja's default name (``sub_<address>`` / ``j_sub_<address>``).

    The symbol's ``auto`` flag is not enough: names from exports, ELF symbol tables, PDB or DWARF debug
    information and signature matches are auto symbols too, and they are meaningful.  A user symbol only
    counts when it is the function's own default name (the user reset it).
    """
    name = str(getattr(func, "name", "") or "")
    if not _DEFAULT_FUNCTION_NAME.fullmatch(name):
        return False
    symbol = getattr(func, "symbol", None)
    if symbol is None or getattr(symbol, "auto", True):
        return True
    start = getattr(func, "start", None)
    return isinstance(start, int) and name.lower() == f"sub_{start:x}"


def _rename_function(bv: Any, func: Any, name: str, applied: Dict[str, Dict[str, str]],
                     taken: Optional[Dict[str, int]] = None) -> bool:
    if not _auto_named(func) and applied["functions"].get(f"{func.start:x}") != func.name:
        return False
    name = _unique_function_name(bv, c_identifier(name), func.start, taken)
    if func.name != name:
        bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, func.start, name))
    if taken is not None:
        taken[name] = func.start
    applied["functions"][f"{func.start:x}"] = name
    return True


def _wrapper_name(wrapper: WrapperFunc) -> str:
    if wrapper.api:
        return f"get_{wrapper.api}"
    if wrapper.role == ROLE_LOAD and "name" not in wrapper.param_mapping and wrapper.module:
        return f"get_{wrapper.module}_handle"
    return f"{canonical_api_name(wrapper.inner_func) or wrapper.inner_func}_wrapper"


def _string_type(bv: Any, encoding: str) -> Any:
    arch = getattr(bv, "arch", None)
    target = bn.Type.char() if encoding == ENC_ASCII else bn.Type.wide_char(2)
    if arch is not None:
        return bn.Type.pointer(arch, target, const=True)
    return bn.Type.pointer(None, target, const=True, width=pointer_size(bv))


def _apply_wrapper(bv: Any, wrapper: WrapperFunc, options: ApplyOptions, applied: Dict[str, Dict[str, str]],
                   summary: ApplySummary, taken: Optional[Dict[str, int]] = None) -> None:
    func = bv.get_function_at(wrapper.addr)
    if func is None:
        return
    if options.comments:
        func.comment = merge_comment(getattr(func, "comment", "") or "", wrapper_comment(wrapper))
        summary.wrappers_commented += 1
    if not options.rename_wrappers:
        return
    if _rename_function(bv, func, _wrapper_name(wrapper), applied, taken):
        summary.wrappers_renamed += 1
    index = wrapper.param_mapping.get("name")
    if index is None or wrapper.name_encoding not in (ENC_ASCII, ENC_UTF16) or not options.apply_types:
        return
    try:
        param = list(func.parameter_vars)[index]
    except Exception:
        return
    if func.is_var_user_defined(param):
        return
    param_name = _var_name(param) or f"arg{index + 1}"
    param_type = _string_type(bv, wrapper.name_encoding)
    func.create_user_var(param, param_type, param_name)
    _record_local(func, param_name, param_type, applied, "params", f"{func.start:x}:{index}")


def _apply_stub(bv: Any, stub: StubFunc, options: ApplyOptions, prototypes: PrototypeCache,
                applied: Dict[str, Dict[str, str]], summary: ApplySummary,
                taken: Optional[Dict[str, int]] = None) -> None:
    func = bv.get_function_at(stub.addr)
    if func is None:
        return
    if options.comments:
        func.comment = merge_comment(getattr(func, "comment", "") or "", stub_comment(stub))
    if not options.rename_wrappers:  # the setting covers renaming and typing stubs, as for wrappers
        return
    renamed = _rename_function(bv, func, f"{stub.api}_stub", applied, taken)
    typed = False
    if options.apply_types and not getattr(func, "has_user_type", False):
        prototype = prototypes.lookup(stub.api, stub.module)
        if _is_function_type(prototype):
            func.set_user_type(prototype)
            typed = True
    if renamed or typed:
        summary.stubs_applied += 1


def _define_struct(bv: Any, table: PointerTable, options: ApplyOptions, prototypes: PrototypeCache,
                   registry: Optional[VariableRegistry], applied: Dict[str, Dict[str, str]],
                   summary: ApplySummary) -> bool:
    name = table.default_name
    builder = bn.StructureBuilder.create()
    for offset, _size, entry, member in table.layout():
        if entry is not None:
            prototype = prototypes.lookup(entry.name, entry.module) if options.apply_types else None
            builder.add_member_at_offset(member, _pointer_to(bv, prototype), offset)
        elif member.startswith("unknown_"):
            builder.add_member_at_offset(member, _pointer_to(bv, None), offset)
    builder.width = table.size
    struct_type = bn.Type.structure_type(builder)
    bv.define_user_type(name, struct_type)
    try:
        defined = bv.get_type_by_name(name)
    except Exception:
        defined = None
    applied["types"][name] = _type_fingerprint(defined if defined is not None else struct_type) or "structure"
    summary.structs_defined += 1
    if options.struct_mode != "apply":
        return False
    reference = bn.Type.named_type_from_registered_type(bv, name)
    if table.kind == KIND_GLOBAL:
        if not _may_type_data(bv, applied, table.base):  # type: ignore[arg-type]
            log("info", f"{name} not applied at {table.base:#x}: the data there has a type set by the user")
            return False
        _define_data(bv, table.base, reference, applied)  # type: ignore[arg-type]
        symbol = bv.get_symbol_at(table.base)
        ours = applied["globals"].get(f"{table.base:x}")
        label = f"g_{name}"
        if _replaceable_data_symbol(symbol, table.base, label, ours):  # type: ignore[arg-type]
            label = _unique_symbol_name(bv, label, table.base)  # type: ignore[arg-type]
            bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, table.base, label))
            applied["globals"][f"{table.base:x}"] = label
        summary.structs_applied += 1
        return True
    done = 0
    for scope, base in ((table.function, table.base_value),) + tuple(table.aliases):
        if base is None:
            continue
        try:
            done += _apply_struct_to_base(bv, scope, base, reference, registry, applied)
        except Exception as exc:
            log("warn", f"could not apply {name} to {base.describe()}: {exc}")
    if done:
        summary.structs_applied += 1
    return bool(done)


def _apply_struct_to_base(bv: Any, scope: Optional[int], base: Value, reference: Any,
                          registry: Optional[VariableRegistry], applied: Dict[str, Dict[str, str]]) -> int:
    """Type the variable or global that ``base`` denotes as a pointer to the structure (or as the structure)."""
    pointer = _pointer_to(bv, reference)
    if base.kind in (LOAD, CONST):  # a global holding the object's address, or the object itself
        if not _may_type_data(bv, applied, base.data):  # type: ignore[arg-type]
            return 0
        _define_data(bv, base.data, pointer if base.kind == LOAD else reference, applied)  # type: ignore[arg-type]
        return 1
    targets: List[Tuple[Any, Any, Any]] = []
    if base.kind == CALL and registry is not None:
        for owner, var in registry.holders.get(base.data, []):  # type: ignore[arg-type]
            targets.append((_function_at(bv, owner, registry), var, pointer))
    elif scope is not None:
        func = _function_at(bv, scope, registry)
        if func is None:
            return 0
        if base.kind == PARAM:
            params = list(func.parameter_vars or [])
            if base.data < len(params):  # type: ignore[operator]
                targets.append((func, params[base.data], pointer))  # type: ignore[index]
        elif base.kind in (LOCAL, ADDR_OF):
            var = _find_variable(func, Dest.local(base.data), registry, scope)  # type: ignore[arg-type]
            if var is not None:
                targets.append((func, var, reference if base.kind == ADDR_OF and not base.offset else pointer))
    count = 0
    for func, var, var_type in targets:
        if func is None or var is None or func.is_var_user_defined(var) and \
                not _ours_local(func, var, f"{func.start:x}:{_var_name(var)}", applied):
            continue
        name = _var_name(var) or "api"
        func.create_user_var(var, var_type, name)
        _record_local(func, name, var_type, applied)
        count += 1
    return count


def _typed_slots(result: ResolutionResult, outcomes: Mapping[Tuple[int, int], str]) -> Set[Tuple[str, Any]]:
    """Destinations named and typed in this run (their call sites need no call type adjustment)."""
    typed: Set[Tuple[str, Any]] = set()
    for item in result.resolved:
        status = outcomes.get(item.key, "")
        if not status.startswith("named "):
            continue
        typed.add(("c", item.call_site))  # the call result is held by a named, typed slot
        if item.dest.kind == DEST_GLOBAL:
            typed.add(("g", item.dest.address))
        elif item.dest.kind == DEST_LOCAL:
            typed.add(("l", item.function, item.dest.var))
    return typed


def _type_call_targets(bv: Any, result: ResolutionResult, options: ApplyOptions, prototypes: PrototypeCache,
                       registry: Optional[VariableRegistry], applied: Dict[str, Dict[str, str]],
                       summary: ApplySummary, steps: Optional["_ApplySteps"] = None) -> None:
    typed = _typed_slots(result, summary.outcomes)
    for target in result.call_targets:
        if steps is not None:
            steps.step()
        if target.confidence < options.min_confidence:
            continue
        value = target.target
        if value.kind == LOAD and ("g", value.data) in typed:
            continue
        if value.kind == LOCAL and ("l", target.function, value.data) in typed:
            continue
        if value.kind == CALL and ("c", value.data) in typed:
            continue
        prototype = prototypes.lookup(target.name, target.module)
        if not _is_function_type(prototype):
            continue
        for func in _functions_for(bv, target.function, target.call_site, registry):
            try:
                _set_call_type(func, target.call_site, prototype, target.name, applied)
            except Exception as exc:
                summary.errors += 1
                log("warn", f"could not type the call at {target.call_site:#x}: {exc}")
                continue
            summary.calls_typed += 1
            if options.comments:
                line = f"api-typer: call through a pointer to {target.module + '!' if target.module else ''}" \
                       f"{target.name}, confidence {target.confidence:.2f}"
                func.set_comment_at(target.call_site, merge_comment(func.get_comment_at(target.call_site), line))


def _apply_one(bv: Any, item: ResolvedAPI, options: ApplyOptions, prototypes: PrototypeCache,
               registry: Optional[VariableRegistry], applied: Dict[str, Dict[str, str]],
               summary: ApplySummary) -> str:
    shared = NOTE_SHARED_DEST in item.notes
    kind = item.dest.kind
    if kind == DEST_GLOBAL:
        if not options.rename_globals:
            return "comment only (naming globals is turned off)"
        if shared:
            summary.shared_skipped += 1
            return "comment only (the slot receives several different APIs)"
        return _name_global(bv, item, options, prototypes, applied, summary)
    if kind == DEST_LOCAL:
        if not options.rename_locals:
            return "comment only (naming variables is turned off)"
        if shared:
            summary.shared_skipped += 1
            return "comment only (reused variable: not named; calls through it are typed instead)"
        return _name_local(bv, item, options, prototypes, registry, applied, summary)
    if kind == DEST_FIELD:
        return "comment only (structure field; set Pointer tables to 'apply' to type the object)"
    if kind == DEST_RETURN:
        return "comment only (the function returns the pointer)"
    return "comment only (the pointer is not stored)"


def _below_threshold(item: ResolvedAPI, options: ApplyOptions) -> str:
    """The outcome of a resolution below ``options.min_confidence``."""
    return f"below the confidence threshold ({item.confidence:.2f} < {options.min_confidence:.2f})"


class _ApplyCancelled(Exception):
    """The user cancelled :func:`apply_results` (raised between two items, never inside one)."""


class _ApplySteps:
    """Progress and cancellation of :func:`apply_results`: one :meth:`step` before each item."""

    def __init__(self, total: int, progress: Optional[Callable[[str], None]],
                 cancelled: Optional[Callable[[], bool]]) -> None:
        self.total = total
        self.done = 0
        self._progress = progress
        self._cancelled = cancelled

    def step(self) -> None:
        """Count the next item; raises :class:`_ApplyCancelled` when the user cancelled."""
        if self._cancelled is not None and self._cancelled():
            raise _ApplyCancelled
        if self._progress is not None and self.done % APPLY_PROGRESS_EVERY == 0:
            self._progress(f"item {self.done + 1} of {self.total}")
        self.done += 1


def apply_results(bv: Any, result: ResolutionResult, tables: Sequence[PointerTable] = (),
                  options: Optional[ApplyOptions] = None, registry: Optional[VariableRegistry] = None, *,
                  progress: Optional[Callable[[str], None]] = None,
                  cancelled: Optional[Callable[[], bool]] = None) -> ApplySummary:
    """Write ``result`` into ``bv`` (one undo transaction); see the module docstring.

    ``progress`` receives "item i of N" now and then; when ``cancelled`` returns true the pass
    stops before the next item, keeps what it applied (still one undo step), gives every resolution it did
    not reach the outcome "not applied (cancelled)" (or its below-the-threshold outcome when it is below
    ``min_confidence``) and sets :attr:`ApplySummary.cancelled_after`.
    """
    options = options or ApplyOptions()
    summary = ApplySummary()
    applied = _applied_names(bv)
    prototypes = PrototypeCache(bv)
    outcomes = summary.outcomes
    # count exactly the items _apply_all visits (one step each)
    total = len(result.resolved) + len(result.unresolved) + len(result.wrappers) + len(result.stubs)
    if options.struct_mode != "off":
        total += len(tables)
    if options.type_call_sites and options.apply_types:
        total += len(result.call_targets)
    steps = _ApplySteps(total, progress, cancelled)
    with undo_group(bv):
        try:
            _apply_all(bv, result, tables, options, registry, summary, applied, prototypes, steps)
        except _ApplyCancelled:
            summary.cancelled_after = steps.done
            summary.planned = steps.total
            for item in result.resolved:
                if item.key in outcomes:
                    continue
                if item.confidence < options.min_confidence:  # would have been skipped anyway: say why
                    summary.below_threshold += 1
                    outcomes[item.key] = _below_threshold(item, options)
                else:
                    outcomes[item.key] = "not applied (cancelled)"
            log("warn", summary.cancel_notice or "")
        try:
            _store_applied(bv, applied)
        except Exception as exc:
            log("warn", f"could not record the applied names: {exc}")
    return summary


def _apply_all(bv: Any, result: ResolutionResult, tables: Sequence[PointerTable], options: ApplyOptions,
               registry: Optional[VariableRegistry], summary: ApplySummary, applied: Dict[str, Dict[str, str]],
               prototypes: PrototypeCache, steps: _ApplySteps) -> None:
    """The body of :func:`apply_results` (inside its undo group)."""
    outcomes = summary.outcomes
    by_site: Dict[int, List[ResolvedAPI]] = {}
    for item in result.resolved:
        if item.confidence >= options.min_confidence:
            by_site.setdefault(item.call_site, []).append(item)
    for item in result.resolved:
        steps.step()
        if item.confidence < options.min_confidence:
            summary.below_threshold += 1
            outcomes[item.key] = _below_threshold(item, options)
            continue
        try:
            group = by_site[item.call_site]
            if options.comments and group[0] is item:
                line = table_comment(group) if len(group) > 1 else format_comment(item)
                _comment_at(bv, item.call_site, item.function, registry, line)
                summary.comments += 1
            if options.tags and group[0] is item:
                if _tag_at(bv, item.call_site, item.function, registry, TAG_RESOLVED,
                           ", ".join(entry.qualified_name for entry in group[:8]), applied):
                    summary.tags += 1
            outcomes[item.key] = _apply_one(bv, item, options, prototypes, registry, applied, summary)
        except Exception as exc:  # one bad item must not abort the batch
            summary.errors += 1
            outcomes[item.key] = f"error: {exc}"[:300]
            log("warn", f"could not annotate {item.call_site:#x}: {exc}")
    for unresolved in result.unresolved:
        steps.step()
        try:
            if options.comments:
                _comment_at(bv, unresolved.call_site, unresolved.function, registry,
                            unresolved_comment(unresolved))
                summary.unresolved_commented += 1
            if options.tags and _tag_at(bv, unresolved.call_site, unresolved.function, registry, TAG_UNRESOLVED,
                                        f"{unresolved.resolver}: {unresolved.reason}", applied):
                summary.tags += 1
        except Exception as exc:
            summary.errors += 1
            log("warn", f"could not comment the unresolved call at {unresolved.call_site:#x}: {exc}")
    taken: Dict[str, int] = {}  # function names given in this run -> their function
    for wrapper in result.wrappers:
        steps.step()
        try:
            _apply_wrapper(bv, wrapper, options, applied, summary, taken)
        except Exception as exc:
            summary.errors += 1
            log("warn", f"could not annotate wrapper {wrapper.addr:#x}: {exc}")
    for stub in result.stubs:
        steps.step()
        if stub.confidence < options.min_confidence:
            continue
        try:
            _apply_stub(bv, stub, options, prototypes, applied, summary, taken)
        except Exception as exc:
            summary.errors += 1
            log("warn", f"could not annotate stub {stub.addr:#x}: {exc}")
    if options.struct_mode != "off":
        # the field resolutions by call site (the tables below look up their own call sites only)
        field_items: Dict[int, List[ResolvedAPI]] = {}
        for item in result.resolved:
            if item.dest.kind == DEST_FIELD:
                field_items.setdefault(item.call_site, []).append(item)
        for table in tables:
            steps.step()
            if all(entry.confidence < options.min_confidence for entry in table.entries):
                continue
            try:
                done = _define_struct(bv, table, options, prototypes, registry, applied, summary)
            except Exception as exc:
                summary.errors += 1
                log("warn", f"could not define {table.default_name}: {exc}")
                continue
            if table.kind == KIND_GLOBAL:
                continue
            members = dict(zip((entry.call_site for entry in table.entries), table.member_names()))
            for site, member in members.items():
                for item in field_items.get(site, ()):
                    if outcomes.get(item.key, "").startswith("comment only (structure field"):
                        outcomes[item.key] = (f"applied as {table.default_name}.{member}" if done
                                              else f"comment only (member {member} of the structure "
                                                   f"{table.default_name})")
    if options.type_call_sites and options.apply_types:
        _type_call_targets(bv, result, options, prototypes, registry, applied, summary, steps)


# --------------------------------------------------------------------------- manual naming


@dataclass(frozen=True)
class PointerTarget:
    """What *Name Pointer as API...* names: a global slot, a local variable or the type of one call site."""

    kind: str  # "global", "local" or "call"
    address: int
    function: Optional[int] = None
    var: Optional[str] = None
    description: str = ""


def _readable_data(bv: Any, address: int) -> Optional[str]:
    """``None`` when ``address`` can hold a pointer, else why not."""
    segment = None
    getter = getattr(bv, "get_segment_at", None)
    try:
        segment = getter(address) if callable(getter) else None
    except Exception:
        segment = None
    if callable(getter) and segment is None:
        return f"{address:#x} is not mapped"
    if segment is not None and getattr(segment, "readable", True) is False:
        return f"{address:#x} is not readable"
    try:
        sections = list(bv.get_sections_at(address) or [])
    except Exception:
        sections = []
    code = [section for section in sections
            if getattr(getattr(section, "semantics", None), "name", "") == "ReadOnlyCodeSectionSemantics"]
    if code and bv.get_data_var_at(address) is None:
        return f"{address:#x} is in the code section {getattr(code[0], 'name', '')}"
    # No byte check: zero-initialised slots (.bss) have no file contents but are the usual pointer slots.
    return None


def _instruction_indexes_at(func: Any, mlil: Any, address: int) -> Optional[Set[int]]:
    """Indexes of the MLIL instructions at ``address`` from Binary Ninja's address maps, without walking
    the whole function (this runs on the UI thread); ``None`` when the maps are not available.

    ``MediumLevelILFunction.get_instruction_start`` gives the first instruction at the address and the
    run that follows it; the MLIL mapped from the LLIL at the address adds instructions placed elsewhere.
    """
    starter = getattr(mlil, "get_instruction_start", None)
    if not callable(starter):
        return None
    try:
        start = starter(address)
    except Exception:
        return None
    indexes: Set[int] = set()
    if isinstance(start, int) and start >= 0:
        try:
            count = len(mlil)
            for index in range(start, min(count, start + MAX_INSTRUCTIONS_PER_ADDRESS)):
                if getattr(mlil[index], "address", None) != address:
                    break
                indexes.add(index)
        except Exception:
            pass
    getter = getattr(func, "get_llils_at", None)
    if callable(getter):
        try:
            for llil in itertools.islice(getter(address) or (), MAX_INSTRUCTIONS_PER_ADDRESS):
                for expr in itertools.islice(getattr(llil, "mlils", None) or (), MAX_INSTRUCTIONS_PER_ADDRESS):
                    index = getattr(expr, "instr_index", None)
                    if isinstance(index, int) and index >= 0:
                        indexes.add(index)
        except Exception:
            pass
    return indexes


def _instructions_at(func: Any, address: int) -> List[Any]:
    try:
        mlil = func.mlil
    except Exception:
        return []
    if mlil is None:
        return []
    indexes = _instruction_indexes_at(func, mlil, address)
    if indexes is not None:
        found = []
        for index in sorted(indexes):
            try:
                instr = mlil[index]
            except Exception:
                continue
            if getattr(instr, "address", None) == address:
                found.append(instr)
        return found
    found = []
    try:  # no address lookup in this API: walk the function
        for instr in itertools.islice(mlil.instructions, MAX_INSTRUCTIONS):
            if getattr(instr, "address", None) == address:
                found.append(instr)
    except Exception:
        return found
    return found


def pointer_target(bv: Any, address: int) -> Tuple[Optional[PointerTarget], str]:
    """``(target, explanation)`` for *Name Pointer as API...* invoked at ``address``.

    On data, the target is the pointer slot itself (refused inside code).  On
    an instruction it is the global that the instruction calls through, loads
    or stores, the variable it calls through or assigns, or -- for a call
    through a computed pointer -- the call site's type.
    """
    try:
        functions = list(bv.get_functions_containing(address) or [])
    except Exception:
        functions = []
    if not functions:
        problem = _readable_data(bv, address)
        if problem:
            return None, problem
        return PointerTarget("global", address, description=f"the pointer at {address:#x}"), ""
    func = functions[0]
    scanner = _FunctionScanner(bv, func, VariableRegistry(), pointer_size(bv))
    size_mask = scanner.mask
    for instr in _instructions_at(func, address):
        op = _op(instr)
        if op in _CALL_OPS:
            dest = instr.dest
            if _op(dest) == "MLIL_LOAD" and scanner._constant(dest.src) is not None:
                slot = scanner._constant(dest.src)
                return PointerTarget("global", slot, func.start,  # type: ignore[arg-type]
                                     description=f"the pointer at {slot:#x} that this call goes through"), ""
            if _op(dest) == "MLIL_VAR":
                value = scanner.var_value(dest.src, 1)
                if value.kind == LOAD:
                    return PointerTarget("global", value.data, func.start,  # type: ignore[arg-type]
                                         description=f"the pointer at {value.data:#x} that this call goes "
                                                     f"through"), ""
                name = _var_name(dest.src)
                if name:
                    return PointerTarget("local", address, func.start, name,
                                         f"variable {name} in {func.name}"), ""
            if _op(dest) not in _CONST_OPS:
                return PointerTarget("call", int(instr.address) & size_mask, func.start,
                                     description=f"the call at {address:#x} (its call type)"), ""
        if op in ("MLIL_STORE", "MLIL_STORE_STRUCT"):
            found = scanner._address(instr.dest, int(instr.offset) if op == "MLIL_STORE_STRUCT" else 0)
            if found is not None and found[0] == "const":
                return PointerTarget("global", found[1], func.start,
                                     description=f"the pointer at {found[1]:#x} stored here"), ""
        if op == "MLIL_SET_VAR":
            src = instr.src
            if _op(src) == "MLIL_LOAD" and scanner._constant(src.src) is not None:
                slot = scanner._constant(src.src)
                return PointerTarget("global", slot, func.start,  # type: ignore[arg-type]
                                     description=f"the pointer at {slot:#x} loaded here"), ""
            name = _var_name(instr.dest)
            if name:
                return PointerTarget("local", address, func.start, name, f"variable {name} in {func.name}"), ""
    return None, ("Place the cursor on a pointer variable or on an instruction that uses one (a call through a "
                  "pointer, or a load or store of a global pointer).")


def apply_manual_name(bv: Any, target: Any, name: str, module: Optional[str] = None,
                      options: Optional[ApplyOptions] = None) -> ApplySummary:
    """Name and type ``target`` (a :class:`PointerTarget` or a slot address) as ``name``; the user chose it."""
    options = options or ApplyOptions()
    if isinstance(target, int):
        target = PointerTarget("global", target)
    summary = ApplySummary()
    applied = _applied_names(bv)
    prototypes = PrototypeCache(bv)
    with undo_group(bv):
        if target.kind == "global":
            item = ResolvedAPI(target.address, name, module, 1.0, Dest.global_(target.address), resolver="manual")
            summary.outcomes[item.key] = _name_global(bv, item, options, prototypes, applied, summary, force=True)
        elif target.kind == "local":
            item = ResolvedAPI(target.address, name, module, 1.0, Dest.local(target.var), resolver="manual",
                               function=target.function)
            summary.outcomes[item.key] = _name_local(bv, item, options, prototypes, None, applied, summary,
                                                     force=True)
        else:
            prototype = prototypes.lookup(name, module)
            func = _function_at(bv, target.function)
            if func is None or not _is_function_type(prototype):
                summary.not_found += 1
                summary.outcomes[(target.address, -1)] = "no prototype known: the call type was not changed"
            else:
                _set_call_type(func, target.address, prototype, name, applied)
                summary.calls_typed += 1
                summary.typed += 1
                summary.outcomes[(target.address, -1)] = f"typed call site as {name}"
        _store_applied(bv, applied)
    return summary


# --------------------------------------------------------------------------- removal


@dataclass
class RemovalSummary:
    comments: int = 0
    globals: int = 0
    variables: int = 0
    types: int = 0
    data_vars: int = 0
    call_types: int = 0
    functions: int = 0
    tags: int = 0
    errors: int = 0
    #: Types and variables kept because the user changed them after API Typer set them.
    kept: int = 0

    @property
    def total(self) -> int:
        return (self.comments + self.globals + self.variables + self.types + self.data_vars + self.call_types
                + self.functions + self.tags)

    def describe(self) -> str:
        parts = []
        for count, text in ((self.errors, "error(s) (details in the log)"), (self.comments, "comment(s)"),
                            (self.globals, "global name(s)"), (self.variables, "variable name(s)/type(s)"),
                            (self.data_vars, "data type(s)"), (self.types, "structure type(s)"),
                            (self.call_types, "call type(s)"), (self.functions, "function name(s)"),
                            (self.tags, "tag(s)")):
            if count:
                parts.append(f"{count} {text}")
        text = ", ".join(parts) + " removed" if parts else "nothing to remove"
        if self.kept:
            text += f"; {self.kept} type(s)/variable(s) changed since were kept"
        return text


def planned_removal(bv: Any) -> RemovalSummary:
    """What :func:`remove_annotations` would remove (for the confirmation prompt); counts only."""
    applied = _applied_names(bv)
    plan = RemovalSummary(globals=len(applied["globals"]), variables=len(applied["locals"]) + len(applied["params"]),
                          types=len(applied["types"]), data_vars=len(applied["data"]),
                          call_types=len(applied["calls"]), functions=len(applied["functions"]),
                          tags=len(applied["tags"]))
    plan.comments = sum(1 for _owner, _address, text in _commented(bv) if strip_comment(text) != text)
    return plan


def _commented(bv: Any) -> Iterator[Tuple[Any, int, str]]:
    """``(owner, address, comment)`` of every address comment (owner: a function or the view)."""
    try:
        functions = list(bv.functions or [])
    except Exception:
        functions = []
    for func in functions:
        try:
            comments = dict(func.comments or {})
        except Exception:
            comments = {}
        for address, text in comments.items():
            yield func, address, str(text or "")
    try:
        data_comments = dict(getattr(bv, "address_comments", None) or {})
    except Exception:
        data_comments = {}
    for address, text in data_comments.items():
        yield bv, address, str(text or "")


def remove_annotations(bv: Any) -> RemovalSummary:
    """Undo what API Typer applied (one undo transaction): comments, names, types, call types, tags.

    Names and types are only removed while they are still the ones API Typer
    set: names are compared by text, types (data variables, variables,
    parameters, call types, structures) by the fingerprint recorded when they
    were set.  Prototypes applied to stub functions are kept (Binary Ninja
    cannot restore the previous function type).
    """
    summary = RemovalSummary()
    applied = _applied_names(bv)
    with undo_group(bv):
        for owner, address, text in list(_commented(bv)):
            stripped = strip_comment(text)
            if stripped != text:
                try:
                    owner.set_comment_at(address, stripped)
                    summary.comments += 1
                except Exception as exc:
                    summary.errors += 1
                    log("warn", f"could not clear the comment at {address:#x}: {exc}")
        try:
            functions = list(bv.functions or [])
        except Exception:
            functions = []
        for func in functions:
            text = str(getattr(func, "comment", "") or "")
            stripped = strip_comment(text)
            if stripped != text:
                func.comment = stripped
                summary.comments += 1
        for key, name in applied["globals"].items():
            try:
                address = int(key, 16)
                symbol = bv.get_symbol_at(address)
                if symbol is not None and _symbol_text(symbol) == name and not getattr(symbol, "auto", True):
                    bv.undefine_user_symbol(symbol)
                    summary.globals += 1
            except Exception as exc:
                summary.errors += 1
                log("warn", f"could not remove the name {name}: {exc}")
        for key, recorded in applied["data"].items():
            try:
                address = int(key, 16)
                variable = bv.get_data_var_at(address)
                if variable is None or getattr(variable, "auto_discovered", False):
                    continue  # already gone (or replaced by Binary Ninja's own analysis)
                if not _still_ours(recorded, getattr(variable, "type", None)):
                    summary.kept += 1
                    continue
                bv.undefine_user_data_var(address)
                summary.data_vars += 1
            except Exception as exc:
                summary.errors += 1
                log("warn", f"could not remove the type at {key}: {exc}")
        for section in ("locals", "params"):
            for key, name in applied[section].items():
                try:
                    start_text, _sep, rest = key.partition(":")
                    func = bv.get_function_at(int(start_text, 16))
                    if func is None:
                        continue
                    if section == "params":
                        var = list(func.parameter_vars)[int(rest)]
                    else:
                        var = func.get_variable_by_name(name)
                    if var is None or not func.is_var_user_defined(var):
                        continue
                    if not _ours_local(func, var, key, applied, section):
                        summary.kept += 1
                        continue
                    func.delete_user_var(var)
                    summary.variables += 1
                except Exception as exc:
                    summary.errors += 1
                    log("warn", f"could not reset the variable {name}: {exc}")
        for key in applied["calls"]:
            try:
                start_text, _sep, site = key.partition(":")
                func = bv.get_function_at(int(start_text, 16))
                if func is None:
                    continue
                address = int(site, 16)
                getter = getattr(func, "get_call_type_adjustment", None)
                readable = callable(getter)
                try:
                    current = getter(address) if readable else None
                except Exception:  # unreadable: reset it, as earlier builds did
                    readable, current = False, None
                recorded = applied["call_types"].get(key)
                if readable and current is None:
                    continue  # already reset
                if recorded is not None and current is not None and not _still_ours(recorded, current):
                    summary.kept += 1
                    continue
                func.set_call_type_adjustment(address, None)
                summary.call_types += 1
            except Exception as exc:
                summary.errors += 1
                log("warn", f"could not reset the call type at {key}: {exc}")
        for key, name in applied["functions"].items():
            try:
                func = bv.get_function_at(int(key, 16))
                symbol = getattr(func, "symbol", None) if func is not None else None
                if symbol is not None and func.name == name:
                    bv.undefine_user_symbol(symbol)
                    summary.functions += 1
            except Exception as exc:
                summary.errors += 1
                log("warn", f"could not restore the name of {key}: {exc}")
        for name, recorded in applied["types"].items():
            try:
                current = bv.get_type_by_name(name)
                if current is None:
                    continue
                if not _still_ours(recorded, current):
                    summary.kept += 1
                    continue
                bv.undefine_user_type(name)
                summary.types += 1
            except Exception as exc:
                summary.errors += 1
                log("warn", f"could not remove the type {name}: {exc}")
        for key, kind in applied["tags"].items():
            try:
                start_text, _sep, site = key.partition(":")
                func = bv.get_function_at(int(start_text, 16))
                if func is not None:
                    func.remove_user_address_tags_of_type(int(site, 16), kind)
                    summary.tags += 1
            except Exception as exc:
                summary.errors += 1
                log("warn", f"could not remove the tag at {key}: {exc}")
        try:
            _store_applied(bv, {section: {} for section in _APPLIED_SECTIONS}, applied.carried)
        except Exception as exc:
            log("warn", f"could not reset {METADATA_APPLIED}: {exc}")
    return summary


# --------------------------------------------------------------------------- persistence and candidates


def document_from_analysis(analysis: Analysis, summary: Optional[ApplySummary] = None,
                           meta: Optional[Mapping[str, Any]] = None, *, notices: Optional[Sequence[str]] = None,
                           guidance: Sequence[str] = ()) -> ResultDocument:
    """The results document of a run: what the report shows, so that *Show Last Report* can show it again
    (``notices`` default to the analysis' own)."""
    result = analysis.result
    aliases = tuple((scope, base, canonical[0], canonical[1])
                    for (scope, base), canonical in sorted(table_aliases(analysis.tables).items(),
                                                           key=lambda pair: (pair[0][0] or 0, repr(pair[0][1]))))
    return ResultDocument(result.resolved, result.wrappers, result.unresolved, dict(meta or {}),
                          outcomes=dict(summary.outcomes) if summary is not None else {},
                          function_names=dict(analysis.function_names), stubs=result.stubs,
                          call_targets=result.call_targets, skipped=analysis.skipped,
                          candidates=analysis.candidates,
                          notices=tuple(analysis.notices if notices is None else notices),
                          guidance=tuple(guidance), aliases=aliases)


def store_document(bv: Any, document: ResultDocument) -> str:
    """Save ``document`` in the view's metadata; returns the stored text."""
    text = dump_document(document)
    bv.store_metadata(METADATA_RESULTS, text)
    return text


def clear_results(bv: Any) -> None:
    """Remove the results stored by :func:`store_document` (nothing happens when there are none)."""
    try:
        bv.remove_metadata(METADATA_RESULTS)
    except Exception as exc:
        log("warn", f"cannot remove {METADATA_RESULTS}: {exc}")


def store_results(bv: Any, result: ResolutionResult, meta: Optional[Mapping[str, Any]] = None) -> str:
    """Save ``result`` in the view's metadata; returns the stored document."""
    return store_document(bv, ResultDocument(result.resolved, result.wrappers, result.unresolved, dict(meta or {}),
                                             stubs=result.stubs, call_targets=result.call_targets))


def load_results(bv: Any) -> Optional[ResultDocument]:
    """The results stored by :func:`store_results`, ``None`` when there are none.

    Raises :class:`~.core.errors.ParseError` when the stored document is malformed.
    """
    try:
        raw = bv.query_metadata(METADATA_RESULTS)
    except KeyError:
        return None
    except Exception as exc:  # corrupt metadata: RecursionError for deep arrays, TypeError for unknown types
        raise ParseError(f"{METADATA_RESULTS} metadata is unreadable: {type(exc).__name__}: {exc}") from None
    if not isinstance(raw, (str, bytes)):
        raise ParseError(f"{METADATA_RESULTS} metadata is not a JSON document")
    return loads(raw)


def stored_text(bv: Any) -> Optional[str]:
    try:
        raw = bv.query_metadata(METADATA_RESULTS)
    except Exception:  # KeyError when absent; corrupt metadata reads as absent too
        return None
    return raw if isinstance(raw, str) else None


def _picker_libraries(bv: Any, notices: Optional[List[str]] = None, purpose: str = "the API picker") -> List[Any]:
    """The view's own type libraries plus the platform's libraries for :data:`PICKER_LIBRARIES`.

    Reading every object of every platform library (hundreds on Windows) would stall the UI, so the picker
    only looks at the libraries the binary uses and at the DLLs malware commonly resolves at run time.  At
    most :data:`MAX_TYPE_LIBRARIES` are returned (a warning, and a note in ``notices``, when there are more).
    """
    libraries: List[Any] = []
    seen = set()
    try:
        own = list(getattr(bv, "type_libraries", None) or [])
    except Exception:
        own = []
    finder = getattr(getattr(bv, "platform", None), "get_type_libraries_by_name", None)
    found: List[Any] = []
    if callable(finder):
        for name in PICKER_LIBRARIES:
            try:
                found += list(finder(name) or [])
            except Exception:
                continue
    for library in own + found:
        name = getattr(library, "name", None)
        if isinstance(name, str) and name not in seen:
            seen.add(name)
            libraries.append(library)
    if len(libraries) > MAX_TYPE_LIBRARIES:
        _cap_notice(notices, _library_cap_text(purpose))
    return libraries[:MAX_TYPE_LIBRARIES]


def api_candidate_sources(bv: Any, limit: int = MAX_CANDIDATES) -> Dict[str, List[Tuple[str, Optional[str]]]]:
    """Names for the API picker -> ``(label, module)`` sources: earlier results, resolution APIs, type libraries."""
    sources: Dict[str, List[Tuple[str, Optional[str]]]] = {}
    dropped = [False]  # a name was left out because the limit was reached

    def add(name: object, label: str, module: Optional[str]) -> None:
        text = str(name) if name is not None else ""
        if not text:
            return
        if text not in sources and len(sources) >= limit:
            dropped[0] = True
            return
        entries = sources.setdefault(text, [])
        if (label, module) not in entries and len(entries) < 8:
            entries.append((label, module))

    try:
        document = load_results(bv)
    except ParseError:
        document = None
    for item in (document.resolved if document else ()):
        add(item.name, f"{item.module}, earlier result" if item.module else "earlier result", item.module)
    for spec in BUILTIN_SPECS:
        add(spec.name, "resolution API", None)
    for library in _picker_libraries(bv):
        if len(sources) >= limit:
            dropped[0] = True  # the libraries after this one are not read
            break
        library_name = str(getattr(library, "name", "") or "")
        try:
            objects = getattr(library, "named_objects", None) or {}
            for count, qualified_name in enumerate(objects):
                if count >= limit:
                    dropped[0] = True
                    break
                add(qualified_name, library_name, canonical_module(library_name) or None)
        except Exception:
            continue
    if dropped[0]:
        log("warn", f"API picker: the list stopped at its limit of {limit} names; names of the type libraries "
                    f"after that point are not offered")
    return sources


def api_candidates(bv: Any, limit: int = MAX_CANDIDATES) -> List[str]:
    """Names for the API picker: earlier results, the known resolution APIs and type-library functions."""
    return list(api_candidate_sources(bv, limit))[:limit]


def result_from_document(document: ResultDocument) -> ResolutionResult:
    return ResolutionResult(resolved=document.resolved, wrappers=document.wrappers, unresolved=document.unresolved,
                            stubs=document.stubs, call_targets=document.call_targets)
