"""Plugin registration (settings, commands) and the command implementations."""

from __future__ import annotations

import dataclasses
import functools
import json
import stat
import threading
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import binaryninja as bn

from . import __version__
from . import bn_adapter as adapter
from .core.errors import NewerVersionError, ParseError
from .core.fuzzy_rank import rank_api_matches
from .core.hashes import ALGORITHMS
from .core.normalizer import is_plausible_symbol_name
from .core.ordinals import parse_ordinal_file
from .core.report import results_csv, results_markdown, results_plaintext
from .core.serialize import MAX_DOCUMENT_BYTES, MAX_META_KEYS, ResultDocument, dump_document, loads, \
    merge_documents, relocate_document
from .core.specs import ResolverSpec, format_extra_resolver, parse_extra_resolver, parse_extra_resolvers
from .core.struct_builder import detect_pointer_table

__all__ = [
    "COMMANDS",
    "MENU",
    "SETTINGS",
    "SETTINGS_GROUP",
    "Options",
    "ResolveTask",
    "export_results",
    "import_results",
    "name_pointer",
    "register",
    "remove_annotations",
    "resolve_function",
    "resolve_view",
    "show_last_report",
    "treat_as_resolver",
]

MENU = "API Typer"
SETTINGS_GROUP = "api_typer"
#: File-dialog filters in the Qt syntax that Binary Ninja's file dialogs expect.
EXPORT_FILTER = "API Typer results (*.json);;CSV table (*.csv)"
IMPORT_FILTER = "API Typer results (*.json)"
PICKER_RESULTS = 25
MAX_ORDINAL_FILE_BYTES = 16 * 1024 * 1024
#: Longest function name used as the name= of a 'Treat Function as Resolver...' entry (definitions are limited
#: to 512 characters; addr= binds the entry, the name only describes it).
MAX_LABEL = 256
#: Longest function name shown in a title or a scope (longer names are shortened).
MAX_SHOWN_NAME = 200
#: Longest list of hash library names kept in the stored results (a shortened list says so).
MAX_HASH_LIBRARY_TEXT = 3000

_REGISTERED = False
_NOT_PROJECT_OR_RESOURCE = ["SettingsProjectScope", "SettingsResourceScope"]
#: View -> the background task working on it (one at a time per view).
_RUNNING: Dict[int, Any] = {}
_RUNNING_LOCK = threading.Lock()

NO_SEEDS_GUIDANCE = (
    "No calls to a known resolution API (GetProcAddress, LdrGetProcedureAddress, dlsym, ...) were found. If the "
    "binary uses its own resolver (a PEB walker, a hash resolver, a wrapper whose callees are not recognised), "
    "right-click it and choose API Typer > Treat Function as Resolver..., or declare it under Settings > API Typer "
    "> Additional resolver functions, then run Resolve APIs again.")

SETTINGS: Tuple[Tuple[str, Dict[str, Any]], ...] = (
    ("minConfidence", {
        "title": "Minimum confidence",
        "type": "number",
        "default": 0.6,
        "minValue": 0,
        "maxValue": 1,
        "precision": 2,
        "description": ("Resolutions with a lower confidence (0-1) are reported but not applied. A name read "
                        "directly from a string constant with a known module scores 1.0; an unknown module "
                        "(x0.9), several possible modules (x0.85), each wrapper level (x0.95), a name loaded from "
                        "data (x0.8), a stack string (x0.95), a table loop (x0.85), a hash match (x0.9) and a "
                        "named ordinal (x0.9) lower the score. An ordinal without a known name scores at most 0.5 "
                        "and is therefore only reported at the default threshold."),
    }),
    ("renameGlobals", {
        "title": "Name global pointers",
        "type": "boolean",
        "default": True,
        "description": "Name (and type) global variables that receive a resolved API pointer.",
    }),
    ("renameLocals", {
        "title": "Name local variables",
        "type": "boolean",
        "default": True,
        "description": "Name (and type) local variables that hold a resolved API pointer.",
    }),
    ("applyTypes", {
        "title": "Apply prototypes",
        "type": "boolean",
        "default": True,
        "description": ("Type named pointers as pointers to the API's prototype from the platform's type "
                        "libraries (void* when no prototype is known)."),
    }),
    ("typeCallSites", {
        "title": "Type indirect calls",
        "type": "boolean",
        "default": True,
        "description": ("Give the API's prototype to calls through pointers that could not be named (reused "
                        "variables, structure fields, call results used directly)."),
    }),
    ("addComments", {
        "title": "Add comments",
        "type": "boolean",
        "default": True,
        "description": "Comment every resolution call site, unresolved resolver call and detected wrapper.",
    }),
    ("addTags", {
        "title": "Add tags",
        "type": "boolean",
        "default": True,
        "description": ("Tag resolved call sites ('API Typer') and unresolved ones ('API Typer: unresolved') so "
                        "that the Tags sidebar lists them."),
    }),
    ("renameWrappers", {
        "title": "Rename wrapper and stub functions",
        "type": "boolean",
        "default": True,
        "description": ("Rename wrapper functions (GetProcAddress_wrapper, get_VirtualAlloc, ...) and "
                        "lazy-binding stubs (VirtualAlloc_stub) that still have Binary Ninja's default name "
                        "(sub_401000, j_sub_401000), type the name parameter of wrappers and give stubs the API's "
                        "prototype. Other names are kept: user names and names from exports, symbol tables, "
                        "debug information or signatures. When off, wrappers and stubs are only commented."),
    }),
    ("structMode", {
        "title": "Pointer tables",
        "type": "string",
        "default": "types",
        "enum": ["off", "types", "apply"],
        "enumDescriptions": [
            "Do not create structures for pointer tables.",
            "Define a structure type for every pointer table.",
            ("Define the structure types and apply them: to global tables, and to the globals, variables and "
             "parameters that point to an object whose fields receive API pointers."),
        ],
        "description": "What to do with resolved pointers that are stored side by side (API tables, context "
                       "structures).",
    }),
    ("tableMaxGap", {
        "title": "Pointer table gaps",
        "type": "number",
        "default": 2,
        "minValue": 0,
        "maxValue": 16,
        "description": ("How many unresolved slots may separate two resolved pointers of one global table (they "
                        "become unknown_<offset> members)."),
    }),
    ("tableMinEntries", {
        "title": "Minimum global table size",
        "type": "number",
        "default": 2,
        "minValue": 1,
        "maxValue": 64,
        "description": ("Fewest resolved pointers that make a global table. Fields of one object always form a "
                        "structure, even a single one."),
    }),
    ("maxWrapperDepth", {
        "title": "Maximum wrapper depth",
        "type": "number",
        "default": 4,
        "minValue": 0,
        "maxValue": 8,
        "description": ("How many levels of wrapper functions around GetProcAddress-style APIs are followed "
                        "(0 disables wrapper detection)."),
    }),
    ("namePrefix", {
        "title": "Name prefix",
        "type": "string",
        "default": "",
        "description": "Prefix for the names given to resolved pointers (for example p_). Empty uses the API name.",
    }),
    ("extraResolvers", {
        "title": "Additional resolver functions",
        "type": "array",
        "elementType": "string",
        "default": [],
        "description": (
            "Functions of the binary to treat as resolvers, one per entry (read at the start of each run; "
            "'Treat Function as Resolver...' adds entries for you). Short form Name[:nameArg[:moduleArg"
            "[:encoding]]], arguments counted from 1 as the call's arguments (default 2 and 1, '-' for none). "
            "Examples: 'MyResolve' (like GetProcAddress), 'resolve_api:1:-' (name in arg1, no module), "
            "'LdrLike:2:1:ansi_string'. Key=value form for everything else: 'name=Loader::Resolve, arg=2, "
            "module=1', 'name=get_module, role=load, arg=1, enc=utf16', 'name=by_hash, role=hash, hash=1, "
            "algo=ror13', 'name=sub_401000, addr=0x401000, arg=1' (addr= matches the function even after a "
            "rename). Name matches the current function or symbol name."),
    }),
    ("ordinalFile", {
        "title": "Additional ordinal names",
        "type": "string",
        "default": "",
        "description": ("Path of a JSON file {\"module.dll\": {\"ordinal\": \"Name\", ...}, ...} with export names "
                        "for ordinals (MFC or Visual Basic runtimes, private DLLs, or any library whose type library "
                        "has no ordinal names; no ordinal tables are built in). Its names take precedence over the "
                        "type libraries' ordinal names."),
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
    ("hashLibraries", {
        "title": "Hash libraries",
        "type": "array",
        "elementType": "string",
        "default": [],
        "description": (
            "Further type libraries of the platform whose export names API hashes are matched against, one per "
            "entry (for example amsi.dll, dbgcore.dll, ntoskrnl.exe), or * for all of them (slower). Always "
            "searched: the view's own type libraries and " + str(len(adapter.PICKER_LIBRARIES)) + " common "
            "libraries (" + ", ".join(adapter.PICKER_LIBRARIES) + ")."),
    }),
    ("detectCustomResolvers", {
        "title": "Look for hand-written resolvers",
        "type": "boolean",
        "default": True,
        "description": ("After a whole-binary run, list functions that walk export directories or the loaded-"
                        "module list (likely custom or hash resolvers) in the report."),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Show a report after each run.",
        "ignore": _NOT_PROJECT_OR_RESOURCE,
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


def _load_ordinal_file(path: str, problems: Optional[List[str]] = None) -> Dict[str, Dict[int, str]]:
    """The tables of the ordinal file at ``path``; what was skipped or merged is logged and added to ``problems``."""
    if not path:
        return {}
    try:
        source = Path(path).expanduser()
        status = source.stat()
        if not stat.S_ISREG(status.st_mode):  # a directory, a device (/dev/zero) or a FIFO
            raise ParseError("not a regular file")
        if status.st_size > MAX_ORDINAL_FILE_BYTES:
            raise ParseError(f"larger than {MAX_ORDINAL_FILE_BYTES} bytes")
        with source.open("rb") as handle:  # bounded: the file may have grown since stat()
            data = handle.read(MAX_ORDINAL_FILE_BYTES + 1)
        if len(data) > MAX_ORDINAL_FILE_BYTES:
            raise ParseError(f"larger than {MAX_ORDINAL_FILE_BYTES} bytes")
        found: List[str] = []
        tables = parse_ordinal_file(data, found)
        for message in found:
            note = f"{_key('ordinalFile')}: {path}: {message}"
            adapter.log("warn", note)
            if problems is not None:
                problems.append(note[:1000])
        return tables
    except (OSError, ParseError, MemoryError) as exc:
        adapter.log("warn", f"{_key('ordinalFile')}: cannot use {path}: {exc}")
        return {}


@dataclass(frozen=True)
class Options:
    """Settings in effect for one command."""

    min_confidence: float = 0.6
    rename_globals: bool = True
    rename_locals: bool = True
    apply_types: bool = True
    comments: bool = True
    struct_mode: str = "types"
    max_wrapper_depth: int = 4
    name_prefix: str = ""
    extra_specs: Mapping[str, ResolverSpec] = field(default_factory=dict)
    show_report: bool = True
    tags: bool = True
    rename_wrappers: bool = True
    type_call_sites: bool = True
    table_max_gap: int = 2
    table_min_entries: int = 2
    user_ordinals: Mapping[str, Mapping[int, str]] = field(default_factory=dict)
    detect_custom_resolvers: bool = True
    hash_libraries: Tuple[str, ...] = ()
    #: Path of the ordinal file (the 'Additional ordinal names' setting); read by :meth:`with_files`.
    ordinal_file: str = ""
    #: What reading the ordinal file skipped or merged (shown with the run's notices).
    ordinal_notices: Tuple[str, ...] = ()

    def with_files(self) -> "Options":
        """These options with the ordinal file read (call it in a background task: the file may be large)."""
        if not self.ordinal_file or self.user_ordinals:
            return self
        problems: List[str] = []
        tables = _load_ordinal_file(self.ordinal_file, problems)
        return dataclasses.replace(self, user_ordinals=tables, ordinal_notices=tuple(problems))

    @property
    def apply_options(self) -> adapter.ApplyOptions:
        return adapter.ApplyOptions(min_confidence=self.min_confidence, rename_globals=self.rename_globals,
                                    rename_locals=self.rename_locals, apply_types=self.apply_types,
                                    comments=self.comments, struct_mode=self.struct_mode,
                                    name_prefix=self.name_prefix, tags=self.tags,
                                    rename_wrappers=self.rename_wrappers, type_call_sites=self.type_call_sites)

    @property
    def analysis_options(self) -> adapter.AnalysisOptions:
        return adapter.AnalysisOptions(max_wrapper_depth=self.max_wrapper_depth, extra_specs=self.extra_specs,
                                       table_min_entries=self.table_min_entries, table_max_gap=self.table_max_gap,
                                       user_ordinals=self.user_ordinals,
                                       detect_custom_resolvers=self.detect_custom_resolvers,
                                       hash_libraries=self.hash_libraries)

    @classmethod
    def from_settings(cls, bv: Any = None, *, load_files: bool = True) -> "Options":
        """The settings in effect for ``bv``.  With ``load_files=False`` the ordinal file is not read yet
        (commands read it in their background task, see :meth:`with_files`)."""
        settings = bn.Settings()

        def read(name: str, getter: str, resource: Any = bv) -> Any:
            # An unregistered key would make Binary Ninja return a type default (False, 0, ""), not ours.
            try:
                if not settings.contains(_key(name)):
                    return _DEFAULTS[name]
                return getattr(settings, getter)(_key(name), resource)
            except Exception:  # API difference: fall back to the default
                return _DEFAULTS[name]

        def number(name: str, low: int, high: int) -> int:
            try:
                return min(high, max(low, int(read(name, "get_integer"))))
            except (TypeError, ValueError):
                return int(_DEFAULTS[name])

        try:
            confidence = min(1.0, max(0.0, float(read("minConfidence", "get_double"))))
        except (TypeError, ValueError):
            confidence = float(_DEFAULTS["minConfidence"])
        mode = str(read("structMode", "get_string") or "").strip().lower()
        if mode not in adapter.STRUCT_MODES:
            mode = str(_DEFAULTS["structMode"])
        lines = [str(line) for line in (read("extraResolvers", "get_string_list") or [])]
        specs, errors = parse_extra_resolvers(lines)
        for error in errors:
            adapter.log("warn", f"{_key('extraResolvers')}: {error}")
        # Read without the view: a path stored in a database (resource scope) must never be opened.
        ordinal_file = str(read("ordinalFile", "get_string", None) or "").strip()
        options = cls(
            min_confidence=confidence,
            rename_globals=bool(read("renameGlobals", "get_bool")),
            rename_locals=bool(read("renameLocals", "get_bool")),
            apply_types=bool(read("applyTypes", "get_bool")),
            comments=bool(read("addComments", "get_bool")),
            struct_mode=mode,
            max_wrapper_depth=number("maxWrapperDepth", 0, 8),
            name_prefix=str(read("namePrefix", "get_string") or "").strip(),
            extra_specs=specs,
            show_report=bool(read("showReport", "get_bool")),
            tags=bool(read("addTags", "get_bool")),
            rename_wrappers=bool(read("renameWrappers", "get_bool")),
            type_call_sites=bool(read("typeCallSites", "get_bool")),
            table_max_gap=number("tableMaxGap", 0, 16),
            table_min_entries=number("tableMinEntries", 1, 64),
            detect_custom_resolvers=bool(read("detectCustomResolvers", "get_bool")),
            hash_libraries=tuple(dict.fromkeys(str(line).strip() for line in
                                               (read("hashLibraries", "get_string_list") or [])
                                               if str(line).strip())),
            ordinal_file=ordinal_file,
        )
        return options.with_files() if load_files else options


# --------------------------------------------------------------------------- helpers


def _view_name(bv: Any) -> str:
    filename = str(getattr(getattr(bv, "file", None), "filename", "") or "view")
    return Path(filename.replace("\\", "/")).name or "view"


def _view_key(bv: Any) -> int:
    """Key of the view's file for the one-task-per-view guard.

    Binary Ninja builds a new ``FileMetadata`` wrapper for every command, so the key is the wrapper's hash
    (the address of the core object), not its ``id``.
    """
    file = getattr(bv, "file", None)
    if file is None:
        return id(bv)
    try:
        return hash(file)
    except TypeError:  # an unhashable stand-in
        return id(file)


def _running(bv: Any) -> Optional[Any]:
    with _RUNNING_LOCK:
        task = _RUNNING.get(_view_key(bv))
        if task is not None and getattr(task, "finished", False):
            _RUNNING.pop(_view_key(bv), None)
            return None
        return task


def _release(task: Any) -> None:
    """Forget ``task`` as the one working on its view (when it ends)."""
    with _RUNNING_LOCK:
        if _RUNNING.get(_view_key(task.bv)) is task:
            _RUNNING.pop(_view_key(task.bv), None)


def _tell(text: str, *, error: bool = False) -> None:
    adapter.log("error" if error else "info", text)
    if adapter.ui_enabled():
        adapter.show_message(MENU, text, error=error)


#: Metadata keys API Typer writes itself; they survive when a document's metadata must be cut to the limit.
_OWN_META_KEYS = frozenset({
    "tool", "version", "scope", "functions", "calls", "rounds", "min_confidence", "applied", "table_min_entries",
    "table_max_gap", "hash_library_count", "hash_libraries", "updated", "updated_applied",
    "file", "image_base", "arch", "sha256", "file_size",
})


def _capped_meta(meta: Mapping[str, Any]) -> Dict[str, Any]:
    """``meta`` within :data:`~.core.serialize.MAX_META_KEYS`: foreign keys (from an imported file or older
    results) are dropped, last first, so that storing the document cannot fail on the key count."""
    result = dict(meta)
    excess = len(result) - MAX_META_KEYS
    if excess > 0:
        for key in [key for key in reversed(list(result)) if key not in _OWN_META_KEYS][:excess]:
            del result[key]
    return result


def _store_document(bv: Any, document: ResultDocument) -> None:
    """Store ``document`` as the view's last results; when that fails (it is too large), remove the stored
    results instead, so that an earlier run is never presented as the latest one."""
    try:
        adapter.store_document(bv, document)
    except Exception as exc:  # the annotations are in place; only 'Show Last Report' / export lose out
        adapter.log("warn", f"could not store the results in the view: {exc}")
        adapter.clear_results(bv)
        _tell(f"The results could not be stored in the view ({exc}). The annotations were applied, but no "
              f"earlier results are kept as the last results either.")


BUSY_MESSAGE = "API Typer is still working on this view; wait for it to finish (or cancel it in the status bar)."


def _busy(bv: Any) -> bool:
    if _running(bv) is not None:
        _tell(BUSY_MESSAGE)
        return True
    return False


def _on_main_thread(func: Callable[[], Any]) -> Any:
    """Run ``func`` (a dialog) on the main thread from a background task and return its result."""
    outcome: Dict[str, Any] = {}

    def call() -> None:
        try:
            outcome["value"] = func()
        except BaseException as exc:  # handed back to the task, which reports it
            outcome["error"] = exc

    bn.execute_on_main_thread_and_wait(call)
    if "error" in outcome:
        raise outcome["error"]
    if "value" not in outcome:
        raise RuntimeError("the main thread did not show the dialog")
    return outcome["value"]


def _ask_yes_no(text: str) -> bool:
    """A Yes/No question asked on the main thread (from a background task)."""
    return bool(_on_main_thread(lambda: adapter.ask_yes_no(MENU, text)))


def _stored_document(bv: Any) -> Optional[ResultDocument]:
    """The results stored in ``bv``, or ``None`` (after telling the user) when there are none or they are
    damaged."""
    try:
        document = adapter.load_results(bv)
    except NewerVersionError as exc:
        _tell(f"The stored results were written by a newer version of API Typer; update API Typer to use them "
              f"({exc}).", error=True)
        return None
    except ParseError as exc:
        _tell(f"The stored results are damaged: {exc}", error=True)
        return None
    if document is None:
        _tell("No results stored yet: run 'Resolve APIs' first.")
    return document


def _function_names(bv: Any, document: ResultDocument) -> Dict[int, str]:
    names = dict(document.function_names)
    wanted = {item.function for item in document.resolved if item.function is not None}
    wanted |= {item.function for item in document.unresolved if item.function is not None}
    for address in sorted(wanted - set(names))[:5000]:
        try:
            func = bv.get_function_at(address)
        except Exception:
            func = None
        if func is not None and getattr(func, "name", None):
            names[address] = str(func.name)
    return names


def _context_lines(meta: Mapping[str, Any]) -> List[str]:
    """The report's header lines, rebuilt from the stored metadata."""
    lines = []
    if meta.get("scope"):
        lines.append(f"Scope: {meta['scope']}")
    if meta.get("updated"):
        applied = f" (applied: {meta['updated_applied']})" if meta.get("updated_applied") else ""
        lines.append(f"Last updated by: {meta['updated']}{applied}")
    if isinstance(meta.get("functions"), int):
        detail = []
        if isinstance(meta.get("calls"), int):
            detail.append(f"{meta['calls']} calls")
        if isinstance(meta.get("rounds"), int):
            detail.append(f"{meta['rounds']} rounds")
        lines.append(f"Functions scanned: {meta['functions']}" + (f" ({', '.join(detail)})" if detail else ""))
    if meta.get("applied"):
        lines.append(f"Applied: {meta['applied']}")
    threshold = meta.get("min_confidence")
    if isinstance(threshold, (int, float)) and not isinstance(threshold, bool):
        lines.append(f"Minimum confidence: {threshold:.2f}")
    if meta.get("file"):
        lines.append(f"File: {meta['file']}" + (f" (SHA-256 {meta['sha256']})" if meta.get("sha256") else ""))
    hashed = _hash_line(meta)
    if hashed:
        lines.append(hashed)
    return lines


def _hash_line(meta: Mapping[str, Any]) -> Optional[str]:
    """The report line that says which type libraries hashes were matched against."""
    count = meta.get("hash_library_count")
    if not isinstance(count, int) or isinstance(count, bool):
        return None
    names = str(meta.get("hash_libraries") or "")
    return (f"Hashes matched against the export names of {count} type librar{'y' if count == 1 else 'ies'}"
            f"{': ' + names if names else ''} (Settings > API Typer > Hash libraries adds others)")


def _shortened_list(names: Sequence[str], limit: int) -> str:
    """``names`` joined with commas, at most ``limit`` characters; a shortened list ends with a marker that
    says how many names it leaves out."""
    text = ", ".join(names)
    if len(text) <= limit:
        return text
    kept: List[str] = []
    length = 0
    for name in names:
        marker = f", ... ({len(names) - len(kept)} more not listed)"
        addition = len(name) + (2 if kept else 0)
        if length + addition + len(marker) > limit:
            break
        kept.append(name)
        length += addition
    return ", ".join(kept) + f"{', ' if kept else ''}... ({len(names) - len(kept)} more not listed)"


def _table_setting(meta: Mapping[str, Any], key: str, low: int, high: int, default: int) -> int:
    value = meta.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and low <= value <= high:
        return value
    return default


def _run_notices(analysis: adapter.Analysis) -> List[str]:
    """The warnings of a run (an incomplete scan, the round limit, the custom-resolver time limit)."""
    notices = list(analysis.notices)
    if analysis.truncated and not any("limit reached" in notice for notice in notices):
        notices.append(f"the scan stopped after {analysis.functions} functions (limit reached); the results are "
                       f"incomplete")
    return notices


def _min_confidence(meta: Mapping[str, Any], options: Options) -> float:
    value = meta.get("min_confidence")
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0.0 <= value <= 1.0:
        return float(value)
    return options.min_confidence


# --------------------------------------------------------------------------- background task


class ResolveTask(bn.BackgroundTaskThread):
    """Resolve, apply and report in the background."""

    def __init__(self, bv: Any, functions: Optional[Sequence[Any]] = None, title: str = "",
                 scope: str = "binary", options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: resolving APIs", True)
        self.bv = bv
        self.functions = list(functions) if functions is not None else None
        self.title = title or f"{MENU}: {_view_name(bv)}"
        self.scope = scope
        self.options = options or Options.from_settings(bv, load_files=False)  # the files are read in run()
        self.analysis: Optional[adapter.Analysis] = None
        self.summary: Optional[adapter.ApplySummary] = None
        self.completed = False
        self.error: Optional[str] = None

    def _report_progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _is_cancelled(self) -> bool:
        return bool(getattr(self, "cancelled", False))

    def run(self) -> None:
        try:
            self._run()
        except Exception as exc:
            self.error = str(exc) or type(exc).__name__
            adapter.log("error", f"API resolution failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, f"Resolution failed: {self.error}. The details are in the log.",
                                     error=True)
        finally:
            _release(self)

    def _wait_for_analysis(self) -> bool:
        """Wait (cancellably) for Binary Ninja's analysis; ``False`` when the user cancelled meanwhile."""
        return adapter.wait_for_analysis(self.bv, progress=self._report_progress, cancelled=self._is_cancelled)

    def _meta(self, analysis: adapter.Analysis, summary: adapter.ApplySummary) -> Dict[str, Any]:
        meta: Dict[str, Any] = {"tool": "api-typer", "version": __version__, "scope": self.scope,
                                "functions": analysis.functions, "calls": analysis.calls, "rounds": analysis.rounds,
                                "min_confidence": self.options.min_confidence, "applied": summary.describe(),
                                "table_min_entries": self.options.table_min_entries,
                                "table_max_gap": self.options.table_max_gap}
        if analysis.hash_libraries:
            meta["hash_library_count"] = len(analysis.hash_libraries)
            meta["hash_libraries"] = _shortened_list(analysis.hash_libraries, MAX_HASH_LIBRARY_TEXT)
        meta.update(adapter.view_identity(self.bv))
        return meta

    def _store(self, document: ResultDocument) -> None:
        stored = document
        if self.functions is not None:
            try:
                old = adapter.load_results(self.bv)
            except NewerVersionError as exc:  # this build cannot merge into them
                adapter.log("warn", f"replacing the stored results of a newer API Typer: {exc}")
                old = None
            except ParseError as exc:
                adapter.log("warn", f"replacing the damaged stored results: {exc}")
                old = None
            if old is not None:
                meta = dict(old.meta)
                meta["updated"] = self.scope
                meta["updated_applied"] = document.meta.get("applied", "")
                stored = merge_documents(old, document, functions=[func.start for func in self.functions],
                                         meta=_capped_meta(meta))
        _store_document(self.bv, stored)

    def _run(self) -> None:
        options = self.options = self.options.with_files()
        if not self._wait_for_analysis():
            adapter.log("warn", "cancelled while waiting for Binary Ninja's analysis; nothing was annotated")
            return
        analysis = adapter.analyze(self.bv, functions=self.functions, options=options.analysis_options,
                                   progress=self._report_progress, cancelled=self._is_cancelled)
        self.analysis = analysis
        if analysis.cancelled or self._is_cancelled():
            adapter.log("warn", "cancelled; nothing was annotated")
            return
        result = analysis.result
        annotating = f"{MENU}: annotating {len(result.resolved)} resolutions"
        self.progress = annotating
        self.summary = adapter.apply_results(self.bv, result, analysis.tables, options.apply_options,
                                             analysis.registry,
                                             progress=lambda text: setattr(self, "progress", f"{annotating} ({text})"),
                                             cancelled=self._is_cancelled)
        notices = _run_notices(analysis) + list(options.ordinal_notices)
        if self.summary.cancel_notice:
            notices.insert(0, self.summary.cancel_notice)
        guidance = [NO_SEEDS_GUIDANCE] if self.functions is None and analysis.seeds == 0 else []
        meta = self._meta(analysis, self.summary)
        document = adapter.document_from_analysis(analysis, self.summary, meta, notices=notices, guidance=guidance)
        self._store(document)
        adapter.log("info", f"{self.title}: {len(result.resolved)} resolved, {len(result.unresolved)} unresolved, "
                            f"{len(result.wrappers)} wrappers in {analysis.functions} functions; "
                            f"{self.summary.describe()}")
        for notice in notices:
            adapter.log("warn", notice)
        if options.show_report:
            context = [f"Scope: {self.scope}",
                       f"Functions scanned: {analysis.functions} ({analysis.calls} calls, {analysis.rounds} rounds)",
                       f"Applied: {self.summary.describe()}",
                       f"Minimum confidence: {options.min_confidence:.2f}"]
            hashed = _hash_line(meta)
            if hashed:
                context.append(hashed)
            if self.functions is not None:
                context.append("The stored results of earlier runs were updated with this function's entries "
                               "(Show Last Report shows all of them).")
            kwargs = dict(title=self.title, tables=analysis.tables, context=context,
                          min_confidence=options.min_confidence, names=analysis.function_names,
                          outcomes=self.summary.outcomes, notices=notices, skipped=analysis.skipped,
                          candidates=analysis.candidates, guidance=guidance)
            adapter.show_report(self.bv, self.title, results_markdown(result, **kwargs),
                                results_plaintext(result, **kwargs))
        self.completed = True


class _CommandTask(bn.BackgroundTaskThread):
    """The work of one command in the background (dialogs are shown on the main thread).

    ``result`` holds what the command produced, ``None`` when it stopped early (nothing stored, a dialog
    cancelled, the task cancelled).
    """

    #: Name used in the log when the command fails.
    command = "command"

    def __init__(self, bv: Any, progress: str) -> None:
        super().__init__(f"{MENU}: {progress}", True)
        self.bv = bv
        self.result: Any = None
        self.error: Optional[str] = None

    def _is_cancelled(self) -> bool:
        return bool(getattr(self, "cancelled", False))

    def _stopped(self, what: str) -> bool:
        """Whether the user cancelled the task (logged with what was not done)."""
        if self._is_cancelled():
            adapter.log("warn", f"cancelled; {what}")
            return True
        return False

    def _work(self) -> Any:  # pragma: no cover - every command overrides it
        raise NotImplementedError

    def run(self) -> None:
        try:
            self.result = self._work()
        except Exception as exc:
            self.error = str(exc) or type(exc).__name__
            adapter.log("error", f"{self.command} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, f"{exc} (details in the log)", error=True)
        finally:
            _release(self)


def _start(task: Any) -> Optional[Any]:
    """Start ``task`` unless another task is working on its view (that one must finish first)."""
    with _RUNNING_LOCK:
        current = _RUNNING.get(_view_key(task.bv))
        if current is not None and not getattr(current, "finished", False):
            busy = True
        else:
            busy = False
            _RUNNING[_view_key(task.bv)] = task
    if busy:
        _tell(BUSY_MESSAGE)
        return None
    task.start()
    return task


# --------------------------------------------------------------------------- commands


def resolve_view(bv: Any) -> Optional[ResolveTask]:
    """Command: resolve every run-time API resolution reachable from the known resolver APIs."""
    return _start(ResolveTask(bv, None, f"{MENU}: {_view_name(bv)}", "binary",
                              Options.from_settings(bv, load_files=False)))


def resolve_function(bv: Any, func: Any) -> Optional[ResolveTask]:
    """Command: resolve the calls in one function."""
    name = str(func.name)
    shown = name if len(name) <= MAX_SHOWN_NAME else name[:MAX_SHOWN_NAME] + "..."  # metadata text is limited
    return _start(ResolveTask(bv, [func], f"{MENU}: {shown}", f"function {shown} at {func.start:#x}",
                              Options.from_settings(bv, load_files=False)))


def _picker_entries(bv: Any, query: str) -> List[Tuple[str, str, Optional[str]]]:
    """``(label, API name, module)`` choices for ``query``: one per API and source, best matches first."""
    sources = adapter.api_candidate_sources(bv)
    entries: List[Tuple[str, str, Optional[str]]] = []
    for name, _score in rank_api_matches(query, list(sources), limit=PICKER_RESULTS):
        for label, module in sources.get(name, [("", None)]):
            entries.append((f"{name}  ({label})" if label else name, name, module))
            if len(entries) >= PICKER_RESULTS:
                return entries
    return entries


class _NamePointerTask(_CommandTask):
    """Rank the API names matching the query, let the user pick one and apply it (``result``: the name)."""

    command = "name_pointer"

    def __init__(self, bv: Any, target: adapter.PointerTarget, query: str, options: Options) -> None:
        super().__init__(bv, f"finding APIs matching {query[:40]!r}")
        self.target = target
        self.query = query
        self.options = options

    def _work(self) -> Optional[str]:
        query = self.query
        entries = _picker_entries(self.bv, query)
        if not entries:
            _tell(f"No known API matches {query!r}.")
            return None
        labels = [label for label, _n, _m in entries]
        choice = _on_main_thread(lambda: adapter.ask_choice(f"APIs matching {query!r} (module in brackets)", MENU,
                                                            labels))
        if choice is None or self._stopped("nothing was named"):
            return None
        _label, name, module = entries[choice]
        summary = adapter.apply_manual_name(self.bv, self.target, name, module, options=self.options.apply_options)
        outcome = "; ".join(summary.outcomes.values()) or summary.describe()
        _tell(f"{self.target.description}: {outcome}.")
        return name


def name_pointer(bv: Any, address: int) -> Optional[_NamePointerTask]:
    """Command: fuzzy-search an API and assign its name and prototype to the pointer under the cursor.

    The candidate names are collected and ranked in a background task (the task's ``result`` is the name
    applied, ``None`` when nothing was).
    """
    if _busy(bv):
        return None
    target, problem = adapter.pointer_target(bv, address)
    if target is None:
        _tell(problem)
        return None
    query = adapter.ask_text(f"API to assign to {target.description} (fuzzy search, for example 'valloc'):",
                             f"{MENU}: name {target.description}")
    if not query:
        return None
    return _start(_NamePointerTask(bv, target, query, Options.from_settings(bv, load_files=False)))


_ROLE_CHOICES = (
    ("Resolves an API by name, like GetProcAddress", "resolve"),
    ("Resolves an API by hash (export-directory walker)", "hash"),
    ("Loads or finds a module, like LoadLibrary / GetModuleHandle", "load"),
)
_ENCODING_CHOICES = (
    ("char* (ASCII / UTF-8)", "ascii"),
    ("wchar_t* (UTF-16)", "utf16"),
    ("ANSI_STRING*", "ansi_string"),
    ("UNICODE_STRING*", "unicode_string"),
)


def _argument_choices(func: Any, none_label: Optional[str] = None) -> List[str]:
    try:
        count = len(list(func.parameter_vars or []))
    except Exception:
        count = 0
    choices = [none_label] if none_label else []
    return choices + [f"arg{index}" for index in range(1, max(count, 4) + 1)]


def treat_as_resolver(bv: Any, func: Any) -> Optional[str]:
    """Command: declare ``func`` as a resolver (or loader) and add it to the 'Additional resolver functions'."""
    role_index = adapter.ask_choice(f"What does {func.name} do?", f"{MENU}: treat {func.name} as a resolver",
                                    [label for label, _role in _ROLE_CHOICES])
    if role_index is None:
        return None
    role = _ROLE_CHOICES[role_index][1]
    # addr= makes the entry match this function whatever it is called later; names the grammar cannot express
    # (C++ operators, for example) and names too long for a definition are replaced by the address-based
    # default name
    name = str(func.name)
    label = name if is_plausible_symbol_name(name) and len(name) <= MAX_LABEL else f"sub_{func.start:x}"
    parts = [f"name={label}", f"addr={func.start:#x}"]
    if role == "hash":
        argument = adapter.ask_choice("Which argument is the hash?", MENU, _argument_choices(func))
        if argument is None:
            return None
        algorithms = sorted(ALGORITHMS)
        algorithm = adapter.ask_choice("Hash algorithm (see the README for the variants)", MENU, algorithms)
        if algorithm is None:
            return None
        module = adapter.ask_choice("Which argument is the module handle (or none)?", MENU,
                                    _argument_choices(func, "none"))
        if module is None:
            return None
        parts += ["role=hash", f"hash={argument + 1}", f"algo={algorithms[algorithm]}",
                  f"module={module if module else '-'}"]
    else:
        label = "module name" if role == "load" else "API name"
        argument = adapter.ask_choice(f"Which argument is the {label}?", MENU, _argument_choices(func))
        if argument is None:
            return None
        encoding = adapter.ask_choice(f"How is the {label} passed?", MENU, [text for text, _enc in _ENCODING_CHOICES])
        if encoding is None:
            return None
        parts += [f"role={role}", f"arg={argument + 1}", f"enc={_ENCODING_CHOICES[encoding][1]}"]
        if role == "resolve":
            module = adapter.ask_choice("Which argument is the module handle (or none)?", MENU,
                                        _argument_choices(func, "none"))
            if module is None:
                return None
            if module == argument + 1:
                _tell("The module and the name cannot be the same argument.", error=True)
                return None
            parts.append(f"module={module if module else '-'}")
    try:
        entry = format_extra_resolver(parse_extra_resolver(", ".join(parts)))
    except ParseError as exc:
        _tell(f"Cannot declare {func.name}: {exc}", error=True)
        return None
    settings = bn.Settings()
    key = _key("extraResolvers")
    try:
        existing = [str(line) for line in (settings.get_string_list(key, bv) or [])]
    except Exception:
        existing = []
    kept = []
    for line in existing:
        try:
            if parse_extra_resolver(line).address == func.start:
                continue
        except ParseError:
            pass
        kept.append(line)
    if not settings.set_string_list(key, kept + [entry], bv, bn.SettingsScope.SettingsResourceScope):
        _tell(f"Could not update {key}; add this entry by hand: {entry}", error=True)
        return None
    adapter.log("info", f"{key} (this file): added {entry}")
    if adapter.ask_yes_no(MENU, f"{func.name} is now treated as a resolver for this file:\n{entry}\n\n"
                                f"Run Resolve APIs now?"):
        resolve_view(bv)
    return entry


def _stored_tables(bv: Any, document: ResultDocument, options: Options) -> List[Any]:
    """The pointer tables of a stored document, grouped as in the run that stored it (its table settings and
    merged objects; the current settings only for documents that do not record them)."""
    return detect_pointer_table(
        document.resolved, pointer_size=adapter.pointer_size(bv),
        min_entries=_table_setting(document.meta, "table_min_entries", 1, 64, options.table_min_entries),
        max_gap=_table_setting(document.meta, "table_max_gap", 0, 16, options.table_max_gap),
        min_field_entries=1, aliases=document.alias_map)


def _result_report(bv: Any, title: str, document: ResultDocument, options: Options) -> Tuple[str, str]:
    """The report of a stored document: the same sections, warnings and advice as after the run."""
    result = adapter.result_from_document(document)
    kwargs = dict(title=title, tables=_stored_tables(bv, document, options), context=_context_lines(document.meta),
                  min_confidence=_min_confidence(document.meta, options), names=_function_names(bv, document),
                  outcomes=dict(document.outcomes) or None, notices=document.notices, skipped=document.skipped,
                  candidates=document.candidates, guidance=document.guidance)
    return results_markdown(result, **kwargs), results_plaintext(result, **kwargs)


class _ReportTask(_CommandTask):
    """Rebuild and show the report of the stored results (``result``: the Markdown report)."""

    command = "show_last_report"

    def __init__(self, bv: Any, options: Options) -> None:
        super().__init__(bv, "building the report of the stored results")
        self.options = options

    def _work(self) -> Optional[str]:
        bv = self.bv
        document = _stored_document(bv)
        if document is None:
            return None
        title = f"{MENU}: last results for {_view_name(bv)}"
        markdown, plaintext = _result_report(bv, title, document, self.options)
        if self._stopped("the report is not shown"):
            return None
        adapter.show_report(bv, title, markdown, plaintext)
        return markdown


def show_last_report(bv: Any) -> Optional[_ReportTask]:
    """Command: show the report of the results stored in this view (built in a background task)."""
    return _start(_ReportTask(bv, Options.from_settings(bv, load_files=False)))


class _ExportTask(_CommandTask):
    """Write the stored results to the file the user chooses (``result``: its path)."""

    command = "export_results"

    def __init__(self, bv: Any) -> None:
        super().__init__(bv, "exporting the stored results")

    def _work(self) -> Optional[str]:
        bv = self.bv
        document = _stored_document(bv)
        if document is None:
            return None
        scope = str(document.meta.get("scope") or "stored results")
        stem = Path(_view_name(bv)).stem or "results"
        prompt = f"Export API Typer results ({scope}, {len(document.resolved)} resolutions)"
        path = _on_main_thread(lambda: adapter.ask_save_path(prompt, EXPORT_FILTER, f"{stem}.api-typer.json"))
        if path is None or self._stopped("nothing was written"):
            return None
        lowered = path.lower()
        if lowered.endswith(".csv"):
            text = results_csv(document.resolved, names=_function_names(bv, document), outcomes=document.outcomes)
        else:
            if not lowered.endswith(".json"):
                path += ".json"
            text = dump_document(document)
        Path(path).write_text(text, encoding="utf-8")
        _tell(f"Wrote {len(document.resolved)} resolutions to {path}.")
        return path


def export_results(bv: Any) -> Optional[_ExportTask]:
    """Command: save the stored results as JSON (re-importable) or CSV (for a spreadsheet)."""
    return _start(_ExportTask(bv))


def _confirm_import(bv: Any, document: ResultDocument, path: str,
                    identity: Mapping[str, Any]) -> Optional[ResultDocument]:
    """The document to apply after the identity check against ``identity`` (the view's, see
    :func:`~.bn_adapter.view_identity`) and the user's confirmation, or ``None``."""
    verdict, explanation, delta = adapter.compare_identity(document.meta, identity)
    count = len(document.resolved)
    if verdict == "different":
        if not _ask_yes_no(f"{explanation}\n\nApplying it would rename and retype unrelated addresses. Apply the "
                           f"{count} resolutions anyway?"):
            adapter.log("warn", f"not applied: {explanation}")
            return None
    elif verdict == "rebased":
        if not _ask_yes_no(f"{explanation}\n\nMove every address by {delta:+#x} and apply the {count} resolutions?"):
            return None
        try:
            document = relocate_document(document, delta, pointer_size=adapter.pointer_size(bv))
        except ParseError as exc:
            _tell(f"Cannot use {path}: {exc}", error=True)
            return None
    elif not _ask_yes_no(f"{explanation}\n\nApply {count} resolutions from {Path(path).name} to {_view_name(bv)}? "
                         f"(Edit > Undo reverts it.)"):
        return None
    return document


class _ImportTask(_CommandTask):
    """Read, check and apply a results file (``result``: the :class:`~.bn_adapter.ApplySummary`)."""

    command = "import_results"

    def __init__(self, bv: Any, path: str, options: Options) -> None:
        super().__init__(bv, f"applying {Path(path).name}")
        self.path = path
        self.options = options

    def _work(self) -> Optional[adapter.ApplySummary]:
        bv, path, options = self.bv, self.path, self.options
        try:
            source = Path(path)
            status = source.stat()
            if not stat.S_ISREG(status.st_mode):  # a directory, a device (/dev/zero) or a FIFO
                raise ParseError(f"{source.name} is not a regular file")
            if status.st_size > MAX_DOCUMENT_BYTES:
                raise ParseError(f"{source.name} is larger than {MAX_DOCUMENT_BYTES} bytes")
            with source.open("rb") as handle:  # bounded: the file may have grown since stat()
                data = handle.read(MAX_DOCUMENT_BYTES + 1)
            if len(data) > MAX_DOCUMENT_BYTES:
                raise ParseError(f"{source.name} is larger than {MAX_DOCUMENT_BYTES} bytes")
            document = loads(data)
        except (OSError, ParseError, MemoryError) as exc:
            _tell(f"Cannot use {path}: {exc}", error=True)
            return None
        identity = adapter.view_identity(bv)  # hashes the whole file: once per import
        checked = _confirm_import(bv, document, path, identity)
        if checked is None or self._stopped("nothing was applied"):
            return None
        document = checked
        annotating = f"{MENU}: annotating {len(document.resolved)} resolutions from {Path(path).name}"
        self.progress = annotating
        result = adapter.result_from_document(document)
        tables = detect_pointer_table(result.resolved, pointer_size=adapter.pointer_size(bv),
                                      min_entries=options.table_min_entries, max_gap=options.table_max_gap,
                                      min_field_entries=1, aliases=document.alias_map)
        summary = adapter.apply_results(bv, result, tables, options.apply_options,
                                        progress=lambda text: setattr(self, "progress", f"{annotating} ({text})"),
                                        cancelled=self._is_cancelled)
        meta = dict(document.meta)
        meta.update({"tool": "api-typer", "version": __version__, "scope": f"imported from {Path(path).name}",
                     "min_confidence": options.min_confidence, "applied": summary.describe(),
                     "table_min_entries": options.table_min_entries, "table_max_gap": options.table_max_gap})
        meta.update(identity)
        meta = _capped_meta(meta)
        imported = ResultDocument(result.resolved, result.wrappers, result.unresolved, meta,
                                  outcomes=summary.outcomes, function_names=document.function_names,
                                  stubs=result.stubs, call_targets=result.call_targets,
                                  notices=((summary.cancel_notice,) if summary.cancel_notice else ())
                                  + tuple(document.notices),
                                  guidance=document.guidance, aliases=document.aliases)
        try:
            old = adapter.load_results(bv)
        except NewerVersionError as exc:  # this build cannot merge into them
            adapter.log("warn", f"replacing the stored results of a newer API Typer: {exc}")
            old = None
        except ParseError as exc:
            adapter.log("warn", f"replacing the damaged stored results: {exc}")
            old = None
        stored = merge_documents(old, imported, meta=meta) if old is not None else imported
        _store_document(bv, stored)
        adapter.log("info", f"applied {len(result.resolved)} resolutions from {path}: {summary.describe()}")
        title = f"{MENU}: applied {Path(path).name}"
        if options.show_report:
            kwargs = dict(title=title, tables=tables, context=_context_lines(meta),
                          min_confidence=options.min_confidence, names=_function_names(bv, imported),
                          outcomes=summary.outcomes, notices=imported.notices)
            adapter.show_report(bv, title, results_markdown(result, **kwargs), results_plaintext(result, **kwargs))
        else:
            _tell(f"Applied {len(result.resolved)} resolutions from {Path(path).name}: {summary.describe()}.")
        return summary


def import_results(bv: Any) -> Optional[_ImportTask]:
    """Command: apply results from a JSON file (written by 'Export Results...' or by hand).

    The file is chosen here; it is read, checked against the view and applied in a background task.
    """
    if _busy(bv):
        return None
    path = adapter.ask_open_path("Apply API Typer results", IMPORT_FILTER)
    if path is None:
        return None
    return _start(_ImportTask(bv, path, Options.from_settings(bv, load_files=False)))


class _RemoveTask(_CommandTask):
    """Count, confirm and remove what API Typer added (``result``: the :class:`~.bn_adapter.RemovalSummary`)."""

    command = "remove_annotations"

    def __init__(self, bv: Any) -> None:
        super().__init__(bv, "removing annotations")

    def _work(self) -> Optional[adapter.RemovalSummary]:
        bv = self.bv
        plan = adapter.planned_removal(bv)
        if plan.total == 0:
            _tell("API Typer has not changed this view (or its changes were already removed).")
            return None
        planned = plan.describe()[:-len(" removed")] if plan.describe().endswith(" removed") else plan.describe()
        if not _ask_yes_no(f"Remove what API Typer added to {_view_name(bv)}?\n\nUp to: {planned}.\n\nNames and "
                           f"types you changed since are kept, and the stored results stay available (Show Last "
                           f"Report). Edit > Undo reverts the removal."):
            return None
        if self._stopped("nothing was removed"):
            return None
        summary = adapter.remove_annotations(bv)
        _tell(f"API Typer annotations removed: {summary.describe()}.", error=bool(summary.errors))
        return summary


def remove_annotations(bv: Any) -> Optional[_RemoveTask]:
    """Command: remove the comments, names, types, call types, structure types and tags that API Typer added
    (one undo step)."""
    if _busy(bv):
        return None
    return _start(_RemoveTask(bv))


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, f"{exc} (details in the log)", error=True)
            return None
    return wrapper


def _safe_check(check: Callable[..., bool]) -> Callable[..., bool]:
    @functools.wraps(check)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def _has_view(bv: Any) -> bool:
    return bv is not None


def _has_function(bv: Any, func: Any) -> bool:
    return bv is not None and func is not None


def _has_address(bv: Any, address: Any) -> bool:
    if bv is None or not isinstance(address, int) or isinstance(address, bool):
        return False
    valid = getattr(bv, "is_valid_offset", None)
    return bool(valid(address)) if callable(valid) else True


COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("register", "Resolve APIs",
     "Find GetProcAddress-style API resolution and name and type the resolved pointers",
     resolve_view, _has_view),
    ("register_for_function", "Resolve APIs in Current Function",
     "Resolve the GetProcAddress-style calls in the current function (and update the stored results)",
     resolve_function, _has_function),
    ("register_for_address", "Name Pointer as API...",
     "Pick an API by fuzzy search and apply its name and prototype to the pointer under the cursor (a global "
     "pointer, the variable or global an instruction uses, or the call type of an indirect call)",
     name_pointer, _has_address),
    ("register_for_function", "Treat Function as Resolver...",
     "Declare the current function as an API resolver (by name or hash) or module loader for this file",
     treat_as_resolver, _has_function),
    ("register", "Show Last Report",
     "Show the results stored in this view",
     show_last_report, _has_view),
    ("register", "Export Results...",
     "Save the stored results as JSON (to apply elsewhere) or CSV",
     export_results, _has_view),
    ("register", "Apply Results from File...",
     "Apply resolutions from a JSON results file (after checking that it was made for this binary)",
     import_results, _has_view),
    ("register", "Remove Annotations...",
     "Remove the comments, names, types, call types, structure types and tags that API Typer added",
     remove_annotations, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    _register_settings()
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
