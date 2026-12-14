"""Comments and reports for resolution results (Markdown, plain text and CSV).

All text taken from the analysed binary (API and module names, variable
names, reasons quoting strings) is escaped before it is put into Markdown;
addresses become ``binaryninja://?expr=`` links so that a click in the report
navigates to the code.  CSV cells that a spreadsheet would treat as a
formula are prefixed with ``'``.
"""

from __future__ import annotations

import csv
import io
from typing import Iterable, List, Mapping, Optional, Sequence, Tuple

from .models import DEST_GLOBAL, ROLE_RESOLVE, ResolvedAPI, StubFunc, Unresolved, WrapperFunc
from .resolver import ResolutionResult
from .struct_builder import KIND_GLOBAL, PointerTable

__all__ = [
    "COMMENT_PREFIX",
    "LINK_PREFIX",
    "format_comment",
    "is_applied",
    "link",
    "merge_comment",
    "results_csv",
    "results_markdown",
    "results_plaintext",
    "strip_comment",
    "unresolved_comment",
    "wrapper_comment",
]

COMMENT_PREFIX = "api-typer:"
LINK_PREFIX = "binaryninja://?expr="
#: Rows shown per report section.
MAX_ROWS = 2000
#: Pointer-table members rendered as C per report (whole tables; the first table is always shown).
MAX_TABLE_MEMBERS = 4096
MAX_CELL = 160
#: Outcome texts that mean the resolution was written into the view (the rest were reported only).
APPLIED_PREFIXES = ("named ", "typed ", "applied ")
CSV_COLUMNS = ("call_site", "function", "module", "api", "confidence", "destination", "resolver", "result", "notes")

_MARKDOWN_SPECIAL = "\\`*_[]<>|#!{}"
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")

_Listed = Tuple[int, str, str]


def _md(text: object, limit: int = MAX_CELL) -> str:
    value = " ".join(str(text).split())
    if len(value) > limit:
        value = value[:limit - 3] + "..."
    return "".join("\\" + ch if ch in _MARKDOWN_SPECIAL else ch for ch in value)


def _plain(text: object, limit: int = MAX_CELL) -> str:
    value = " ".join(str(text).split())
    value = "".join(ch if ch.isprintable() else "?" for ch in value)
    return value if len(value) <= limit else value[:limit - 3] + "..."


def link(address: int, label: Optional[str] = None) -> str:
    """A Markdown link that navigates to ``address`` in Binary Ninja (``label`` must already be escaped)."""
    return f"[{label if label is not None else f'{address:#x}'}]({LINK_PREFIX}{address:#x})"


def _function_label(address: Optional[int], names: Optional[Mapping[int, str]]) -> str:
    if address is None:
        return "-"
    name = names.get(address) if names else None
    return f"{name} ({address:#x})" if name else f"{address:#x}"


def _function_link(address: Optional[int], names: Optional[Mapping[int, str]]) -> str:
    if address is None:
        return "-"
    return link(address, _md(_function_label(address, names)))


def _dest_cell(item: ResolvedAPI) -> str:
    if item.dest.kind == DEST_GLOBAL and item.dest.address is not None:
        return link(item.dest.address, _md(item.dest.describe()))
    return _md(item.dest.describe())


def is_applied(status: Optional[str]) -> bool:
    """True for an outcome text that says the resolution was written into the view."""
    return bool(status) and status.startswith(APPLIED_PREFIXES)  # type: ignore[union-attr]


def format_comment(item: ResolvedAPI) -> str:
    """One-line comment for a resolution call site."""
    via = f" via {item.resolver}" if item.resolver else ""
    levels = f" through {len(item.via)} wrapper(s)" if item.via else ""
    ordinal = f" (ordinal {item.ordinal})" if item.ordinal is not None else ""
    return _plain(f"{COMMENT_PREFIX} {item.qualified_name}{ordinal}{via}{levels}, confidence {item.confidence:.2f}",
                  limit=400)


def table_comment(items: Sequence[ResolvedAPI]) -> str:
    """One-line comment for a call site that resolves a whole name table in a loop."""
    first = items[0]
    names = ", ".join(item.name for item in items[:6]) + (", ..." if len(items) > 6 else "")
    return _plain(f"{COMMENT_PREFIX} {len(items)} APIs resolved in a loop via {first.resolver}: {names}", limit=400)


def unresolved_comment(item: Unresolved) -> str:
    """One-line comment for a resolver call whose API could not be determined."""
    return _plain(f"{COMMENT_PREFIX} unresolved {item.resolver} call: {item.reason}", limit=400)


def wrapper_comment(wrapper: WrapperFunc) -> str:
    """One-line function comment for a detected wrapper."""
    mapping = wrapper.param_mapping
    parts = []
    if "name" in mapping:
        parts.append(f"name = arg{mapping['name'] + 1}")
    if "hash" in mapping:
        parts.append(f"hash = arg{mapping['hash'] + 1}")
    if "ordinal" in mapping:
        parts.append(f"ordinal = arg{mapping['ordinal'] + 1}")
    if "module" in mapping:
        kind = "name" if wrapper.module_encoding else "handle"
        parts.append(f"module {kind} = arg{mapping['module'] + 1}")
    elif wrapper.module:
        parts.append(f"module = {wrapper.module}")
    elif wrapper.module_status == "ambiguous":
        parts.append("module = one of several (fallback)")
    elif wrapper.module_status == "main":
        parts.append("module = main module")
    if "module_hash" in mapping:
        parts.append(f"module hash = arg{mapping['module_hash'] + 1}")
    if wrapper.api:
        parts.append(f"always {wrapper.api}")
    if "out" in mapping:
        parts.append(f"result stored through arg{mapping['out'] + 1}")
    kind = "resolver" if wrapper.role == ROLE_RESOLVE else "module loader"
    text = f"{COMMENT_PREFIX} {kind} wrapper around {wrapper.inner_func} (level {wrapper.depth})"
    if parts:
        text += ": " + ", ".join(parts)
    return _plain(text, limit=400)


def stub_comment(stub: StubFunc) -> str:
    module = f"{stub.module}!" if stub.module else ""
    return _plain(f"{COMMENT_PREFIX} lazy-binding stub for {module}{stub.api} (resolved at {stub.call_site:#x})",
                  limit=400)


def merge_comment(existing: Optional[str], line: str) -> str:
    """``existing`` with earlier api-typer lines replaced by ``line``; other text is kept."""
    kept = [text for text in (existing or "").splitlines() if not text.startswith(COMMENT_PREFIX)]
    while kept and not kept[-1].strip():
        kept.pop()
    return "\n".join(kept + [line]) if kept else line


def strip_comment(existing: Optional[str]) -> str:
    """``existing`` without api-typer lines."""
    kept = [text for text in (existing or "").splitlines() if not text.startswith(COMMENT_PREFIX)]
    while kept and not kept[-1].strip():
        kept.pop()
    return "\n".join(kept)


def _summary(result: ResolutionResult, min_confidence: float,
             outcomes: Optional[Mapping[Tuple[int, int], str]]) -> List[str]:
    above = sum(1 for item in result.resolved if item.confidence >= min_confidence)
    lines = [f"Resolved: {len(result.resolved)} ({above} at or above the minimum confidence {min_confidence:.2f})"]
    if outcomes:
        applied = sum(1 for item in result.resolved if is_applied(outcomes.get(item.key)))
        lines.append(f"Written into the view: {applied}; reported only: {len(result.resolved) - applied} "
                     f"(see the Result column)")
    lines += [
        f"Wrapper functions: {len(result.wrappers)}",
        f"Unresolved resolver calls: {len(result.unresolved)}",
        f"Module loads: {len(result.module_loads)}",
    ]
    if result.call_targets:
        lines.append(f"Indirect calls through resolved pointers: {len(result.call_targets)}")
    if result.stubs:
        lines.append(f"Lazy-binding stubs: {len(result.stubs)}")
    return lines


def _table_title(table: PointerTable) -> str:
    if table.kind == KIND_GLOBAL:
        return f"{table.default_name}: {len(table.entries)} pointers at {table.base:#x}"
    shared = f" (also {len(table.aliases)} init function parameter(s))" if table.aliases else ""
    noun = "field" if len(table.entries) == 1 else "fields"
    return (f"{table.default_name}: {len(table.entries)} {noun} of "
            f"{table.base_value.describe() if table.base_value else '?'}{shared}")


def _split(result: ResolutionResult,
           outcomes: Optional[Mapping[Tuple[int, int], str]]) -> Tuple[List[ResolvedAPI], List[ResolvedAPI]]:
    if not outcomes:
        return list(result.resolved), []
    applied = [item for item in result.resolved if is_applied(outcomes.get(item.key))]
    other = [item for item in result.resolved if not is_applied(outcomes.get(item.key))]
    return applied, other


def _resolved_rows(items: Sequence[ResolvedAPI], names: Optional[Mapping[int, str]],
                   outcomes: Optional[Mapping[Tuple[int, int], str]]) -> List[str]:
    with_result = bool(outcomes)
    header = "| Call site | Function | API | Module | Confidence | Destination | Resolver | Notes |"
    rule = "|---|---|---|---|---|---|---|---|"
    if with_result:
        header += " Result |"
        rule += "---|"
    lines = [header, rule]
    for item in items[:MAX_ROWS]:
        resolver = item.resolver + (f" (+{len(item.via)} wrapper)" if item.via else "")
        row = (f"| {link(item.call_site)} | {_function_link(item.function, names)} | {_md(item.name)} "
               f"| {_md(item.module or '?')} | {item.confidence:.2f} | {_dest_cell(item)} "
               f"| {_md(resolver)} | {_md('; '.join(item.notes) or '-', 300)} |")
        if with_result:
            row += f" {_md((outcomes or {}).get(item.key, 'not applied'), 200)} |"
        lines.append(row)
    if len(items) > MAX_ROWS:
        lines.append(f"\n{len(items) - MAX_ROWS} more not shown.")
    return lines


def _shown_tables(tables: Sequence[PointerTable]) -> Sequence[PointerTable]:
    """The leading tables whose members fit :data:`MAX_TABLE_MEMBERS` (at least one, at most :data:`MAX_ROWS`)."""
    members = 0
    for count, table in enumerate(tables[:MAX_ROWS]):
        members += len(table.entries)
        if count and members > MAX_TABLE_MEMBERS:
            return tables[:count]
    return tables[:MAX_ROWS]


def results_markdown(result: ResolutionResult, *, title: str, tables: Sequence[PointerTable] = (),
                     context: Iterable[str] = (), min_confidence: float = 0.0,
                     names: Optional[Mapping[int, str]] = None,
                     outcomes: Optional[Mapping[Tuple[int, int], str]] = None, notices: Iterable[str] = (),
                     skipped: Sequence[_Listed] = (), candidates: Sequence[_Listed] = (),
                     guidance: Sequence[str] = ()) -> str:
    """Markdown report: summary, resolved APIs (applied, then reported only), wrappers, stubs, pointer tables,
    unresolved calls, possible custom resolvers and the functions that could not be scanned."""
    lines = [f"# {_md(title, 200)}", ""]
    for item in list(context) + _summary(result, min_confidence, outcomes):
        lines.append(f"- {_md(item, 300)}")
    for warning in list(notices) + list(result.warnings):
        lines.append(f"- Warning: {_md(warning, 400)}")
    lines.append("")
    applied, other = _split(result, outcomes)
    if applied:
        heading = "## Resolved APIs" if not other else "## Resolved APIs written into the view"
        lines += [heading, ""] + _resolved_rows(applied, names, outcomes) + [""]
    if other:
        heading = "## Resolved APIs" if not applied else "## Resolved APIs reported only (not applied)"
        lines += [heading, ""] + _resolved_rows(other, names, outcomes) + [""]
    if result.wrappers:
        lines += ["## Wrapper functions", "", "| Function | Kind | Wraps | Level | Description |",
                  "|---|---|---|---|---|"]
        for wrapper in result.wrappers[:MAX_ROWS]:
            description = wrapper_comment(wrapper)[len(COMMENT_PREFIX):].strip()
            kind = "resolver" if wrapper.role == ROLE_RESOLVE else "loader"
            lines.append(f"| {_function_link(wrapper.addr, names or {wrapper.addr: wrapper.name or ''})} | {kind} "
                         f"| {_md(wrapper.inner_func)} | {wrapper.depth} | {_md(description, 300)} |")
        lines.append("")
    if result.stubs:
        lines += ["## Lazy-binding stubs", "", "| Function | API | Module | Confidence | Resolved at |",
                  "|---|---|---|---|---|"]
        for stub in result.stubs[:MAX_ROWS]:
            lines.append(f"| {_function_link(stub.addr, names or {stub.addr: stub.name or ''})} | {_md(stub.api)} "
                         f"| {_md(stub.module or '?')} | {stub.confidence:.2f} | {link(stub.call_site)} |")
        lines.append("")
    if tables:
        lines += ["## Pointer tables", ""]
        shown = _shown_tables(tables)
        for table in shown:
            lines += [f"### {_md(_table_title(table), 200)}", "", "```c", table.to_c(), "```", ""]
            if table.conflicts:
                clashes = ", ".join(f"+{entry.offset:#x} {entry.name}" for entry in table.conflicts[:20])
                lines += [f"Slots written with more than one API: {_md(clashes, 600)}", ""]
        if len(tables) > len(shown):
            lines += [f"{len(tables) - len(shown)} more pointer tables not shown.", ""]
    if result.unresolved:
        lines += ["## Unresolved resolver calls", "", "| Call site | Function | Resolver | Reason |",
                  "|---|---|---|---|"]
        for item in result.unresolved[:MAX_ROWS]:
            lines.append(f"| {link(item.call_site)} | {_function_link(item.function, names)} "
                         f"| {_md(item.resolver)} | {_md(item.reason, 300)} |")
        if len(result.unresolved) > MAX_ROWS:
            lines.append(f"\n{len(result.unresolved) - MAX_ROWS} more not shown.")
        lines.append("")
    if candidates:
        lines += ["## Possible custom resolvers", "",
                  "These functions look like hand-written API resolvers (they walk the loaded-module list or an "
                  "export directory). Declare one with *Treat Function as Resolver...* (or the *Additional "
                  "resolver functions* setting) to resolve the calls that go through it.", "",
                  "| Function | Why |", "|---|---|"]
        for address, name, reason in candidates[:MAX_ROWS]:
            lines.append(f"| {link(address, _md(_function_label(address, {address: name})))} | {_md(reason, 300)} |")
        lines.append("")
    if skipped:
        lines += ["## Functions not scanned", "", "| Function | Reason |", "|---|---|"]
        for address, name, reason in skipped[:MAX_ROWS]:
            lines.append(f"| {link(address, _md(_function_label(address, {address: name})))} | {_md(reason, 300)} |")
        lines.append("")
    if not (result.resolved or result.wrappers or result.unresolved):
        lines += ["No run-time API resolution was found.", ""]
    for text in guidance:
        lines += [_md(text, 1200), ""]
    return "\n".join(lines)


def results_plaintext(result: ResolutionResult, *, title: str, tables: Sequence[PointerTable] = (),
                      context: Iterable[str] = (), min_confidence: float = 0.0,
                      names: Optional[Mapping[int, str]] = None,
                      outcomes: Optional[Mapping[Tuple[int, int], str]] = None, notices: Iterable[str] = (),
                      skipped: Sequence[_Listed] = (), candidates: Sequence[_Listed] = (),
                      guidance: Sequence[str] = ()) -> str:
    """Plain-text version of :func:`results_markdown`."""
    lines = [_plain(title, 200), "=" * min(80, max(3, len(_plain(title, 200)))), ""]
    for item in list(context) + _summary(result, min_confidence, outcomes):
        lines.append(_plain(item, 300))
    for warning in list(notices) + list(result.warnings):
        lines.append("Warning: " + _plain(warning, 400))
    lines.append("")
    applied, other = _split(result, outcomes)
    for heading, items in (("Resolved APIs:" if not other else "Resolved APIs written into the view:", applied),
                           ("Resolved APIs:" if not applied else "Resolved APIs reported only (not applied):", other)):
        if not items:
            continue
        lines.append(heading)
        for item in items[:MAX_ROWS]:
            row = (f"  {item.call_site:#x}  {_plain(item.qualified_name)}  {item.confidence:.2f}  "
                   f"-> {_plain(item.dest.describe())}  [{_plain(_function_label(item.function, names))}]")
            if outcomes:
                row += f"  ({_plain(outcomes.get(item.key, 'not applied'), 200)})"
            lines.append(row)
        lines.append("")
    if result.wrappers:
        lines.append("Wrapper functions:")
        for wrapper in result.wrappers[:MAX_ROWS]:
            lines.append(f"  {_plain(_function_label(wrapper.addr, names or {wrapper.addr: wrapper.name or ''}))}: "
                         f"{wrapper_comment(wrapper)[len(COMMENT_PREFIX):].strip()}")
        lines.append("")
    if result.stubs:
        lines.append("Lazy-binding stubs:")
        for stub in result.stubs[:MAX_ROWS]:
            lines.append(f"  {_plain(_function_label(stub.addr, names or {stub.addr: stub.name or ''}))}: "
                         f"{_plain((stub.module + '!' if stub.module else '') + stub.api)}  {stub.confidence:.2f}")
        lines.append("")
    shown = _shown_tables(tables)
    for table in shown:
        lines += [_plain(_table_title(table), 200), table.to_c(), ""]
    if len(tables) > len(shown):
        lines += [f"{len(tables) - len(shown)} more pointer tables not shown.", ""]
    if result.unresolved:
        lines.append("Unresolved resolver calls:")
        for item in result.unresolved[:MAX_ROWS]:
            lines.append(f"  {item.call_site:#x}  {_plain(item.resolver)}: {_plain(item.reason, 300)}")
        lines.append("")
    if candidates:
        lines.append("Possible custom resolvers (declare them with 'Treat Function as Resolver...'):")
        for address, name, reason in candidates[:MAX_ROWS]:
            lines.append(f"  {_plain(_function_label(address, {address: name}))}: {_plain(reason, 300)}")
        lines.append("")
    if skipped:
        lines.append("Functions not scanned:")
        for address, name, reason in skipped[:MAX_ROWS]:
            lines.append(f"  {_plain(_function_label(address, {address: name}))}: {_plain(reason, 300)}")
        lines.append("")
    if not (result.resolved or result.wrappers or result.unresolved):
        lines.append("No run-time API resolution was found.")
    for text in guidance:
        lines += ["", _plain(text, 1200)]
    return "\n".join(lines)


def _csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    text = "".join(ch if ch.isprintable() else " " for ch in text)
    return "'" + text if text.startswith(_FORMULA_START) else text


def results_csv(resolved: Iterable[ResolvedAPI], *, names: Optional[Mapping[int, str]] = None,
                outcomes: Optional[Mapping[Tuple[int, int], str]] = None) -> str:
    """One CSV row per resolution (columns: :data:`CSV_COLUMNS`)."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for item in resolved:
        writer.writerow([_csv_cell(value) for value in (
            f"{item.call_site:#x}", _function_label(item.function, names) if item.function is not None else "",
            item.module or "", item.name,
            f"{item.confidence:.2f}", item.dest.describe(), item.resolver,
            (outcomes or {}).get(item.key, ""), "; ".join(item.notes))])
    return buffer.getvalue()
