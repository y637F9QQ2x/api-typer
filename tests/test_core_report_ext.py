"""Report: navigation links, the Result column, applied/not-applied groups, new sections, CSV."""

import csv
import io

from api_typer.core.models import Dest, ResolvedAPI, StubFunc, Unresolved, Value, WrapperFunc, CallTarget
from api_typer.core.report import (
    LINK_PREFIX,
    format_comment,
    is_applied,
    link,
    results_csv,
    results_markdown,
    results_plaintext,
    stub_comment,
    table_comment,
    unresolved_comment,
    wrapper_comment,
)
from api_typer.core.resolver import ResolutionResult
from api_typer.core.struct_builder import detect_pointer_table

NAMED = ResolvedAPI(0x401010, "VirtualAlloc", "kernel32", 1.0, Dest.global_(0x405000), resolver="GetProcAddress",
                    function=0x401000)
LOW = ResolvedAPI(0x401020, "Ordinal_7", None, 0.45, Dest.local("rax"), resolver="GetProcAddress",
                  function=0x401000)
FIELD = ResolvedAPI(0x401030, "send", None, 0.9, Dest.field(Value.param(0), 8), resolver="GetProcAddress",
                    function=0x402000)
OUTCOMES = {NAMED.key: "named global VirtualAlloc (prototype applied)",
            LOW.key: "below the confidence threshold (0.45 < 0.60)",
            FIELD.key: "applied as api_struct_401030.send"}


def test_links_and_applied_detection():
    assert link(0x401000) == f"[0x401000]({LINK_PREFIX}0x401000)" and link(5, "x") == f"[x]({LINK_PREFIX}0x5)"
    assert is_applied("named global X") and is_applied("typed call site as X") and is_applied("applied as s.x")
    assert not is_applied("comment only (field)") and not is_applied(None) and not is_applied("")


def test_markdown_groups_rows_by_outcome():
    result = ResolutionResult((NAMED, LOW, FIELD), unresolved=(Unresolved(0x401040, "GetProcAddress", "why",
                                                                          0x401000),))
    text = results_markdown(result, title="t", min_confidence=0.6, names={0x401000: "main"}, outcomes=OUTCOMES)
    applied, _sep, rest = text.partition("## Resolved APIs reported only (not applied)")
    assert "## Resolved APIs written into the view" in applied and "VirtualAlloc" in applied and "send" in applied
    assert "Ordinal\\_7" in rest and "below the confidence threshold (0.45 \\< 0.60)" in rest
    assert "- Written into the view: 2; reported only: 1 (see the Result column)" in text
    assert "| Destination | Resolver | Notes | Result |" in text
    assert f"[\\[0x405000\\]]({LINK_PREFIX}0x405000)" in text  # global destinations link to the slot
    assert f"| [0x401040]({LINK_PREFIX}0x401040) | [main (0x401000)]({LINK_PREFIX}0x401000) |" in text
    only_applied = results_markdown(ResolutionResult((NAMED,)), title="t", outcomes=OUTCOMES)
    assert "## Resolved APIs\n" in only_applied and "not applied" not in only_applied
    nothing_applied = results_markdown(ResolutionResult((LOW,)), title="t", outcomes=OUTCOMES)
    assert "## Resolved APIs\n" in nothing_applied and "Result |" in nothing_applied
    unknown_outcome = results_markdown(ResolutionResult((LOW,)), title="t", outcomes={})
    assert "| Result |" not in unknown_outcome  # no outcomes recorded (an older document)


def test_new_sections_notices_and_guidance():
    stub = StubFunc(0x407000, "Sleep", "kernel32", 1.0, 0x407010, name="lazy_sleep")
    wrapper = WrapperFunc(0x403000, "resolve_hash", {"hash": 0, "module_hash": 1}, module_status="main",
                          name="by_hash")
    target = CallTarget(0x401050, "Beep", None, 0.9, Value.local("rax"), 0x401000)
    result = ResolutionResult((FIELD,), (wrapper,), stubs=(stub,), call_targets=(target,))
    tables = detect_pointer_table([FIELD], min_field_entries=1)
    kwargs = dict(title="t", tables=tables, notices=["the scan stopped"], skipped=[(0x404000, "big", "too large")],
                  candidates=[(0x405000, "walker", "reads the export directory")], guidance=["Declare it."])
    text = results_markdown(result, **kwargs)
    for heading in ("## Lazy-binding stubs", "## Possible custom resolvers", "## Functions not scanned"):
        assert heading in text
    assert "- Warning: the scan stopped" in text and "Declare it." in text
    assert "- Indirect calls through resolved pointers: 1" in text and "- Lazy-binding stubs: 1" in text
    assert "[lazy\\_sleep (0x407000)]" in text and "[by\\_hash (0x403000)]" in text
    assert "api\\_struct\\_401030: 1 field of arg1" in text
    plain = results_plaintext(result, **kwargs)
    for heading in ("Lazy-binding stubs:", "Possible custom resolvers", "Functions not scanned:", "Declare it."):
        assert heading in plain
    assert "lazy_sleep (0x407000): kernel32!Sleep  1.00" in plain
    assert "Warning: the scan stopped" in plain


def test_plaintext_groups_and_outcomes():
    text = results_plaintext(ResolutionResult((NAMED, LOW)), title="t", outcomes=OUTCOMES)
    assert "Resolved APIs written into the view:" in text and "Resolved APIs reported only (not applied):" in text
    assert "(named global VirtualAlloc (prototype applied))" in text


def test_comments():
    group = [ResolvedAPI(1, name, None, 0.85, index=index) for index, name in enumerate("ABCDEFGH")]
    assert table_comment(group) == "api-typer: 8 APIs resolved in a loop via : A, B, C, D, E, F, ..."
    assert unresolved_comment(Unresolved(1, "GetProcAddress", "the name is\nnot constant")) == \
        "api-typer: unresolved GetProcAddress call: the name is not constant"
    assert stub_comment(StubFunc(1, "Sleep", "kernel32", 1.0, 0x10)) == \
        "api-typer: lazy-binding stub for kernel32!Sleep (resolved at 0x10)"
    assert stub_comment(StubFunc(1, "Sleep", None, 1.0, 0x10)).endswith("stub for Sleep (resolved at 0x10)")
    assert wrapper_comment(WrapperFunc(1, "h", {"hash": 0, "module_hash": 1})).endswith(
        "hash = arg1, module hash = arg2")
    assert "module = one of several (fallback)" in wrapper_comment(WrapperFunc(1, "g", {"name": 0},
                                                                               module_status="ambiguous"))
    assert "module = main module" in wrapper_comment(WrapperFunc(1, "g", {"name": 0}, module_status="main"))
    assert format_comment(NAMED).startswith("api-typer: kernel32!VirtualAlloc")


def test_csv_export_escapes_formulas():
    hostile = ResolvedAPI(0x401060, "@SUM", "=cmd", 0.5, Dest.local("x"), notes=("a\tb",))
    text = results_csv([NAMED, hostile], names={0x401000: "main"}, outcomes=OUTCOMES)
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0] == ["call_site", "function", "module", "api", "confidence", "destination", "resolver", "result",
                       "notes"]
    assert rows[1] == ["0x401010", "main (0x401000)", "kernel32", "VirtualAlloc", "1.00", "[0x405000]",
                       "GetProcAddress", "named global VirtualAlloc (prototype applied)", ""]
    assert rows[2][2] == "'=cmd" and rows[2][3] == "'@SUM" and rows[2][8] == "a b" and rows[2][1] == ""
