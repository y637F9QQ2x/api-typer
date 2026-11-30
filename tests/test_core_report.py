from api_typer.core.models import Dest, ResolvedAPI, Unresolved, Value, WrapperFunc
from api_typer.core.report import (
    COMMENT_PREFIX,
    MAX_ROWS,
    format_comment,
    merge_comment,
    results_markdown,
    results_plaintext,
    strip_comment,
    wrapper_comment,
)
from api_typer.core.resolver import ResolutionResult
from api_typer.core.struct_builder import detect_pointer_table

RESOLVED = (
    ResolvedAPI(0x401010, "VirtualAlloc", "kernel32", 1.0, Dest.global_(0x405000), resolver="GetProcAddress",
                function=0x401000),
    ResolvedAPI(0x401020, "VirtualFree", "kernel32", 0.5, Dest.global_(0x405008), resolver="GetProcAddress",
                function=0x401000, via=(0x402000,), notes=("through 1 wrapper level(s)",)),
    ResolvedAPI(0x401030, "WSAStartup", "ws2_32", 0.9, Dest.local("rax"), ordinal=115, resolver="GetProcAddress"),
)
WRAPPERS = (
    WrapperFunc(0x402000, "GetProcAddress", {"name": 1, "module": 0}, name="resolve"),
    WrapperFunc(0x403000, "LoadLibraryA", {}, role="load", module="kernel32"),
    WrapperFunc(0x404000, "GetProcAddress", {"name": 0, "module": 1, "out": 2, "ordinal": 3}, depth=2,
                module_encoding="ascii"),
    WrapperFunc(0x405000, "GetProcAddress", {}, api="Sleep", module="kernel32"),
)
UNRESOLVED = (Unresolved(0x401040, "GetProcAddress", "the name is computed | by `call`", 0x401000),)


def test_comments():
    assert format_comment(RESOLVED[0]) == "api-typer: kernel32!VirtualAlloc via GetProcAddress, confidence 1.00"
    assert format_comment(RESOLVED[1]).endswith("through 1 wrapper(s), confidence 0.50")
    assert "(ordinal 115)" in format_comment(RESOLVED[2])
    hostile = ResolvedAPI(1, "x", "mod\nule", 1.0)
    assert "\n" not in format_comment(hostile)
    assert wrapper_comment(WRAPPERS[0]) == ("api-typer: resolver wrapper around GetProcAddress (level 1): "
                                            "name = arg2, module handle = arg1")
    assert wrapper_comment(WRAPPERS[1]) == "api-typer: module loader wrapper around LoadLibraryA (level 1): " \
                                           "module = kernel32"
    assert wrapper_comment(WRAPPERS[2]).endswith("name = arg1, ordinal = arg4, module name = arg2, "
                                                 "result stored through arg3")
    assert "always Sleep" in wrapper_comment(WRAPPERS[3])
    assert wrapper_comment(WrapperFunc(1, "GetProcAddress")).endswith("(level 1)")


def test_merge_and_strip_comments():
    line = format_comment(RESOLVED[0])
    assert merge_comment("", line) == line and merge_comment(None, line) == line
    assert merge_comment("my note", line) == f"my note\n{line}"
    assert merge_comment(f"my note\n{COMMENT_PREFIX} old\n\n", line) == f"my note\n{line}"
    assert merge_comment(merge_comment("a", line), line) == f"a\n{line}"
    assert strip_comment(f"a\n{COMMENT_PREFIX} x\nb\n") == "a\nb"
    assert strip_comment(f"{COMMENT_PREFIX} x") == "" and strip_comment(None) == ""


def test_markdown_report_sections_and_escaping():
    result = ResolutionResult(RESOLVED, WRAPPERS, UNRESOLVED, ((0x401000, "kernel32"),), 2, ("a warning",))
    tables = detect_pointer_table(RESOLVED)
    text = results_markdown(result, title="API Typer: test.exe", tables=tables, context=["Scope: binary"],
                            min_confidence=0.6, names={0x401000: "main_*"})
    for heading in ("# API Typer: test.exe", "## Resolved APIs", "## Wrapper functions", "## Pointer tables",
                    "## Unresolved resolver calls"):
        assert heading in text
    assert "- Resolved: 3 (2 at or above the minimum confidence 0.60)" in text
    assert "- Warning: a warning" in text and "- Scope: binary" in text
    assert "main\\_\\* (0x401000)" in text
    assert "the name is computed \\| by \\`call\\`" in text
    assert "```c\nstruct api_table_405000" in text
    assert ("| [0x401020](binaryninja://?expr=0x401020) | [main\\_\\* (0x401000)](binaryninja://?expr=0x401000) "
            "| VirtualFree | kernel32 | 0.50 | [\\[0x405008\\]](binaryninja://?expr=0x405008) |") in text


def test_plaintext_report_and_empty_results():
    result = ResolutionResult(RESOLVED, WRAPPERS, UNRESOLVED)
    text = results_plaintext(result, title="Title", tables=detect_pointer_table(RESOLVED), context=["ctx"])
    assert text.startswith("Title\n=====")
    assert "0x401010  kernel32!VirtualAlloc  1.00  -> [0x405000]" in text
    assert "Wrapper functions:" in text and "Unresolved resolver calls:" in text and "struct api_table" in text
    empty = ResolutionResult()
    assert "No run-time API resolution was found." in results_markdown(empty, title="x")
    assert "No run-time API resolution was found." in results_plaintext(empty, title="x")


def test_report_row_cap_and_hostile_titles():
    many = tuple(ResolvedAPI(i, f"api{i}", None, 1.0) for i in range(MAX_ROWS + 5))
    unresolved = tuple(Unresolved(i, "GetProcAddress", "r") for i in range(MAX_ROWS + 3))
    text = results_markdown(ResolutionResult(many, (), unresolved), title="# <script>")
    assert "5 more not shown." in text and "3 more not shown." in text
    assert text.startswith("# \\# \\<script\\>")
    assert "x" * 200 not in results_markdown(ResolutionResult((ResolvedAPI(1, "a" * 500, None, 1.0),)), title="t")
    weird = ResolvedAPI(1, "a", None, 1.0, Dest.field(Value.string("\x00\x07"), 0))
    assert "?" in results_plaintext(ResolutionResult((weird,)), title="t\x01")



def test_report_details_for_conflicts_fields_and_warnings():
    base = Value.call(0x401000)
    items = (ResolvedAPI(1, "send", None, 1.0, Dest.field(base, 0)),
             ResolvedAPI(2, "recv", None, 1.0, Dest.field(base, 8)),
             ResolvedAPI(3, "Sleep", None, 1.0, Dest.global_(0x5000)),
             ResolvedAPI(4, "Beep", None, 0.5, Dest.global_(0x5000)),
             ResolvedAPI(5, "Exit", None, 1.0, Dest.global_(0x5008)))
    result = ResolutionResult(items, warnings=("careful",))
    tables = detect_pointer_table(items)
    markdown = results_markdown(result, title="t", tables=tables)
    assert "api\\_struct\\_1: 2 fields of call@0x401000" in markdown
    assert "Slots written with more than one API: +0x0 Beep" in markdown
    assert "Warning: careful" in results_plaintext(result, title="t")
    assert strip_comment("keep\n\n\n") == "keep"
