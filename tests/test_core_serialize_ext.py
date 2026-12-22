"""Results format: optional fields and sections, merging runs and relocating to another image base."""

import json

import pytest

from api_typer.core.errors import ParseError
from api_typer.core.models import CallTarget, Dest, ResolvedAPI, StubFunc, Unresolved, Value, WrapperFunc
from api_typer.core.serialize import (
    FORMAT_NAME,
    ResultDocument,
    decode_value,
    dump_document,
    dumps,
    loads,
    merge_documents,
    relocate_document,
    to_document,
)

ITEMS = (
    ResolvedAPI(0x401010, "VirtualAlloc", "kernel32", 1.0, Dest.field(Value.field(Value.param(0), 8), 0x18),
                function=0x401000),
    ResolvedAPI(0x401020, "Sleep", None, 0.85, Dest.global_(0x405000), function=0x401000, index=2),
    ResolvedAPI(0x401030, "Beep", None, 0.9, Dest.local("rax", ident=12, shared=True), function=0x401000),
    ResolvedAPI(0x401040, "send", None, 0.9, Dest.table(0x406000, 16, indirect=True), function=0x402000),
    ResolvedAPI(0x401050, "recv", None, 0.9, Dest.field(Value.addr_of("t", 8), 0), function=0x402000,
                via=(0x403000,)),
)
WRAPPER = WrapperFunc(0x403000, "GetProcAddress", {"name": 0, "hash": 1}, module_status="ambiguous")
STUB = StubFunc(0x407000, "Sleep", "kernel32", 1.0, 0x407010, name="lazy")
TARGET = CallTarget(0x401060, "Beep", None, 0.9, Value.table(0x408000, 8), 0x401000)


def full_document():
    return ResultDocument(ITEMS, (WRAPPER,), (Unresolved(0x401070, "GetProcAddress", "why", 0x402000),),
                          {"tool": "api-typer", "image_base": 0x400000},
                          outcomes={(0x401010, -1): "named global VirtualAlloc", (0x401020, 2): "below"},
                          function_names={0x401000: "main", 0x402000: "init"}, stubs=(STUB,),
                          call_targets=(TARGET,), skipped=((0x404000, "big", "too large"),),
                          candidates=((0x405000, "walker", "reads e_lfanew"),))


def test_full_round_trip_and_canonical_text():
    document = full_document()
    text = dump_document(document)
    again = loads(text)
    assert again == document
    assert dump_document(again) == text
    raw = json.loads(text)
    assert raw["outcomes"][0] == {"call_site": 0x401010, "index": None, "status": "named global VirtualAlloc"}
    assert raw["resolved"][2]["dest"] == {"kind": "local", "var": "rax", "ident": 12, "shared": True}
    assert again.resolved[2].dest.ident == 12
    assert raw["resolved"][1]["index"] == 2 and "index" not in raw["resolved"][0]
    assert raw["wrappers"][0]["module_status"] == "ambiguous"


def test_old_documents_stay_byte_identical():
    plain = dumps([ResolvedAPI(1, "A", None, 1.0)], [WrapperFunc(5, "GetProcAddress")])
    raw = json.loads(plain)
    assert set(raw) == {"format", "version", "meta", "resolved", "wrappers", "unresolved"}
    assert "module_status" not in raw["wrappers"][0] and "index" not in raw["resolved"][0]
    assert decode_value({"kind": "field", "base": {"kind": "param", "data": 1}, "offset": 8}) == \
        Value.field(Value.param(1), 8)


@pytest.mark.parametrize("section,entry,message", [
    ("outcomes", {"call_site": -1, "status": "x"}, "expected an address"),
    ("outcomes", {"call_site": 1, "index": -1, "status": "x"}, "out of range"),
    ("outcomes", {"call_site": 1, "status": "x" * 600}, "longer than"),
    ("outcomes", {"call_site": 1}, "missing 'status'"),
    ("functions", {"addr": 1, "name": 5}, "expected string"),
    ("functions", {"addr": 1, "name": "x" * 2000}, "too long"),
    ("stubs", {"addr": 1, "api": "a", "confidence": 2, "call_site": 2}, "confidence"),
    ("call_targets", {"call_site": 1, "name": "a", "confidence": 1, "target": 5}, "expected an object"),
    ("skipped", [], "expected an object"),
    ("candidates", "x", "expected an array"),
])
def test_malformed_new_sections(section, entry, message):
    document = {"format": FORMAT_NAME, "version": 1, section: entry if section == "candidates" else [entry]}
    with pytest.raises(ParseError, match=message):
        loads(json.dumps(document))


def test_value_nesting_is_capped():
    value = {"kind": "param", "data": 0}
    for _level in range(20):
        value = {"kind": "field", "base": value}
    with pytest.raises(ParseError):
        decode_value(value)


def test_encoder_rejects_bad_sections():
    with pytest.raises(TypeError):
        to_document(stubs=["x"])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        to_document(outcomes={1: "x"})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        to_document(function_names={"a": "b"})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        to_document(skipped=[(1, 2)])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        to_document(skipped=[(-1, "a", "b")])
    with pytest.raises(TypeError):
        to_document(candidates=[(1, 2, "b")])  # type: ignore[list-item]


def test_merge_a_function_run_into_whole_binary_results():
    old = full_document()
    newer = ResultDocument((ResolvedAPI(0x401010, "VirtualProtect", "kernel32", 1.0, Dest.global_(0x405100),
                                        function=0x401000),),
                           (WrapperFunc(0x403000, "GetProcAddress", {"name": 0}),), (),
                           {"scope": "function main"}, outcomes={(0x401010, -1): "named global VirtualProtect"},
                           function_names={0x401000: "main_renamed"})
    merged = merge_documents(old, newer, functions=[0x401000])
    assert [item.call_site for item in merged.resolved] == [0x401010, 0x401040, 0x401050]
    assert merged.resolved[0].name == "VirtualProtect"
    assert merged.outcomes == {(0x401010, -1): "named global VirtualProtect"}  # the old function's rows are gone
    assert merged.wrappers == newer.wrappers and merged.stubs == (STUB,)
    assert merged.unresolved == old.unresolved and merged.call_targets == ()
    assert merged.function_names[0x401000] == "main_renamed" and merged.meta["scope"] == "function main"
    assert merged.meta["image_base"] == 0x400000
    custom = merge_documents(old, newer, functions=[0x401000], meta={"scope": "binary"})
    assert dict(custom.meta) == {"scope": "binary"}


def test_merge_an_imported_file_by_call_site():
    old = full_document()
    imported = ResultDocument((ResolvedAPI(0x401020, "SleepEx", None, 1.0, function=0x401000),),
                              unresolved=(Unresolved(0x401010, "GetProcAddress", "unknown now", 0x401000),),
                              skipped=((0x404000, "big", "still too large"),))
    merged = merge_documents(old, imported)
    assert [item.call_site for item in merged.resolved] == [0x401020, 0x401030, 0x401040, 0x401050]
    assert merged.resolved[0].name == "SleepEx"
    assert [item.call_site for item in merged.unresolved] == [0x401010, 0x401070]
    assert merged.skipped == ((0x404000, "big", "still too large"),)


def test_relocate_moves_every_address():
    moved = relocate_document(full_document(), 0x1000)
    assert moved.resolved[0].call_site == 0x402010 and moved.resolved[0].function == 0x402000
    assert moved.resolved[0].dest == ITEMS[0].dest  # parameter-based: nothing to move
    assert moved.resolved[1].dest == Dest.global_(0x406000)
    assert moved.resolved[3].dest == Dest.table(0x407000, 16, indirect=True)
    assert moved.resolved[4].via == (0x404000,)
    assert moved.wrappers[0].addr == 0x404000 and moved.stubs[0].call_site == 0x408010
    assert moved.call_targets[0].target == Value.table(0x409000, 8)
    assert set(moved.outcomes) == {(0x402010, -1), (0x402020, 2)}
    assert moved.function_names == {0x402000: "main", 0x403000: "init"}
    assert moved.skipped[0][0] == 0x405000 and moved.candidates[0][0] == 0x406000
    loaded = ResultDocument((ResolvedAPI(1, "a", None, 1.0, Dest.field(Value.load(0x10), 8)),
                             ResolvedAPI(2, "b", None, 1.0, Dest.field(Value.const(0x20), 8)),
                             ResolvedAPI(3, "c", None, 1.0, Dest.field(Value.field(Value.call(0x30), 0), 8))))
    shifted = relocate_document(loaded, -0x10, pointer_size=4)
    assert [item.dest.base for item in shifted.resolved] == [Value.load(0), Value.const(0x10),
                                                             Value.field(Value.call(0x20), 0)]
    assert relocate_document(loaded, -0x100, pointer_size=4).resolved[0].call_site == 0xFFFFFF01
    with pytest.raises(ValueError):
        relocate_document(loaded, 1, pointer_size=2)


def test_a_function_run_drops_the_stale_wrappers_stubs_and_skips_of_its_functions():
    old = full_document()  # WRAPPER at 0x403000, STUB at 0x407000, 0x404000 not scanned
    rescan = ResultDocument((), (), (), {"scope": "functions"})  # the rescan found none of them again
    merged = merge_documents(old, rescan, functions=[0x403000, 0x407000, 0x404000])
    assert merged.wrappers == () and merged.stubs == () and merged.skipped == ()
    assert merged.candidates == old.candidates  # a function run does not search for hand-written resolvers
    elsewhere = merge_documents(old, rescan, functions=[0x401000])
    assert elsewhere.wrappers == (WRAPPER,) and elsewhere.stubs == (STUB,) and elsewhere.skipped == old.skipped
    imported = merge_documents(old, rescan)  # an imported file replaces call sites only
    assert imported.wrappers == (WRAPPER,) and imported.stubs == (STUB,) and imported.skipped == old.skipped


def test_merged_notices_keep_the_newest_run_and_say_what_was_dropped():
    from api_typer.core.serialize import MAX_META_TEXT, MAX_NOTICES

    old = ResultDocument(notices=tuple(f"old notice {index}" for index in range(MAX_NOTICES)))
    new = ResultDocument(notices=("more than 4000 resolutions; the rest was not resolved", "did not settle"))
    merged = merge_documents(old, new, functions=[0x401000])
    assert len(merged.notices) == MAX_NOTICES
    assert merged.notices[:2] == new.notices  # the newest warnings survive the cap
    assert merged.notices[-1] == "at least 3 further notices entries were dropped " \
                                 f"(at most {MAX_NOTICES} are kept)"
    again = loads(dump_document(merged))  # the capped list still fits the stored format
    assert again.notices == merged.notices
    shortened = json.loads(dumps(notices=["y" * (MAX_META_TEXT + 1)]))["notices"]
    assert shortened == ["y" * MAX_META_TEXT,
                         f"1 notices entries were longer than {MAX_META_TEXT} characters and were shortened"]
