"""Notices, guidance and merged objects in results documents; pointer tables from a stored alias map."""

import json

import pytest

from api_typer.core.errors import LimitError, ParseError
from api_typer.core.models import Dest, ResolutionCall, ResolvedAPI, Value
from api_typer.core.serialize import MAX_META_TEXT, MAX_NOTICES, ResultDocument, dump_document, dumps, loads, \
    merge_documents, relocate_document
from api_typer.core.struct_builder import detect_pointer_table, table_aliases

MAIN, INIT_A, INIT_B = 0x401000, 0x402000, 0x403000
OBJECT = Value.call(0x401004)


def field(site, name, function, offset):
    return ResolvedAPI(site, name, "kernel32", 1.0, Dest.field(Value.param(0), offset), function=function)


RESOLVED = (field(0x402010, "VirtualAlloc", INIT_A, 0), field(0x402020, "Sleep", INIT_A, 8),
            field(0x403010, "NtClose", INIT_B, 0x10))
CALLS = [ResolutionCall(0x401010, "", args=(OBJECT,), function=MAIN, target=INIT_A),
         ResolutionCall(0x401020, "", args=(OBJECT,), function=MAIN, target=INIT_B)]


def test_alias_map_reproduces_the_merged_tables_without_the_calls():
    merged = detect_pointer_table(RESOLVED, min_entries=2, min_field_entries=1, calls=CALLS)
    assert len(merged) == 1 and [entry.name for entry in merged[0].entries] == ["VirtualAlloc", "Sleep", "NtClose"]
    aliases = table_aliases(merged)
    assert aliases == {(INIT_A, Value.param(0)): (None, OBJECT), (INIT_B, Value.param(0)): (None, OBJECT)}
    separate = detect_pointer_table(RESOLVED, min_entries=2, min_field_entries=1)
    assert len(separate) == 2  # what a stored report showed before the aliases were recorded
    again = detect_pointer_table(RESOLVED, min_entries=2, min_field_entries=1, aliases=aliases)
    assert again == merged
    partial = detect_pointer_table(RESOLVED, min_entries=2, min_field_entries=1,
                                   aliases={(INIT_A, Value.param(0)): (None, OBJECT)})
    assert sorted(len(table.entries) for table in partial) == [1, 2]
    assert table_aliases(separate) == {} and table_aliases([]) == {}


@pytest.mark.parametrize("bad", [[("x",)], {"key": "value"}, {(1, "base"): (None, OBJECT)},
                                 {(True, OBJECT): (None, OBJECT)}, {(1, OBJECT): (None,)}])
def test_alias_maps_are_checked(bad):
    with pytest.raises(TypeError):
        detect_pointer_table(RESOLVED, aliases=bad)


def document(**extra):
    return ResultDocument(RESOLVED, meta={"scope": "binary"}, **extra)


ALIASES = ((INIT_A, Value.param(0), None, OBJECT), (INIT_B, Value.param(0), None, OBJECT))


def test_notices_guidance_and_aliases_round_trip():
    original = document(notices=("the scan stopped after 20000 functions", "widening stopped"),
                        guidance=("declare the resolver",), aliases=ALIASES)
    text = dump_document(original)
    raw = json.loads(text)
    assert raw["notices"] == ["the scan stopped after 20000 functions", "widening stopped"]
    assert raw["aliases"][0] == {"function": INIT_A, "base": {"kind": "param", "data": 0}, "canonical_function": None,
                                 "canonical": {"kind": "call", "data": 0x401004}}
    loaded = loads(text)
    assert (loaded.notices, loaded.guidance, loaded.aliases) == (original.notices, original.guidance, ALIASES)
    assert dump_document(loaded) == text
    assert loaded.alias_map == {(INIT_A, Value.param(0)): (None, OBJECT), (INIT_B, Value.param(0)): (None, OBJECT)}
    plain = json.loads(dump_document(document()))
    assert not {"notices", "guidance", "aliases"} & set(plain)  # optional sections


def test_texts_are_deduplicated_and_bounded_when_written():
    many = [f"notice {index}" for index in range(MAX_NOTICES + 5)]
    raw = json.loads(dumps(RESOLVED, notices=["a", "a", "", "x" * (MAX_META_TEXT + 10)] + many))
    assert raw["notices"][:2] == ["a", "x" * MAX_META_TEXT] and len(raw["notices"]) == MAX_NOTICES
    for bad in ("text", [1], [None]):
        with pytest.raises(TypeError):
            dumps(RESOLVED, notices=bad)
    for bad in ([(1, 2, 3)], [(1, "base", None, OBJECT)], [(True, OBJECT, None, OBJECT)],
                [(1 << 64, OBJECT, None, OBJECT)], ["abcd"]):
        with pytest.raises(TypeError):
            dumps(RESOLVED, aliases=bad)


def base_document():
    return json.loads(dump_document(document()))


@pytest.mark.parametrize("section, value, error", [
    ("notices", "text", ParseError), ("notices", [1], ParseError), ("guidance", [None], ParseError),
    ("notices", ["x" * (MAX_META_TEXT + 1)], ParseError), ("notices", ["n"] * (MAX_NOTICES + 1), LimitError),
    ("aliases", [{"base": {"kind": "param", "data": 0}}], ParseError),
    ("aliases", [{"function": -1, "base": {"kind": "param", "data": 0},
                  "canonical": {"kind": "call", "data": 1}}], ParseError),
    ("aliases", [{"function": "x", "base": {"kind": "param", "data": 0},
                  "canonical": {"kind": "call", "data": 1}}], ParseError),
    ("aliases", [{"function": 1, "base": {"kind": "nonsense"}, "canonical": {"kind": "call", "data": 1}}],
     ParseError),
    ("aliases", ["not an object"], ParseError),
])
def test_malformed_sections_are_rejected(section, value, error):
    raw = base_document()
    raw[section] = value
    with pytest.raises(error):
        loads(json.dumps(raw))


def test_merging_and_relocating_keep_the_report_sections():
    old = document(notices=("incomplete",), guidance=("declare it",), aliases=ALIASES[:1])
    new = ResultDocument(meta={"scope": "function"}, notices=("incomplete", "time limit"),
                         aliases=((INIT_A, Value.param(0), MAIN, Value.local("rbx")), ALIASES[1]))
    merged = merge_documents(old, new, functions=[INIT_B])
    assert merged.notices == ("incomplete", "time limit") and merged.guidance == ("declare it",)
    assert merged.alias_map == {(INIT_A, Value.param(0)): (MAIN, Value.local("rbx")),
                                (INIT_B, Value.param(0)): (None, OBJECT)}
    moved = relocate_document(document(notices=("incomplete",), aliases=ALIASES), 0x1000, pointer_size=4)
    assert moved.notices == ("incomplete",)
    assert moved.aliases == ((INIT_A + 0x1000, Value.param(0), None, Value.call(0x402004)),
                             (INIT_B + 0x1000, Value.param(0), None, Value.call(0x402004)))
    assert relocate_document(document(), 0x10).aliases == ()


def test_alias_count_is_bounded(monkeypatch):
    from api_typer.core import serialize

    monkeypatch.setattr(serialize, "MAX_ITEMS", 1)
    assert json.loads(dumps(RESOLVED[:1], aliases=ALIASES[:1]))["aliases"][0]["function"] == INIT_A
    with pytest.raises(LimitError):
        dumps(RESOLVED[:1], aliases=ALIASES)
