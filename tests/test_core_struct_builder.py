import pytest

from api_typer.core.errors import LimitError
from api_typer.core.models import Dest, ResolvedAPI, Value
from api_typer.core.struct_builder import (
    KIND_FIELD,
    KIND_GLOBAL,
    MAX_TABLE_ENTRIES,
    PointerTable,
    TableEntry,
    detect_pointer_table,
)


def at(address, name, site=None, confidence=1.0, module="kernel32", function=0x401000):
    return ResolvedAPI(site if site is not None else address, name, module, confidence, Dest.global_(address),
                       function=function)


def field(base, offset, name, site, function=0x401000, confidence=1.0):
    return ResolvedAPI(site, name, None, confidence, Dest.field(base, offset), function=function)


def test_consecutive_pointers_form_one_table():
    items = [at(0x405000, "VirtualAlloc"), at(0x405008, "VirtualProtect"), at(0x405010, "VirtualFree")]
    tables = detect_pointer_table(reversed(items))
    assert len(tables) == 1
    table = tables[0]
    assert (table.kind, table.base, table.pointer_size, table.size) == (KIND_GLOBAL, 0x405000, 8, 0x18)
    assert [(entry.offset, entry.name, entry.address) for entry in table.entries] == [
        (0, "VirtualAlloc", 0x405000), (8, "VirtualProtect", 0x405008), (0x10, "VirtualFree", 0x405010)]
    assert table.default_name == "api_table_405000"
    assert table.entries[0].origin == "kernel32!VirtualAlloc"


def test_non_consecutive_slots_split_tables_and_singletons_are_dropped():
    items = [at(0x405000, "A1"), at(0x405008, "A2"), at(0x405020, "B1"), at(0x405028, "B2"),
             at(0x405100, "Lonely"), at(0x405204, "Odd1"), at(0x40520C, "Odd2"), at(0x405300, "O1"),
             at(0x405304, "O2")]
    tables = detect_pointer_table(items)
    assert [(table.base, len(table.entries)) for table in tables] == [(0x405000, 2), (0x405020, 2), (0x405204, 2)]
    singles = detect_pointer_table(items, min_entries=1)
    assert [table.base for table in singles] == [0x405000, 0x405020, 0x405100, 0x405204, 0x405300, 0x405304]
    assert singles[2].entries[0].name == "Lonely"


def test_gaps_and_32bit_tables():
    items = [at(0x405000, "A"), at(0x405010, "B"), at(0x405018, "C")]
    assert len(detect_pointer_table(items)) == 1 and len(detect_pointer_table(items)[0].entries) == 2
    joined = detect_pointer_table(items, max_gap=1)
    assert len(joined) == 1 and [entry.offset for entry in joined[0].entries] == [0, 0x10, 0x18]
    layout = joined[0].layout()
    assert [(offset, member) for offset, _size, _entry, member in layout] == [
        (0, "A"), (8, "unknown_8"), (0x10, "B"), (0x18, "C")]
    small = [at(0x1000, "A"), at(0x1004, "B"), at(0x1008, "C")]
    table = detect_pointer_table(small, pointer_size=4)[0]
    assert table.size == 12 and "void* B;  /* +0x4 kernel32!B */" in table.to_c()


def test_conflicting_slots_keep_the_most_confident_api():
    items = [at(0x405000, "VirtualAlloc", site=0x10, confidence=0.7), at(0x405000, "VirtualFree", site=0x20),
             at(0x405000, "VirtualAlloc", site=0x30, confidence=0.6), at(0x405008, "Sleep", site=0x40)]
    table = detect_pointer_table(items)[0]
    assert [entry.name for entry in table.entries] == ["VirtualFree", "Sleep"]
    assert [(entry.name, entry.call_site) for entry in table.conflicts] == [("VirtualAlloc", 0x10)]


def test_field_tables_are_grouped_by_base_and_scope():
    heap = Value.call(0x401100)
    items = [field(heap, 0x10, "recv", 0x401210), field(heap, 0, "socket", 0x401200), field(heap, 8, "send", 0x401208),
             field(Value.param(0), 0, "A", 0x402000, function=0x402000),
             field(Value.param(0), 8, "B", 0x402010, function=0x402000),
             field(Value.param(0), 0, "C", 0x403000, function=0x403000),
             field(Value.param(0), 8, "D", 0x403010, function=0x403000),
             field(Value.unknown(), 0, "X", 0x404000), field(Value.unknown(), 8, "Y", 0x404008),
             field(heap, -8, "Negative", 0x401300)]
    tables = detect_pointer_table(items)
    assert [table.kind for table in tables] == [KIND_FIELD] * 3
    first = tables[0]
    assert first.base_value == heap and first.function is None
    assert [entry.name for entry in first.entries] == ["socket", "send", "recv"]
    assert first.default_name == "api_struct_401200"
    assert {table.function for table in tables[1:]} == {0x402000, 0x403000}


def test_overlapping_fields_become_conflicts():
    base = Value.load(0x409000)
    items = [field(base, 0, "A", 1), field(base, 4, "B", 2), field(base, 8, "C", 3), field(base, 8, "D", 4,
                                                                                         confidence=0.5)]
    table = detect_pointer_table(items)[0]
    assert [entry.name for entry in table.entries] == ["A", "C"]
    assert sorted(entry.name for entry in table.conflicts) == ["B", "D"]


def test_c_rendering_and_member_names():
    items = [at(0x405000, "send", module="ws2_32"), at(0x405008, "send", module="wsock32"),
             at(0x405010, "send_2"), at(0x405018, "?Foo@@YAXXZ", module="evil*/`x")]
    table = detect_pointer_table(items)[0]
    assert table.member_names() == ["send", "send_2", "send_2_2", "_Foo__YAXXZ"]
    text = table.to_c()
    assert text.splitlines()[0] == "struct api_table_405000"
    assert "*/`" not in text and "evil*?" in text
    assert text.count("void*") == 4 and text.endswith("};")
    assert table.to_c("my table").splitlines()[0] == "struct my_table"


def test_field_layout_padding():
    base = Value.call(1)
    table = detect_pointer_table([field(base, 0, "A", 1), field(base, 0x14, "B", 2)])[0]
    assert [(offset, size, member) for offset, size, _e, member in table.layout()] == [
        (0, 8, "A"), (8, 0xC, "_pad_8"), (0x14, 8, "B")]
    assert "char _pad_8[0xc];" in table.to_c()


def test_huge_runs_are_split():
    items = [at(0x10000 + 8 * i, f"api{i}") for i in range(MAX_TABLE_ENTRIES + 10)]
    tables = detect_pointer_table(items)
    assert [len(table.entries) for table in tables] == [MAX_TABLE_ENTRIES, 10]


def test_ignored_destinations_and_validation():
    items = [ResolvedAPI(1, "a", None, 1.0), ResolvedAPI(2, "b", None, 1.0, Dest.local("x")),
             ResolvedAPI(3, "c", None, 1.0, Dest.returned())]
    assert detect_pointer_table(items, min_entries=1) == []
    with pytest.raises(ValueError):
        detect_pointer_table([], pointer_size=2)
    with pytest.raises(ValueError):
        detect_pointer_table([], min_entries=0)
    with pytest.raises(ValueError):
        detect_pointer_table([], max_gap=100)
    with pytest.raises(TypeError):
        detect_pointer_table("abc")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        detect_pointer_table([1])  # type: ignore[list-item]
    entry = TableEntry(0, "a", None, 1, 1.0)
    for bad in (dict(kind="x"), dict(pointer_size=3), dict(entries=()), dict(entries=(entry, entry)),
                dict(base=None), dict(kind=KIND_FIELD, base_value=None)):
        values = dict(kind=KIND_GLOBAL, pointer_size=8, entries=(entry,), base=0x1000)
        values.update(bad)
        with pytest.raises(ValueError):
            PointerTable(**values)


def test_resolution_cap(monkeypatch):
    import api_typer.core.struct_builder as module

    monkeypatch.setattr(module, "MAX_RESOLUTIONS", 3)
    with pytest.raises(LimitError):
        detect_pointer_table([at(i * 8, "x") for i in range(4)])
