"""Pointer tables: lone fields and one object filled by several init functions."""

import pytest

from api_typer.core.models import Dest, ResolutionCall, ResolvedAPI, Value
from api_typer.core.struct_builder import KIND_FIELD, detect_pointer_table

MAIN, INIT_K32, INIT_NTDLL, OTHER = 0x401000, 0x402000, 0x403000, 0x404000


def field(site, name, offset, function, base=Value.param(0)):
    return ResolvedAPI(site, name, None, 1.0, Dest.field(base, offset), function=function)


def caller(site, target, *args, function=MAIN):
    return ResolutionCall(site, "", args=list(args), function=function, target=target)


def test_lone_fields_get_a_structure_when_asked():
    lone = [field(0x402010, "VirtualAlloc", 0x18, INIT_K32)]
    assert detect_pointer_table(lone) == []  # the default minimum is 2, as before
    (table,) = detect_pointer_table(lone, min_field_entries=1)
    assert table.kind == KIND_FIELD and [entry.name for entry in table.entries] == ["VirtualAlloc"]
    assert table.size == 0x20 and "char _pad_0[0x18];" in table.to_c()
    with pytest.raises(ValueError):
        detect_pointer_table(lone, min_field_entries=0)


def test_init_functions_filling_one_object_are_merged():
    heap = Value.call(0x401004)
    items = [field(0x402010, "VirtualAlloc", 0x00, INIT_K32), field(0x402020, "VirtualFree", 0x08, INIT_K32),
             field(0x403010, "NtClose", 0x10, INIT_NTDLL)]
    calls = [caller(0x401010, INIT_K32, Value.call(0x401004)), caller(0x401020, INIT_NTDLL, Value.call(0x401004))]
    (table,) = detect_pointer_table(items, calls=calls)
    assert table.base_value == heap and table.function is None
    assert [entry.name for entry in table.entries] == ["VirtualAlloc", "VirtualFree", "NtClose"]
    assert set(table.aliases) == {(INIT_K32, Value.param(0)), (INIT_NTDLL, Value.param(0))}
    # without the call graph each init function gets its own structure
    assert len(detect_pointer_table(items, min_field_entries=1)) == 2


def test_parameters_are_followed_through_several_callers_and_levels():
    items = [field(0x402010, "A", 0, INIT_K32), field(0x402020, "B", 8, INIT_K32)]
    # main(ctx) -> setup(ctx) -> init_k32(ctx): the object is main's local
    calls = [caller(0x401010, 0x405000, Value.local("ctx")),
             caller(0x405010, INIT_K32, Value.param(0), function=0x405000)]
    (table,) = detect_pointer_table(items, calls=calls)
    assert (table.function, table.base_value) == (MAIN, Value.local("ctx"))
    # a global object passed by address is a constant base
    (global_table,) = detect_pointer_table(items, calls=[caller(0x401010, INIT_K32, Value.const(0x409000))])
    assert global_table.base_value == Value.const(0x409000) and global_table.function is None


@pytest.mark.parametrize("calls", [
    [caller(0x401010, INIT_K32, Value.call(0x401004)), caller(0x401020, INIT_K32, Value.call(0x401008))],
    [caller(0x401010, INIT_K32, Value.string("x"))],
    [caller(0x401010, INIT_K32)],
    [],
])
def test_parameters_stay_separate_when_callers_disagree(calls):
    items = [field(0x402010, "A", 0, INIT_K32), field(0x402020, "B", 8, INIT_K32)]
    (table,) = detect_pointer_table(items, calls=calls)
    assert (table.function, table.base_value, table.aliases) == (INIT_K32, Value.param(0), ())


def test_alias_depth_limit_and_nested_bases(monkeypatch):
    import api_typer.core.struct_builder as module

    monkeypatch.setattr(module, "MAX_ALIAS_DEPTH", 1)
    items = [field(0x402010, "A", 0, INIT_K32), field(0x402020, "B", 8, INIT_K32)]
    calls = [caller(0x401010, 0x405000, Value.local("ctx")),
             caller(0x405010, INIT_K32, Value.param(0), function=0x405000)]
    (table,) = detect_pointer_table(items, calls=calls)
    assert (table.function, table.base_value) == (0x405000, Value.param(0))
    nested = Value.field(Value.param(1), 0x20)  # ctx->api->x: scoped through its base
    (inner,) = detect_pointer_table([field(1, "A", 0, OTHER, nested), field(2, "B", 8, OTHER, nested)])
    assert inner.function == OTHER and inner.base_value == nested
    with pytest.raises(TypeError):
        detect_pointer_table(items, calls=["x"])  # type: ignore[list-item]
