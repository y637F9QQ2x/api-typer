"""New model features: field/table values, addr_of offsets, table/shared/identified destinations, stack facts."""

import pytest

from api_typer.core.models import (
    DEST_TABLE,
    FIELD,
    MAX_STACK_OBJECT,
    TABLE,
    CallTarget,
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


def test_field_values_nest_and_describe():
    inner = Value.field(Value.param(0), 0x18)
    nested = Value.field(inner, 8)
    assert inner.kind == FIELD and inner.base == Value.param(0) and inner.offset == 0x18
    assert inner.describe() == "[arg1 + 0x18]" and nested.describe() == "[[arg1 + 0x18] + 0x8]"
    assert Value.field(Value.local("rcx"), -8).describe() == "[rcx - 0x8]"
    assert (Value.param(0).depth, inner.depth, nested.depth) == (1, 2, 3)
    deepest = Value.field(nested, 0)
    with pytest.raises(ValueError, match="nest"):
        Value.field(deepest, 0)
    assert Value.field(inner, 8) == nested and hash(Value.field(inner, 8)) == hash(nested)


@pytest.mark.parametrize("kwargs,message", [
    (dict(kind=FIELD), "known base"),
    (dict(kind=FIELD, base=Value()), "known base"),
    (dict(kind=FIELD, base=Value.param(0), data=1), "carries its base"),
    (dict(kind=FIELD, base=Value.param(0), offset=1 << 40), "offset"),
    (dict(kind="const", data=1, base=Value.param(0)), "has no base"),
    (dict(kind="const", data=1, offset=4), "has no offset"),
    (dict(kind=TABLE, data=0x1000, offset=0), "stride"),
    (dict(kind=TABLE, data=0x1000, offset=5000), "stride"),
    (dict(kind=TABLE, data=-1, offset=8), "address"),
    (dict(kind="addr_of", data="v", offset=1 << 40), "offset"),
    (dict(kind="addr_of", data="v", offset=True), "offset"),
    (dict(kind="local", data="v", offset=1.5), "offset must be an integer"),
])
def test_value_validation(kwargs, message):
    with pytest.raises(ValueError, match=message):
        Value(**kwargs)


def test_table_and_address_of_offsets():
    table = Value.table(0x405000, 16)
    assert (table.kind, table.data, table.offset) == (TABLE, 0x405000, 16)
    assert table.describe() == "[0x405000 + i*0x10]"
    assert Value.addr_of("us", 8).describe() == "&us + 0x8" and Value.addr_of("us").describe() == "&us"
    assert Value.addr_of("us", -4).describe() == "&us - 0x4"
    assert Value.addr_of("us", 8) != Value.addr_of("us")


def test_destination_variants():
    table = Dest.table(0x406000, 8)
    indirect = Dest.table(0x405008, 16, indirect=True)
    assert table.kind == DEST_TABLE and table.describe() == "[0x406000 + i*0x8]"
    assert indirect.describe() == "*[0x405008 + i*0x10]"
    shared = Dest.local("rax", shared=True)
    assert shared.describe() == "rax (reused variable)" and shared != Dest.local("rax")
    # the identifier survives renames and never takes part in comparisons
    assert Dest.local("rax", ident=7) == Dest.local("rax") and Dest.local("rax", ident=7).ident == 7
    assert Dest.field(Value.addr_of("t"), 8).describe() == "[&t + 0x8]"


@pytest.mark.parametrize("kwargs,message", [
    (dict(kind="global", address=1, ident=3), "variable identifier"),
    (dict(kind="global", address=1, shared=True), "can be shared"),
    (dict(kind="local", var="x", indirect=True), "can be indirect"),
    (dict(kind="local", var="x", ident=-1), "unsigned"),
    (dict(kind="local", var="x", shared=1), "bools"),
    (dict(kind=DEST_TABLE, address=1, offset=0), "stride"),
    (dict(kind=DEST_TABLE, address=1, offset=8, var="x"), "only has an address"),
    (dict(kind=DEST_TABLE, offset=8), "table address"),
    (dict(kind="field", base=Value.field(Value.field(Value.field(Value.param(0)))), offset=0), "nest"),
])
def test_destination_validation(kwargs, message):
    with pytest.raises(ValueError, match=message):
        Dest(**kwargs)


def test_stack_arg_segments_merge_and_read():
    stack = StackArg(((4, b"lA"), (0, b"Virt"), (6, b"loc\0"), (20, b"")))
    assert stack.segments == ((0, b"VirtlAloc\0"),)
    assert stack.read(0, 4) == b"Virt" and stack.read(4, 6) == b"lAloc\0" and stack.read(8, 4) is None
    assert stack.read(3, 0) == b"" and stack.read(-1, 1) is None and stack.read(0, -1) is None
    assert stack.known_prefix() == b"VirtlAloc\0"
    gapped = StackArg(((2, b"ab"), (8, b"cd")))
    assert gapped.known_prefix() == b"" and gapped.read(8, 2) == b"cd" and gapped.read(2, 8) is None
    assert gapped.read(100, 0) == b""
    forwarded = StackArg(forward=Dest.global_(0x5000))
    assert forwarded.segments == () and forwarded.forward == Dest.global_(0x5000)


@pytest.mark.parametrize("segments,error", [
    ("text", TypeError), (5, TypeError), ([(0, b"a", 1)], ValueError), ([("0", b"a")], ValueError),
    ([(0, "a")], ValueError), ([(-1, b"a")], ValueError), ([(MAX_STACK_OBJECT - 1, b"ab")], ValueError),
    ([(0, b"abc"), (2, b"x")], ValueError), ([(index * 2, b"a") for index in range(1100)], ValueError),
])
def test_stack_arg_validation(segments, error):
    with pytest.raises(error):
        StackArg(segments)
    with pytest.raises(ValueError):
        StackArg(forward="global")  # type: ignore[arg-type]


def test_resolution_call_positions_and_stack_args():
    info = StackArg(((0, b"x\0"),))
    call = ResolutionCall(0x401000, "GetProcAddress", args=[0, Value.addr_of("s")], block=3, order=17,
                          stack_args={1: info})
    assert (call.block, call.order) == (3, 17)
    assert call.stack_arg(1) is info and call.stack_arg(0) is None and call.stack_arg(None) is None
    assert ResolutionCall(1, stack_args=[(2, info), (0, info)]).stack_args == ((0, info), (2, info))
    for bad in (dict(block=-1), dict(order="1"), dict(stack_args=[(40, info)]), dict(stack_args=[(0, "x")]),
                dict(stack_args=[5])):
        with pytest.raises(ValueError):
            ResolutionCall(1, **bad)


def test_function_facts():
    copy = PointerCopy(Dest.global_(0x5000), Value.load(0x3000), "GetProcAddress", 0x401004, 0, 2)
    facts = FunctionFacts(0x401000, {0: (1, 2), 1: (2, 99), 2: ()}, returns=[Value.load(0x5000), None, 3],
                          copies=[copy])
    assert facts.blocks == ((0, (1, 2)), (1, (2, 99)), (2, ()))
    assert facts.successors() == {0: (1, 2), 1: (2,), 2: ()}  # the unknown block 99 is dropped
    assert facts.returns == (Value.load(0x5000), Value(), Value.const(3))
    assert facts.copies == (copy,)
    for bad in (dict(blocks=[(0, ()), (0, ())]), dict(blocks=[(None, ())]), dict(blocks=[5]),
                dict(blocks=[(0, (None,))]), dict(blocks=[(0, tuple(range(5000)))]),
                dict(returns=[Value()] * 65), dict(copies=["x"])):
        with pytest.raises(ValueError):
            FunctionFacts(0x401000, **bad)
    for bad in (dict(dest="x"), dict(source_name=5), dict(addr=-1), dict(block=-2)):
        values = dict(dest=Dest.global_(1), source=Value.load(2))
        values.update(bad)
        with pytest.raises(ValueError):
            PointerCopy(**values)


def test_wrapper_module_status_and_hash_mapping():
    wrapper = WrapperFunc(0x402000, "GetProcAddress", {"name": 0, "hash": 1, "module_hash": 2},
                          module_status="ambiguous")
    assert wrapper.module_status == "ambiguous" and dict(wrapper.param_mapping)["hash"] == 1
    assert hash(wrapper) != hash(WrapperFunc(0x402000, "GetProcAddress", {"name": 0, "hash": 1, "module_hash": 2}))
    with pytest.raises(ValueError, match="module status"):
        WrapperFunc(1, "GetProcAddress", module_status="other")
    with pytest.raises(ValueError, match="no fixed module"):
        WrapperFunc(1, "GetProcAddress", module="kernel32", module_status="main")


def test_resolved_index_key_and_new_result_records():
    element = ResolvedAPI(0x401000, "Sleep", None, 0.85, Dest.global_(0x5000), index=3)
    assert element.key == (0x401000, 3) and ResolvedAPI(0x401000, "Sleep", None, 1.0).key == (0x401000, -1)
    with pytest.raises(ValueError, match="index"):
        ResolvedAPI(1, "a", None, 1.0, index=-1)
    target = CallTarget(0x401010, "Sleep", "kernel32", 1, Value.local("rax"), 0x401000)
    assert target.confidence == 1.0 and target.target == Value.local("rax")
    stub = StubFunc(0x403000, "Sleep", "kernel32", 0.9, 0x403010)
    assert stub.label == "sub_403000" and StubFunc(1, "a", None, 1.0, 2, name="lazy").label == "lazy"
    for bad in (dict(confidence=2.0), dict(confidence=True), dict(confidence=float("nan")), dict(target=5),
                dict(name=""), dict(call_site=-1)):
        values = dict(call_site=1, name="a", module=None, confidence=1.0, target=Value())
        values.update(bad)
        with pytest.raises(ValueError):
            CallTarget(**values)
    with pytest.raises(ValueError):
        StubFunc(1, "a", None, 1.5, 2)
