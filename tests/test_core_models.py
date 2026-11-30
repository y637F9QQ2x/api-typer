import dataclasses
import math

import pytest

from api_typer.core.models import (
    DEST_FIELD,
    MAX_ARGS,
    MAX_PARAMS,
    Dest,
    ResolutionCall,
    ResolvedAPI,
    Unresolved,
    Value,
    WrapperFunc,
    as_dest,
    as_value,
)


def test_value_constructors_and_descriptions():
    assert Value.const(0x401000).describe() == "0x401000"
    assert Value.const(-8).describe() == "-0x8"
    assert Value.string('kernel32"\n').describe() == '"kernel32\\"\\n"'
    assert Value.param(1).describe() == "arg2"
    assert Value.call(0x10).describe() == "call@0x10"
    assert Value.load(0x20).describe() == "[0x20]"
    assert Value.local("rax_1").describe() == "rax_1"
    assert Value.addr_of("var_28").describe() == "&var_28"
    assert Value.unknown().describe() == "?" and Value().is_unknown
    assert Value.string("x" * 100).describe().endswith('..."')


@pytest.mark.parametrize("kind,data", [
    ("bogus", None), ("const", True), ("const", 1 << 64), ("const", -(1 << 63) - 1), ("const", "1"),
    ("string", 5), ("string", "x" * 5000), ("param", -1), ("param", MAX_PARAMS), ("call", -1),
    ("load", 1 << 64), ("local", ""), ("local", "x" * 300), ("addr_of", 3), ("unknown", 0),
])
def test_value_rejects_invalid_data(kind, data):
    with pytest.raises(ValueError):
        Value(kind, data)


def test_value_coercion_and_hashing():
    assert as_value(5) == Value.const(5)
    assert as_value("ntdll") == Value.string("ntdll")
    assert as_value(None) == Value()
    value = Value.load(0x40)
    assert as_value(value) is value
    with pytest.raises(TypeError):
        as_value(1.5)
    with pytest.raises(TypeError):
        as_value(True)  # booleans are not constants
    assert len({Value.const(1), Value.const(1), Value.param(1)}) == 2
    with pytest.raises(dataclasses.FrozenInstanceError):
        value.kind = "const"  # type: ignore[misc]


def test_dest_kinds_and_validation():
    assert Dest.global_(0x5000).describe() == "[0x5000]"
    assert Dest.local("rax").describe() == "rax"
    assert Dest.field(Value.param(0), 0x18).describe() == "[arg1 + 0x18]"
    assert Dest.field(Value.call(1), -8).describe() == "[call@0x1 - 0x8]"
    assert Dest.returned().describe() == "return value"
    assert Dest.none().describe() == "-"
    assert Dest.field(Value.load(4)).kind == DEST_FIELD
    for bad in (dict(kind="global"), dict(kind="global", address=1, var="x"), dict(kind="local"),
                dict(kind="local", var="x", offset=1), dict(kind="field", base=None),
                dict(kind="field", base=Value(), offset=1 << 40), dict(kind="field", base=Value(), address=1),
                dict(kind="return", address=1), dict(kind="none", offset=1), dict(kind="nowhere"),
                dict(kind="none", offset=1.5)):
        with pytest.raises(ValueError):
            Dest(**bad)
    assert as_dest(0x10) == Dest.global_(0x10) and as_dest("v") == Dest.local("v") and as_dest(None) == Dest()
    with pytest.raises(TypeError):
        as_dest(1.0)


def test_resolution_call_coercion():
    call = ResolutionCall(0x401000, "GetProcAddress", name_arg=0x403000, module_arg="kernel32.dll",
                          dest_var=0x405000, args=[1, "x", None], function=0x400000, target=0x402000,
                          target_value=Value.load(8))
    assert call.name_arg == Value.const(0x403000) and call.module_arg == Value.string("kernel32.dll")
    assert call.dest_var == Dest.global_(0x405000)
    assert call.args == (Value.const(1), Value.string("x"), Value())
    assert call.arg(0) == Value.const(1) and call.arg(5) is None and call.arg(None) is None and call.arg(-1) is None
    plain = ResolutionCall(1)
    assert plain.name_arg is None and plain.module_arg is None and plain.dest_var == Dest() and plain.args == ()
    with pytest.raises(ValueError):
        ResolutionCall(-1)
    with pytest.raises(ValueError):
        ResolutionCall(1, "x" * 2000)
    with pytest.raises(ValueError):
        ResolutionCall(1, args=[0] * (MAX_ARGS + 1))
    with pytest.raises(TypeError):
        ResolutionCall(1, args="abc")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ResolutionCall(1, args=5)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ResolutionCall(1, function=-2)
    with pytest.raises(TypeError):
        ResolutionCall(1, args=[object()])  # type: ignore[list-item]


def test_wrapper_func_mapping_is_frozen_and_validated():
    wrapper = WrapperFunc(0x401000, "GetProcAddress", {"name": 1, "module": 0})
    assert dict(wrapper.param_mapping) == {"module": 0, "name": 1}
    assert list(wrapper.param_mapping) == ["module", "name"]
    with pytest.raises(TypeError):
        wrapper.param_mapping["name"] = 3  # type: ignore[index]
    assert wrapper.label == "sub_401000" and WrapperFunc(1, "x", name="resolve").label == "resolve"
    assert hash(wrapper) == hash(WrapperFunc(0x401000, "GetProcAddress", {"module": 0, "name": 1}))
    assert wrapper == WrapperFunc(0x401000, "GetProcAddress", {"module": 0, "name": 1})
    for bad in (dict(param_mapping={"bogus": 1}), dict(param_mapping={"name": -1}),
                dict(param_mapping={"name": True}), dict(param_mapping=[("name", 1)]), dict(role="x"),
                dict(depth=0), dict(returns=1), dict(name_encoding="ebcdic"), dict(module_encoding="x"),
                dict(call_site=-1), dict(inner_addr=1 << 64), dict(name=5)):
        with pytest.raises(ValueError):
            WrapperFunc(1, "GetProcAddress", **bad)
    with pytest.raises(ValueError):
        WrapperFunc(1, "")


def test_resolved_api_validation():
    item = ResolvedAPI(0x10, "VirtualAlloc", "kernel32", 1, via=[0x20], notes=["a"])
    assert item.confidence == 1.0 and isinstance(item.confidence, float)
    assert item.via == (0x20,) and item.notes == ("a",)
    assert item.qualified_name == "kernel32!VirtualAlloc"
    assert ResolvedAPI(1, "x", None, 0.5).qualified_name == "x"
    for bad in (dict(confidence=1.5), dict(confidence=-0.1), dict(confidence=math.nan), dict(confidence=True),
                dict(confidence="1"), dict(name=""), dict(module=3), dict(ordinal=0x10000), dict(ordinal=True),
                dict(dest="x"), dict(via=[-1]), dict(via=list(range(20))), dict(notes=[1]),
                dict(notes=["n"] * 40), dict(resolver=None), dict(function=-1)):
        values = dict(call_site=1, name="x", module=None, confidence=0.5)
        values.update(bad)
        with pytest.raises(ValueError):
            ResolvedAPI(**values)


def test_unresolved_validation():
    assert Unresolved(1, "GetProcAddress", "why", 2).reason == "why"
    with pytest.raises(ValueError):
        Unresolved(1, "GetProcAddress", None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Unresolved(-1, "x", "y")
