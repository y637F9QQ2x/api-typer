import json

import binaryninja as bn
import pytest

from api_typer import bn_adapter as adapter
from api_typer.core.errors import ParseError
from api_typer.core.models import NOTE_SHARED_DEST, Dest, ResolvedAPI, Value, WrapperFunc
from api_typer.core.resolver import ResolutionResult
from api_typer.core.serialize import dumps
from api_typer.core.specs import parse_extra_resolvers
from api_typer.core.struct_builder import detect_pointer_table
from views import FakePE


def basic_pe():
    """main(): h = LoadLibraryA("kernel32.dll"); g1 = GPA(h, "VirtualAlloc"); g2 = GPA(h, "VirtualProtect");
    Sleep = GPA(h, "Sleep"); Sleep(1000)."""
    pe = FakePE()
    load, gpa = pe.iat("LoadLibraryA"), pe.iat("GetProcAddress")
    k32, alloc, protect, sleep = (pe.string(text) for text in ("kernel32.dll", "VirtualAlloc", "VirtualProtect",
                                                                "Sleep"))
    main = pe.function(0x1000)
    il = main.il
    il.call(pe.at(0x1004), il.imp(load), [il.const_ptr(k32)], output="rax")
    il.set_var(pe.at(0x1008), "rbx", il.var("rax"))
    il.call(pe.at(0x1010), il.imp(gpa), [il.var("rbx"), il.const_ptr(alloc)], output="rax_1")
    il.store(pe.at(0x1018), il.const_ptr(pe.at(0x6000)), il.var("rax_1"))
    il.call(pe.at(0x1020), il.imp(gpa), [il.var("rbx"), il.const_ptr(protect)], output="rax_2")
    il.store(pe.at(0x1028), il.const_ptr(pe.at(0x6008)), il.var("rax_2"))
    il.call(pe.at(0x1030), il.imp(gpa), [il.var("rbx"), il.const_ptr(sleep)], output="rax_3")
    il.call(pe.at(0x1038), il.var("rax_3"), [il.const(1000)])
    return pe, main


# --------------------------------------------------------------------------- end to end


def test_end_to_end_analysis_and_application():
    pe, main = basic_pe()
    bv = pe.bv
    analysis = adapter.analyze(bv)
    result = analysis.result
    assert [(item.call_site - pe.base, item.qualified_name, item.dest.describe()) for item in result.resolved] == [
        (0x1010, "kernel32!VirtualAlloc", f"[{pe.at(0x6000):#x}]"),
        (0x1020, "kernel32!VirtualProtect", f"[{pe.at(0x6008):#x}]"),
        (0x1030, "kernel32!Sleep", "rax_3"),
    ]
    assert (analysis.functions, analysis.calls, analysis.rounds) == (1, 5, 1)
    assert analysis.function_names == {main.start: "sub_140001000"}
    assert [table.base for table in analysis.tables] == [pe.at(0x6000)]
    summary = adapter.apply_results(bv, result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    assert (summary.globals_named, summary.locals_named, summary.typed, summary.comments) == (2, 1, 3, 3)
    assert (summary.structs_defined, summary.errors, bv.undo_transactions) == (1, 0, 1)
    assert bv.get_symbol_at(pe.at(0x6000)).name == "VirtualAlloc"
    assert bv.get_symbol_at(pe.at(0x6000)).type == bn.SymbolType.DataSymbol
    assert str(bv.get_data_var_at(pe.at(0x6000)).type) == "int32_t(int64_t) (*)"
    assert main.get_variable_by_name("rax_3") is None and main.get_variable_by_name("Sleep") is not None
    assert str(main.get_variable_by_name("Sleep").type) == "int32_t(int64_t) (*)"
    assert main.get_comment_at(pe.at(0x1010)) == "api-typer: kernel32!VirtualAlloc via GetProcAddress, confidence 1.00"
    assert "api_table_140006000" in bv.types
    assert [member.name for member in bv.types["api_table_140006000"].members] == ["VirtualAlloc", "VirtualProtect"]
    applied = json.loads(bv.query_metadata(adapter.METADATA_APPLIED))
    assert applied["globals"] == {f"{pe.at(0x6000):x}": "VirtualAlloc", f"{pe.at(0x6008):x}": "VirtualProtect"}
    assert applied["locals"] == {f"{main.start:x}:Sleep": "Sleep"}
    # running again changes nothing and keeps the comments single
    again = adapter.analyze(bv)
    assert [item.dest for item in again.result.resolved][2] == Dest.local("Sleep")
    second = adapter.apply_results(bv, again.result, again.tables, adapter.ApplyOptions(), again.registry)
    assert (second.globals_named, second.kept_user_names, second.errors) == (0, 0, 0)
    assert main.get_comment_at(pe.at(0x1010)).count("api-typer:") == 1


def test_wrappers_and_resolved_pointers_widen_the_scan():
    pe = FakePE()
    gpa, module = pe.iat("GetProcAddress"), pe.iat("GetModuleHandleA")
    k32, thread = pe.string("kernel32.dll"), pe.string("CreateThread")
    user32, box = pe.string("user32.dll"), pe.string("MessageBoxA")
    load_name, gpa_name = pe.string("LoadLibraryA"), pe.string("GetProcAddress")
    wrapper = pe.function(0x2000, params=["arg1", "arg2"])
    wrapper.il.tailcall(pe.at(0x2004), wrapper.il.imp(gpa), [wrapper.il.var("arg1"), wrapper.il.var("arg2")])
    caller = pe.function(0x3000, "start")  # calls the wrapper only: found in the second round
    il = caller.il
    il.call(pe.at(0x3004), il.const_ptr(wrapper.start), [il.const(0), il.const_ptr(thread)], output="rax")
    il.store(pe.at(0x3008), il.const_ptr(pe.at(0x6100)), il.var("rax"))
    init = pe.function(0x1000)
    il = init.il
    il.call(pe.at(0x1004), il.imp(module), [il.const_ptr(k32)], output="rax")
    il.call(pe.at(0x1010), il.imp(gpa), [il.var("rax"), il.const_ptr(load_name)], output="rax_1")
    il.store(pe.at(0x1018), il.const_ptr(pe.at(0x6200)), il.var("rax_1"))
    il.call(pe.at(0x1020), il.imp(gpa), [il.var("rax"), il.const_ptr(gpa_name)], output="rax_2")
    il.store(pe.at(0x1028), il.const_ptr(pe.at(0x6208)), il.var("rax_2"))
    user = pe.function(0x4000)  # only uses the resolved pointers
    il = user.il
    il.call(pe.at(0x4004), il.load(il.const_ptr(pe.at(0x6200))), [il.const_ptr(user32)], output="rax")
    il.call(pe.at(0x4010), il.load(il.const_ptr(pe.at(0x6208))), [il.var("rax"), il.const_ptr(box)], output="rax_1")
    il.store(pe.at(0x4018), il.const_ptr(pe.at(0x6300)), il.var("rax_1"))
    analysis = adapter.analyze(pe.bv)
    found = {item.call_site - pe.base: item.qualified_name for item in analysis.result.resolved}
    assert found == {0x1010: "kernel32!LoadLibraryA", 0x1020: "kernel32!GetProcAddress",
                     0x3004: "CreateThread", 0x4010: "user32!MessageBoxA"}
    assert analysis.rounds == 2 and analysis.functions == 4
    assert [wrapper_item.addr for wrapper_item in analysis.result.wrappers] == [wrapper.start]
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(min_confidence=0.5),
                                    analysis.registry)
    assert summary.wrappers_commented == 1
    assert wrapper.comment.startswith("api-typer: resolver wrapper around GetProcAddress (level 1)")
    assert pe.bv.get_symbol_at(pe.at(0x6300)).name == "MessageBoxA"
    restricted = adapter.analyze(pe.bv, functions=[user])
    assert restricted.functions == 1 and restricted.rounds == 1
    assert restricted.result.resolved == ()  # the pointers are resolved elsewhere


def test_32bit_view_with_wide_names_and_counted_strings():
    pe = FakePE(4)
    load, gpa, ldr = pe.iat("__imp__LoadLibraryW@4"), pe.iat("_GetProcAddress@8"), pe.iat("LdrGetProcedureAddress")
    ntdll, alloc = pe.wide("ntdll.dll"), pe.string("VirtualAlloc")
    close = pe.counted("NtClose", wide=False)
    main = pe.function(0x1000)
    il = main.il
    il.call(pe.at(0x1004), il.imp(load), [il.const_ptr(ntdll)], output="eax")
    il.call(pe.at(0x1010), il.imp(gpa), [il.var("eax"), il.const_ptr(alloc)], output="eax_1")
    il.store_struct(pe.at(0x1018), il.const_ptr(pe.at(0x6000)), 4, il.var("eax_1"))
    il.call(pe.at(0x1020), il.imp(ldr), [il.var("eax"), il.const_ptr(close), il.const(0),
                                         il.const_ptr(pe.at(0x6100))], output="eax_2")
    analysis = adapter.analyze(pe.bv)
    items = {item.call_site - pe.base: item for item in analysis.result.resolved}
    assert items[0x1010].dest == Dest.global_(pe.at(0x6004)) and items[0x1010].module == "ntdll"
    assert (items[0x1020].name, items[0x1020].dest) == ("NtClose", Dest.global_(pe.at(0x6100)))
    adapter.apply_results(pe.bv, analysis.result, analysis.tables)
    assert len(pe.bv.get_data_var_at(pe.at(0x6004)).type) == 4


def test_field_tables_and_struct_modes():
    pe = FakePE()
    gpa, heap = pe.iat("GetProcAddress"), pe.iat("HeapAlloc")
    names = [pe.string(text) for text in ("socket", "connect", "send")]
    func = pe.function(0x1000)
    il = func.il
    il.call(pe.at(0x1004), il.imp(heap), [il.const(0), il.const(0), il.const(0x40)], output="rax")
    il.set_var(pe.at(0x1008), "rbx", il.var("rax"))
    il.store(pe.at(0x100C), il.const_ptr(pe.at(0x6400)), il.var("rbx"))
    il.call(pe.at(0x1010), il.imp(gpa), [il.const(0), il.const_ptr(names[0])], output="rax_1")
    il.store(pe.at(0x1014), il.var("rbx"), il.var("rax_1"))
    il.call(pe.at(0x1020), il.imp(gpa), [il.const(0), il.const_ptr(names[1])], output="rax_2")
    il.store(pe.at(0x1024), il.add(il.var("rbx"), il.const(8)), il.var("rax_2"))
    il.call(pe.at(0x1030), il.imp(gpa), [il.const(0), il.const_ptr(names[2])], output="rax_3")
    il.store_struct(pe.at(0x1034), il.var("rbx"), 0x10, il.var("rax_3"))
    other = pe.function(0x2000)  # api = g_api; api->X = GetProcAddress(...)
    il = other.il
    il.set_var(pe.at(0x2004), "rcx", il.load(il.const_ptr(pe.at(0x6400))))
    il.call(pe.at(0x2010), il.imp(gpa), [il.const(0), il.const_ptr(names[0])], output="rax")
    il.store(pe.at(0x2014), il.add(il.const(0x20), il.var("rcx")), il.var("rax"))
    il.call(pe.at(0x2020), il.imp(gpa), [il.const(0), il.const_ptr(names[1])], output="rax_1")
    il.store(pe.at(0x2024), il.sub(il.var("rcx"), il.const(8)), il.var("rax_1"))
    il.call(pe.at(0x2030), il.imp(gpa), [il.const(0), il.const_ptr(names[2])], output="rax_2")
    il.store(pe.at(0x2034), il.add(il.var("rcx"), il.const(0x28)), il.var("rax_2"))
    analysis = adapter.analyze(pe.bv)
    dests = {item.call_site - pe.base: item.dest for item in analysis.result.resolved}
    heap_site = Value.call(pe.at(0x1004))
    assert dests[0x1010] == Dest.field(heap_site, 0) and dests[0x1020] == Dest.field(heap_site, 8)
    assert dests[0x1030] == Dest.field(heap_site, 0x10)
    loaded = Value.load(pe.at(0x6400))
    assert dests[0x2010] == Dest.field(loaded, 0x20) and dests[0x2020] == Dest.field(loaded, -8)
    assert [table.kind for table in analysis.tables] == ["field", "field"]
    options = adapter.ApplyOptions(min_confidence=0.5, struct_mode="apply")
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, options, analysis.registry)
    # both tables are applied: the global pointer g_api and the variables holding the HeapAlloc result
    assert (summary.structs_defined, summary.structs_applied) == (2, 2)
    applied_type = pe.bv.get_data_var_at(pe.at(0x6400)).type
    assert isinstance(applied_type, bn.PointerType) and applied_type.target.name == "api_struct_140002010"
    for holder in ("rax", "rbx"):
        holder_type = func.get_variable_by_name(holder).type
        assert isinstance(holder_type, bn.PointerType) and holder_type.target.name == "api_struct_140001010"
    assert summary.outcomes[(pe.at(0x1010), -1)] == "applied as api_struct_140001010.socket"
    struct = pe.bv.types["api_struct_140001010"]
    assert [(member.name, member.offset) for member in struct.members] == [("socket", 0), ("connect", 8),
                                                                           ("send", 0x10)]
    off = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(struct_mode="off"))
    assert off.structs_defined == 0


def test_global_table_struct_application():
    pe, _main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(struct_mode="apply"))
    assert summary.structs_applied == 1
    variable = pe.bv.get_data_var_at(pe.at(0x6000))
    assert isinstance(variable.type, bn.NamedTypeReferenceType) and variable.type.name == "api_table_140006000"
    assert pe.bv.get_data_var_at(pe.at(0x6008)) is None  # covered by the structure now
    assert pe.bv.get_symbol_at(pe.at(0x6008)).name == "VirtualProtect"
    low = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(min_confidence=1.01))
    assert low.structs_defined == 0 and low.below_threshold == 3


def test_ordinals_from_type_library_metadata():
    pe = FakePE()
    load, gpa = pe.iat("LoadLibraryA"), pe.iat("GetProcAddress")
    ws2, mylib = pe.string("WS2_32.dll"), pe.string("mylib.dll")
    func = pe.function(0x1000)
    il = func.il
    il.call(pe.at(0x1004), il.imp(load), [il.const_ptr(ws2)], output="rax")
    il.call(pe.at(0x1010), il.imp(gpa), [il.var("rax"), il.const(41)], output="rax_1")
    il.call(pe.at(0x1020), il.imp(gpa), [il.var("rax"), il.const(52)], output="rax_2")
    il.call(pe.at(0x1030), il.imp(load), [il.const_ptr(mylib)], output="rax_3")
    il.call(pe.at(0x1040), il.imp(gpa), [il.var("rax_3"), il.const(7)], output="rax_4")
    il.call(pe.at(0x1050), il.imp(gpa), [il.var("rax_3"), il.const(8)], output="rax_5")
    tables = adapter.ordinal_tables(pe.bv)
    assert tables == {"ws2_32": {41: "DemoAccept", 115: "DemoStartup"}, "mylib": {7: "MyExport"}}
    names = {item.call_site - pe.base: item.name for item in adapter.analyze(pe.bv).result.resolved}
    # ordinal 52 is in no table (nothing is built in): a placeholder
    assert names == {0x1010: "DemoAccept", 0x1020: "Ordinal_ws2_32_52", 0x1040: "MyExport",
                     0x1050: "Ordinal_mylib_8"}


# --------------------------------------------------------------------------- MLIL -> core values


def scan_one(build, params=("arg1", "arg2")):
    """Build one call ``f(<expr>)`` (plus whatever ``build`` adds) and return its record."""
    pe = FakePE()
    func = pe.function(0x1000, params=params)
    dest, args, output = build(pe, func.il)
    func.il.call(pe.at(0x1100), dest, args, output=output)
    registry = adapter.VariableRegistry()
    records = adapter.scan_function(pe.bv, func, registry)
    return pe, func, registry, [record for record in records if record.addr == pe.at(0x1100)][0]


@pytest.mark.parametrize("expr,expected", [
    (lambda pe, il: il.const(5), Value.const(5)),
    (lambda pe, il: il.const(-1), Value.const((1 << 64) - 1)),
    (lambda pe, il: il.const_ptr(0x140008000), Value.const(0x140008000)),
    (lambda pe, il: il.imp(0x140003000), Value.const(0x140003000)),
    (lambda pe, il: il.extern_ptr(0x7000, 0x10), Value.const(0x7010)),
    (lambda pe, il: il.const_data(b"kernel32.dll\0\0"), Value.string("kernel32.dll")),
    (lambda pe, il: il.const_data("ntdll".encode("utf-16-le") + b"\0\0"), Value.string("ntdll")),
    (lambda pe, il: il.const_data(b"\x01\x02\x03"), Value()),
    (lambda pe, il: il.zx(il.sx(il.low_part(il.const(7)))), Value.const(7)),
    (lambda pe, il: il.addr_of("var_28"), Value.addr_of("var_28")),
    (lambda pe, il: il.load(il.const_ptr(0x140006000)), Value.load(0x140006000)),
    (lambda pe, il: il.load(il.var("rbx")), Value.field(Value.local("rbx"), 0)),
    (lambda pe, il: il.load(il.add(il.var("arg1"), il.const(0x18))), Value.field(Value.param(0), 0x18)),
    (lambda pe, il: il.load_struct(il.var("arg2"), 8), Value.field(Value.param(1), 8)),
    (lambda pe, il: il.load(il.add(il.const_ptr(0x140006000), il.const(8))), Value.load(0x140006008)),
    (lambda pe, il: il.addr_of_field("ctx", 0x10), Value.addr_of("ctx", 0x10)),
    (lambda pe, il: il.var_field("rbx", 4), Value()),
    (lambda pe, il: il.var("arg2"), Value.param(1)),
    (lambda pe, il: il.var("unset"), Value.local("unset")),
    (lambda pe, il: il.undef(), Value()),
    (lambda pe, il: il.var("x", bn.RegisterValue(bn.RegisterValueType.ConstantValue, 9)), Value.local("x")),
    (lambda pe, il: il.add(il.var("x"), il.const(1)), Value()),
])
def test_argument_values(expr, expected):
    _pe, _func, _registry, record = scan_one(lambda pe, il: (il.const_ptr(0x140001500), [expr(pe, il)], None))
    assert record.args == (expected,)


def test_argument_values_follow_definitions():
    def build(pe, il):
        il.set_var(pe.at(0x1004), "rbx", il.const_ptr(0x140008000))
        il.set_var(pe.at(0x1008), "rcx", il.var("rbx"))
        il.call(pe.at(0x100C), il.const_ptr(0x140001500), [], output="rax")
        il.set_var(pe.at(0x1010), "twice", il.const(1))
        il.set_var(pe.at(0x1014), "twice", il.const(2))
        il.set_var(pe.at(0x1018), "arg1", il.const(3))  # a reassigned parameter is no longer the parameter
        add = il.add(il.const(1), il.const(2))
        add._value = bn.RegisterValue(bn.RegisterValueType.ConstantValue, 3)
        return il.const_ptr(0x140001500), [il.var("rcx"), il.var("rax"), il.var("twice"), il.var("arg1"), add], None
    _pe, _func, _registry, record = scan_one(build)
    assert record.args == (Value.const(0x140008000), Value.call(0x14000100C), Value.local("twice"), Value.const(3),
                           Value.const(3))


def test_call_targets():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    pe.bv.add_symbol(bn.SymbolType.DataSymbol, pe.at(0x6000), "g_resolver")
    callee = pe.function(0x2000, "resolve")
    func = pe.function(0x1000)
    il = func.il
    il.call(pe.at(0x1004), il.const_ptr(callee.start), [])
    il.call(pe.at(0x1008), il.imp(gpa), [])
    il.call(pe.at(0x100C), il.load(il.const_ptr(pe.at(0x6000))), [])
    il.set_var(pe.at(0x1010), "fn", il.const_ptr(callee.start))
    il.call(pe.at(0x1014), il.var("fn"), [])
    il.set_var(pe.at(0x1018), "slot", il.load(il.const_ptr(gpa)))
    il.call(pe.at(0x101C), il.var("slot"), [])
    il.call(pe.at(0x1020), il.var("unknown_reg"), [])
    il.call(pe.at(0x1024), il.load(il.var("rcx")), [])
    il.call(pe.at(0x1028), il.add(il.var("a"), il.var("b")), [])
    records = {record.addr - pe.base: record for record in adapter.scan_function(pe.bv, func)}
    assert (records[0x1004].target, records[0x1004].func_name, records[0x1004].target_value) == (callee.start,
                                                                                                "resolve", None)
    assert (records[0x1008].func_name, records[0x1008].target_value) == ("GetProcAddress", Value.load(gpa))
    assert (records[0x100C].func_name, records[0x100C].target_value) == ("g_resolver", Value.load(pe.at(0x6000)))
    assert (records[0x1014].target, records[0x1014].func_name) == (callee.start, "resolve")
    assert (records[0x101C].func_name, records[0x101C].target_value) == ("GetProcAddress", Value.load(gpa))
    assert records[0x1020].target_value == Value.local("unknown_reg")
    # a call through a field of a structure (api->pLoadLibraryA(...)): the field is the target value
    assert (records[0x1024].func_name, records[0x1024].target_value) == ("", Value.field(Value.local("rcx"), 0))
    assert records[0x1028].target_value is None


def test_result_destinations():
    pe = FakePE()
    func = pe.function(0x1000, params=["arg1"])
    il = func.il
    target = il.const_ptr(0x140001500)
    il.call(pe.at(0x1004), target, [], output="a")
    il.store(pe.at(0x1008), il.const_ptr(pe.at(0x6000)), il.var("a"))
    il.call(pe.at(0x1010), target, [], output="b")
    il.ret(pe.at(0x1014), [il.var("b")])
    il.call(pe.at(0x1020), target, [], output="c")
    il.set_var(pe.at(0x1024), "c_copy", il.var("c"))
    il.store(pe.at(0x1028), il.add(il.var("arg1"), il.const(0x18)), il.var("c_copy"))
    il.call(pe.at(0x1030), target, [], output="d")
    il.call(pe.at(0x1040), target, [], output="reused")
    il.set_var(pe.at(0x1044), "reused", il.const(0))
    il.tailcall(pe.at(0x1050), target, [])
    il.call(pe.at(0x1060), target, [])
    il.call(pe.at(0x1070), target, [], output="e")
    il.store(pe.at(0x1074), il.zx(il.var("e")), il.const(0))  # e is the address, not the stored value
    il.store(pe.at(0x1078), il.load(il.var("q")), il.zx(il.var("e")))  # unknown address
    il.call(pe.at(0x1080), target, [], output="f")
    il.store_struct(pe.at(0x1084), il.const_ptr(pe.at(0x6100)), 0x10, il.var("f"))
    il.call(pe.at(0x1090), target, [], output="g")
    il.store(pe.at(0x1094), il.sub(il.const(0), il.const(0)), il.var("g"))
    registry = adapter.VariableRegistry()
    records = {record.addr - pe.base: record.dest_var for record in adapter.scan_function(pe.bv, func, registry)}
    assert records[0x1004] == Dest.global_(pe.at(0x6000))
    assert records[0x1010] == Dest.returned()
    assert records[0x1020] == Dest.field(Value.param(0), 0x18)
    assert records[0x1030] == Dest.local("d")
    assert records[0x1040] == Dest.local("reused", shared=True)  # reused: never named, call sites are typed
    assert records[0x1050] == Dest.returned()
    assert records[0x1060] == Dest.none()
    assert records[0x1070] == Dest.field(Value.field(Value.local("q"), 0), 0)  # *(*q) = e: a nested field
    assert records[0x1080] == Dest.global_(pe.at(0x6110))
    assert records[0x1090] == Dest.local("g")
    assert set(registry.variables) == {(func.start, "d"), (func.start, "reused"), (func.start, "g")}
    assert registry.functions == {func.start: func}


def test_scanning_survives_broken_functions():
    pe = FakePE()
    broken = pe.function(0x1000)
    broken.mlil_error = RuntimeError("no IL")
    assert adapter.scan_function(pe.bv, broken) == []
    no_il = pe.bv.add_function(pe.at(0x2000), has_mlil=False)
    assert adapter.scan_function(pe.bv, no_il) == []
    func = pe.function(0x3000)
    bad = func.il.call(pe.at(0x3004), func.il.const_ptr(1), [])
    bad._operands["params"] = None
    func.il.call(pe.at(0x3008), func.il.const_ptr(1), [func.il.const(1)])

    class Exploding:
        operation = bn.MediumLevelILOperation.MLIL_CALL
        address = pe.at(0x300C)

        @property
        def dest(self):
            raise RuntimeError("bad IL")

    func.mlil._instructions.append(Exploding())
    records = adapter.scan_function(pe.bv, func)
    assert [record.addr - pe.base for record in records] == [0x3004, 0x3008]
    assert any("skipped the call" in text for _level, text, _logger in bn.LOG)

    class NoParams(bn.Function):
        @property
        def parameter_vars(self):
            raise RuntimeError("no params")

    odd = NoParams(pe.bv, pe.at(0x4000))
    odd.il.call(pe.at(0x4004), odd.il.const_ptr(1), [odd.il.var("arg1")])
    assert adapter.scan_function(pe.bv, odd)[0].args == (Value.local("arg1"),)


def test_seeds_and_references_tolerate_api_errors(monkeypatch):
    pe, main = basic_pe()
    pe.bv.add_symbol(bn.SymbolType.FunctionSymbol, pe.at(0x7000), "my_gpa")
    specs, _errors = parse_extra_resolvers(["my_gpa"])
    seeds = adapter.resolver_seeds(pe.bv, specs)
    assert set(seeds.values()) == {"LoadLibraryA", "GetProcAddress", "my_gpa"}
    assert adapter.functions_referencing(pe.bv, seeds) == {main.start: main}
    monkeypatch.setattr(pe.bv, "get_symbols", lambda: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.resolver_seeds(pe.bv) == {}
    monkeypatch.setattr(pe.bv, "get_code_refs", lambda address, **kwargs: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.functions_referencing(pe.bv, [1, 2]) == {}
    pe.bv.add_code_ref(main, pe.at(0x1000), pe.at(0x9999))


def test_code_references_are_capped_by_the_core(monkeypatch):
    pe, main = basic_pe()
    real = pe.bv.get_code_refs
    requested = []

    def recording(addr, length=None, max_items=None):
        requested.append(max_items)
        return real(addr, length, max_items)

    monkeypatch.setattr(pe.bv, "get_code_refs", recording)
    assert adapter.functions_referencing(pe.bv, [pe.at(0x3000)]) == {main.start: main}
    # Binary Ninja builds no more references than are used (one past the cap tells whether any were left out)
    assert requested == [adapter.MAX_REFS_PER_ADDRESS + 1]


def test_analysis_limits_and_cancellation():
    pe, main = basic_pe()
    other = pe.function(0x2000)
    other.il.call(pe.at(0x2004), other.il.imp(pe.at(0x3008)), [other.il.const(0), other.il.const(0)])
    truncated = adapter.analyze(pe.bv, options=adapter.AnalysisOptions(max_functions=1))
    assert truncated.truncated and truncated.functions == 1
    cancelled = adapter.analyze(pe.bv, cancelled=lambda: True)
    assert cancelled.cancelled and cancelled.functions == 0
    progress = []
    adapter.analyze(pe.bv, progress=progress.append)
    assert progress == ["scanning sub_140001000 (1 functions)", "scanning sub_140002000 (2 functions)",
                        "looking for hand-written resolvers"]
    empty = adapter.analyze(bn.BinaryView(b"\0" * 16))
    assert empty.result == ResolutionResult() and empty.tables == [] and empty.rounds == 0


def test_cancel_after_the_scan_loop_marks_the_analysis_cancelled():
    pe, main = basic_pe()

    def after_first_check():  # false while the one function is scanned, true once the scan loop has ended
        checks = []

        def cancelled():
            checks.append(1)
            return len(checks) > 1
        return cancelled

    analysis = adapter.analyze(pe.bv, cancelled=after_first_check())
    assert analysis.cancelled and analysis.functions == 1 and analysis.candidates == []
    scope = adapter.analyze(pe.bv, functions=[main], cancelled=after_first_check())
    assert scope.cancelled and scope.functions == 1
    progress = []
    flag = {"on": False}

    def report(text):
        progress.append(text)
        flag["on"] = flag["on"] or text == "looking for hand-written resolvers"

    late = adapter.analyze(pe.bv, progress=report, cancelled=lambda: flag["on"])
    assert late.cancelled and progress[-1] == "looking for hand-written resolvers"


def test_call_site_limit_truncates_the_scan(monkeypatch):
    pe, main = basic_pe()  # five calls in main
    other = pe.function(0x2000)
    other.il.call(pe.at(0x2004), other.il.imp(pe.at(0x3008)), [other.il.const(0), other.il.const_ptr(
        pe.string("Beep"))])
    real = adapter.EngineLimits
    monkeypatch.setattr(adapter, "EngineLimits", lambda **kwargs: real(max_calls=5, **kwargs))
    analysis = adapter.analyze(pe.bv)  # main fits; the next function would exceed the limit
    assert analysis.truncated and analysis.call_limit_hit and (analysis.functions, analysis.calls) == (1, 5)
    assert [item.name for item in analysis.result.resolved] == ["VirtualAlloc", "VirtualProtect", "Sleep"]
    assert analysis.notices == ["the scan stopped at 5 call sites (limit reached: 5); the results are incomplete"]
    assert not any("functions (limit reached" in notice for notice in analysis.notices)


# --------------------------------------------------------------------------- applying


def resolved(site, name, dest, module="kernel32", confidence=1.0, function=None, notes=()):
    return ResolvedAPI(site, name, module, confidence, dest, resolver="GetProcAddress", function=function,
                       notes=notes)


def test_existing_names_are_respected():
    pe = FakePE()
    bv = pe.bv
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, pe.at(0x6000), "my_pointer"))
    bv.add_symbol(bn.SymbolType.ImportAddressSymbol, pe.at(0x6008), "Sleep")
    bv.add_symbol(bn.SymbolType.DataSymbol, pe.at(0x6010), "data_140006010")
    bv.add_symbol(bn.SymbolType.FunctionSymbol, pe.at(0x7000), "VirtualFree")
    bv.add_data_var(pe.at(0x6010), bn.Type.int(8))
    result = ResolutionResult((
        resolved(1, "VirtualAlloc", Dest.global_(pe.at(0x6000))),
        resolved(2, "CreateThread", Dest.global_(pe.at(0x6008))),
        resolved(3, "VirtualProtect", Dest.global_(pe.at(0x6010))),
        resolved(4, "VirtualFree", Dest.global_(pe.at(0x6018)), module=None),
        resolved(5, "Unknown", Dest.global_(pe.at(0x6020)), module="nowhere"),
        resolved(6, "VirtualAlloc", Dest.global_(pe.at(0x6028)), notes=(NOTE_SHARED_DEST,)),
        resolved(7, "Low", Dest.global_(pe.at(0x6030)), confidence=0.1),
    ))
    summary = adapter.apply_results(bv, result, (), adapter.ApplyOptions(comments=False))
    assert bv.get_symbol_at(pe.at(0x6000)).name == "my_pointer"
    assert bv.get_symbol_at(pe.at(0x6008)).name == "Sleep"
    assert bv.get_symbol_at(pe.at(0x6010)).name == "VirtualProtect"
    assert bv.get_symbol_at(pe.at(0x6018)).name == "VirtualFree_140006018"
    assert str(bv.get_data_var_at(pe.at(0x6020)).type) == "void*"
    assert bv.get_symbol_at(pe.at(0x6028)) is None and bv.get_symbol_at(pe.at(0x6030)) is None
    assert (summary.kept_user_names, summary.shared_skipped, summary.below_threshold) == (2, 1, 1)
    assert (summary.globals_named, summary.typed, summary.comments) == (3, 2, 0)
    assert ("VirtualProtect", "kernel32.dll") in bv.imported_objects
    assert bv.get_type_library("kernel32.dll") is not None  # added to the view before importing from it
    # a later run may replace the names this plugin chose, but not user names
    newer = ResolutionResult((resolved(8, "VirtualProtectEx", Dest.global_(pe.at(0x6010))),
                              resolved(9, "Other", Dest.global_(pe.at(0x6000)))))
    adapter.apply_results(bv, newer, (), adapter.ApplyOptions(apply_types=False, comments=False))
    assert bv.get_symbol_at(pe.at(0x6010)).name == "VirtualProtectEx"
    assert bv.get_symbol_at(pe.at(0x6000)).name == "my_pointer"


def test_option_switches_and_prefix():
    pe, main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    options = adapter.ApplyOptions(rename_globals=False, rename_locals=False, apply_types=False, comments=False,
                                   struct_mode="off", tags=False, rename_wrappers=False, type_call_sites=False)
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, options, analysis.registry)
    assert summary.describe() == "nothing was changed"  # zero counters are left out
    assert pe.bv.user_symbols == {} and pe.bv.data_vars == {} and not main.comments
    prefixed = adapter.apply_results(pe.bv, analysis.result, analysis.tables,
                                     adapter.ApplyOptions(name_prefix="p_", apply_types=False), analysis.registry)
    assert prefixed.globals_named == 2 and pe.bv.get_symbol_at(pe.at(0x6000)).name == "p_VirtualAlloc"
    assert main.get_variable_by_name("p_Sleep") is not None and pe.bv.data_vars == {}
    with pytest.raises(ValueError):
        adapter.ApplyOptions(struct_mode="sometimes")


def test_local_variable_naming_rules():
    pe = FakePE()
    func = pe.function(0x1000)
    first, second, third = func.var("rax"), func.var("rax_1"), func.var("rcx")
    func.create_user_var(second, bn.Type.int(8), "counter")
    func.var("Sleep")
    registry = adapter.VariableRegistry({(func.start, "rax"): first, (func.start, "counter"): second},
                                        {func.start: func})
    result = ResolutionResult((
        resolved(1, "Sleep", Dest.local("rax"), function=func.start),
        resolved(2, "Sleep", Dest.local("counter"), function=func.start),
        resolved(3, "ExitProcess", Dest.local("rcx"), function=func.start, module=None),
        resolved(4, "Missing", Dest.local("nothere"), function=func.start),
        resolved(5, "NoFunction", Dest.local("x"), function=pe.at(0x9000)),
    ))
    summary = adapter.apply_results(pe.bv, result, (), adapter.ApplyOptions(comments=False), registry)
    assert first.name == "Sleep_2"  # "Sleep" is taken by another variable
    assert second.name == "counter" and summary.kept_user_names == 1
    assert third.name == "ExitProcess" and str(third.type) == "void*"  # found by name without the registry
    assert summary.locals_named == 2 and summary.errors == 0


def test_annotation_errors_are_isolated(monkeypatch):
    pe, main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    calls = []

    def failing(address, comment):
        calls.append(address)
        if address == pe.at(0x1010):
            raise RuntimeError("disk full")
        main.comments[address] = comment

    monkeypatch.setattr(main, "set_comment_at", failing)
    wrapper = WrapperFunc(pe.at(0x9000), "GetProcAddress", {"name": 1})
    broken_table = detect_pointer_table(analysis.result.resolved)[0]
    monkeypatch.setattr(pe.bv, "define_user_type", lambda name, type_obj: (_ for _ in ()).throw(RuntimeError("no")))
    result = ResolutionResult(analysis.result.resolved, (wrapper,))
    summary = adapter.apply_results(pe.bv, result, [broken_table], adapter.ApplyOptions(), analysis.registry)
    assert summary.errors == 2 and summary.comments == 2 and summary.wrappers_commented == 0
    assert pe.bv.get_symbol_at(pe.at(0x6008)).name == "VirtualProtect"
    assert any("could not annotate" in text for _level, text, _logger in bn.LOG)
    assert any("could not define" in text for _level, text, _logger in bn.LOG)


def test_comments_without_functions_and_wrapper_errors(monkeypatch):
    pe = FakePE()
    wrapper_func = pe.function(0x2000)
    wrapper_func.comment = "keep me"
    result = ResolutionResult((resolved(pe.at(0xF000), "Sleep", Dest.none()),),
                              (WrapperFunc(wrapper_func.start, "GetProcAddress", {"name": 0}),))
    adapter.apply_results(pe.bv, result)
    assert pe.bv.get_comment_at(pe.at(0xF000)).startswith("api-typer: kernel32!Sleep")
    assert wrapper_func.comment.startswith("keep me\napi-typer: resolver wrapper")
    monkeypatch.setattr(pe.bv, "get_function_at", lambda address: (_ for _ in ()).throw(RuntimeError("x")))
    summary = adapter.apply_results(pe.bv, result)
    assert summary.errors == 1


def test_applied_names_metadata_is_validated():
    pe, _main = basic_pe()
    pe.bv.store_metadata(adapter.METADATA_APPLIED, "{not json")
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables)
    assert any("ignoring malformed" in text for _level, text, _logger in bn.LOG)
    pe.bv.store_metadata(adapter.METADATA_APPLIED, json.dumps({"format": "other"}))
    empty = {section: {} for section in adapter._APPLIED_SECTIONS}
    assert adapter._applied_names(pe.bv) == empty
    pe.bv.store_metadata(adapter.METADATA_APPLIED, json.dumps(
        {"format": "api-typer-applied", "globals": {"a": 1, "b": "ok"}, "locals": []}))
    assert adapter._applied_names(pe.bv) == dict(empty, globals={"b": "ok"})
    pe.bv.store_metadata(adapter.METADATA_APPLIED, 5)
    assert adapter._applied_names(pe.bv) == empty


def test_undo_group_fallback():
    class Legacy:
        def __init__(self):
            self.log = []

        def begin_undo_actions(self):
            self.log.append("begin")
            return "state"

        def commit_undo_actions(self, state):
            self.log.append(("commit", state))

    legacy = Legacy()
    with adapter.undo_group(legacy):
        legacy.log.append("work")
    assert legacy.log == ["begin", "work", ("commit", "state")]
    with adapter.undo_group(object()):
        pass


# --------------------------------------------------------------------------- persistence, picker, helpers


def test_results_persistence():
    pe, _main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    assert adapter.load_results(pe.bv) is None and adapter.stored_text(pe.bv) is None
    text = adapter.store_results(pe.bv, analysis.result, {"tool": "api-typer"})
    assert adapter.stored_text(pe.bv) == text
    document = adapter.load_results(pe.bv)
    assert document.resolved == analysis.result.resolved and document.meta["tool"] == "api-typer"
    assert adapter.result_from_document(document).resolved == analysis.result.resolved
    pe.bv.store_metadata(adapter.METADATA_RESULTS, "[]")
    with pytest.raises(ParseError):
        adapter.load_results(pe.bv)
    pe.bv.store_metadata(adapter.METADATA_RESULTS, {"not": "text"})
    with pytest.raises(ParseError):
        adapter.load_results(pe.bv)
    assert adapter.stored_text(pe.bv) is None


def test_picker_candidates_and_manual_names():
    pe, _main = basic_pe()
    pe.bv.store_metadata(adapter.METADATA_RESULTS, dumps([resolved(1, "FromEarlierRun", Dest.none())]))
    candidates = adapter.api_candidates(pe.bv)
    assert candidates[0] == "FromEarlierRun"
    assert {"GetProcAddress", "VirtualAlloc", "MessageBoxA", "WSAStartup"} <= set(candidates)
    assert len(candidates) == len(set(candidates))
    assert len(adapter.api_candidates(pe.bv, limit=5)) == 5
    pe.bv.store_metadata(adapter.METADATA_RESULTS, "garbage")
    assert "FromEarlierRun" not in adapter.api_candidates(pe.bv)
    pe.bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, pe.at(0x6500), "user_named"))
    summary = adapter.apply_manual_name(pe.bv, pe.at(0x6500), "VirtualAlloc", "kernel32")
    assert summary.globals_named == 1 and summary.typed == 1
    assert pe.bv.get_symbol_at(pe.at(0x6500)).name == "VirtualAlloc"
    assert str(pe.bv.get_data_var_at(pe.at(0x6500)).type) == "int32_t(int64_t) (*)"


def test_prototype_lookup_strategies():
    library = bn.TypeLibrary("extra.dll", {"NtClose": bn.Type.function(bn.Type.int(4), [])})
    pe = FakePE()
    pe.bv.type_libraries.append(library)
    cache = adapter.PrototypeCache(pe.bv)
    assert cache.lookup("ZwClose", None) is not None  # the Nt spelling, found by the view-wide import
    assert cache.lookup("Sleep", "kernel32") is not None
    assert cache.lookup("MessageBoxA", "unknownmodule") is not None  # platform-wide search
    assert cache.lookup("NoSuchApi", "kernel32") is None
    assert cache.lookup("NoSuchApi", "kernel32") is None  # cached
    bare = bn.BinaryView(b"", platform=None)
    assert adapter.PrototypeCache(bare).lookup("Sleep") is None
    tuple_view = FakePE().bv
    tuple_view.import_library_object = lambda name, lib=None: (lib, bn.Type.void())  # older API shape
    assert str(adapter.PrototypeCache(tuple_view).lookup("Sleep", "kernel32")) == "void"


def test_view_helpers():
    view = bn.BinaryView(b"abc", start=0x1000, arch="x86")
    assert adapter.pointer_size(view) == 4 and not adapter.big_endian(view)
    assert adapter.big_endian(bn.BinaryView(b"", endianness=bn.Endianness.BigEndian))

    class Bare:
        arch = None

    assert adapter.pointer_size(Bare()) == 8
    memory = adapter.ViewMemory(view)
    assert memory.read(0x1000, 3) == b"abc" and memory.read(0x2000, 3) == b""
    view.read_errors[0x1001] = OSError("bad")
    assert memory.read(0x1001, 1) == b""
    assert memory.read(-5, 1) == b""

    class Odd:
        def read(self, address, size):
            return "text"

    assert adapter.ViewMemory(Odd()).read(0, 1) == b""
    pointer = adapter._pointer_to(Bare(), None)
    assert len(pointer) == 8 and str(pointer) == "void*"


def test_ui_helpers(monkeypatch):
    bn.queue_response("get_text_line_input", b"  valloc  ")
    assert adapter.ask_text("p", "t") == "valloc"
    bn.queue_response("get_text_line_input", b"   ")
    assert adapter.ask_text("p", "t") is None
    assert adapter.ask_text("p", "t") is None
    for answer, expected in ((1, 1), (5, None), (True, None), (None, None), (-1, None)):
        bn.queue_response("get_choice_input", answer)
        assert adapter.ask_choice("p", "t", ["a", "b"]) == expected
    bn.queue_response("get_open_filename_input", "C:\\x.json")
    bn.queue_response("get_save_filename_input", "C:\\y.json")
    assert adapter.ask_open_path("p") == "C:\\x.json" and adapter.ask_save_path("p") == "C:\\y.json"
    adapter.show_message("API Typer", "hello")
    adapter.show_message("API Typer", "bad", error=True)
    assert [icon for _title, _text, _buttons, icon in bn.MESSAGES] == [bn.MessageBoxIcon.InformationIcon,
                                                                      bn.MessageBoxIcon.ErrorIcon]
    adapter.show_report(None, "t", "# md", "plain")
    view = bn.BinaryView(b"")
    adapter.show_report(view, "t2", "# md", "plain")
    assert [(owner, title) for owner, title, _md, _plain in bn.REPORTS] == [(None, "t"), (view, "t2")]
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.ui_enabled() is False
    adapter.log("info", "hello")
    assert bn.LOG[-1] == ("info", "hello", "API Typer")



def test_shared_locals_tables_with_gaps_and_untyped_locals():
    pe = FakePE()
    func = pe.function(0x1000)
    variable = func.var("rax")
    registry = adapter.VariableRegistry({(func.start, "rax"): variable}, {func.start: func})
    shared = ResolvedAPI(1, "Sleep", None, 1.0, Dest.local("rax"), function=func.start, notes=(NOTE_SHARED_DEST,))
    plain = ResolvedAPI(2, "Beep", None, 1.0, Dest.local("rax"), function=func.start)
    gapped = detect_pointer_table([ResolvedAPI(3, "A", None, 1.0, Dest.global_(0x5000)),
                                   ResolvedAPI(4, "B", None, 1.0, Dest.global_(0x5010))], max_gap=1)
    summary = adapter.apply_results(pe.bv, ResolutionResult((shared,)), gapped,
                                    adapter.ApplyOptions(comments=False), registry)
    assert summary.shared_skipped == 1 and variable.name == "rax"
    assert [member.name for member in pe.bv.types["api_table_5000"].members] == ["A", "unknown_8", "B"]
    adapter.apply_results(pe.bv, ResolutionResult((plain,)), (),
                          adapter.ApplyOptions(comments=False, apply_types=False), registry)
    assert variable.name == "Beep" and str(variable.type) == "int64_t"  # the existing type is kept


def test_picker_reads_only_the_views_and_common_libraries():
    rare = bn.TypeLibrary("rare.dll", {"RareApi": bn.Type.void()})
    pe = FakePE(libraries=[rare, bn.TypeLibrary("kernel32.dll", {"Sleep": bn.Type.void()})])
    candidates = adapter.api_candidates(pe.bv)
    assert "Sleep" in candidates and "RareApi" not in candidates
    pe.bv.add_type_library(rare)
    assert "RareApi" in adapter.api_candidates(pe.bv)


def test_function_scope_scans_callees_for_wrappers():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    sleep, beep = pe.string("Sleep"), pe.string("Beep")
    wrapper = pe.function(0x2000, params=["arg1"])
    wrapper.il.call(pe.at(0x2004), wrapper.il.imp(gpa), [wrapper.il.const(0), wrapper.il.var("arg1")], output="rax")
    wrapper.il.ret(pe.at(0x2008), [wrapper.il.var("rax")])
    outer = pe.function(0x5000, params=["arg1"])  # a wrapper of the wrapper
    outer.il.tailcall(pe.at(0x5004), outer.il.const_ptr(wrapper.start), [outer.il.var("arg1")])
    target = pe.function(0x1000)
    il = target.il
    il.call(pe.at(0x1004), il.const_ptr(outer.start), [il.const_ptr(sleep)], output="rax")
    il.store(pe.at(0x1008), il.const_ptr(pe.at(0x6000)), il.var("rax"))
    other = pe.function(0x4000)  # resolves something too, but is not part of the request
    other.il.call(pe.at(0x4004), other.il.imp(gpa), [other.il.const(0), other.il.const_ptr(beep)])
    analysis = adapter.analyze(pe.bv, functions=[target])
    assert analysis.functions == 3  # target, outer and wrapper; not the unrelated function
    assert [(item.call_site - pe.base, item.name, item.via) for item in analysis.result.resolved] == [
        (0x1004, "Sleep", (outer.start, wrapper.start))]
    assert [item.addr for item in analysis.result.wrappers] == [wrapper.start, outer.start]
    shallow = adapter.analyze(pe.bv, functions=[target], options=adapter.AnalysisOptions(max_wrapper_depth=1))
    assert shallow.functions == 2 and shallow.result.resolved == ()
    assert adapter._callees(object()) == []
