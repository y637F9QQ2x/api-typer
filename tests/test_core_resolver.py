import random

import pytest

from api_typer.core.errors import LimitError
from api_typer.core.models import (
    NOTE_SHARED_DEST,
    ROLE_LOAD,
    Dest,
    ResolutionCall,
    ResolvedAPI,
    Value,
)
from api_typer.core.reader import MemoryImage
from api_typer.core.resolver import (
    AMBIGUOUS_MODULE_FACTOR,
    LOADED_NAME_FACTOR,
    UNKNOWN_MODULE_FACTOR,
    WRAPPER_FACTOR,
    EngineLimits,
    ResolutionEngine,
    ResolutionResult,
    resolve_calls,
)
from api_typer.core.specs import BUILTIN_SPECS, parse_extra_resolvers
from synth import Blob

MAIN, WRAP, WRAP2, WRAP3, OTHER = 0x401000, 0x402000, 0x403000, 0x404000, 0x405000


def call(addr, name="", *args, dest=None, function=MAIN, target=None, target_value=None):
    return ResolutionCall(addr, name, args=list(args), dest_var=dest, function=function, target=target,
                          target_value=target_value)


@pytest.fixture
def blob():
    return Blob(0x10000000)


def engine(blob, **kw):
    return ResolutionEngine(blob.image(), **kw)


#: Synthetic ordinal tables (made-up modules and names; the plugin bundles no ordinal tables).
ORDINALS = {"demo32": {23: "DemoSocket", 115: "DemoStartup"}, "other32": {10: "OtherTen"}}


def one(result: ResolutionResult, site: int) -> ResolvedAPI:
    return result.by_call_site()[site]


# --------------------------------------------------------------------------- direct resolution and modules


def test_getprocaddress_after_loadlibrary(blob):
    k32, alloc = blob.cstr("kernel32.dll"), blob.cstr("VirtualAlloc")
    calls = [
        call(0x401005, "LoadLibraryA", Value.const(k32), dest=Dest.local("rax")),
        call(0x401010, "GetProcAddress", Value.call(0x401005), Value.const(alloc), dest=Dest.global_(0x408000)),
    ]
    result = engine(blob).resolve(calls)
    item = one(result, 0x401010)
    assert (item.name, item.module, item.confidence, item.dest) == ("VirtualAlloc", "kernel32", 1.0,
                                                                     Dest.global_(0x408000))
    assert item.resolver == "GetProcAddress" and item.function == MAIN and item.via == () and item.notes == ()
    assert result.module_loads == ((0x401005, "kernel32"),)
    assert result.unresolved == () and result.wrappers == () and result.warnings == ()
    assert result.slot_names() == {0x408000: "VirtualAlloc"}


def test_task_style_resolution_call_with_explicit_name_and_module(blob):
    alloc = blob.cstr("VirtualAlloc")
    record = ResolutionCall(0x401000, "GetProcAddress", Value.const(alloc), Value.string("KERNEL32.DLL"), 0x408000)
    item = one(engine(blob).resolve([record]), 0x401000)
    assert (item.name, item.module, item.dest) == ("VirtualAlloc", "kernel32", Dest.global_(0x408000))
    assert one(resolve_calls([record], blob.image()), 0x401000) == item


def test_module_handle_through_globals(blob):
    k32, u32 = blob.cstr("kernel32.dll"), blob.cstr("user32.dll")
    alloc = blob.cstr("VirtualAlloc")
    calls = [
        call(0x401005, "LoadLibraryA", Value.const(k32), dest=Dest.global_(0x409000)),
        call(0x405010, "GetProcAddress", Value.load(0x409000), Value.const(alloc), function=OTHER),
        call(0x401020, "LoadLibraryA", Value.const(k32), dest=Dest.global_(0x409008)),
        call(0x401025, "LoadLibraryA", Value.const(u32), dest=Dest.global_(0x409008)),
        call(0x405030, "GetProcAddress", Value.load(0x409008), Value.const(alloc), function=OTHER),
    ]
    result = engine(blob).resolve(calls)
    assert one(result, 0x405010).module == "kernel32" and one(result, 0x405010).confidence == 1.0
    ambiguous = one(result, 0x405030)
    assert ambiguous.module is None and ambiguous.confidence == AMBIGUOUS_MODULE_FACTOR
    assert "several modules reach this handle" in ambiguous.notes


def test_unknown_and_main_modules(blob):
    alloc = blob.cstr("VirtualAlloc")
    calls = [
        call(0x401000, "GetProcAddress", Value.unknown(), Value.const(alloc)),
        call(0x401005, "GetModuleHandleA", Value.const(0), dest=Dest.local("h")),
        call(0x401010, "GetProcAddress", Value.call(0x401005), Value.const(alloc)),
        call(0x401020, "GetProcAddress", Value.const(0), Value.const(alloc)),
        call(0x401030, "GetProcAddress", Value.param(0), Value.const(alloc), function=None),
    ]
    result = engine(blob).resolve(calls)
    unknown = one(result, 0x401000)
    assert unknown.module is None and unknown.confidence == UNKNOWN_MODULE_FACTOR and "module unknown" in unknown.notes
    for site in (0x401010, 0x401020):
        assert one(result, site).module is None and one(result, site).confidence == 1.0
        assert "main module" in one(result, site).notes
    assert one(result, 0x401030).confidence == UNKNOWN_MODULE_FACTOR


def test_get_module_handle_ex_out_parameter_and_from_address_flag(blob):
    ntdll, close = blob.cstr("ntdll.dll"), blob.cstr("NtClose")
    calls = [
        call(0x401000, "GetModuleHandleExA", Value.const(0), Value.const(ntdll), Value.addr_of("h")),
        call(0x401010, "GetProcAddress", Value.local("h"), Value.const(close)),
        call(0x401020, "GetModuleHandleExA", Value.const(4), Value.const(0x401000), Value.addr_of("h2")),
        call(0x401030, "GetProcAddress", Value.local("h2"), Value.const(close)),
        call(0x401040, "GetProcAddress", Value.local("h"), Value.const(close), function=OTHER),
    ]
    result = engine(blob).resolve(calls)
    assert one(result, 0x401010).module == "ntdll"
    assert one(result, 0x401030).module is None  # FROM_ADDRESS: the "name" is an address
    assert one(result, 0x401040).module is None  # the handle variable belongs to another function
    assert dict(result.module_loads) == {0x401000: "ntdll", 0x401020: None}


def test_ldr_functions_with_reused_counted_strings(blob):
    ntdll, close, open_process = blob.wstr("ntdll.dll"), blob.cstr("NtClose"), blob.cstr("NtOpenProcess")
    calls = [
        call(0x401000, "RtlInitUnicodeString", Value.addr_of("us"), Value.const(ntdll)),
        call(0x401010, "LdrLoadDll", Value.const(0), Value.const(0), Value.addr_of("us"), Value.addr_of("h")),
        call(0x401020, "RtlInitAnsiString", Value.addr_of("as"), Value.const(close)),
        call(0x401030, "LdrGetProcedureAddress", Value.local("h"), Value.addr_of("as"), Value.const(0),
             Value.addr_of("p1")),
        call(0x401040, "RtlInitAnsiString", Value.addr_of("as"), Value.const(open_process)),
        call(0x401050, "LdrGetProcedureAddress", Value.local("h"), Value.addr_of("as"), Value.const(0),
             Value.addr_of("p2")),
        call(0x401060, "LdrGetProcedureAddress", Value.local("h"), Value.addr_of("never"), Value.const(0),
             Value.addr_of("p3")),
    ]
    result = engine(blob).resolve(calls)
    first, second = one(result, 0x401030), one(result, 0x401050)
    assert (first.name, first.module, first.dest) == ("NtClose", "ntdll", Dest.local("p1"))
    assert (second.name, second.dest) == ("NtOpenProcess", Dest.local("p2"))
    assert first.confidence == pytest.approx(0.95) and "string structure is filled several times" in first.notes
    assert [item.call_site for item in result.unresolved] == [0x401060]
    assert "no string is stored in never" in result.unresolved[0].reason


def test_ldr_get_procedure_address_by_ordinal(blob):
    demo = blob.counted("demo32.dll", wide=True)
    calls = [
        call(0x401000, "LdrLoadDll", Value.const(0), Value.const(0), Value.const(demo), Value.const(0x409000)),
        call(0x401010, "LdrGetProcedureAddress", Value.load(0x409000), Value.const(0), Value.const(115),
             Value.const(0x409100)),
    ]
    item = one(engine(blob, ordinal_tables=ORDINALS).resolve(calls), 0x401010)
    assert (item.name, item.module, item.ordinal, item.dest) == ("DemoStartup", "demo32", 115,
                                                                Dest.global_(0x409100))
    assert item.confidence == pytest.approx(0.9) and "by ordinal 115" in item.notes


def test_kernel_and_posix_resolvers(blob):
    routine = blob.counted("PsLookupProcessByProcessId", wide=True)
    flt = blob.cstr("FltGetFileNameInformation")
    libc, printf = blob.cstr("/lib/x86_64-linux-gnu/libc.so.6"), blob.cstr("printf")
    calls = [
        call(0x401000, "MmGetSystemRoutineAddress", Value.const(routine), dest=Dest.global_(0x409000)),
        call(0x401010, "FltGetRoutineAddress", Value.const(flt)),
        call(0x401020, "dlopen", Value.const(libc), Value.const(2)),
        call(0x401030, "dlsym", Value.call(0x401020), Value.const(printf)),
        call(0x401040, "dlsym", Value.call(0x401020), Value.const(7)),
    ]
    result = engine(blob).resolve(calls)
    assert one(result, 0x401000).qualified_name == "ntoskrnl!PsLookupProcessByProcessId"
    assert one(result, 0x401010).qualified_name == "fltmgr!FltGetFileNameInformation"
    assert one(result, 0x401030).qualified_name == "libc!printf"
    assert result.unresolved[0].call_site == 0x401040  # dlsym has no ordinals: 7 is a bad pointer


def test_global_counted_string_filled_by_rtl_init(blob):
    alloc = blob.cstr("ZwAllocateVirtualMemory")
    calls = [
        call(0x401000, "RtlInitAnsiString", Value.const(0x409000), Value.const(alloc), function=OTHER),
        call(0x401010, "LdrGetProcedureAddress", Value.string("ntdll"), Value.const(0x409000), Value.const(0),
             Value.const(0x409100)),
    ]
    assert one(engine(blob).resolve(calls), 0x401010).name == "ZwAllocateVirtualMemory"


# --------------------------------------------------------------------------- ordinals and names


def test_getprocaddress_ordinals(blob):
    calls = [
        call(0x401000, "GetProcAddress", Value.string("DEMO32.dll"), Value.const(115)),
        call(0x401010, "GetProcAddress", Value.string("demo32"), Value.const(4000)),
        call(0x401020, "GetProcAddress", Value.unknown(), Value.const(7)),
        call(0x401030, "GetProcAddress", Value.string("other32"), Value.const(10)),
    ]
    result = ResolutionEngine(None, ordinal_tables=ORDINALS).resolve(calls)
    assert (one(result, 0x401000).name, one(result, 0x401000).confidence) == ("DemoStartup", 0.9)
    unnamed = one(result, 0x401010)
    assert (unnamed.name, unnamed.ordinal, unnamed.confidence) == ("Ordinal_demo32_4000", 4000, 0.5)
    assert one(result, 0x401020).name == "Ordinal_7" and one(result, 0x401020).confidence == pytest.approx(0.45)
    assert one(result, 0x401030).name == "OtherTen"  # each module has its own table


def test_no_ordinal_names_are_built_in():
    # no ordinal tables are bundled: without supplied tables every ordinal gets a placeholder
    calls = [call(0x401000, "GetProcAddress", Value.string("WS2_32.dll"), Value.const(115)),
             call(0x401010, "GetProcAddress", Value.string("oleaut32"), Value.const(2))]
    result = ResolutionEngine(None).resolve(calls)
    assert (one(result, 0x401000).name, one(result, 0x401000).confidence) == ("Ordinal_ws2_32_115", 0.5)
    assert one(result, 0x401010).name == "Ordinal_oleaut32_2"


def test_ordinal_tables_from_the_caller_take_precedence():
    calls = [call(0x401000, "GetProcAddress", Value.string("mylib.dll"), Value.const(3))]
    result = ResolutionEngine(None, ordinal_tables={"MYLIB": {3: "Third", "x": 1}}).resolve(calls)
    assert one(result, 0x401000).name == "Third"


def test_small_constants_in_low_based_images_can_be_strings():
    data = bytearray(0x200)
    data[0x40:0x4D] = b"VirtualAlloc\0"
    data[0x80:0x8D] = b"VirtualAlloc\0"
    data[0x7E:0x80] = b"AB"  # 0x7F starts "BVirtualAlloc" but follows a non-NUL byte: inside other data
    image = MemoryImage([(0, bytes(data))])
    calls = [call(0x1000, "GetProcAddress", Value.string("kernel32"), Value.const(0x40)),
             call(0x1010, "GetProcAddress", Value.string("kernel32"), Value.const(0x81)),
             call(0x1020, "GetProcAddress", Value.string("kernel32"), Value.const(0x7F))]
    result = ResolutionEngine(image).resolve(calls)
    assert one(result, 0x1000).name == "VirtualAlloc" and one(result, 0x1000).ordinal is None
    assert one(result, 0x1010).ordinal == 0x81  # a string tail, not a string start
    assert one(result, 0x1020).ordinal == 0x7F


def test_names_loaded_from_initialised_pointers(blob):
    name = blob.cstr("CreateThread")
    slot = blob.pointer(name)
    null_slot = blob.pointer(0)
    ordinal_slot = blob.pointer(23)
    calls = [
        call(0x401000, "GetProcAddress", Value.string("kernel32"), Value.load(slot)),
        call(0x401010, "GetProcAddress", Value.string("kernel32"), Value.load(null_slot)),
        call(0x401020, "GetProcAddress", Value.string("demo32"), Value.load(ordinal_slot)),
        call(0x401030, "GetProcAddress", Value.string("kernel32"), Value.load(0x7FFF0000)),
        call(0x401040, "GetProcAddress", Value.string("kernel32"), Value.load(blob.pointer(0x7FFF0000))),
    ]
    result = engine(blob, ordinal_tables=ORDINALS).resolve(calls)
    loaded = one(result, 0x401000)
    assert loaded.name == "CreateThread" and loaded.confidence == LOADED_NAME_FACTOR
    assert f"name pointer loaded from [{slot:#x}]" in loaded.notes
    assert one(result, 0x401020).name == "DemoSocket"
    reasons = {item.call_site: item.reason for item in result.unresolved}
    assert "NULL in the file" in reasons[0x401010]
    assert "cannot read the name pointer" in reasons[0x401030]
    assert "no NUL-terminated string" in reasons[0x401040]


def test_unresolved_reasons(blob):
    garbage = blob.put(0x800, b"\x9a\x13\x77\x01\0")
    spaced = blob.cstr("not a name")
    calls = [
        call(0x401000, "GetProcAddress", Value.string("k"), Value.param(1), function=None),
        call(0x401010, "GetProcAddress", Value.string("k"), Value.call(0x400000)),
        call(0x401020, "GetProcAddress", Value.string("k"), Value.local("rbx")),
        call(0x401030, "GetProcAddress", Value.string("k"), Value.addr_of("var_40")),
        call(0x401040, "GetProcAddress", Value.string("k")),
        call(0x401050, "GetProcAddress", Value.string("k"), Value.const(0)),
        call(0x401060, "GetProcAddress", Value.string("k"), Value.const(garbage)),
        call(0x401070, "GetProcAddress", Value.string("k"), Value.const(spaced)),
        call(0x401080, "GetProcAddress", Value.string("k"), Value.unknown()),
        call(0x401090, "GetProcAddress", Value.string("k"), Value.string("")),
    ]
    result = engine(blob).resolve(calls)
    assert result.resolved == ()
    reasons = {item.call_site: item.reason for item in result.unresolved}
    assert reasons == {
        0x401000: "the name is the caller's arg2",
        0x401010: "the name is computed by the call at 0x400000",
        0x401020: "the name is held in variable rbx",
        0x401030: "the name is built in a stack buffer (&var_40)",
        0x401040: "the call has no such argument",
        0x401050: "the name pointer is NULL",
        0x401060: "'\\\\x9a\\\\x13w\\\\x01' is not a plausible API name",
        0x401070: "'not a name' is not a plausible API name",
        0x401080: "the name is not a constant",
        0x401090: "'' is not a plausible API name",
    }
    assert all(item.resolver == "GetProcAddress" for item in result.unresolved)


# --------------------------------------------------------------------------- wrappers


def wrapper_calls(blob):
    """resolve(HMODULE h, LPCSTR name) { return GetProcAddress(h, name); } and two callers."""
    k32, alloc, protect = blob.cstr("kernel32.dll"), blob.cstr("VirtualAlloc"), blob.cstr("VirtualProtect")
    return [
        call(0x402010, "GetProcAddress", Value.param(0), Value.param(1), dest=Dest.returned(), function=WRAP),
        call(0x401000, "LoadLibraryA", Value.const(k32)),
        call(0x401010, "sub_402000", Value.call(0x401000), Value.const(alloc), dest=Dest.global_(0x409000),
             target=WRAP),
        call(0x401020, "resolve_api", Value.call(0x401000), Value.const(protect), dest=Dest.global_(0x409008)),
    ]


def test_wrapper_detection_on_synthetic_call_graph(blob):
    calls = wrapper_calls(blob)
    calls[2] = ResolutionCall(0x401010, "resolve_api", args=calls[2].args, dest_var=calls[2].dest_var,
                              function=MAIN, target=WRAP)
    result = engine(blob).resolve(calls)
    assert len(result.wrappers) == 1
    wrapper = result.wrappers[0]
    assert (wrapper.addr, wrapper.inner_func, dict(wrapper.param_mapping)) == (WRAP, "GetProcAddress",
                                                                                {"module": 0, "name": 1})
    assert (wrapper.name, wrapper.depth, wrapper.returns, wrapper.call_site) == ("resolve_api", 1, True, 0x402010)
    assert engine(blob).detect_wrappers(calls) == [wrapper]
    first, second = one(result, 0x401010), one(result, 0x401020)
    assert (first.name, first.module, first.via, first.resolver) == ("VirtualAlloc", "kernel32", (WRAP,),
                                                                      "GetProcAddress")
    assert first.confidence == WRAPPER_FACTOR and "through 1 wrapper level(s)" in first.notes
    assert second.name == "VirtualProtect"  # found through the wrapper's name, without a target address
    assert 0x402010 not in result.by_call_site() and not result.unresolved  # the forwarding call is not reported


def test_wrapper_taking_a_module_name(blob):
    user32, box = blob.cstr("user32.dll"), blob.cstr("MessageBoxA")
    calls = [
        call(0x402005, "LoadLibraryA", Value.param(0), function=WRAP),
        call(0x402010, "GetProcAddress", Value.call(0x402005), Value.param(1), dest=Dest.returned(), function=WRAP),
        call(0x401010, "", Value.const(user32), Value.const(box), dest=Dest.local("fn"), target=WRAP),
    ]
    result = engine(blob).resolve(calls)
    wrapper = result.wrappers[0]
    assert dict(wrapper.param_mapping) == {"module": 0, "name": 1} and wrapper.module_encoding == "ascii"
    item = one(result, 0x401010)
    assert (item.qualified_name, item.dest) == ("user32!MessageBoxA", Dest.local("fn"))
    assert dict(result.module_loads) == {0x402005: None}


def test_wrapper_with_a_fixed_module_and_a_second_level(blob):
    ntdll, close = blob.cstr("ntdll.dll"), blob.cstr("NtClose")
    calls = [
        call(0x402005, "GetModuleHandleA", Value.const(ntdll), function=WRAP),
        call(0x402010, "GetProcAddress", Value.call(0x402005), Value.param(0), dest=Dest.returned(), function=WRAP),
        call(0x403010, "", Value.param(1), dest=Dest.returned(), function=WRAP2, target=WRAP),
        call(0x401010, "", Value.const(0), Value.const(close), dest=Dest.global_(0x409000), target=WRAP2),
    ]
    result = engine(blob).resolve(calls)
    first, second = result.wrappers
    assert (first.addr, first.module, dict(first.param_mapping), first.depth) == (WRAP, "ntdll", {"name": 0}, 1)
    assert (second.addr, second.inner_func, second.inner_addr, second.depth) == (WRAP2, "sub_402000", WRAP, 2)
    assert dict(second.param_mapping) == {"name": 1} and second.module == "ntdll"
    item = one(result, 0x401010)
    assert (item.qualified_name, item.via, item.resolver) == ("ntdll!NtClose", (WRAP2, WRAP), "GetProcAddress")
    assert item.confidence == pytest.approx(WRAPPER_FACTOR ** 2)


def test_wrapper_depth_limit(blob):
    alloc = blob.cstr("VirtualAlloc")
    calls = [
        call(0x402010, "GetProcAddress", Value.string("kernel32"), Value.param(0), dest=Dest.returned(),
             function=WRAP),
        call(0x403010, "", Value.param(0), dest=Dest.returned(), function=WRAP2, target=WRAP),
        call(0x404010, "", Value.param(0), dest=Dest.returned(), function=WRAP3, target=WRAP2),
        call(0x401010, "", Value.const(alloc), dest=Dest.global_(0x409000), target=WRAP3),
    ]
    deep = engine(blob).resolve(calls)
    assert [wrapper.depth for wrapper in deep.wrappers] == [1, 2, 3]
    assert one(deep, 0x401010).via == (WRAP3, WRAP2, WRAP)
    limited = engine(blob, limits=EngineLimits(max_wrapper_depth=2)).resolve(calls)
    assert [wrapper.addr for wrapper in limited.wrappers] == [WRAP, WRAP2]
    assert 0x401010 not in limited.by_call_site()
    assert 0x404010 in limited.by_call_site() or any(u.call_site == 0x404010 for u in limited.unresolved)
    none = engine(blob, limits=EngineLimits(max_wrapper_depth=0)).resolve(calls)
    assert none.wrappers == () and [u.call_site for u in none.unresolved] == [0x402010]


def test_getter_functions(blob):
    alloc, free = blob.cstr("VirtualAlloc"), blob.cstr("VirtualFree")
    calls = [
        # get_alloc() { return GetProcAddress(GetModuleHandleA("kernel32"), "VirtualAlloc"); }
        call(0x402005, "GetModuleHandleA", Value.string("kernel32.dll"), function=WRAP),
        call(0x402010, "GetProcAddress", Value.call(0x402005), Value.const(alloc), dest=Dest.returned(),
             function=WRAP),
        # init() resolves two APIs and returns the last one: not a getter
        call(0x403010, "GetProcAddress", Value.string("kernel32"), Value.const(alloc), dest=Dest.global_(0x409010),
             function=WRAP2),
        call(0x403020, "GetProcAddress", Value.string("kernel32"), Value.const(free), dest=Dest.returned(),
             function=WRAP2),
        call(0x401010, "", dest=Dest.global_(0x409000), target=WRAP),
        call(0x401020, "", dest=Dest.global_(0x409008), target=WRAP2),
    ]
    result = engine(blob).resolve(calls)
    assert [wrapper.addr for wrapper in result.wrappers] == [WRAP]
    getter = result.wrappers[0]
    assert (getter.api, getter.module, dict(getter.param_mapping)) == ("VirtualAlloc", "kernel32", {})
    item = one(result, 0x401010)
    assert (item.qualified_name, item.dest, item.via) == ("kernel32!VirtualAlloc", Dest.global_(0x409000), (WRAP,))
    assert one(result, 0x402010).dest == Dest.returned()  # the getter's own call is reported too
    assert 0x401020 not in result.by_call_site()


def test_loader_wrappers_and_handle_getters(blob):
    user32, box, alloc = blob.cstr("user32.dll"), blob.cstr("MessageBoxW"), blob.cstr("VirtualAlloc")
    calls = [
        call(0x402010, "LoadLibraryA", Value.param(0), dest=Dest.returned(), function=WRAP),
        call(0x403010, "GetModuleHandleW", Value.string("KERNEL32.DLL"), dest=Dest.returned(), function=WRAP2),
        call(0x401000, "", Value.const(user32), target=WRAP),
        call(0x401010, "GetProcAddress", Value.call(0x401000), Value.const(box)),
        call(0x401020, "", target=WRAP2, dest=Dest.global_(0x409000)),
        call(0x401030, "GetProcAddress", Value.load(0x409000), Value.const(alloc)),
    ]
    result = engine(blob).resolve(calls)
    loader, getter = result.wrappers
    assert (loader.role, dict(loader.param_mapping), loader.module) == (ROLE_LOAD, {"name": 0}, None)
    assert (getter.role, dict(getter.param_mapping), getter.module) == (ROLE_LOAD, {}, "kernel32")
    assert one(result, 0x401010).qualified_name == "user32!MessageBoxW"
    assert one(result, 0x401030).qualified_name == "kernel32!VirtualAlloc"


def test_out_parameter_wrappers(blob):
    alloc, protect = blob.cstr("VirtualAlloc"), blob.cstr("VirtualProtect")
    calls = [
        # void resolve(LPCSTR name, FARPROC *out) { *out = GetProcAddress(k32, name); }
        call(0x402010, "GetProcAddress", Value.string("kernel32"), Value.param(0),
             dest=Dest.field(Value.param(1), 0), function=WRAP),
        # NTSTATUS resolve2(PANSI_STRING name, PVOID *out) { return LdrGetProcedureAddress(h, name, 0, out); }
        call(0x403010, "LdrGetProcedureAddress", Value.string("ntdll"), Value.param(0), Value.const(0),
             Value.param(1), dest=Dest.returned(), function=WRAP2),
        call(0x401010, "", Value.const(alloc), Value.const(0x409000), target=WRAP),
        call(0x401020, "", Value.const(protect), Value.addr_of("fn"), target=WRAP),
        call(0x401030, "", Value.const(blob.counted("NtClose", wide=False)), Value.const(0x409100), target=WRAP2),
    ]
    result = engine(blob).resolve(calls)
    first, second = result.wrappers
    assert dict(first.param_mapping) == {"name": 0, "out": 1} and not first.returns
    assert dict(second.param_mapping) == {"name": 0, "out": 1} and second.name_encoding == "ansi_string"
    assert one(result, 0x401010).dest == Dest.global_(0x409000)
    assert one(result, 0x401020).dest == Dest.local("fn")
    assert (one(result, 0x401030).name, one(result, 0x401030).dest) == ("NtClose", Dest.global_(0x409100))


def test_wrapper_that_stores_internally_still_resolves_names(blob):
    alloc = blob.cstr("VirtualAlloc")
    calls = [
        call(0x402010, "GetProcAddress", Value.string("kernel32"), Value.param(0), dest=Dest.global_(0x409000),
             function=WRAP),
        call(0x401010, "", Value.const(alloc), dest=Dest.global_(0x409100), target=WRAP),
    ]
    result = engine(blob).resolve(calls)
    assert not result.wrappers[0].returns
    assert one(result, 0x401010).dest == Dest.none()


def test_struct_name_wrapper_and_tailcall_thunk(blob):
    close = blob.cstr("NtClose")
    calls = [
        # resolve(PCSTR name) { RtlInitAnsiString(&s, name); LdrGetProcedureAddress(h, &s, 0, &p); return p; }
        call(0x402005, "RtlInitAnsiString", Value.addr_of("s"), Value.param(0), function=WRAP),
        call(0x402010, "LdrGetProcedureAddress", Value.string("ntdll"), Value.addr_of("s"), Value.const(0),
             Value.param(1), function=WRAP),
        # thunk: jmp GetProcAddress (tail call passing both parameters through)
        call(0x403000, "GetProcAddress", Value.param(0), Value.param(1), dest=Dest.returned(), function=WRAP2),
        call(0x401010, "", Value.const(close), Value.addr_of("fn"), target=WRAP),
        call(0x401020, "", Value.string("ntdll"), Value.const(close), dest=Dest.local("x"), target=WRAP2),
    ]
    result = engine(blob).resolve(calls)
    assert dict(result.wrappers[0].param_mapping) == {"name": 0, "out": 1}
    assert result.wrappers[0].name_encoding == "ascii"
    assert one(result, 0x401010).dest == Dest.local("fn") and one(result, 0x401010).name == "NtClose"
    assert one(result, 0x401020).qualified_name == "ntdll!NtClose"


def test_ordinal_parameter_wrapper(blob):
    calls = [
        call(0x402010, "LdrGetProcedureAddress", Value.string("demo32"), Value.const(0), Value.param(0),
             Value.param(1), function=WRAP),
        call(0x401010, "", Value.const(23), Value.const(0x409000), target=WRAP),
    ]
    result = engine(blob, ordinal_tables=ORDINALS).resolve(calls)
    assert dict(result.wrappers[0].param_mapping) == {"ordinal": 0, "out": 1}
    assert one(result, 0x401010).name == "DemoSocket"


def test_recursive_functions_do_not_wrap_themselves(blob):
    alloc = blob.cstr("VirtualAlloc")
    calls = [
        call(0x402010, "GetProcAddress", Value.string("kernel32"), Value.param(0), dest=Dest.returned(),
             function=WRAP),
        call(0x402020, "", Value.param(0), dest=Dest.returned(), function=WRAP, target=WRAP),
        call(0x401010, "", Value.const(alloc), dest=Dest.global_(0x409000), target=WRAP),
    ]
    result = engine(blob).resolve(calls)
    assert [wrapper.addr for wrapper in result.wrappers] == [WRAP]
    assert one(result, 0x401010).name == "VirtualAlloc"


def test_ambiguous_wrapper_names_are_not_matched_by_name(blob):
    alloc = blob.cstr("VirtualAlloc")
    calls = [
        call(0x402010, "GetProcAddress", Value.string("k32"), Value.param(0), dest=Dest.returned(), function=WRAP),
        call(0x403010, "GetProcAddress", Value.string("k32"), Value.param(0), dest=Dest.returned(), function=WRAP2),
        call(0x401000, "resolve", Value.const(alloc), target=WRAP),
        call(0x401010, "resolve", Value.const(alloc), target=WRAP2),
        call(0x401020, "resolve", Value.const(alloc)),
    ]
    result = engine(blob).resolve(calls)
    assert {wrapper.name for wrapper in result.wrappers} == {"resolve"}
    assert set(result.by_call_site()) == {0x401000, 0x401010}


# --------------------------------------------------------------------------- pointers resolved earlier


def test_bootstrap_through_resolved_pointers(blob):
    load, user32, box, k32 = (blob.cstr(text) for text in ("LoadLibraryA", "user32.dll", "MessageBoxA",
                                                           "kernel32.dll"))
    get_proc = blob.cstr("GetProcAddress")
    calls = [
        call(0x401000, "GetModuleHandleA", Value.const(k32)),
        call(0x401010, "GetProcAddress", Value.call(0x401000), Value.const(load), dest=Dest.global_(0x409000)),
        call(0x401020, "GetProcAddress", Value.call(0x401000), Value.const(get_proc), dest=Dest.local("gpa")),
        call(0x401030, "", Value.const(user32), target_value=Value.load(0x409000)),
        call(0x401040, "", Value.call(0x401030), Value.const(box), dest=Dest.global_(0x409008),
             target_value=Value.local("gpa")),
        call(0x401050, "GetProcAddress", Value.call(0x401000), Value.const(load)),
        call(0x401060, "", Value.const(user32), target_value=Value.call(0x401050)),
        call(0x401070, "GetProcAddress", Value.call(0x401060), Value.const(box)),
    ]
    result = engine(blob).resolve(calls)
    item = one(result, 0x401040)
    assert (item.qualified_name, item.resolver) == ("user32!MessageBoxA", "GetProcAddress")
    assert one(result, 0x401070).module == "user32"
    assert result.iterations >= 3 and not result.warnings
    single_pass = engine(blob, limits=EngineLimits(max_iterations=1)).resolve(calls)
    assert single_pass.warnings and "did not settle" in single_pass.warnings[0]
    assert 0x401040 not in single_pass.by_call_site()


def test_shared_destinations_are_marked(blob):
    alloc, free = blob.cstr("VirtualAlloc"), blob.cstr("VirtualFree")
    calls = [
        call(0x401000, "GetProcAddress", Value.string("k32"), Value.const(alloc), dest=Dest.global_(0x409000)),
        call(0x401010, "GetProcAddress", Value.string("k32"), Value.const(free), dest=Dest.global_(0x409000)),
        call(0x401020, "GetProcAddress", Value.string("k32"), Value.const(alloc), dest=Dest.global_(0x409008)),
        call(0x401030, "GetProcAddress", Value.string("k32"), Value.const(alloc), dest=Dest.global_(0x409008)),
        call(0x401040, "LdrGetProcedureAddress", Value.string("ntdll"), Value.const(0), Value.const(1),
             Value.addr_of("p")),
        call(0x401050, "LdrGetProcedureAddress", Value.string("ntdll"), Value.const(0), Value.const(2),
             Value.addr_of("p")),
    ]
    result = engine(blob).resolve(calls)
    shared = {item.call_site for item in result.resolved if NOTE_SHARED_DEST in item.notes}
    assert shared == {0x401000, 0x401010, 0x401040, 0x401050}
    assert result.slot_names() == {0x409008: "VirtualAlloc"}


def test_field_destinations_with_constant_bases_become_globals(blob):
    alloc = blob.cstr("VirtualAlloc")
    calls = [
        call(0x401000, "GetProcAddress", Value.string("k32"), Value.const(alloc),
             dest=Dest.field(Value.const(0x409000), 0x10)),
        call(0x401010, "GetProcAddress", Value.string("k32"), Value.const(alloc), dest=Dest.field(Value.const(0), 0)),
        call(0x401020, "LdrGetProcedureAddress", Value.string("ntdll"), Value.const(0), Value.const(1),
             Value.call(0x400000)),
    ]
    result = engine(blob).resolve(calls)
    assert one(result, 0x401000).dest == Dest.global_(0x409010)
    assert one(result, 0x401010).dest == Dest.none()
    assert one(result, 0x401020).dest == Dest.field(Value.call(0x400000), 0)


# --------------------------------------------------------------------------- options and robustness


def test_extra_resolvers(blob):
    specs, errors = parse_extra_resolvers(["find_export:1:-"])
    alloc = blob.cstr("VirtualAlloc")
    calls = [call(0x401000, "find_export", Value.const(alloc), dest=Dest.global_(0x409000))]
    assert engine(blob).resolve(calls).resolved == ()
    item = one(engine(blob, extra_specs=specs).resolve(calls), 0x401000)
    assert (item.name, item.resolver, errors) == ("VirtualAlloc", "find_export", [])
    with pytest.raises(TypeError):
        ResolutionEngine(None, extra_specs={"x": "not a spec"})  # type: ignore[dict-item]


def test_32bit_and_big_endian_memory():
    blob = Blob(0x00401000, big_endian=True)
    name = blob.wstr("kernel32.dll")
    alloc = blob.cstr("VirtualAlloc")
    slot = blob.pointer(alloc, 4)
    calls = [call(0x1000, "LoadLibraryW", Value.const(name)),
             call(0x1010, "GetProcAddress", Value.call(0x1000), Value.load(slot)),
             call(0x1020, "GetProcAddress", Value.call(0x1000), Value.const(0x1_0000_0000 + alloc))]
    result = ResolutionEngine(blob.image(), pointer_size=4, big_endian=True).resolve(calls)
    assert one(result, 0x1010).qualified_name == "kernel32!VirtualAlloc"
    assert one(result, 0x1020).name == "VirtualAlloc"  # constants are truncated to the pointer width


def test_memory_sources():
    data = b"\0VirtualAlloc\0"
    calls = [call(0x1000, "GetProcAddress", Value.string("k"), Value.const(0x20001))]
    assert ResolutionEngine(MemoryImage([(0x20000, data)])).resolve(calls).resolved[0].name == "VirtualAlloc"
    assert ResolutionEngine(b"\0" * 0x20000 + data).resolve(calls).resolved[0].name == "VirtualAlloc"
    assert ResolutionEngine(None).resolve(calls).unresolved

    class Failing:
        def read(self, address, size):
            raise OSError("device gone")

    unresolved = ResolutionEngine(Failing()).resolve(calls).unresolved[0]
    assert "OSError" in unresolved.reason
    with pytest.raises(TypeError):
        ResolutionEngine(object())  # type: ignore[arg-type]


def test_duplicate_call_sites_and_input_validation(blob):
    alloc = blob.cstr("VirtualAlloc")
    first = call(0x401000, "GetProcAddress", Value.string("k32"), Value.const(alloc))
    clash = call(0x401000, "GetProcAddress", Value.string("other"), Value.const(alloc))
    result = engine(blob).resolve([first, first, clash])
    assert len(result.resolved) == 1 and result.resolved[0].module == "k32"
    assert result.warnings == ("1 conflicting duplicate call site(s) ignored (the first record is used)",)
    with pytest.raises(TypeError):
        engine(blob).resolve("GetProcAddress")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        engine(blob).resolve(5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        engine(blob).resolve([first, "x"])  # type: ignore[list-item]
    with pytest.raises(LimitError):
        engine(blob, limits=EngineLimits(max_calls=2)).resolve([call(i) for i in range(3)])
    with pytest.raises(ValueError):
        ResolutionEngine(None, pointer_size=2)
    with pytest.raises(TypeError):
        ResolutionEngine(None, limits={"max_calls": 1})  # type: ignore[arg-type]
    for bad in (dict(max_calls=0), dict(max_wrapper_depth=17), dict(max_iterations=0), dict(max_name_bytes=True),
                dict(max_module_chars=5000), dict(max_resolved=0), dict(max_resolved=True)):
        with pytest.raises(ValueError):
            EngineLimits(**bad)
    assert ResolutionEngine(None).limits == EngineLimits() and ResolutionEngine(None, pointer_size=4).pointer_size == 4


def test_results_do_not_depend_on_input_order(blob):
    calls = wrapper_calls(blob) + [
        call(0x401100, "GetProcAddress", Value.string("ws2_32"), Value.const(115), dest=Dest.global_(0x409010)),
        call(0x401110, "LoadLibraryA", Value.const(blob.cstr("ntdll.dll")), dest=Dest.global_(0x409020)),
        call(0x401120, "GetProcAddress", Value.load(0x409020), Value.const(blob.cstr("NtClose"))),
    ]
    expected = engine(blob).resolve(calls)
    rng = random.Random(42)
    for _ in range(20):
        shuffled = calls[:]
        rng.shuffle(shuffled)
        assert engine(blob).resolve(shuffled) == expected
    assert engine(blob).resolve(calls) == expected  # no state carried between runs



# --------------------------------------------------------------------------- less common paths


def test_ordinal_heuristic_needs_an_ascii_spec_and_tolerates_failing_sources():
    from api_typer.core.specs import ResolverSpec

    wide = {"WideResolve": ResolverSpec("WideResolve", "resolve", 1, 0, encoding="utf16", allows_ordinal=True)}
    calls = [call(0x401000, "WideResolve", Value.string("k32"), Value.const(0x41))]
    result = ResolutionEngine(MemoryImage([(0x40, b"\0A\0\0\0")]), extra_specs=wide).resolve(calls)
    assert one(result, 0x401000).ordinal == 0x41

    class HolePunched:
        """Readable everywhere except the byte before the string."""

        def read(self, address, size):
            if address == 0x3F:
                raise OSError("unreadable")
            data = b"\0" * 0x40 + b"VirtualAlloc\0"
            return data[address:address + size]

    calls = [call(0x401000, "GetProcAddress", Value.string("k32"), Value.const(0x40))]
    assert one(ResolutionEngine(HolePunched()).resolve(calls), 0x401000).name == "VirtualAlloc"


def test_global_structures_filled_with_different_strings_are_ambiguous(blob):
    first, second = blob.cstr("NtClose"), blob.cstr("NtOpenFile")
    calls = [
        call(0x401000, "RtlInitAnsiString", Value.const(0x409000), Value.const(first), function=OTHER),
        call(0x402000, "RtlInitAnsiString", Value.const(0x409000), Value.const(second), function=WRAP),
        call(0x401010, "LdrGetProcedureAddress", Value.string("ntdll"), Value.const(0x409000), Value.const(0),
             Value.const(0x409100)),
    ]
    reasons = [item.reason for item in engine(blob).resolve(calls).unresolved]
    assert reasons == ["different strings are stored in this structure"]


def test_module_name_wrappers_accept_handles_and_fixed_names(blob):
    user32, box = blob.cstr("user32.dll"), blob.cstr("MessageBoxA")
    calls = [
        # W(dll, name) { return GetProcAddress(LoadLibraryA(dll), name); }
        call(0x402005, "LoadLibraryA", Value.param(0), function=WRAP),
        call(0x402010, "GetProcAddress", Value.call(0x402005), Value.param(1), dest=Dest.returned(), function=WRAP),
        # W2(name) { return W("user32.dll", name); }: the module is fixed through W's name parameter
        call(0x403010, "", Value.const(user32), Value.param(0), dest=Dest.returned(), function=WRAP2, target=WRAP),
        # callers: one passes a handle instead of a name, one goes through W2
        call(0x401000, "LoadLibraryA", Value.const(user32)),
        call(0x401010, "", Value.call(0x401000), Value.const(box), target=WRAP),
        call(0x401020, "", Value.const(box), target=WRAP2),
    ]
    result = engine(blob).resolve(calls)
    outer = [wrapper for wrapper in result.wrappers if wrapper.addr == WRAP2][0]
    assert outer.module == "user32" and dict(outer.param_mapping) == {"name": 0}
    assert one(result, 0x401010).module == "user32" and one(result, 0x401020).module == "user32"


def test_module_from_a_call_that_is_not_a_loader(blob):
    calls = [
        call(0x402005, "GetCurrentProcess", function=WRAP),
        call(0x402010, "GetProcAddress", Value.call(0x402005), Value.param(0), dest=Dest.returned(), function=WRAP),
        call(0x401010, "", Value.const(blob.cstr("Sleep")), target=WRAP),
    ]
    result = engine(blob).resolve(calls)
    assert result.wrappers[0].module is None and "module" not in result.wrappers[0].param_mapping
    assert one(result, 0x401010).module is None


def test_invalid_ordinal_tables_are_ignored():
    engine_ = ResolutionEngine(None, ordinal_tables={"": {1: "x"}, "lib": "not a table", "ok": {2: "Two"}})
    calls = [call(0x401000, "GetProcAddress", Value.string("ok"), Value.const(2)),
             call(0x401010, "GetProcAddress", Value.string("lib"), Value.const(1))]
    names = {item.call_site: item.name for item in engine_.resolve(calls).resolved}
    assert names == {0x401000: "Two", 0x401010: "Ordinal_lib_1"}


# --------------------------------------------------------------------------- every built-in API


def _name_pointer(blob, text, encoding):
    if encoding == "ascii":
        return blob.cstr(text)
    if encoding == "utf16":
        return blob.wstr(text)
    if encoding == "cfstring":
        return blob.cfstring(text)
    return blob.counted(text, wide=encoding == "unicode_string")


def _args_for(spec, name_value, size=6):
    args = [Value.const(0)] * size
    args[spec.name_index] = name_value
    if spec.module_index is not None:
        args[spec.module_index] = Value.string("kernel32.dll")
    if spec.ordinal_index is not None:
        args[spec.ordinal_index] = Value.const(0)
    if spec.out_index is not None:
        args[spec.out_index] = Value.addr_of("out")
    return args


@pytest.mark.parametrize("spec", [s for s in BUILTIN_SPECS if s.role == "resolve"], ids=lambda s: s.name)
def test_every_builtin_resolver(blob, spec):
    calls = [call(0x401000, spec.name, *_args_for(spec, Value.const(_name_pointer(blob, "VirtualAlloc",
                                                                                  spec.encoding))))]
    item = one(engine(blob).resolve(calls), 0x401000)
    assert item.name == "VirtualAlloc" and item.resolver == spec.name
    # the module is the fixed one, the handle passed (kernel32), or unknown for APIs that take no module
    expected_module = spec.fixed_module or ("kernel32" if spec.module_index is not None else None)
    assert item.module == expected_module
    assert item.dest == (Dest.local("out") if spec.out_index is not None else Dest.none())


@pytest.mark.parametrize("spec", [s for s in BUILTIN_SPECS if s.role == "load"], ids=lambda s: s.name)
def test_every_builtin_loader(blob, spec):
    name = Value.const(_name_pointer(blob, r"C:\Windows\System32\USER32.dll", spec.encoding))
    handle = Value.call(0x401000) if spec.returns_result else Value.local("out")
    calls = [call(0x401000, spec.name, *_args_for(spec, name)),
             call(0x401010, "GetProcAddress", handle, Value.const(blob.cstr("MessageBoxW")))]
    result = engine(blob).resolve(calls)
    assert dict(result.module_loads) == {0x401000: "user32"}
    assert one(result, 0x401010).qualified_name == "user32!MessageBoxW"


@pytest.mark.parametrize("spec", [s for s in BUILTIN_SPECS if s.role == "string_init"], ids=lambda s: s.name)
def test_every_builtin_string_initialiser(blob, spec):
    source = Value.const(_name_pointer(blob, "PsGetProcessId", spec.encoding))
    if spec.encoding == "utf16":
        user = call(0x401010, "MmGetSystemRoutineAddress", Value.addr_of("s"))
    else:
        user = call(0x401010, "LdrGetProcedureAddress", Value.string("ntoskrnl"), Value.addr_of("s"),
                    Value.const(0), Value.addr_of("out"))
    calls = [call(0x401000, spec.name, Value.addr_of("s"), source), user]
    assert one(engine(blob).resolve(calls), 0x401010).qualified_name == "ntoskrnl!PsGetProcessId"
