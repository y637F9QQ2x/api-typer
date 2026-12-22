"""MLIL scanning: fields, stack objects, out-parameters, copies, loops, control flow, identity."""

import os
import random
import struct
import time
import tracemalloc
import types

import binaryninja as bn

from api_typer import bn_adapter as adapter
from api_typer.core import struct_builder
from api_typer.core.models import Dest, FunctionFacts, PointerCopy, Value
from views import FakePE


def pack(text):
    return int.from_bytes(text.encode("latin-1"), "little")


def records(pe, func, registry=None):
    registry = registry if registry is not None else adapter.VariableRegistry()
    return {record.addr - pe.base: record for record in adapter.scan_function(pe.bv, func, registry)}, registry


# --------------------------------------------------------------------------- stack objects


def test_stack_string_built_dword_by_dword_is_resolved():
    pe = FakePE()
    load, gpa = pe.iat("LoadLibraryA"), pe.iat("GetProcAddress")
    k32 = pe.string("kernel32.dll")
    func = pe.function(0x1000)
    for name, offset in (("var_28", -0x28), ("var_24", -0x24), ("var_20", -0x20), ("var_1c", -0x1C)):
        func.stack_var(name, offset)
    il = func.il
    il.call(pe.at(0x1004), il.imp(load), [il.const_ptr(k32)], output="rax")
    il.set_var(pe.at(0x1008), "var_28", il.const(pack("Virt"), size=4), size=4)
    il.set_var(pe.at(0x100C), "var_24", il.const(pack("ualA"), size=4), size=4)
    il.set_var(pe.at(0x1010), "var_20", il.const(pack("lloc"), size=4), size=4)
    il.set_var(pe.at(0x1014), "var_1c", il.const(0, size=4), size=4)
    il.call(pe.at(0x1020), il.imp(gpa), [il.var("rax"), il.addr_of("var_28")], output="rax_1")
    il.store(pe.at(0x1028), il.const_ptr(pe.at(0x6000)), il.var("rax_1"))
    found, _registry = records(pe, func)
    assert found[0x1020].stack_arg(1).segments == ((0, b"VirtualAlloc\0\0\0\0"),)
    item = adapter.analyze(pe.bv).result.resolved[0]
    assert (item.qualified_name, item.dest, item.confidence) == ("kernel32!VirtualAlloc", Dest.global_(pe.at(0x6000)),
                                                                 0.95)


def test_unicode_string_filled_field_by_field_for_mmgetsystemroutineaddress():
    pe = FakePE()
    mm = pe.iat("MmGetSystemRoutineAddress")
    buffer = pe.wide("PsGetProcessPeb")
    func = pe.function(0x1000)
    func.stack_var("us", -0x30)
    il = func.il
    il.set_var_field(pe.at(0x1004), "us", 0, il.const(30, size=2), size=2)
    il.set_var_field(pe.at(0x1008), "us", 2, il.const(32, size=2), size=2)
    il.set_var_field(pe.at(0x100C), "us", 8, il.const_ptr(buffer))
    il.call(pe.at(0x1010), il.imp(mm), [il.addr_of("us")], output="rax")
    il.store(pe.at(0x1018), il.const_ptr(pe.at(0x6000)), il.var("rax"))
    (item,) = adapter.analyze(pe.bv).result.resolved
    assert (item.qualified_name, item.confidence, item.dest) == ("ntoskrnl!PsGetProcessPeb", 1.0,
                                                                 Dest.global_(pe.at(0x6000)))


def test_stack_bytes_are_only_trusted_when_they_reach_the_call():
    pe = FakePE()
    func = pe.function(0x1000)
    func.stack_var("buf", -0x20)
    il = func.il
    il.set_var(pe.at(0x1000), "buf", il.const(pack("Slee"), size=4), size=4)    # block 0
    il.store(pe.at(0x1004), il.add(il.addr_of("buf"), il.const(4)), il.const(pack("p\0\0\0"), size=4), size=4)
    il.set_var(pe.at(0x1008), "buf", il.const(pack("Beep"), size=4), size=4)    # block 1: one branch only
    il.nop(pe.at(0x100C))                                                         # block 2
    il.call(pe.at(0x1010), il.const_ptr(pe.at(0x5000)), [il.addr_of("buf")])    # block 3
    il.call(pe.at(0x1014), il.const_ptr(pe.at(0x5000)), [il.addr_of_field("buf", 4)])
    il.blocks([(0, 2, (1, 2)), (2, 3, (3,)), (3, 4, (3,)), (4, 6, ())])
    found, _registry = records(pe, func)
    # bytes 0-3 may be "Slee" or "Beep": unknown; bytes 4-7 are written in the entry block
    assert found[0x1010].stack_arg(0).segments == ((4, b"p\0\0\0"),)
    assert found[0x1014].stack_arg(0).segments == ((0, b"p\0\0\0"),)
    straight = pe.function(0x2000)
    straight.stack_var("buf", -0x20)
    straight.il.set_var(pe.at(0x2000), "buf", straight.il.const_data(b"Sleep\0\0\0"), size=8)
    straight.il.call(pe.at(0x2004), straight.il.const_ptr(pe.at(0x5000)), [straight.il.addr_of("buf")])
    found, _registry = records(pe, straight)
    assert found[0x2004].stack_arg(0).known_prefix() == b"Sleep\0\0\0"


def test_out_parameter_copied_to_a_global_after_the_call():
    pe = FakePE()
    ldr, load = pe.iat("LdrGetProcedureAddress"), pe.iat("GetModuleHandleExA")
    name, ntdll = pe.counted("NtClose", wide=False), pe.string("ntdll.dll")
    func = pe.function(0x1000)
    for var, offset in (("h", -0x10), ("p", -0x18)):
        func.stack_var(var, offset)
    il = func.il
    il.call(pe.at(0x1004), il.imp(load), [il.const(0), il.const_ptr(ntdll), il.addr_of("h")])
    il.call(pe.at(0x1010), il.imp(ldr), [il.var("h"), il.const_ptr(name), il.const(0), il.addr_of("p")])
    il.store(pe.at(0x1018), il.const_ptr(pe.at(0x6000)), il.var("p"))
    found, _registry = records(pe, func)
    assert found[0x1010].stack_arg(3).forward == Dest.global_(pe.at(0x6000))
    (item,) = adapter.analyze(pe.bv).result.resolved
    assert (item.qualified_name, item.dest) == ("ntdll!NtClose", Dest.global_(pe.at(0x6000)))


# --------------------------------------------------------------------------- copies and destinations


def test_spilled_register_names_the_stack_variable_and_types_the_copies():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    sleep = pe.string("Sleep")
    func = pe.function(0x1000)
    func.stack_var("var_18", -0x18)
    il = func.il
    il.call(pe.at(0x1004), il.imp(gpa), [il.const(0), il.const_ptr(sleep)], output="rax")
    il.set_var(pe.at(0x1008), "var_18", il.var("rax"))
    il.set_var(pe.at(0x100C), "rax_2", il.var("var_18"))
    il.call(pe.at(0x1010), il.var("rax_2"), [il.const(1000)])
    analysis = adapter.analyze(pe.bv)
    (item,) = analysis.result.resolved
    assert item.dest == Dest.local("var_18")
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(min_confidence=0.5),
                                    analysis.registry)
    assert func.get_variable_by_name("Sleep") is not None and func.get_variable_by_name("var_18") is None
    for name in ("rax", "rax_2"):  # the copies keep their names but get the pointer type
        assert str(func.get_variable_by_name(name).type) == "int32_t(int64_t) (*)"
    assert summary.outcomes[item.key].startswith("named variable Sleep")
    assert summary.calls_typed == 0  # the call goes through a typed copy


def test_struct_field_stores_and_reused_registers():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    func = pe.function(0x1000)
    func.stack_var("t", -0x40)
    il = func.il
    il.call(pe.at(0x1004), il.imp(gpa), [il.const(0), il.const_ptr(pe.string("Sleep"))], output="rax")
    il.set_var_field(pe.at(0x1008), "t", 8, il.var("rax"))
    il.call(pe.at(0x1010), il.imp(gpa), [il.const(0), il.const_ptr(pe.string("Beep"))], output="rcx")
    il.set_var_field(pe.at(0x1014), "t", 0, il.var("rcx"))
    found, _registry = records(pe, func)
    assert found[0x1004].dest_var == Dest.field(Value.addr_of("t"), 8)
    assert found[0x1010].dest_var == Dest.local("t")
    assert adapter._FunctionScanner(pe.bv, func, adapter.VariableRegistry(), 8)._var_field_dest(
        func.var("rax"), 8) == Dest.none()  # only stack variables are objects


def test_multi_definition_variables_follow_each_definition():
    pe = FakePE()
    gpa, load = pe.iat("GetProcAddress"), pe.iat("LoadLibraryA")
    wrapper = pe.function(0x2000, params=["arg1"])
    il = wrapper.il
    il.call(pe.at(0x2000), il.imp(load), [il.const_ptr(pe.string("kernel32.dll"))], output="h1")
    il.call(pe.at(0x2004), il.imp(gpa), [il.var("h1"), il.var("arg1")], output="p")            # block 0
    il.call(pe.at(0x2008), il.imp(load), [il.const_ptr(pe.string("kernelbase.dll"))], output="h2")  # block 1
    il.call(pe.at(0x200C), il.imp(gpa), [il.var("h2"), il.var("arg1")], output="p")
    il.ret(pe.at(0x2010), [il.var("p")])                                                        # block 2
    il.blocks([(0, 2, (1, 2)), (2, 4, (2,)), (4, 5, ())])
    found, _registry = records(pe, wrapper)
    assert found[0x2004].dest_var == Dest.returned() and found[0x200C].dest_var == Dest.returned()
    caller = pe.function(0x1000)
    caller.il.call(pe.at(0x1004), caller.il.const_ptr(wrapper.start), [caller.il.const_ptr(pe.string("Sleep"))],
                   output="rax")
    result = adapter.analyze(pe.bv).result
    assert result.wrappers[0].module_status == "ambiguous"
    assert result.by_call_site()[pe.at(0x1004)].module is None


def test_caching_wrapper_through_a_computed_cache_slot():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    cache = pe.at(0x6000)
    wrapper = pe.function(0x2000, params=["arg1", "arg2"])
    il = wrapper.il
    il.call(pe.at(0x2004), il.imp(gpa), [il.const(0), il.var("arg2")], output="rax")
    il.store(pe.at(0x2008), il.add(il.const_ptr(cache), il.mul(il.var("arg1"), il.const(8))), il.var("rax"))
    il.ret(pe.at(0x200C), [il.load(il.add(il.const_ptr(cache), il.mul(il.var("arg1"), il.const(8))))])
    caller = pe.function(0x1000)
    caller.il.call(pe.at(0x1004), caller.il.const_ptr(wrapper.start),
                   [caller.il.const(3), caller.il.const_ptr(pe.string("VirtualAlloc"))], output="q")
    caller.il.call(pe.at(0x1008), caller.il.var("q"), [])
    result = adapter.analyze(pe.bv).result
    assert result.wrappers[0].returns is True
    assert result.by_call_site()[pe.at(0x1004)].dest == Dest.local("q")


def test_pointer_copied_from_the_import_table_is_a_resolver():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    setup = pe.function(0x1000)
    setup.il.store(pe.at(0x1004), setup.il.const_ptr(pe.at(0x6000)), setup.il.imp(gpa))
    user = pe.function(0x2000)  # calls through the copy only: found in the second round
    user.il.call(pe.at(0x2004), user.il.load(user.il.const_ptr(pe.at(0x6000))),
                 [user.il.const(0), user.il.const_ptr(pe.string("Sleep"))], output="rax")
    user.il.store(pe.at(0x2008), user.il.const_ptr(pe.at(0x6100)), user.il.var("rax"))
    registry = adapter.VariableRegistry()
    adapter.scan_function(pe.bv, setup, registry)
    assert registry.facts[setup.start].copies == (
        PointerCopy(Dest.global_(pe.at(0x6000)), Value.load(gpa), "GetProcAddress", pe.at(0x1004), None, 0),)
    analysis = adapter.analyze(pe.bv)
    assert [(item.name, item.resolver, item.dest) for item in analysis.result.resolved] == [
        ("Sleep", "GetProcAddress", Dest.global_(pe.at(0x6100)))]
    assert analysis.rounds == 2


def test_function_facts_blocks_and_returns():
    pe = FakePE()
    func = pe.function(0x1000, params=["arg1"])
    il = func.il
    il.set_var(pe.at(0x1000), "x", il.const(1))
    il.ret(pe.at(0x1004), [il.load(il.const_ptr(pe.at(0x6000)))])
    il.ret(pe.at(0x1008), [il.var("arg1"), il.undef()])
    il.blocks([(0, 1, (1, 2)), (1, 2, ()), (2, 3, ())])
    registry = adapter.VariableRegistry()
    adapter.scan_function(pe.bv, func, registry)
    facts = registry.facts[func.start]
    assert facts == FunctionFacts(func.start, ((0, (1, 2)), (1, ()), (2, ())),
                                  (Value.load(pe.at(0x6000)), Value.param(0)))


# --------------------------------------------------------------------------- loops


def test_pointer_increment_loop_resolves_every_name_of_the_table():
    pe = FakePE()
    load, gpa = pe.iat("LoadLibraryA"), pe.iat("GetProcAddress")
    names = [pe.string(text) for text in ("VirtualAlloc", "VirtualFree", "Sleep")]
    table, slots = pe.at(0x7000), pe.at(0x6000)
    pe.bv.write(table, struct.pack("<4Q", *names, 0))
    func = pe.function(0x1000)
    il = func.il
    il.call(pe.at(0x1000), il.imp(load), [il.const_ptr(pe.string("kernel32.dll"))], output="h")
    il.set_var(pe.at(0x1004), "rbx", il.const_ptr(table))
    il.set_var(pe.at(0x1008), "rdi", il.const_ptr(slots))
    il.set_var(pe.at(0x1010), "rdx", il.load(il.var("rbx")))
    il.call(pe.at(0x1014), il.imp(gpa), [il.var("h"), il.var("rdx")], output="rax")
    il.store(pe.at(0x1018), il.var("rdi"), il.var("rax"))
    il.set_var(pe.at(0x101C), "rbx", il.add(il.var("rbx"), il.const(8)))
    il.set_var(pe.at(0x1020), "rdi", il.add(il.var("rdi"), il.const(8)))
    analysis = adapter.analyze(pe.bv)
    assert [(item.name, item.dest, item.index) for item in analysis.result.resolved] == [
        ("VirtualAlloc", Dest.global_(slots), 0), ("VirtualFree", Dest.global_(slots + 8), 1),
        ("Sleep", Dest.global_(slots + 16), 2)]
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    assert [pe.bv.get_symbol_at(slots + 8 * index).name for index in range(3)] == ["VirtualAlloc", "VirtualFree",
                                                                                   "Sleep"]
    assert summary.comments == 1 and func.get_comment_at(pe.at(0x1014)).startswith(
        "api-typer: 3 APIs resolved in a loop via GetProcAddress: VirtualAlloc, VirtualFree, Sleep")
    assert [table.base for table in analysis.tables] == [slots]


def test_index_loop_and_scaled_indexes():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    names = [pe.string("send"), pe.string("recv")]
    table, slots = pe.at(0x7000), pe.at(0x6000)
    pe.bv.write(table, struct.pack("<3Q", *names, 0))
    func = pe.function(0x1000)
    il = func.il
    il.set_var(pe.at(0x1000), "i", il.const(0))
    il.set_var(pe.at(0x1004), "j", il.lsl(il.var("i"), il.const(3)))
    il.call(pe.at(0x1008), il.imp(gpa), [il.const(0), il.load(il.add(il.const_ptr(table),
                                                                        il.mul(il.var("i"), il.const(8))))],
            output="rax")
    il.store(pe.at(0x100C), il.add(il.const_ptr(slots), il.var("j")), il.var("rax"))
    il.set_var(pe.at(0x1010), "i", il.add(il.const(1), il.var("i")))
    found, _registry = records(pe, func)
    assert found[0x1008].args[1] == Value.table(table, 8)
    assert found[0x1008].dest_var == Dest.table(slots, 8)


# --------------------------------------------------------------------------- whole-binary scans


def test_walker_detection_skipped_functions_and_notices(monkeypatch):
    pe = FakePE()
    walker = pe.function(0x3000, params=["arg1"])
    il = walker.il
    for offset in (0x3C, 0x88, 0x20, 0x24):
        il.set_var(pe.at(0x3000 + offset), f"v{offset}", il.load(il.add(il.var("arg1"), il.const(offset))))
    peb = pe.function(0x3800, params=["arg1"])  # PEB = gs:[0x60]; PEB->Ldr->InMemoryOrderModuleList.Flink
    for index, (dest, base, offset) in enumerate((("peb", "gsbase", 0x60), ("ldr", "peb", 0x18),
                                                  ("entry", "ldr", 0x20))):
        peb.il.set_var(pe.at(0x3800 + index), dest, peb.il.load(peb.il.add(peb.il.var(base), peb.il.const(offset))))
    plain = pe.function(0x4000, params=["arg1"])
    plain.il.set_var(pe.at(0x4000), "x", plain.il.load_struct(plain.il.var("arg1"), 0x3C))
    assert adapter._walker_reason(plain) is None
    candidates = adapter.detect_custom_resolvers(pe.bv)
    assert [(start - pe.base, name) for start, name, _reason in candidates] == [(0x3000, "sub_140003000"),
                                                                              (0x3800, "sub_140003800")]
    assert "export directory" in candidates[0][2] and "module list" in candidates[1][2]
    assert adapter.detect_custom_resolvers(pe.bv, exclude=[walker.start], cancelled=lambda: True) == []
    analysis = adapter.analyze(pe.bv)
    assert analysis.seeds == 0 and len(analysis.candidates) == 2
    quiet = adapter.analyze(pe.bv, options=adapter.AnalysisOptions(detect_custom_resolvers=False))
    assert quiet.candidates == []
    # skipped functions are listed with the reason
    gpa = pe.iat("GetProcAddress")
    big = pe.function(0x5000)
    big.too_large = True
    big.add_code_ref = None
    pe.bv.add_code_ref(big, pe.at(0x5004), gpa)
    broken = pe.function(0x5800)
    broken.mlil_error = RuntimeError("IL generation failed")
    pe.bv.add_code_ref(broken, pe.at(0x5804), gpa)
    analysis = adapter.analyze(pe.bv)
    reasons = {start - pe.base: reason for start, _name, reason in analysis.skipped}
    assert reasons[0x5000].startswith("Binary Ninja skipped it as too large")
    assert reasons[0x5800] == "no MLIL: IL generation failed"


def test_round_limit_and_truncation_notices(monkeypatch):
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    wrapper = pe.function(0x2000, params=["arg1"])
    wrapper.il.tailcall(pe.at(0x2004), wrapper.il.imp(gpa), [wrapper.il.const(0), wrapper.il.var("arg1")])
    caller = pe.function(0x3000)
    caller.il.call(pe.at(0x3004), caller.il.const_ptr(wrapper.start), [caller.il.const_ptr(pe.string("Sleep"))])
    truncated = adapter.analyze(pe.bv, options=adapter.AnalysisOptions(max_functions=1))
    assert truncated.truncated and any("limit reached" in notice for notice in truncated.notices)
    monkeypatch.setattr(adapter, "MAX_ROUNDS", 1)
    analysis = adapter.analyze(pe.bv)
    assert analysis.round_limit_hit and "widening stopped after 1 rounds" in analysis.notices[0]


def test_function_scope_keeps_only_the_wrappers_it_uses():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    used = pe.function(0x2000, params=["arg1"])
    used.il.tailcall(pe.at(0x2004), used.il.imp(gpa), [used.il.const(0), used.il.var("arg1")])
    other = pe.function(0x2800, params=["arg1"])
    other.il.tailcall(pe.at(0x2804), other.il.imp(gpa), [other.il.const(1), other.il.var("arg1")])
    helper = pe.function(0x2400)  # a callee of the target that uses the other wrapper itself
    helper.il.call(pe.at(0x2404), helper.il.const_ptr(other.start), [helper.il.const_ptr(pe.string("Beep"))])
    target = pe.function(0x1000)
    target.il.call(pe.at(0x1004), target.il.const_ptr(used.start), [target.il.const_ptr(pe.string("Sleep"))])
    target.il.call(pe.at(0x1008), target.il.const_ptr(helper.start), [])
    analysis = adapter.analyze(pe.bv, functions=[target])
    assert analysis.functions == 4  # the target, both callees and the wrapper the helper calls
    assert [item.name for item in analysis.result.resolved] == ["Sleep"]
    assert [wrapper.addr for wrapper in analysis.result.wrappers] == [used.start]


# --------------------------------------------------------------------------- view facts


def test_platform_family_and_own_exports():
    pe = FakePE()
    assert adapter.platform_family(pe.bv) == "windows"
    for name, family in (("linux-x86_64", "linux"), ("mac-aarch64", "darwin"), ("ios-armv7", "darwin"),
                         ("efi-x86_64", "windows"), ("decree", None)):
        pe.bv.platform = bn.Platform(name)
        assert adapter.platform_family(pe.bv) == family
    pe.bv.platform = None
    assert adapter.platform_family(pe.bv) is None
    export = pe.bv.add_symbol(bn.SymbolType.FunctionSymbol, pe.at(0x1000), "MyExport")
    export.ordinal, export.binding = 7, bn.SymbolBinding.GlobalBinding
    local = pe.bv.add_symbol(bn.SymbolType.FunctionSymbol, pe.at(0x1100), "internal")
    local.ordinal = 8
    assert adapter.own_exports(pe.bv) == {7: "MyExport"}


def test_view_identity_and_comparison():
    pe = FakePE()
    raw = bn.BinaryView(b"MZ" + b"\0" * 62, filename="loader.exe")
    pe.bv.file.raw = raw
    identity = adapter.view_identity(pe.bv)
    assert identity["file"] == "loader.exe" and identity["image_base"] == pe.base and identity["arch"] == "x86_64"
    assert identity["file_size"] == 64 and len(identity["sha256"]) == 64
    assert adapter.compare_identity(identity, identity)[0] == "same"
    assert adapter.compare_identity({}, identity)[0] == "unknown"
    other = dict(identity, sha256="0" * 64, file="other.exe")
    verdict, text, _delta = adapter.compare_identity(other, identity)
    assert verdict == "different" and "other.exe" in text
    rebased = dict(identity, image_base=pe.base - 0x1000)
    assert adapter.compare_identity(rebased, identity)[::2] == ("rebased", 0x1000)
    no_hash = {key: value for key, value in identity.items() if key != "sha256"}
    assert adapter.compare_identity(identity, no_hash)[0] == "unknown"
    assert adapter.compare_identity(dict(identity, file="x.exe"), no_hash)[0] == "different"
    assert adapter.compare_identity(dict(identity, image_base=0), no_hash)[::2] == ("rebased", pe.base)
    bare = adapter.view_identity(bn.BinaryView(b"", filename=""))
    assert "sha256" not in bare and "file" not in bare


def backward_chain_function(pe, blocks, special):
    """One instruction per block; block 0 jumps to the last block, which falls through down to block 1 (a
    layout against the flow).  ``special`` maps a block to the builder of its instruction (others are nops)."""
    func = pe.function(0x1000)
    il = func.il
    for block in range(blocks):
        address = pe.at(0x1000 + 4 * block)
        builder = special.get(block)
        if builder is None:
            il.nop(address)
        else:
            builder(il, address)
    il.blocks([(0, 1, (blocks - 1,)), (1, 2, ())] + [(block, block + 1, (block - 1,)) for block in range(2, blocks)])
    return func


def chain_with_two_definitions(blocks):
    """``p = GetProcAddress(...)`` in the last block, ``p = 0`` in the middle one, and stores of ``p`` before
    the middle block (to 0x6000, reached by the call) and after it (to 0x6100, reached by ``p = 0``)."""
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    sleep = pe.string("Sleep")
    middle, late, early = blocks // 2, blocks * 3 // 4, blocks // 4
    special = {
        blocks - 1: lambda il, at: il.call(at, il.imp(gpa), [il.const(0), il.const_ptr(sleep)], output="p"),
        middle: lambda il, at: il.set_var(at, "p", il.const(0)),
        late: lambda il, at: il.store(at, il.const_ptr(pe.at(0x6000)), il.var("p")),
        early: lambda il, at: il.store(at, il.const_ptr(pe.at(0x6100)), il.var("p")),
    }
    return pe, backward_chain_function(pe, blocks, special), (middle, late, early)


def test_reaching_definitions_on_a_long_backward_chain():
    blocks = 2000
    pe, func, (middle, late, early) = chain_with_two_definitions(blocks)
    started = time.perf_counter()
    found, _registry = records(pe, func)
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert time.perf_counter() - started < 30  # a regression guard: the round-robin fixpoint was quadratic
    assert found[0x1000 + 4 * (blocks - 1)].dest_var == Dest.global_(pe.at(0x6000))  # the store it reaches
    scanner = adapter._FunctionScanner(pe.bv, func, adapter.VariableRegistry(), 8)
    var = func.var("p")
    definitions = scanner._defs(var)
    assert scanner._reaching_defs(var, definitions, late) == {blocks - 1}
    assert scanner._reaching_defs(var, definitions, early) == {middle}


def test_adapter_reaching_definitions_fall_back_to_address_order_beyond_their_budget(monkeypatch):
    pe, func, (middle, late, early) = chain_with_two_definitions(40)
    monkeypatch.setattr(adapter, "REACHING_VISITS_PER_BLOCK", 0)
    scanner = adapter._FunctionScanner(pe.bv, func, adapter.VariableRegistry(), 8)
    var = func.var("p")
    definitions = scanner._defs(var)
    assert scanner._reaching_defs(var, definitions, late) == {middle}  # the last definition before it
    assert scanner._reaching_defs(var, definitions, early) == {middle, 39}  # none before it: all of them
    assert scanner._reaching_cache[var.identifier] is None  # decided once for the variable


def old_reaching_into(flow, indexes):
    """The round-robin fixpoint of earlier builds (block order): the oracle."""
    last = {}
    for index in indexes:
        owner = flow.block_of(index)
        if owner is not None:
            last[owner] = max(index, last.get(owner, -1))
    out = {number: ({last[number]} if number in last else set()) for number in flow.succ}
    changed, rounds = True, 0
    while changed and rounds <= len(flow.succ) + 2:
        changed, rounds = False, rounds + 1
        for number in sorted(flow.succ):
            if number in last:
                continue
            merged = set()
            for pred in flow.preds.get(number, []):
                merged |= out[pred]
            if merged != out[number]:
                out[number], changed = merged, True
    incoming = {}
    for number in flow.succ:
        merged = set()
        for pred in flow.preds.get(number, []):
            merged |= out[pred]
        incoming[number] = merged
    return incoming


def test_adapter_reaching_definitions_match_the_round_robin_fixpoint():
    rng = random.Random(20261211)
    pe = FakePE()
    for case in range(2000):
        count = rng.randint(1, 8)
        func = pe.function(0x10000 + 0x40 * case)
        for index in range(count):
            func.il.nop(pe.at(0x10000 + 0x40 * case + index))
        successors = [tuple(sorted(rng.sample(range(count), rng.randint(0, min(3, count))))) for _ in range(count)]
        func.il.blocks([(index, index + 1, successors[index]) for index in range(count)])  # loops, dead blocks
        flow = adapter._Flow(func.mlil)
        assert flow.ok and sorted(flow.rpo) == list(range(count))
        indexes = sorted(rng.sample(range(count), rng.randint(1, count)))
        assert adapter._FunctionScanner._reaching_fixpoint(flow, indexes) == old_reaching_into(flow, indexes), \
            (successors, indexes)


def test_copy_fan_out_is_bounded():
    """``p`` is copied to a0..a29; each aN to b0..b29 on its own branch, each bN to c0..c29, each cN to d0..d29.
    The branches merge, so every definition of bN, cN and dN reaches their uses: 30**4 copy paths."""
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    func = pe.function(0x1000)
    il = func.il
    width = 30
    addresses = iter(range(pe.at(0x1000), pe.at(0x1000) + 4 * 10_000, 4))
    il.call(next(addresses), il.imp(gpa), [il.const(0), il.const_ptr(pe.string("Sleep"))], output="p")
    for index in range(width):
        il.set_var(next(addresses), f"a{index}", il.var("p"))
    layout = [[0, width + 1, []]]  # [first instruction, end, successors] per block

    def block(successors=()):
        start = layout[-1][1]
        layout.append([start, start, list(successors)])
        return len(layout) - 1

    for source, target in (("a", "b"), ("b", "c"), ("c", "d")):
        branches = []
        for left in range(width):  # one branch per source variable, each copying it 30 ways
            branches.append(block())
            for right in range(width):
                il.set_var(next(addresses), f"{target}{right}", il.var(f"{source}{left}"))
                layout[-1][1] += 1
        layout[branches[0] - 1][2] = branches  # the block before the branches leads to each of them
        merge = block()
        il.nop(next(addresses))
        layout[-1][1] += 1
        for branch in branches:
            layout[branch][2] = [merge]
    il.blocks([(start, end, tuple(successors)) for start, end, successors in layout])
    mlil = func.mlil
    variables = [func.var("p")] + [func.var(f"{prefix}{index}") for prefix in "abcd" for index in range(width)]
    definitions = {var: mlil.get_var_definitions(var) for var in variables}
    uses = {var: mlil.get_var_uses(var) for var in variables}
    mlil.get_var_definitions = lambda var: definitions.get(var, [])  # indexed: only the scanner's work is timed
    mlil.get_var_uses = lambda var: uses.get(var, [])
    started = time.perf_counter()
    found, _registry = records(pe, func)
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert time.perf_counter() - started < 30  # 30**4 copy paths were followed one by one
    dest = found[0x1000].dest_var
    assert (dest.kind, dest.var, dest.shared) == ("local", "a0", False)  # the first copy is still the one named
    assert sum("variable copies followed" in text for _level, text, _logger in bn.LOG) == 1


def test_flow_dominators_and_ancestors():
    pe = FakePE()
    func = pe.function(0x1000)
    for index in range(6):
        func.il.nop(pe.at(0x1000 + index))
    func.il.blocks([(0, 1, (1, 2)), (1, 2, (3,)), (2, 3, (3,)), (3, 4, (4, 1)), (4, 6, ())])
    flow = adapter._Flow(func.mlil)
    assert flow.ok and flow.block_of(5) == 4 and flow.block_of(99) is None and flow.block_of(None) is None
    assert flow.dominators(3) == [0, 3] and flow.dominators(4) == [0, 3, 4] and flow.dominators(1) == [0, 1]
    assert flow.ancestors(1) == {0, 1, 3, 2} and flow.ancestors(0) == set()
    assert adapter._Flow(object()).ok is False


def test_custom_resolver_search_is_bounded(monkeypatch):
    pe = FakePE()
    walker = pe.function(0x3000, params=["arg1"])
    for offset in (0x3C, 0x88, 0x20, 0x24):
        walker.il.set_var(pe.at(0x3000 + offset), f"v{offset}",
                          walker.il.load(walker.il.add(walker.il.var("arg1"), walker.il.const(offset))))
    walker.basic_blocks = list(range(adapter.MAX_WALKER_BLOCKS + 1))  # too big to be a resolver
    assert adapter.detect_custom_resolvers(pe.bv) == []
    walker.basic_blocks = [0]
    assert len(adapter.detect_custom_resolvers(pe.bv)) == 1
    monkeypatch.setattr(adapter, "WALKER_BUDGET", -1.0)
    notices = []
    assert adapter.detect_custom_resolvers(pe.bv, notices=notices) == []
    assert notices == ["the search for hand-written resolvers stopped after -1 s (0 of 1 functions checked)"]


def test_prototypes_of_the_binarys_own_functions():
    pe = FakePE()
    export = pe.function(0x2000, "MyExport")
    export.set_user_type(bn.Type.function(bn.Type.int(4), [("flags", bn.Type.int(4))]))
    cache = adapter.PrototypeCache(pe.bv)
    assert str(cache.lookup("MyExport")) == "int32_t(int32_t)"
    assert cache.lookup("NotHere") is None
    pe.bv.get_functions_by_name = lambda name: (_ for _ in ()).throw(RuntimeError("x"))
    assert adapter.PrototypeCache(pe.bv).lookup("MyExport") is None


# --------------------------------------------------------------------------- dominators and reachability: bounds


def old_dominator_chains(flow):
    """Block -> its dominator chain, entry first, as earlier builds materialised it for every block: the oracle."""
    order = flow._post_order(0, set())
    order.reverse()
    rank = {node: number for number, node in enumerate(order)}
    idom = {0: 0}
    changed = True
    while changed:
        changed = False
        for node in order[1:]:
            candidates = [pred for pred in flow.preds.get(node, []) if pred in idom]
            if not candidates:
                continue
            new = candidates[0]
            for pred in candidates[1:]:
                left, right = new, pred
                while left != right:
                    while rank[left] > rank[right]:
                        left = idom[left]
                    while rank[right] > rank[left]:
                        right = idom[right]
                new = left
            if idom.get(node) != new:
                idom[node] = new
                changed = True
    chains = {}
    for node in order:
        chain = [node]
        while chain[-1] != 0 and len(chain) <= len(order):
            chain.append(idom[chain[-1]])
        chains[node] = list(reversed(chain))
    return chains


def old_ancestors(flow, block):
    """The blocks that reach ``block``, by the search of earlier builds: the oracle."""
    found = set()
    work = list(flow.preds.get(block, []))
    while work:
        node = work.pop()
        if node in found:
            continue
        found.add(node)
        work.extend(flow.preds.get(node, []))
    return found


def old_stack_contents(flow, stack_writes, call_index, start):
    """``_FunctionScanner._stack_contents`` of earlier builds: the oracle."""
    limit = adapter.MAX_STACK_OBJECT
    writes = [item for item in stack_writes if item[2] < start + limit and item[2] + len(item[3]) > start]
    if not writes or call_index is None:
        return ()
    block = flow.block_of(call_index)
    known, uncertain = {}, set()
    if block is None or any(item[1] is None for item in writes):
        ordered = sorted((item for item in writes if item[0] < call_index), key=lambda item: item[0])
    else:
        chain = old_dominator_chains(flow).get(block, [block])
        depth = {number: position for position, number in enumerate(chain)}
        ancestors = old_ancestors(flow, block)
        ordered = []
        for item in writes:
            index, owner = item[0], item[1]
            if owner == block and index < call_index:
                ordered.append(item)
            elif owner in depth and owner != block:
                ordered.append(item)
            elif owner in ancestors:
                uncertain.update(range(item[2], item[2] + len(item[3])))
        ordered.sort(key=lambda item: (depth.get(item[1], len(chain)), item[0]))
    for _index, _owner, offset, data in ordered:
        for position, byte in enumerate(data):
            known[offset + position] = byte
    segments = []
    for position in sorted(known):
        relative = position - start
        if position in uncertain or not 0 <= relative < limit:
            continue
        if segments and segments[-1][0] + len(segments[-1][1]) == relative:
            segments[-1][1].append(known[position])
        else:
            segments.append((relative, bytearray([known[position]])))
    return tuple((relative, bytes(data)) for relative, data in segments)


def random_flow_function(pe, rng, case, gap=0):
    """1-8 blocks of 1-3 nops with random successors (loops, dead blocks) and ``gap`` nops in no block."""
    count = rng.randint(1, 8)
    sizes = [rng.randint(1, 3) for _ in range(count)]
    func = pe.function(0x10000 + 0x40 * case)
    for index in range(sum(sizes) + gap):
        func.il.nop(pe.at(0x10000 + 0x40 * case + index))
    successors = [tuple(sorted(rng.sample(range(count), rng.randint(0, min(3, count))))) for _ in range(count)]
    layout, start = [], 0
    for number, size in enumerate(sizes):
        layout.append((start, start + size, successors[number]))
        start += size
    func.il.blocks(layout)
    return func, count, sum(sizes) + gap


def test_flow_dominance_and_reachability_match_the_chains_of_earlier_builds(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_STACK_OBJECT", 16)  # the stack window: only the ordering is under test
    rng = random.Random(20261213)
    pe = FakePE()
    checked = 0
    for case in range(2000):
        func, count, total = random_flow_function(pe, rng, case, gap=rng.choice((0, 0, 0, 1)))
        flow = adapter._Flow(func.mlil)
        chains = old_dominator_chains(flow)
        assert flow.ok and flow.has_dominators()
        for second in range(count):
            chain = chains.get(second, [second])
            ancestors = old_ancestors(flow, second)
            assert flow.dominators(second) == chain and flow.ancestors(second) == ancestors
            assert flow.dom_depth(second) == len(chain) - 1
            for first in range(count):
                assert flow.dominates(first, second) == (first in chain), (case, first, second)
                assert flow.reaches(first, second) == (first in ancestors), (case, first, second)
        # constant stack writes: the bytes in place at a call are those of earlier builds
        scanner = adapter._FunctionScanner(pe.bv, func, adapter.VariableRegistry(), 8)
        writes = []
        for _ in range(rng.randint(0, 5)):
            index = rng.randrange(total + 1) if rng.random() < 0.9 else total + 3  # past the end: in no block
            data = bytes(rng.randrange(256) for _ in range(rng.randint(1, 4)))
            writes.append((index, scanner.flow.block_of(index), rng.randrange(-4, 14), data))
        scanner._stack_writes = writes
        for call_index in (rng.randrange(total + 1), rng.choice((None, rng.randrange(total)))):
            expected = old_stack_contents(scanner.flow, writes, call_index, 0)
            assert scanner._stack_contents(call_index, 0) == expected, (case, writes, call_index)
            checked += bool(expected)
    assert checked > 500  # the writes do reach the calls (the comparison is not only between empty answers)
    assert adapter._Flow(object()).dominators(3) == [3] and adapter._Flow(object()).reaches(0, 0) is False


def triangle_chain_function(pe, triangles, special):
    """``triangles`` x ``if (c) x++;`` with one instruction per block: condition block 2k leads to its increment
    block 2k+1 and to the next condition block 2k+2, the increment block to the next condition block.
    ``special`` maps a block to the builder of its instruction (the others are nops)."""
    func = pe.function(0x1000)
    func.stack_var("buf", -0x20)
    il = func.il
    blocks = 2 * triangles
    for block in range(blocks):
        builder = special.get(block)
        address = pe.at(0x1000 + 4 * block)
        if builder is None:
            il.nop(address)
        else:
            builder(il, address)
    layout = []
    for k in range(triangles):
        cond, inc, following = 2 * k, 2 * k + 1, 2 * k + 2
        layout.append((cond, cond + 1, (inc, following) if following < blocks else (inc,)))
        layout.append((inc, inc + 1, (following,) if following < blocks else ()))
    il.blocks(layout)
    return func


def test_stack_bytes_in_a_function_of_the_largest_size_stay_bounded(monkeypatch):
    """20,000 blocks (the most that are used), 2,500 calls that take a stack buffer: earlier builds stored the
    dominator chain of every block and the ancestors of every call's block (about 2.3 GiB and 30 s)."""
    # a 16-byte window: the per-byte loop of every call would otherwise dominate the time under tracemalloc
    monkeypatch.setattr(adapter, "MAX_STACK_OBJECT", 16)
    pe = FakePE()
    target = pe.at(0x5000)
    blocks = adapter.MAX_BLOCKS
    special = {
        0: lambda il, at: il.set_var(at, "buf", il.const_data(b"Sleep\0\0\0"), size=8),  # dominates every call
        1: lambda il, at: il.set_var_field(at, "buf", 8, il.const(pack("Beep"), size=4), size=4),  # one branch only
    }
    calls = range(blocks - 2 * 2500, blocks, 2)  # the condition blocks of the deepest 2,500 triangles
    for block in calls:
        special[block] = lambda il, at: il.call(at, il.const_ptr(target), [il.addr_of_field("buf", 0)])
    func = triangle_chain_function(pe, blocks // 2, special)
    tracemalloc.start()
    try:
        started = time.perf_counter()
        found, _registry = records(pe, func)
        elapsed = time.perf_counter() - started
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert elapsed < 30  # a regression guard for the algorithm, not a benchmark
    assert peak < 128 << 20
    assert len(found) == 2500
    # bytes 0-7 are written in the entry block; bytes 8-11 only on the first branch: unknown at every call
    assert all(found[0x1000 + 4 * block].stack_arg(0).segments == ((0, b"Sleep\0\0\0"),) for block in calls)


def ladder_function(pe, rungs, special):
    """The entry leads to two chains a_0..a_n and b_0..b_n, and a_i and b_i both lead to a block m_i (block
    numbers: entry 0, a_i 3i+1, b_i 3i+2, m_i 3i+3).  Every m_i merges two chains of depth i: a quadratic number
    of dominator-tree steps."""
    func = pe.function(0x1000)
    func.stack_var("buf", -0x20)
    il = func.il
    blocks = 3 * rungs + 1
    for block in range(blocks):
        builder = special.get(block)
        address = pe.at(0x1000 + 4 * block)
        if builder is None:
            il.nop(address)
        else:
            builder(il, address)
    layout = [(0, 1, (1, 2))]
    for rung in range(rungs):
        a, b, merge = 3 * rung + 1, 3 * rung + 2, 3 * rung + 3
        layout.append((a, a + 1, ((a + 3,) if rung + 1 < rungs else ()) + (merge,)))
        layout.append((b, b + 1, ((b + 3,) if rung + 1 < rungs else ()) + (merge,)))
        layout.append((merge, merge + 1, ()))
    il.blocks(layout)
    return func


def ladder_with_a_stack_string(pe, rungs):
    """``buf`` written in b_0 (it reaches the call in the last merge block m_n but does not dominate it)."""
    target = pe.at(0x5000)
    blocks = 3 * rungs + 1
    special = {
        2: lambda il, at: il.set_var(at, "buf", il.const_data(b"Sleep\0\0\0"), size=8),
        blocks - 1: lambda il, at: il.call(at, il.const_ptr(target), [il.addr_of_field("buf", 0)]),
    }
    return ladder_function(pe, rungs, special), 0x1000 + 4 * (blocks - 1)


def test_dominators_beyond_their_budget_fall_back_to_address_order():
    small = FakePE()
    func, site = ladder_with_a_stack_string(small, 4)
    found, _registry = records(small, func)
    assert found[site].stack_arg(0) is None  # within the budget: only one path writes buf, the bytes are unknown
    pe = FakePE()
    rungs = (adapter.MAX_BLOCKS - 1) // 3  # 19,999 blocks
    func, site = ladder_with_a_stack_string(pe, rungs)
    started = time.perf_counter()
    found, _registry = records(pe, func)
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert time.perf_counter() - started < 30  # earlier builds took 12 s for the chains and their intersections
    assert found[site].stack_arg(0).segments == ((0, b"Sleep\0\0\0"),)  # address order, as without blocks
    assert adapter._Flow(func.mlil).has_dominators() is False


def test_many_checks_that_share_one_failure_block_stay_within_the_dominator_budget():
    """``p = GetProcAddress(...); if (!p) goto fail;`` 1,000 times: taken in predecessor order, the failure block's
    predecessors would cost 1,000 dominator-tree steps per block; deepest first they cost a few."""
    pe = FakePE()
    checks = 1000
    func = pe.function(0x1000)
    for index in range(checks + 3):
        func.il.nop(pe.at(0x1000 + index))
    fail, done = checks + 1, checks + 2  # block 0: the prologue; blocks 1 to 1,000: the checks
    layout = [(0, 1, (1,))]
    layout += [(index, index + 1, (index + 1 if index < checks else done, fail)) for index in range(1, checks + 1)]
    layout += [(fail, fail + 1, (done,)), (done, done + 1, ())]
    func.il.blocks(layout)
    flow = adapter._Flow(func.mlil)
    assert flow.has_dominators()
    chains = old_dominator_chains(flow)
    assert all(flow.dominators(block) == chains[block] for block in range(checks + 3))
    assert flow.dominators(fail) == [0, 1, fail] and flow.dom_depth(checks) == checks


def test_stack_bytes_use_address_order_when_the_dominators_exceed_their_budget(monkeypatch):
    monkeypatch.setattr(adapter, "FLOW_STEPS_PER_BLOCK", -1)
    pe = FakePE()
    func = pe.function(0x1000)
    func.stack_var("buf", -0x20)
    il = func.il
    il.set_var(pe.at(0x1000), "buf", il.const(pack("Slee"), size=4), size=4)    # block 0
    il.store(pe.at(0x1004), il.add(il.addr_of("buf"), il.const(4)), il.const(pack("p\0\0\0"), size=4), size=4)
    il.set_var(pe.at(0x1008), "buf", il.const(pack("Beep"), size=4), size=4)    # block 1: one branch only
    il.nop(pe.at(0x100C))                                                         # block 2
    il.call(pe.at(0x1010), il.const_ptr(pe.at(0x5000)), [il.addr_of("buf")])    # block 3
    il.blocks([(0, 2, (1, 2)), (2, 3, (3,)), (3, 4, (3,)), (4, 5, ())])
    found, _registry = records(pe, func)
    assert found[0x1010].stack_arg(0).segments == ((0, b"Beepp\0\0\0"),)  # the last write before it wins
    flow = adapter._Flow(func.mlil)
    assert flow.has_dominators() is False and flow.dominators(3) == [3] and flow.dom_depth(3) == 0
    assert flow.dominates(0, 3) is False and flow.dominates(3, 3) is True
    assert flow.reaches(1, 3) and flow.ancestors(3) == {0, 1, 2}  # reachability needs no dominators


# --------------------------------------------------------------------------- reaching definitions: bounds


def index_variables(mlil):
    """Answer ``get_var_definitions``/``get_var_uses`` from an index built in one pass (the fake scans every
    instruction per question; Binary Ninja keeps such an index), so that only the scanner's work is timed."""
    definitions, uses = {}, {}
    reads = ("MLIL_VAR", "MLIL_ADDRESS_OF", "MLIL_ADDRESS_OF_FIELD", "MLIL_VAR_FIELD")
    for instr in mlil.instructions:
        name = instr.operation.name
        if name in ("MLIL_SET_VAR", "MLIL_SET_VAR_FIELD"):
            definitions.setdefault(instr.dest, []).append(instr)
        elif name in ("MLIL_CALL", "MLIL_CALL_UNTYPED"):
            for var in instr.output:
                definitions.setdefault(var, []).append(instr)
        seen = []
        for node in instr.walk():
            if node.operation.name in reads and node.src not in seen:
                seen.append(node.src)
        for var in seen:
            uses.setdefault(var, []).append(instr)
    mlil.get_var_definitions = lambda var: list(definitions.get(var, []))
    mlil.get_var_uses = lambda var: list(uses.get(var, []))


def many_definitions_function(pe, count):
    """``rax_k = GetProcAddress(0, "Sleep"); var_8 = rax_k; rcx_k = var_8; rcx_k();`` ``count`` times in one
    block: ``var_8`` has ``count`` definitions and ``count`` uses, each use reached by one definition."""
    gpa = pe.iat("GetProcAddress")
    sleep = pe.string("Sleep")
    func = pe.function(0x1000)
    il = func.il
    for k in range(count):
        at = pe.at(0x1000 + 0x10 * k)
        il.call(at, il.imp(gpa), [il.const(0), il.const_ptr(sleep)], output=f"rax_{k}")
        il.set_var(at + 4, "var_8", il.var(f"rax_{k}"))
        il.set_var(at + 8, f"rcx_{k}", il.var("var_8"))
        il.call(at + 12, il.var(f"rcx_{k}"), [])
    il.blocks([(0, 4 * count, ())])
    index_variables(func.mlil)
    return func


def test_reused_variable_with_many_definitions_is_scanned_quickly():
    pe = FakePE()
    count = 600
    func = many_definitions_function(pe, count)
    started = time.perf_counter()
    found, _registry = records(pe, func)
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert time.perf_counter() - started < 30  # a regression guard: every use re-sorted every definition (~100 s)
    for k in range(count):  # every definition of var_8 reaches only its own use
        assert found[0x1000 + 0x10 * k].dest_var.var == f"rcx_{k}"


def old_reaching_defs(flow, defs, use_index):
    """``_FunctionScanner._reaching_defs`` of earlier builds (without its cache): the oracle."""
    indexes = sorted(index for index in (adapter._index(item) for item in defs) if index is not None)
    if use_index is None or not indexes:
        return set(indexes)
    block = flow.block_of(use_index)
    if block is None or any(flow.block_of(index) is None for index in indexes):
        before = [index for index in indexes if index < use_index]
        return {before[-1]} if before else set(indexes)
    same = [index for index in indexes if flow.block_of(index) == block and index < use_index]
    if same:
        return {same[-1]}
    incoming = adapter._FunctionScanner._reaching_fixpoint(flow, indexes)
    if incoming is None:
        before = [index for index in indexes if index < use_index]
        return {before[-1]} if before else set(indexes)
    return set(incoming.get(block, set()))


def test_reaching_definitions_match_the_algorithm_of_earlier_builds(monkeypatch):
    rng = random.Random(20261214)
    pe = FakePE()
    answers = set()
    for case in range(2000):
        monkeypatch.setattr(adapter, "REACHING_VISITS_PER_BLOCK", 0 if case % 5 == 0 else 64)  # also over budget
        func, _count, total = random_flow_function(pe, rng, case, gap=rng.choice((0, 0, 2)))
        scanner = adapter._FunctionScanner(pe.bv, func, adapter.VariableRegistry(), 8)
        var = types.SimpleNamespace(identifier=case if rng.random() < 0.8 else None)
        defs = [types.SimpleNamespace(instr_index=index)
                for index in rng.sample(range(total), rng.randint(0, min(4, total)))]
        if rng.random() < 0.1:
            defs.append(types.SimpleNamespace(instr_index=None))
        for use_index in [None] + list(range(total + 1)):  # before, between and after the definitions
            expected = old_reaching_defs(scanner.flow, defs, use_index)
            assert scanner._reaching_defs(var, defs, use_index) == expected, (case, defs, use_index)
            answers.add(len(expected))
    assert answers >= {0, 1, 2}


def test_cancel_stops_inside_the_scan_of_one_function():
    pe = FakePE()
    count = 600
    func = many_definitions_function(pe, count)
    polls = []

    def cancelled():  # Cancel pressed while the tenth call of the function is scanned
        polls.append(1)
        return len(polls) > 10

    started = time.perf_counter()
    analysis = adapter.analyze(pe.bv, functions=[func], cancelled=cancelled)
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert time.perf_counter() - started < 30
    assert analysis.cancelled and analysis.functions == 1
    assert 0 < analysis.calls < 2 * count  # the scan stopped part-way through the function


def test_cancel_stops_a_long_walk_over_the_uses_of_one_variable():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    func = pe.function(0x1000)
    il = func.il
    il.call(pe.at(0x1000), il.imp(gpa), [il.const(0), il.const_ptr(pe.string("Sleep"))], output="p")
    for index in range(1100):  # 1,100 uses of p: the cancel request is polled after 1,024 of them
        il.call(pe.at(0x1004 + 4 * index), il.const_ptr(pe.at(0x5000)), [il.var("p")])
    polls = []

    def cancelled():  # false for the scan loop and the first call, true from the walk over p's uses on
        polls.append(1)
        return len(polls) >= 3

    analysis = adapter.analyze(pe.bv, functions=[func], cancelled=cancelled)
    assert analysis.cancelled and analysis.calls == 1
    assert func.start not in analysis.registry.facts  # the facts of a cancelled scan are not collected


def test_too_many_resolutions_for_pointer_tables_keep_the_results(monkeypatch):
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    func = pe.function(0x1000)
    func.il.call(pe.at(0x1004), func.il.imp(gpa), [func.il.const(0), func.il.const_ptr(pe.string("Sleep"))],
                 output="rax")
    func.il.store(pe.at(0x1008), func.il.const_ptr(pe.at(0x6000)), func.il.var("rax"))
    monkeypatch.setattr(struct_builder, "MAX_RESOLUTIONS", 0)
    analysis = adapter.analyze(pe.bv)
    assert [item.name for item in analysis.result.resolved] == ["Sleep"]
    assert analysis.tables == []
    assert "no pointer tables were detected: more than 0 resolutions" in analysis.notices
