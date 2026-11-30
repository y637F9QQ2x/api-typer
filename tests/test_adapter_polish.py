"""Stub renaming setting, meaningful data names on globals and the chained module-list walk (bn_adapter)."""

import binaryninja as bn
import pytest

from api_typer import bn_adapter as adapter
from api_typer.core.models import Dest
from api_typer.core.resolver import ResolutionResult
from test_adapter import basic_pe, resolved
from test_adapter_apply_ext import APPLY
from views import FakePE


# --------------------------------------------------------------------------- renameWrappers and stubs


def stub_pe():
    """sub_140004000(arg1): static p; p = GetProcAddress(LoadLibraryA("kernel32.dll"), "Sleep"); return p(arg1)."""
    pe = FakePE()
    load, gpa = pe.iat("LoadLibraryA"), pe.iat("GetProcAddress")
    stub = pe.function(0x4000, params=["arg1"])
    il = stub.il
    il.call(pe.at(0x4004), il.imp(load), [il.const_ptr(pe.string("kernel32.dll"))], output="rax")
    il.call(pe.at(0x4008), il.imp(gpa), [il.var("rax"), il.const_ptr(pe.string("Sleep"))], output="rax_1")
    il.store(pe.at(0x400C), il.const_ptr(pe.at(0x6000)), il.var("rax_1"))
    il.tailcall(pe.at(0x4010), il.load(il.const_ptr(pe.at(0x6000))), [il.var("arg1")])
    return pe, stub


def test_stubs_are_only_commented_when_wrapper_renaming_is_off():
    pe, stub = stub_pe()
    analysis = adapter.analyze(pe.bv)
    assert [item.api for item in analysis.result.stubs] == ["Sleep"]
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables,
                                    adapter.ApplyOptions(rename_wrappers=False), analysis.registry)
    assert stub.name == "sub_140004000" and stub.user_type is None  # neither renamed nor typed
    assert stub.comment.endswith("lazy-binding stub for kernel32!Sleep (resolved at 0x140004008)")
    assert summary.stubs_applied == 0
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(),
                                    analysis.registry)
    assert stub.name == "Sleep_stub" and str(stub.user_type) == "int32_t(int64_t)"
    assert summary.stubs_applied == 1


# --------------------------------------------------------------------------- data symbols of globals


def name_slot(pe, api="VirtualAlloc"):
    result = ResolutionResult((resolved(1, api, Dest.global_(pe.at(0x6000))),))
    summary = adapter.apply_results(pe.bv, result, (), adapter.ApplyOptions(comments=False, tags=False))
    return summary, pe.bv.get_symbol_at(pe.at(0x6000)).name


@pytest.mark.parametrize("auto, name, replaced", [
    (True, "data_140006000", True),          # Binary Ninja's address-derived names
    (True, "jump_table_140006000", True),
    (True, "g_pfnVirtualAlloc", False),      # a PDB / export / symbol-table name
    (True, "data_140006008", False),         # derived from another address: a real name
    (True, "_140006000", False),
    (False, "data_140006000", True),         # the user reset it to the default name
    (False, "DATA_140006000", True),
    (False, "my_140006000", False),          # a user name that only ends in the address
    (False, "my_pointer", False),
])
def test_only_default_data_names_of_globals_are_replaced(auto, name, replaced):
    pe = FakePE()
    if auto:
        pe.bv.add_symbol(bn.SymbolType.DataSymbol, pe.at(0x6000), name)
    else:
        pe.bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, pe.at(0x6000), name))
    summary, current = name_slot(pe)
    assert (current == "VirtualAlloc") is replaced and (current == name) is not replaced
    assert summary.kept_user_names == (0 if replaced else 1)
    if not replaced:
        (outcome,) = summary.outcomes.values()
        assert outcome == (f"name from the binary kept ({name})" if auto else f"user name kept ({name})")


def test_replaceable_data_symbol_rules():
    address = 0x140006000
    pdb = bn.Symbol(bn.SymbolType.DataSymbol, address, "g_pfnVirtualAlloc")
    pdb.auto = True
    iat = bn.Symbol(bn.SymbolType.ImportAddressSymbol, address, "data_140006000")
    iat.auto = True
    assert adapter._replaceable_data_symbol(None, address)
    assert not adapter._replaceable_data_symbol(pdb, address)
    assert adapter._replaceable_data_symbol(pdb, address, None, "g_pfnVirtualAlloc")  # recorded as ours
    assert not adapter._replaceable_data_symbol(iat, address, "data_140006000")  # imports are never renamed
    empty = bn.Symbol(bn.SymbolType.DataSymbol, address, "")
    assert not adapter._replaceable_data_symbol(empty, address, "", None)


def test_names_this_plugin_set_on_a_named_global_stay_up_to_date():
    pe = FakePE()
    pe.bv.add_symbol(bn.SymbolType.DataSymbol, pe.at(0x6000), "data_140006000")
    assert name_slot(pe)[1] == "VirtualAlloc"
    assert name_slot(pe, "VirtualAllocEx")[1] == "VirtualAllocEx"  # ours (a user symbol now): updated


def test_global_table_base_keeps_a_name_from_the_binary():
    pe, _main = basic_pe()
    pe.bv.add_symbol(bn.SymbolType.DataSymbol, pe.at(0x6000), "g_Apis")  # e.g. from the PDB
    analysis = adapter.analyze(pe.bv)
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, APPLY, analysis.registry)
    assert pe.bv.get_symbol_at(pe.at(0x6000)).name == "g_Apis"
    assert summary.structs_applied == 1  # the structure is still applied, only the label is kept
    assert isinstance(pe.bv.get_data_var_at(pe.at(0x6000)).type, bn.NamedTypeReferenceType)


def test_global_table_base_replaces_a_default_data_name():
    pe, _main = basic_pe()
    pe.bv.add_symbol(bn.SymbolType.DataSymbol, pe.at(0x6000), "data_140006000")
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, APPLY, analysis.registry)
    assert pe.bv.get_symbol_at(pe.at(0x6000)).name == "g_api_table_140006000"


# --------------------------------------------------------------------------- chained module-list walks


def chain(func, address, steps):
    """``dest = [base + offset]`` (or ``dest = base + offset`` for an ``"&"`` step) for every step."""
    il = func.il
    for index, (dest, base, offset, *address_of) in enumerate(steps):
        expr = il.add(il.var(base), il.const(offset))
        il.set_var(address + index, dest, expr if address_of else il.load(expr))
    return len(steps)


def test_linked_list_walk_at_loader_offsets_is_not_a_module_walk():
    # obj->+0x18->+0x10, then node = node->next in a loop, reading the node's own fields
    pe = FakePE()
    walker = pe.function(0x3000, params=["obj"])
    count = chain(walker, pe.at(0x3000), [("list", "obj", 0x18), ("node", "list", 0x10), ("value", "node", 0x8),
                                          ("key", "node", 0x28), ("node", "node", 0)])
    walker.il.blocks([(0, count, (0,))])
    assert adapter._walker_reason(walker) is None
    assert adapter.detect_custom_resolvers(pe.bv) == []


@pytest.mark.parametrize("size, steps, name", [
    (8, [("ldr", "peb", 0x18), ("e", "ldr", 0x10), ("base", "e", 0x30), ("e", "e", 0)],
     "InLoadOrderModuleList"),                                          # DllBase
    (8, [("ldr", "peb", 0x18), ("e", "ldr", 0x20), ("buf", "e", 0x50), ("e", "e", 0)],
     "InMemoryOrderModuleList"),                                        # BaseDllName.Buffer
    (8, [("ldr", "peb", 0x18), ("e", "ldr", 0x20), ("s", "e", 0x48, "&"), ("e", "e", 0)],
     "InMemoryOrderModuleList"),                                        # &BaseDllName
    (8, [("ldr", "peb", 0x18), ("e", "ldr", 0x30), ("full", "e", 0x30), ("e", "e", 0)],
     "InInitializationOrderModuleList"),                                # FullDllName.Buffer
    (4, [("ldr", "peb", 0x0C), ("e", "ldr", 0x0C), ("base", "e", 0x18), ("e", "e", 0)],
     "InLoadOrderModuleList"),
    (4, [("ldr", "peb", 0x0C), ("e", "ldr", 0x14), ("buf", "e", 0x28), ("e", "e", 0)],
     "InMemoryOrderModuleList"),
])
def test_chained_module_walk_reads_a_module_entry(size, steps, name):
    pe = FakePE(size)
    walker = pe.function(0x3000, params=["peb"])
    count = chain(walker, pe.at(0x3000), steps)
    walker.il.blocks([(0, count, (0,))])
    assert adapter._walker_reason(walker) == (f"follows the Flink links of the loader's module list (Ldr->{name}) "
                                              "in a loop")
    plain = pe.function(0x5000, params=["peb"])  # the same walk without the entry read
    count = chain(plain, pe.at(0x5000), [step for step in steps if step[0] in ("ldr", "e")])
    plain.il.blocks([(0, count, (0,))])
    assert adapter._walker_reason(plain) is None


def test_entry_field_offsets():
    assert adapter._entry_field(8, "InMemoryOrderModuleList", 0x20)      # DllBase
    assert not adapter._entry_field(8, "InMemoryOrderModuleList", 0x30)
    assert adapter._entry_field(4, "InInitializationOrderModuleList", 0x08)
    assert not adapter._entry_field(8, "", 0x30)
