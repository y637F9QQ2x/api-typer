"""Custom-resolver heuristics, default-name detection, type-aware removal and hash libraries (bn_adapter)."""

import json

import binaryninja as bn
import pytest

from api_typer import bn_adapter as adapter
from api_typer.core.errors import ParseError
from api_typer.core.hashes import HashSpec, compute_hash
from api_typer.core.models import Dest, ResolvedAPI, Value, WrapperFunc
from api_typer.core.resolver import ResolutionResult
from api_typer.core.serialize import MAX_DOCUMENT_BYTES
from api_typer.core.specs import parse_extra_resolvers
from test_adapter import basic_pe
from test_adapter_apply_ext import APPLY, context_pe
from views import FakePE, prototypes


def loads_from(func, address, chain):
    """``dest = [base + offset]`` for every ``(dest, base, offset)`` of ``chain``."""
    il = func.il
    for index, (dest, base, offset) in enumerate(chain):
        il.set_var(address + index, dest, il.load(il.add(il.var(base), il.const(offset))))


# --------------------------------------------------------------------------- custom resolver heuristic


def test_struct_reader_with_loader_like_offsets_is_not_a_module_walker():
    # The probe that used to be reported as a PEB walker: four reads of one object's fields.
    pe = FakePE()
    reader = pe.function(0x3000, params=["arg1"])
    loads_from(reader, pe.at(0x3000), [(f"v{offset}", "arg1", offset) for offset in (0x10, 0x18, 0x20, 0x30)])
    assert adapter._walker_reason(reader) is None
    reader.il.blocks([(0, 2, (1,)), (2, 4, (0, 2)), (4, 4, ())])  # even inside a loop
    assert adapter._walker_reason(reader) is None
    loads_from(reader, pe.at(0x3010), [("e", "arg1", 0x3C), ("p", "arg1", 0x60), ("q", "arg1", 0x0C)])
    assert adapter._walker_reason(reader) is None
    assert adapter.detect_custom_resolvers(pe.bv) == []


def test_peb_read_through_the_teb_and_its_module_list():
    pe = FakePE()
    walker = pe.function(0x3000)
    loads_from(walker, pe.at(0x3000), [("peb", "gsbase", 0x60), ("ldr", "peb", 0x18), ("entry", "ldr", 0x20)])
    reason = adapter._walker_reason(walker)
    assert reason == ("reads the PEB through the TEB (gs:[0x60]) and walks the loader's module list "
                      "(PEB->Ldr->InMemoryOrderModuleList)")
    # through NtCurrentTeb()->ProcessEnvironmentBlock, with typed (structure) loads and a list head address
    other = pe.function(0x4000)
    il = other.il
    il.set_var(pe.at(0x4000), "teb", il.load_struct(il.var("gsbase"), 0x30))
    il.set_var(pe.at(0x4004), "peb", il.zx(il.load_struct(il.var("teb"), 0x60)))
    il.set_var(pe.at(0x4008), "ldr", il.load_struct(il.var("peb"), 0x18))
    il.set_var(pe.at(0x400C), "head", il.add(il.const(0x10), il.var("ldr")))
    il.set_var(pe.at(0x4010), "first", il.load(il.var("head")))
    assert adapter._walker_reason(other) == (
        "reads the PEB through the TEB (gs:[0x30]->ProcessEnvironmentBlock) and walks the loader's module list "
        "(PEB->Ldr->InLoadOrderModuleList)")
    assert [start for start, _name, _reason in adapter.detect_custom_resolvers(pe.bv)] == [walker.start,
                                                                                           other.start]


def test_x86_peb_walker_uses_the_fs_segment_and_32_bit_offsets():
    pe = FakePE(4)
    walker = pe.function(0x3000)
    loads_from(walker, pe.at(0x3000), [("peb", "fsbase", 0x30), ("ldr", "peb", 0x0C), ("entry", "ldr", 0x1C)])
    assert adapter._walker_reason(walker).startswith("reads the PEB through the TEB (fs:[0x30])")
    assert adapter._walker_reason(walker).endswith("(PEB->Ldr->InInitializationOrderModuleList)")
    wrong = pe.function(0x4000)  # x64 offsets behind fs: no PEB->Ldr
    loads_from(wrong, pe.at(0x4000), [("peb", "fsbase", 0x60), ("ldr", "peb", 0x18), ("entry", "ldr", 0x20)])
    assert adapter._walker_reason(wrong) is None


def test_teb_reads_that_do_not_reach_a_module_list_are_not_walkers():
    pe = FakePE()
    for offset, chain in enumerate((
            [("peb", "gsbase", 0x60), ("debugged", "peb", 0x2)],         # anti-debugging: PEB->BeingDebugged
            [("peb", "gsbase", 0x60), ("heap", "peb", 0x30)],            # PEB->ProcessHeap
            [("peb", "gsbase", 0x60), ("ldr", "peb", 0x18), ("x", "ldr", 0x8)],  # Ldr, but no list
            [("thread", "gsbase", 0x188), ("ldr", "thread", 0x18), ("x", "ldr", 0x20)])):  # KPCR, not the TEB
        func = pe.function(0x3000 + 0x100 * offset)
        loads_from(func, func.start, chain)
        assert adapter._walker_reason(func) is None, chain


def test_chained_module_list_walk_without_the_teb_needs_a_loop():
    pe = FakePE()
    walker = pe.function(0x3000, params=["peb"])  # the PEB is passed in
    loads_from(walker, pe.at(0x3000), [("ldr", "peb", 0x18), ("entry", "ldr", 0x20)])
    walker.il.set_var(pe.at(0x3010), "base", walker.il.load(walker.il.add(walker.il.var("entry"),
                                                                          walker.il.const(0x20))))
    walker.il.set_var(pe.at(0x3014), "entry", walker.il.load(walker.il.var("entry")))  # entry = entry->Flink
    assert adapter._walker_reason(walker) is None  # no loop: not a walk
    walker.il.blocks([(0, 2, (1,)), (2, 4, (1, 2)), (4, 4, ())])
    assert adapter._walker_reason(walker) == ("follows the Flink links of the loader's module list "
                                              "(Ldr->InMemoryOrderModuleList) in a loop")
    pe32 = FakePE(4)
    walker32 = pe32.function(0x3000, params=["peb"])
    loads_from(walker32, pe32.at(0x3000), [("ldr", "peb", 0x18), ("entry", "ldr", 0x20)])  # x64 offsets
    walker32.il.set_var(pe32.at(0x3010), "entry", walker32.il.load(walker32.il.var("entry")))
    walker32.il.blocks([(0, 3, (0,))])
    assert adapter._walker_reason(walker32) is None


def test_module_walk_detection_is_bounded(monkeypatch):
    pe = FakePE()
    walker = pe.function(0x3000)
    loads_from(walker, pe.at(0x3000), [("peb", "gsbase", 0x60), ("ldr", "peb", 0x18), ("entry", "ldr", 0x20)])
    walker.il.set_var(pe.at(0x3010), "loop", walker.il.load(walker.il.var("loop")))  # defined from itself
    assert adapter._walker_reason(walker) is not None
    monkeypatch.setattr(adapter, "MAX_WALK_STEPS", 3)
    assert adapter._walker_reason(walker) is None
    monkeypatch.setattr(adapter, "MAX_WALK_STEPS", 100_000)
    monkeypatch.setattr(adapter, "MAX_WALK_DEPTH", 2)
    assert adapter._walker_reason(walker) is None


def test_loop_detection():
    class Edge:
        def __init__(self, target, back=None):
            self.target = target
            if back is not None:
                self.back_edge = back

    class Block:
        def __init__(self, start, edges=()):
            self.start = start
            self.outgoing_edges = list(edges)

    class IL:
        def __init__(self, blocks):
            self.basic_blocks = blocks

    later = Block(10)
    assert adapter._has_loop(IL([Block(0, [Edge(later)]), later])) is False
    assert adapter._has_loop(IL([Block(0, [Edge(later, back=True)])])) is True
    assert adapter._has_loop(IL([Block(0, [Edge(Block(0), back=False)])])) is False  # trusted when present
    assert adapter._has_loop(IL([Block(5, [Edge(Block(5))])])) is True
    assert adapter._has_loop(object()) is False


# --------------------------------------------------------------------------- default names


def resolver_wrappers(pe, names):
    gpa = pe.iat("GetProcAddress")
    functions = []
    for index, (name, user) in enumerate(names):
        func = pe.bv.add_function(pe.at(0x2000 + 0x100 * index), name, params=["arg1"], user_name=user)
        func.il.tailcall(func.start + 4, func.il.imp(gpa), [func.il.const(0), func.il.var("arg1")])
        functions.append(func)
    return functions


def test_meaningful_auto_names_are_not_replaced():
    pe = FakePE()
    # load_sym and the export come from symbols (auto symbols in Binary Ninja), sub_... is the default name
    symbolized, exported, default, user = resolver_wrappers(pe, [("load_sym", False), ("GetFileVersionInfoA", False),
                                                                 (None, False), ("mine", True)])
    assert symbolized.symbol.auto and exported.symbol.auto
    analysis = adapter.analyze(pe.bv)
    assert len(analysis.result.wrappers) == 4
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(),
                                    analysis.registry)
    assert [func.name for func in (symbolized, exported, default, user)] == [
        "load_sym", "GetFileVersionInfoA", "GetProcAddress_wrapper", "mine"]
    assert summary.wrappers_renamed == 1 and summary.wrappers_commented == 4
    assert symbolized.comment.startswith("api-typer:")  # still commented and typed
    assert str(symbolized.get_variable_by_name("arg1").type) == "char const*"


def test_exported_stub_keeps_its_name():
    pe = FakePE()
    load, gpa = pe.iat("LoadLibraryA"), pe.iat("GetProcAddress")
    stub = pe.function(0x4000, "GetFileVersionInfoA", params=["arg1"])  # a DLL proxy export
    il = stub.il
    il.call(pe.at(0x4004), il.imp(load), [il.const_ptr(pe.string("version.dll"))], output="rax")
    il.call(pe.at(0x4008), il.imp(gpa), [il.var("rax"), il.const_ptr(pe.string("Sleep"))], output="rax_1")
    il.store(pe.at(0x400C), il.const_ptr(pe.at(0x6000)), il.var("rax_1"))
    il.tailcall(pe.at(0x4010), il.load(il.const_ptr(pe.at(0x6000))), [il.var("arg1")])
    analysis = adapter.analyze(pe.bv)
    assert [item.api for item in analysis.result.stubs] == ["Sleep"]
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    assert stub.name == "GetFileVersionInfoA"


class _Func:
    def __init__(self, name, start, auto=True, symbol=True):
        self.name, self.start = name, start
        self.symbol = type("S", (), {"auto": auto})() if symbol else None


@pytest.mark.parametrize("func, expected", [
    (_Func("sub_401000", 0x401000), True),
    (_Func("j_sub_402000", 0x401000), True),          # a thunk to an auto-named function
    (_Func("sub_401000", 0x401000, symbol=False), True),
    (_Func("SUB_401000", 0x401000), False),
    (_Func("sub_", 0x401000), False),
    (_Func("sub_401000_1", 0x401000), False),
    (_Func("subroutine", 0x401000), False),
    (_Func("load_sym", 0x401000), False),             # an auto symbol with a real name
    (_Func("j_GetProcAddress", 0x401000), False),
    (_Func("sub_401000", 0x401000, auto=False), True),  # the user reset it to the default name
    (_Func("sub_1234", 0x401000, auto=False), False),   # a user name that only looks like a default one
    (_Func("j_sub_402000", 0x401000, auto=False), False),
    (_Func("", 0x401000), False),
])
def test_default_name_detection(func, expected):
    assert adapter._auto_named(func) is expected


def test_names_set_by_api_typer_are_still_updated():
    pe = FakePE()
    (func,) = resolver_wrappers(pe, [(None, False)])
    applied = adapter._applied_names(pe.bv)
    assert adapter._rename_function(pe.bv, func, "first", applied) and func.name == "first"
    assert adapter._rename_function(pe.bv, func, "second", applied) and func.name == "second"
    pe.bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, func.start, "user_choice"))
    assert not adapter._rename_function(pe.bv, func, "third", applied) and func.name == "user_choice"


# --------------------------------------------------------------------------- type fingerprints and removal


def test_type_fingerprints():
    assert adapter._type_fingerprint(None) is None
    pointer = bn.Type.pointer(None, bn.Type.int(4), width=8)
    assert adapter._type_fingerprint(pointer) == adapter._type_fingerprint(bn.Type.pointer(None, bn.Type.int(4),
                                                                                         width=8))
    assert adapter._type_fingerprint(pointer).startswith("t:") and len(adapter._type_fingerprint(pointer)) == 34

    class Member:
        def __init__(self, name):
            self.name, self.offset, self.type = name, 0, "void*"

    class Struct:
        width = 8

        def __init__(self, member):
            self.members = [Member(member)]

        def __str__(self):
            return "struct api_struct_1"

    assert adapter._type_fingerprint(Struct("a")) != adapter._type_fingerprint(Struct("b"))  # members count

    class Broken:
        def __str__(self):
            raise RuntimeError("no")

    assert adapter._type_fingerprint(Broken()) is None
    structure = bn.Type.structure_type(bn.StructureBuilder.create())
    assert adapter._still_ours("pointer", pointer) and not adapter._still_ours("pointer", bn.Type.int(4))
    assert adapter._still_ours("structure", structure) and not adapter._still_ours("structure", pointer)
    assert not adapter._still_ours("other", pointer) and not adapter._still_ours(None, pointer)
    assert not adapter._still_ours(adapter._type_fingerprint(pointer), None)


def test_removal_keeps_types_the_user_changed_under_the_same_name():
    pe, main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    applied = json.loads(pe.bv.query_metadata(adapter.METADATA_APPLIED))
    assert applied["version"] == 3 and applied["data"][f"{pe.at(0x6000):x}"].startswith("t:")
    assert applied["local_types"][f"{main.start:x}:Sleep"].startswith("t:")
    # the user retypes the global VirtualAlloc and the variable Sleep but keeps both names
    pe.bv.define_user_data_var(pe.at(0x6000), bn.Type.int(8))
    sleep = main.get_variable_by_name("Sleep")
    main.create_user_var(sleep, bn.Type.int(4), "Sleep")
    summary = adapter.remove_annotations(pe.bv)
    assert str(pe.bv.get_data_var_at(pe.at(0x6000)).type) == "int64_t"  # kept
    assert pe.bv.get_data_var_at(pe.at(0x6008)) is None  # ours: removed
    assert main.is_var_user_defined(sleep) and str(sleep.type) == "int32_t"  # kept
    assert summary.kept == 2 and summary.data_vars == 1 and summary.variables == 0
    assert summary.describe().endswith("; 2 type(s)/variable(s) changed since were kept")
    assert adapter.RemovalSummary(kept=1).describe() == "nothing to remove; 1 type(s)/variable(s) changed since " \
                                                        "were kept"


def test_removal_keeps_call_types_structures_and_parameters_changed_since():
    pe, main, init_k32, _init_ntdll = context_pe()
    gpa = pe.iat("GetProcAddress")
    wrapper = pe.function(0x5000, params=["arg1"])
    wrapper.il.tailcall(pe.at(0x5004), wrapper.il.imp(gpa), [wrapper.il.const(0), wrapper.il.var("arg1")])
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, APPLY, analysis.registry)
    (table,) = analysis.tables
    assert pe.at(0x1030) in main.call_type_adjustments and table.default_name in pe.bv.types
    main.set_call_type_adjustment(pe.at(0x1030), bn.Type.function(bn.Type.void(), []))
    builder = bn.StructureBuilder.create()
    builder.add_member_at_offset("mine", bn.Type.int(8), 0)
    pe.bv.define_user_type(table.default_name, bn.Type.structure_type(builder))
    param = wrapper.parameter_vars[0]
    wrapper.create_user_var(param, bn.Type.int(8), str(param.name))
    k32_param = init_k32.parameter_vars[0]
    assert init_k32.is_var_user_defined(k32_param)  # the structure pointer API Typer gave it
    summary = adapter.remove_annotations(pe.bv)
    assert str(main.call_type_adjustments[pe.at(0x1030)]) == "void()"
    assert str(pe.bv.types[table.default_name]) == "struct { int64_t mine }"
    assert wrapper.is_var_user_defined(param) and str(param.type) == "int64_t"
    assert not init_k32.is_var_user_defined(k32_param)  # unchanged: removed
    assert summary.kept == 3 and summary.call_types == 0 and summary.types == 0
    # a second removal finds nothing of its own left
    assert adapter.remove_annotations(pe.bv).total == 0


def test_removal_of_records_written_by_earlier_builds():
    pe, main = basic_pe()
    pe.bv.define_user_data_var(pe.at(0x6000), bn.Type.pointer(None, bn.Type.void(), width=8))
    pe.bv.define_user_data_var(pe.at(0x6008), bn.Type.int(8))  # changed since to a non-pointer
    pe.bv.define_user_data_var(pe.at(0x6010), bn.Type.pointer(None, bn.Type.void(), width=8))
    pe.bv.add_data_var(pe.at(0x6018), bn.Type.int(8))  # Binary Ninja's own variable now
    sleep = main.var("Sleep")
    main.create_user_var(sleep, bn.Type.int(4), "Sleep")
    main.set_call_type_adjustment(pe.at(0x1038), bn.Type.function(bn.Type.void(), []))
    pe.bv.store_metadata(adapter.METADATA_APPLIED, json.dumps({
        "format": "api-typer-applied", "version": 2,
        "data": {f"{pe.at(0x6000):x}": "pointer", f"{pe.at(0x6008):x}": "pointer",
                 f"{pe.at(0x6010):x}": "structure", f"{pe.at(0x6018):x}": "pointer", f"{pe.at(0x6020):x}": "pointer"},
        "locals": {f"{main.start:x}:Sleep": "Sleep"},
        "calls": {f"{main.start:x}:{pe.at(0x1038):x}": "Sleep"}}))
    summary = adapter.remove_annotations(pe.bv)
    assert pe.bv.get_data_var_at(pe.at(0x6000)) is None and pe.bv.get_data_var_at(pe.at(0x6008)) is not None
    assert pe.bv.get_data_var_at(pe.at(0x6010)) is not None  # a pointer where a structure was applied
    assert pe.bv.get_data_var_at(pe.at(0x6018)) is not None
    assert not main.is_var_user_defined(sleep)  # no fingerprint recorded: compared by name only
    assert main.call_type_adjustments == {}  # no fingerprint recorded: reset
    assert (summary.data_vars, summary.kept, summary.variables, summary.call_types) == (1, 2, 1, 1)


def test_removal_of_call_types_that_are_gone_or_unreadable(monkeypatch):
    pe, main, _init_k32, _init_ntdll = context_pe()
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    main.set_call_type_adjustment(pe.at(0x1030), None)  # reset by the user
    assert adapter.remove_annotations(pe.bv).call_types == 0
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    monkeypatch.setattr(main, "get_call_type_adjustment", lambda address: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.remove_annotations(pe.bv).call_types == 1 and main.call_type_adjustments == {}


def test_structures_are_not_applied_over_types_the_user_set():
    pe = FakePE()
    applied = adapter._applied_names(pe.bv)
    reference = bn.Type.int(8)
    user = pe.at(0x6000)
    pe.bv.define_user_data_var(user, bn.Type.int(4))  # the user's own type
    assert adapter._apply_struct_to_base(pe.bv, None, Value.const(user), reference, None, applied) == 0
    assert adapter._apply_struct_to_base(pe.bv, None, Value.load(user), reference, None, applied) == 0
    assert str(pe.bv.get_data_var_at(user).type) == "int32_t"
    free, auto = pe.at(0x6100), pe.at(0x6200)
    pe.bv.add_data_var(auto, bn.Type.int(8))
    for address in (free, auto):
        assert adapter._apply_struct_to_base(pe.bv, None, Value.const(address), reference, None, applied) == 1
        assert str(pe.bv.get_data_var_at(address).type) == "int64_t"
    # ours (still unchanged): may be updated; changed by the user since: kept
    assert adapter._apply_struct_to_base(pe.bv, None, Value.load(free), reference, None, applied) == 1
    pe.bv.define_user_data_var(free, bn.Type.int(2))
    assert adapter._apply_struct_to_base(pe.bv, None, Value.const(free), reference, None, applied) == 0


def test_global_tables_and_globals_keep_user_types():
    pe, _main = basic_pe()
    pe.bv.define_user_data_var(pe.at(0x6000), bn.Type.int(8))
    analysis = adapter.analyze(pe.bv)
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, APPLY, analysis.registry)
    assert str(pe.bv.get_data_var_at(pe.at(0x6000)).type) == "int64_t"
    assert summary.outcomes[(pe.at(0x1010), -1)] == "named global VirtualAlloc (type kept)"
    assert summary.structs_defined == 1 and summary.structs_applied == 0
    # once API Typer typed a slot, a re-run updates it, unless the user retyped it in between
    fresh, _main = basic_pe()
    analysis = adapter.analyze(fresh.bv)
    adapter.apply_results(fresh.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    fresh.bv.define_user_data_var(fresh.at(0x6008), bn.Type.int(2))
    again = adapter.apply_results(fresh.bv, analysis.result, analysis.tables, adapter.ApplyOptions(),
                                  analysis.registry)
    assert again.outcomes[(fresh.at(0x1010), -1)] == "named global VirtualAlloc (prototype applied)"
    assert again.outcomes[(fresh.at(0x1020), -1)] == "named global VirtualProtect (type kept)"


# --------------------------------------------------------------------------- hash libraries


def hash_pe(*extra_libraries):
    libraries = [bn.TypeLibrary("kernel32.dll", prototypes(["Sleep", "VirtualAlloc"])),
                 bn.TypeLibrary("amsi.dll", prototypes(["AmsiScanBuffer", "AmsiInitialize"])),
                 bn.TypeLibrary("dbgcore.dll", prototypes(["MiniDumpWriteDump"]))] + list(extra_libraries)
    pe = FakePE(libraries=libraries)
    resolver = pe.function(0x3000, "by_hash", params=["arg1"])
    caller = pe.function(0x1000)
    caller.il.call(pe.at(0x1004), caller.il.const_ptr(resolver.start),
                   [caller.il.const(compute_hash(HashSpec("ror13"), "AmsiScanBuffer"))], output="rax")
    caller.il.store(pe.at(0x1008), caller.il.const_ptr(pe.at(0x6000)), caller.il.var("rax"))
    specs, errors = parse_extra_resolvers(["name=by_hash, role=hash, hash=1, algo=ror13"])
    assert not errors
    return pe, specs


def test_hash_libraries_cover_the_view_the_common_set_and_the_setting():
    pe, _specs = hash_pe()
    default = [library.name for library in adapter.hash_libraries(pe.bv)]
    assert default == ["kernel32.dll"]  # amsi.dll and dbgcore.dll are not in the common set
    assert [library.name for library in adapter.hash_libraries(pe.bv, ["amsi", " ", "kernel32.dll", "amsi.dll"])] \
        == ["kernel32.dll", "amsi.dll"]
    assert [library.name for library in adapter.hash_libraries(pe.bv, ["*"])] == ["kernel32.dll", "amsi.dll",
                                                                                 "dbgcore.dll"]
    assert [library.name for library in adapter.hash_libraries(pe.bv, ["missing.dll"])] == ["kernel32.dll"]
    assert any("no type library named missing.dll" in text for _level, text, _logger in bn.LOG)
    assert sorted(adapter.export_names(pe.bv, ["AMSI"])) == ["amsi.dll", "kernel32.dll"]  # spelling variants
    assert adapter.export_names(pe.bv, ["amsi.dll"])["amsi.dll"] == ["AmsiScanBuffer", "AmsiInitialize"]
    pe.bv.platform = None
    assert adapter.hash_libraries(pe.bv, ["*", "amsi.dll"]) == []


def test_export_name_budget_is_reported(monkeypatch):
    pe, _specs = hash_pe()
    monkeypatch.setattr(adapter, "MAX_EXPORT_NAMES", 3)
    assert sorted(adapter.export_names(pe.bv, ["*"])) == ["kernel32.dll"]
    assert any("amsi.dll and the libraries after it are not searched" in text for _level, text, _logger in bn.LOG)


def test_hashes_of_other_libraries_resolve_once_the_setting_names_them():
    pe, specs = hash_pe()
    analysis = adapter.analyze(pe.bv, options=adapter.AnalysisOptions(extra_specs=specs))
    assert analysis.result.resolved == () and analysis.hash_libraries == ["kernel32.dll"]
    assert analysis.result.unresolved[0].reason.startswith("no export of the 1 searched library has the hash")
    named = adapter.analyze(pe.bv, options=adapter.AnalysisOptions(extra_specs=specs, hash_libraries=("amsi.dll",)))
    assert [item.qualified_name for item in named.result.resolved] == ["amsi!AmsiScanBuffer"]
    assert named.hash_libraries == ["amsi.dll", "kernel32.dll"]
    assert adapter.analyze(pe.bv).hash_libraries == []  # no hash resolver: nothing is read


def test_documents_carry_notices_guidance_and_merged_objects():
    pe, _main, _init_k32, _init_ntdll = context_pe()
    analysis = adapter.analyze(pe.bv)
    analysis.notices.append("the scan stopped early")
    document = adapter.document_from_analysis(analysis, guidance=["declare the resolver"])
    assert document.notices == ("the scan stopped early",) and document.guidance == ("declare the resolver",)
    (table,) = analysis.tables
    assert document.alias_map == {original: (table.function, table.base_value) for original in table.aliases}
    override = adapter.document_from_analysis(analysis, notices=[])
    assert override.notices == () and override.guidance == ()
    adapter.store_document(pe.bv, document)
    assert adapter.load_results(pe.bv).aliases == document.aliases


def test_wrapper_rename_respects_a_symbol_without_an_auto_flag():
    pe = FakePE()
    (func,) = resolver_wrappers(pe, [("resolve", False)])
    wrapper = WrapperFunc(func.start, "GetProcAddress", {"name": 0})
    summary = adapter.ApplySummary()
    adapter._apply_wrapper(pe.bv, wrapper, adapter.ApplyOptions(), adapter._applied_names(pe.bv), summary)
    assert func.name == "resolve" and summary.wrappers_renamed == 0
    result = ResolutionResult((ResolvedAPI(pe.at(0x1004), "Sleep", None, 1.0, Dest.none()),), (wrapper,))
    assert adapter.apply_results(pe.bv, result).wrappers_renamed == 0


# --------------------------------------------------------------------------- corrupt or large view metadata


def unreadable_results(bv, error):
    """``bv.query_metadata`` as Binary Ninja behaves for corrupt stored results (other keys still work)."""
    real = bv.query_metadata

    def query(key):
        if key == adapter.METADATA_RESULTS:
            raise error
        return real(key)
    return query


@pytest.mark.parametrize("error", [RecursionError("maximum recursion depth exceeded"),
                                   TypeError("unknown metadata type")])
def test_unreadable_results_metadata_reads_as_damaged(monkeypatch, error):
    pe, _main = basic_pe()
    monkeypatch.setattr(pe.bv, "query_metadata", unreadable_results(pe.bv, error))
    with pytest.raises(ParseError, match=f"metadata is unreadable: {type(error).__name__}"):
        adapter.load_results(pe.bv)
    assert adapter.stored_text(pe.bv) is None
    sources = adapter.api_candidate_sources(pe.bv)  # the picker still offers the built-in names
    assert sources["GetProcAddress"][0] == ("resolution API", None) and "VirtualAlloc" in sources


def test_large_applied_records_round_trip():
    pe, _main = basic_pe()
    applied = {section: {} for section in adapter._APPLIED_SECTIONS}
    applied["globals"] = {f"{index:x}": f"name_{index}_" + "n" * 1000 for index in range(17_000)}
    applied["functions"] = {"401000": "GetProcAddress_wrapper"}
    adapter._store_applied(pe.bv, applied)
    assert len(pe.bv.metadata[adapter.METADATA_APPLIED]) > MAX_DOCUMENT_BYTES
    assert adapter._applied_names(pe.bv) == applied  # larger than a results document, read back intact


def test_applied_records_beyond_their_limits_are_reported(monkeypatch):
    pe, _main = basic_pe()
    monkeypatch.setattr(adapter, "MAX_APPLIED", 3)
    applied = {section: {} for section in adapter._APPLIED_SECTIONS}
    applied["locals"] = {f"1000:v{index}": f"v{index}" for index in range(5)}
    adapter._store_applied(pe.bv, applied)
    assert len(adapter._applied_names(pe.bv)["locals"]) == 3
    assert any("5 locals entries; only the first 3 are recorded" in text for _level, text, _logger in bn.LOG)
    monkeypatch.setattr(adapter, "MAX_APPLIED_BYTES", 600)
    before = pe.bv.metadata[adapter.METADATA_APPLIED]
    applied["globals"] = {f"{index:x}": "g" * 300 for index in range(3)}
    adapter._store_applied(pe.bv, applied)  # too large for the reader: the previous record is kept
    assert pe.bv.metadata[adapter.METADATA_APPLIED] == before
    assert any("the previous record is kept" in text for _level, text, _logger in bn.LOG)


def test_resolver_seeds_keep_address_bound_resolvers_with_the_same_name():
    pe = FakePE()
    specs, errors = parse_extra_resolvers(["name=resolve, addr=0x1000, arg=1", "name=resolve, addr=0x2000, arg=1"])
    assert not errors
    seeds = adapter.resolver_seeds(pe.bv, specs)
    assert (seeds[0x1000], seeds[0x2000]) == ("resolve", "resolve")


def test_applied_record_of_a_newer_build_keeps_what_this_build_does_not_know():
    pe, _main = basic_pe()
    newer = {"format": adapter.APPLIED_FORMAT, "version": adapter.APPLIED_VERSION + 1,
             "globals": {"1000": "kept_name"}, "future_section": {"x": [1, 2]}, "future_flag": True}
    pe.bv.store_metadata(adapter.METADATA_APPLIED, json.dumps(newer))
    record = adapter._applied_names(pe.bv)
    assert record["globals"] == {"1000": "kept_name"}  # the sections this build knows are used
    assert record.carried == {"version": adapter.APPLIED_VERSION + 1, "future_section": {"x": [1, 2]},
                              "future_flag": True}
    assert any("written by a newer API Typer" in text for _level, text, _logger in bn.LOG)
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables)  # a run rewrites the record ...
    stored = json.loads(pe.bv.metadata[adapter.METADATA_APPLIED])
    assert stored["version"] == adapter.APPLIED_VERSION + 1  # ... without dropping the newer build's parts
    assert stored["future_section"] == {"x": [1, 2]} and stored["future_flag"] is True
    assert stored["globals"]["1000"] == "kept_name" and len(stored["globals"]) > 1
    adapter.remove_annotations(pe.bv)  # the removal resets the known sections only
    stored = json.loads(pe.bv.metadata[adapter.METADATA_APPLIED])
    assert stored["future_section"] == {"x": [1, 2]} and stored["version"] == adapter.APPLIED_VERSION + 1
    assert all(stored[section] == {} for section in adapter._APPLIED_SECTIONS)


def test_applied_record_of_this_or_an_older_build_carries_nothing():
    pe, _main = basic_pe()
    for version in (adapter.APPLIED_VERSION, 1, "3", None):
        pe.bv.store_metadata(adapter.METADATA_APPLIED, json.dumps(
            {"format": adapter.APPLIED_FORMAT, "version": version, "globals": {"a": "b"}, "other": 1}))
        record = adapter._applied_names(pe.bv)
        assert record["globals"] == {"a": "b"} and record.carried == {}
    adapter._store_applied(pe.bv, record)
    assert json.loads(pe.bv.metadata[adapter.METADATA_APPLIED])["version"] == adapter.APPLIED_VERSION
