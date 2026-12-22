"""Applying results: structures on objects, call types, stubs, wrappers, tags, outcomes, removal, manual names."""

import json
import os
import time

import binaryninja as bn

from api_typer import bn_adapter as adapter
from api_typer.core.models import NOTE_SHARED_DEST, CallTarget, Dest, ResolvedAPI, StubFunc, Unresolved, Value, \
    WrapperFunc
from api_typer.core.resolver import ResolutionResult
from api_typer.core.serialize import ResultDocument
from api_typer.core.struct_builder import detect_pointer_table
from test_adapter import basic_pe
from views import FakePE

APPLY = adapter.ApplyOptions(struct_mode="apply")


def context_pe():
    """main: ctx = HeapAlloc(); init_k32(ctx); init_ntdll(ctx); ctx->Sleep(1000)."""
    pe = FakePE()
    heap, load, module, gpa = (pe.iat(name) for name in ("HeapAlloc", "LoadLibraryA", "GetModuleHandleA",
                                                          "GetProcAddress"))
    init_k32 = pe.function(0x2000, params=["arg1"])
    il = init_k32.il
    il.call(pe.at(0x2004), il.imp(load), [il.const_ptr(pe.string("kernel32.dll"))], output="rax")
    il.call(pe.at(0x2010), il.imp(gpa), [il.var("rax"), il.const_ptr(pe.string("VirtualAlloc"))], output="rax_1")
    il.store(pe.at(0x2014), il.var("arg1"), il.var("rax_1"))
    il.call(pe.at(0x2020), il.imp(gpa), [il.var("rax"), il.const_ptr(pe.string("Sleep"))], output="rax_2")
    il.store(pe.at(0x2024), il.add(il.var("arg1"), il.const(8)), il.var("rax_2"))
    init_ntdll = pe.function(0x3000, params=["arg1"])
    il = init_ntdll.il
    il.call(pe.at(0x3004), il.imp(module), [il.const_ptr(pe.string("ntdll.dll"))], output="rax")
    il.call(pe.at(0x3010), il.imp(gpa), [il.var("rax"), il.const_ptr(pe.string("NtClose"))], output="rax_1")
    il.store_struct(pe.at(0x3014), il.var("arg1"), 0x10, il.var("rax_1"))
    main = pe.function(0x1000)
    il = main.il
    il.call(pe.at(0x1004), il.imp(heap), [il.const(0), il.const(0), il.const(0x40)], output="rax")
    il.set_var(pe.at(0x1008), "rbx", il.var("rax"))
    il.call(pe.at(0x1010), il.const_ptr(init_k32.start), [il.var("rbx")])
    il.call(pe.at(0x1020), il.const_ptr(init_ntdll.start), [il.var("rbx")])
    il.call(pe.at(0x1030), il.load(il.add(il.var("rbx"), il.const(8))), [il.const(1000)])
    return pe, main, init_k32, init_ntdll


def test_one_object_filled_by_two_init_functions_gets_one_applied_structure():
    pe, main, init_k32, init_ntdll = context_pe()
    analysis = adapter.analyze(pe.bv)
    assert analysis.functions == 3 and analysis.rounds == 2  # main is scanned because it passes the object
    (table,) = analysis.tables
    assert table.base_value == Value.call(pe.at(0x1004)) and len(table.aliases) == 2
    assert [entry.name for entry in table.entries] == ["VirtualAlloc", "Sleep", "NtClose"]
    assert [(target.call_site - pe.base, target.name) for target in analysis.result.call_targets] == [
        (0x1030, "Sleep")]
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, APPLY, analysis.registry)
    assert (summary.structs_defined, summary.structs_applied, summary.errors) == (1, 1, 0)
    struct_name = table.default_name
    for func, var in ((main, "rax"), (main, "rbx"), (init_k32, "arg1"), (init_ntdll, "arg1")):
        var_type = func.get_variable_by_name(var).type
        assert isinstance(var_type, bn.PointerType) and var_type.target.name == struct_name, (func, var)
    assert summary.outcomes[(pe.at(0x3010), -1)] == f"applied as {struct_name}.NtClose"
    assert summary.calls_typed == 1 and str(main.call_type_adjustments[pe.at(0x1030)]) == "int32_t(int64_t)"
    types_only = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(),
                                       analysis.registry)
    assert types_only.outcomes[(pe.at(0x3010), -1)] == f"comment only (member NtClose of the structure {struct_name})"


def test_field_outcomes_when_a_call_site_belongs_to_two_tables():
    pe = FakePE()
    site = pe.at(0x1010)
    items = (ResolvedAPI(site, "Sleep", "kernel32", 1.0, Dest.field(Value.call(pe.at(0x1000)), 8), index=0),
             ResolvedAPI(site, "Beep", "kernel32", 1.0, Dest.field(Value.call(pe.at(0x1004)), 8), index=1),
             ResolvedAPI(pe.at(0x1020), "NtClose", "ntdll", 1.0, Dest.field(Value.call(pe.at(0x1004)), 0)))
    tables = detect_pointer_table(items, pointer_size=8, min_field_entries=1)
    owners = [table for table in tables if site in [entry.call_site for entry in table.entries]]
    assert len(owners) == 2  # one table per object; the loop's call site is in both
    summary = adapter.apply_results(pe.bv, ResolutionResult(items), tables, adapter.ApplyOptions(tags=False))
    first = owners[0]
    member = dict(zip((entry.call_site for entry in first.entries), first.member_names()))[site]
    # both entries of the call site are labelled by the first table that lists it, as before
    expected = f"comment only (member {member} of the structure {first.default_name})"
    assert summary.outcomes[items[0].key] == summary.outcomes[items[1].key] == expected
    other = owners[1]
    other_member = dict(zip((entry.call_site for entry in other.entries), other.member_names()))[pe.at(0x1020)]
    assert summary.outcomes[items[2].key] == \
        f"comment only (member {other_member} of the structure {other.default_name})"


def test_many_field_tables_are_labelled_in_linear_time():
    pe = FakePE()
    count = 5000
    items = tuple(ResolvedAPI(0x700000 + 0x10 * index, "Sleep", "kernel32", 1.0,
                              Dest.field(Value.call(0x500000 + 0x10 * index), 8)) for index in range(count))
    tables = detect_pointer_table(items, pointer_size=8, min_field_entries=1)
    assert len(tables) == count
    started = time.perf_counter()
    summary = adapter.apply_results(pe.bv, ResolutionResult(items), tables,
                                    adapter.ApplyOptions(tags=False, comments=False))
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert time.perf_counter() - started < 30  # a regression guard: every table rescanned every resolution
    assert summary.structs_defined == count
    assert all(summary.outcomes[item.key].startswith("comment only (member ") for item in items)


def test_stack_object_typed_as_the_structure_itself():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    func = pe.function(0x1000)
    func.stack_var("t", -0x40)
    il = func.il
    il.call(pe.at(0x1004), il.imp(gpa), [il.const(0), il.const_ptr(pe.string("Sleep"))], output="rax")
    il.set_var_field(pe.at(0x1008), "t", 8, il.var("rax"))
    il.call(pe.at(0x1010), il.imp(gpa), [il.const(0), il.const_ptr(pe.string("Beep"))], output="rcx")
    il.set_var_field(pe.at(0x1014), "t", 0x10, il.var("rcx"))
    analysis = adapter.analyze(pe.bv)
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(
        struct_mode="apply", min_confidence=0.5), analysis.registry)
    assert summary.structs_applied == 1
    var_type = func.get_variable_by_name("t").type
    assert isinstance(var_type, bn.NamedTypeReferenceType)  # the object itself, not a pointer to it


def test_global_table_base_is_renamed_in_apply_mode():
    pe, _main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, APPLY, analysis.registry)
    assert pe.bv.get_symbol_at(pe.at(0x6000)).name == "g_api_table_140006000"
    assert pe.bv.get_symbol_at(pe.at(0x6008)).name == "VirtualProtect"


def test_reused_register_gets_call_types_instead_of_a_name():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    func = pe.function(0x1000)
    il = func.il
    il.call(pe.at(0x1004), il.imp(gpa), [il.const(0), il.const_ptr(pe.string("VirtualAlloc"))], output="rax")
    il.call(pe.at(0x1008), il.var("rax"), [il.const(0)])
    il.call(pe.at(0x1010), il.imp(gpa), [il.const(0), il.const_ptr(pe.string("Sleep"))], output="rax")
    il.call(pe.at(0x1014), il.var("rax"), [il.const(1000)])
    analysis = adapter.analyze(pe.bv)
    assert all(NOTE_SHARED_DEST in item.notes and item.dest.shared for item in analysis.result.resolved)
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(min_confidence=0.5),
                                    analysis.registry)
    assert func.get_variable_by_name("rax") is not None and summary.locals_named == 0
    assert summary.shared_skipped == 2 and summary.calls_typed == 2
    assert set(func.call_type_adjustments) == {pe.at(0x1008), pe.at(0x1014)}
    assert "call through a pointer to Sleep" in func.get_comment_at(pe.at(0x1014))
    assert summary.outcomes[analysis.result.resolved[0].key].startswith("comment only (reused variable")
    off = adapter.apply_results(pe.bv, analysis.result, analysis.tables,
                                adapter.ApplyOptions(min_confidence=0.5, type_call_sites=False), analysis.registry)
    assert off.calls_typed == 0


def test_stub_and_wrapper_functions_are_renamed_and_typed():
    pe = FakePE()
    load, gpa = pe.iat("LoadLibraryA"), pe.iat("GetProcAddress")
    stub = pe.function(0x4000, params=["arg1"])
    il = stub.il
    il.call(pe.at(0x4004), il.imp(load), [il.const_ptr(pe.string("kernel32.dll"))], output="rax")
    il.call(pe.at(0x4008), il.imp(gpa), [il.var("rax"), il.const_ptr(pe.string("Sleep"))], output="rax_1")
    il.store(pe.at(0x400C), il.const_ptr(pe.at(0x6000)), il.var("rax_1"))
    il.tailcall(pe.at(0x4010), il.load(il.const_ptr(pe.at(0x6000))), [il.var("arg1")])
    wrapper = pe.function(0x2000, params=["arg1"])
    wrapper.il.tailcall(pe.at(0x2004), wrapper.il.imp(gpa), [wrapper.il.const(0), wrapper.il.var("arg1")])
    named = pe.bv.add_function(pe.at(0x2800), "my_resolver", params=["arg1"], user_name=True)
    named.il.tailcall(pe.at(0x2804), named.il.imp(gpa), [named.il.const(0), named.il.var("arg1")])
    analysis = adapter.analyze(pe.bv)
    assert [(item.addr - pe.base, item.api) for item in analysis.result.stubs] == [(0x4000, "Sleep")]
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    assert stub.name == "Sleep_stub" and str(stub.user_type) == "int32_t(int64_t)"
    assert stub.comment.endswith("lazy-binding stub for kernel32!Sleep (resolved at 0x140004008)")
    assert wrapper.name == "GetProcAddress_wrapper" and named.name == "my_resolver"
    assert str(wrapper.get_variable_by_name("arg1").type) == "char const*"
    assert (summary.stubs_applied, summary.wrappers_renamed, summary.wrappers_commented) == (1, 1, 2)
    again = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    assert wrapper.name == "GetProcAddress_wrapper" and again.wrappers_renamed == 1  # ours: kept up to date
    plain = adapter.apply_results(pe.bv, analysis.result, analysis.tables,
                                  adapter.ApplyOptions(rename_wrappers=False, comments=False), analysis.registry)
    assert plain.wrappers_renamed == 0 and plain.wrappers_commented == 0


def test_wrapper_names_and_unique_function_names():
    getter = WrapperFunc(1, "GetProcAddress", {}, api="Sleep")
    handle = WrapperFunc(2, "GetModuleHandleA", {}, role="load", module="ntdll")
    loader = WrapperFunc(3, "_LoadLibraryA@4", {"name": 0}, role="load")
    assert [adapter._wrapper_name(item) for item in (getter, handle, loader)] == [
        "get_Sleep", "get_ntdll_handle", "LoadLibraryA_wrapper"]
    pe = FakePE()
    pe.function(0x2000, "Sleep_stub")
    assert adapter._unique_function_name(pe.bv, "Sleep_stub", pe.at(0x3000)) == "Sleep_stub_2"
    assert adapter._unique_function_name(pe.bv, "Sleep_stub", pe.at(0x2000)) == "Sleep_stub"


def test_many_wrappers_with_the_same_name_are_renamed_with_few_lookups(monkeypatch):
    pe = FakePE()
    count = 300
    functions = [pe.function(0x10000 + 0x10 * index, params=["arg1"]) for index in range(count)]
    wrappers = tuple(WrapperFunc(func.start, "GetProcAddress", {"name": 0}) for func in functions)
    result = ResolutionResult(wrappers=wrappers)
    real = pe.bv.get_functions_by_name
    lookups = []

    def counted(name, plat=None, ordered_filter=None):
        lookups.append(name)
        return real(name, plat, ordered_filter)

    monkeypatch.setattr(pe.bv, "get_functions_by_name", counted)
    summary = adapter.apply_results(pe.bv, result)
    names = ["GetProcAddress_wrapper"] + [f"GetProcAddress_wrapper_{suffix}" for suffix in range(2, count + 1)]
    assert [func.name for func in functions] == names and summary.wrappers_renamed == count
    assert len(lookups) <= 2 * count  # one query per new name instead of one per candidate (count**2 / 2)
    lookups.clear()
    again = adapter.apply_results(pe.bv, result)  # a re-run keeps every name
    assert [func.name for func in functions] == names and again.wrappers_renamed == count
    assert len(lookups) <= 2 * count


def test_tags_unresolved_comments_and_outcomes():
    pe, main = basic_pe()
    pe.bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, pe.at(0x6008), "my_protect"))
    result = adapter.analyze(pe.bv).result
    result = ResolutionResult(result.resolved + (ResolvedAPI(pe.at(0x1040), "Low", None, 0.1, Dest.global_(1),
                                                             function=main.start),),
                              unresolved=(Unresolved(pe.at(0x1050), "GetProcAddress", "the name is computed",
                                                     main.start),))
    summary = adapter.apply_results(pe.bv, result, (), adapter.ApplyOptions())
    outcomes = {site - pe.base: text for (site, _index), text in summary.outcomes.items()}
    assert outcomes == {0x1010: "named global VirtualAlloc (prototype applied)",
                        0x1020: "user name kept (my_protect)",
                        0x1030: "named variable Sleep (prototype applied)",
                        0x1040: "below the confidence threshold (0.10 < 0.60)"}
    assert main.get_comment_at(pe.at(0x1050)) == "api-typer: unresolved GetProcAddress call: the name is computed"
    assert summary.unresolved_commented == 1 and summary.tags == 4
    assert [tag.type.name for tag in main.get_tags_at(pe.at(0x1050))] == [adapter.TAG_UNRESOLVED]
    assert [tag.data for tag in main.get_tags_at(pe.at(0x1010))] == ["kernel32!VirtualAlloc"]
    adapter.apply_results(pe.bv, result, (), adapter.ApplyOptions())
    assert len(main.get_tags_at(pe.at(0x1010))) == 1  # re-runs replace the tags
    disabled = adapter.apply_results(pe.bv, result, (), adapter.ApplyOptions(rename_globals=False,
                                                                             rename_locals=False))
    assert disabled.outcomes[(pe.at(0x1010), -1)] == "comment only (naming globals is turned off)"
    assert disabled.outcomes[(pe.at(0x1030), -1)] == "comment only (naming variables is turned off)"
    assert "1 below the confidence threshold" in disabled.describe()


def test_outcomes_for_other_destinations_and_errors(monkeypatch):
    pe = FakePE()
    func = pe.function(0x1000)
    items = (ResolvedAPI(pe.at(0x1004), "A", None, 1.0, Dest.returned(), function=func.start),
             ResolvedAPI(pe.at(0x1008), "B", None, 1.0, Dest.none(), function=func.start),
             ResolvedAPI(pe.at(0x100C), "C", None, 1.0, Dest.global_(pe.at(0x6000)), function=func.start,
                         notes=(NOTE_SHARED_DEST,)),
             ResolvedAPI(pe.at(0x1010), "D", None, 1.0, Dest.local("gone", ident=999), function=func.start),
             ResolvedAPI(pe.at(0x1014), "E", None, 1.0, Dest.local("x"), function=None))
    summary = adapter.apply_results(pe.bv, ResolutionResult(items), (), adapter.ApplyOptions(tags=False))
    texts = [summary.outcomes[item.key] for item in items]
    assert texts == ["comment only (the function returns the pointer)", "comment only (the pointer is not stored)",
                     "comment only (the slot receives several different APIs)",
                     "destination not found (variable gone)", "destination not found (no function)"]
    assert summary.not_found == 2 and "2 destination(s) not found" in summary.describe()
    monkeypatch.setattr(pe.bv, "define_user_symbol", lambda symbol: (_ for _ in ()).throw(RuntimeError("locked")))
    failed = adapter.apply_results(pe.bv, ResolutionResult((ResolvedAPI(pe.at(0x1020), "F", None, 1.0,
                                                                       Dest.global_(pe.at(0x6100))),)))
    assert failed.outcomes[(pe.at(0x1020), -1)] == "error: locked"
    assert failed.describe().startswith("1 error(s) (details in the log)")


def test_local_destinations_are_found_by_identifier_after_a_rename():
    pe = FakePE()
    func = pe.function(0x1000)
    variable = func.var("rax_3")
    func.create_user_var(variable, bn.Type.int(8), "renamed")  # the analysis name is gone
    item = ResolvedAPI(pe.at(0x1004), "Sleep", "kernel32", 1.0, Dest.local("rax_3", ident=variable.identifier),
                       function=func.start)
    func.user_vars.pop(variable.identifier)
    variable._default_name = "other_name"
    summary = adapter.apply_results(pe.bv, ResolutionResult((item,)), (), adapter.ApplyOptions(tags=False))
    assert variable.name == "Sleep" and summary.outcomes[item.key].startswith("named variable Sleep")


def test_describe_lists_only_non_zero_counters():
    summary = adapter.ApplySummary(globals_named=1, locals_named=2, typed=2, typed_void=1, structs_defined=1,
                                   structs_applied=1, calls_typed=1, tags=3)
    assert summary.describe() == ("1 global(s) and 2 variable(s) named, 2 typed with a prototype, 1 typed as void* "
                                  "(no prototype known), 1 indirect call(s) typed, 3 tag(s), 1 structure(s) defined "
                                  "(1 applied)")
    assert adapter.ApplySummary(structs_defined=2).describe() == "2 structure(s) defined"
    assert adapter.ApplySummary().describe() == "nothing was changed"


def test_remove_annotations_restores_the_view():
    pe, context_main, init_k32, _init_ntdll = context_pe()
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, APPLY, analysis.registry)
    plan = adapter.planned_removal(pe.bv)
    assert plan.total > 0 and plan.types == 1 and plan.call_types == 1
    before = pe.bv.undo_transactions
    removed = adapter.remove_annotations(pe.bv)
    assert pe.bv.undo_transactions == before + 1 and removed.errors == 0
    assert removed.types == 1 and removed.call_types == 1 and removed.comments >= 3 and removed.tags >= 3
    assert pe.bv.types == {} and context_main.call_type_adjustments == {}
    assert not any(text.startswith("api-typer:") for text in init_k32.comments.values())
    assert not init_k32.user_vars and not context_main.user_vars
    assert adapter.planned_removal(pe.bv).total == 0
    assert adapter.remove_annotations(pe.bv).describe() == "nothing to remove"


def test_remove_keeps_names_the_user_changed_since():
    pe, main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    pe.bv.define_user_symbol(bn.Symbol(bn.SymbolType.DataSymbol, pe.at(0x6000), "my_alloc"))
    pe.bv.set_comment_at(pe.at(0x9000), "user note\napi-typer: old")
    wrapper = pe.function(0x9100)
    wrapper.comment = "api-typer: resolver wrapper"
    summary = adapter.remove_annotations(pe.bv)
    assert pe.bv.get_symbol_at(pe.at(0x6000)).name == "my_alloc"  # changed by the user: kept
    assert pe.bv.get_symbol_at(pe.at(0x6008)) is None  # ours: back to the automatic name
    assert pe.bv.get_comment_at(pe.at(0x9000)) == "user note" and wrapper.comment == ""
    assert summary.globals == 1 and "global name(s)" in summary.describe()


def test_removal_errors_are_counted(monkeypatch):
    pe, main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    monkeypatch.setattr(pe.bv, "undefine_user_type", lambda name: (_ for _ in ()).throw(RuntimeError("no")))
    monkeypatch.setattr(main, "set_comment_at", lambda addr, text: (_ for _ in ()).throw(RuntimeError("no")))
    summary = adapter.remove_annotations(pe.bv)
    assert summary.errors >= 2 and summary.describe().startswith(f"{summary.errors} error(s)")


# --------------------------------------------------------------------------- manual naming


def test_pointer_targets():
    pe, main = basic_pe()
    pe.bv.sections = {".text": bn.Section(".text", pe.at(0x1000), 0x1000,
                                          bn.SectionSemantics.ReadOnlyCodeSectionSemantics)}
    il = main.il
    il.call(pe.at(0x1040), il.load(il.const_ptr(pe.at(0x6100))), [])
    il.set_var(pe.at(0x1044), "fn", il.load(il.const_ptr(pe.at(0x6200))))
    il.call(pe.at(0x1048), il.var("fn"), [])
    il.call(pe.at(0x104C), il.load(il.add(il.var("rbx"), il.const(8))), [])
    il.nop(pe.at(0x1050))
    cases = {
        pe.at(0x6500): ("global", pe.at(0x6500)), pe.at(0x1040): ("global", pe.at(0x6100)),
        pe.at(0x1044): ("global", pe.at(0x6200)), pe.at(0x1048): ("global", pe.at(0x6200)),
        pe.at(0x1038): ("local", pe.at(0x1038)), pe.at(0x104C): ("call", pe.at(0x104C)),
        pe.at(0x1018): ("global", pe.at(0x6000)), pe.at(0x1008): ("local", pe.at(0x1008)),
    }
    for address, (kind, slot) in cases.items():
        target, problem = adapter.pointer_target(pe.bv, address)
        assert target is not None and (target.kind, target.address) == (kind, slot), (hex(address), problem)
    target, _problem = adapter.pointer_target(pe.bv, pe.at(0x1038))
    assert target.var == "rax_3" and target.description == "variable rax_3 in sub_140001000"
    assert adapter.pointer_target(pe.bv, pe.at(0x1050))[1].startswith("Place the cursor on a pointer variable")
    assert adapter.pointer_target(pe.bv, pe.at(0x1F00))[1] == "0x140001f00 is in the code section .text"
    assert adapter.pointer_target(pe.bv, 0x10)[1] == "0x10 is not mapped"
    pe.bv.segments = [bn.Segment(pe.base, pe.base + 0x10000, bn.SegmentFlag.SegmentExecutable)]
    assert adapter.pointer_target(pe.bv, pe.at(0x6500))[1] == "0x140006500 is not readable"
    # a zero-initialised slot past the file's bytes (.bss) is a normal pointer slot
    pe.bv.segments = [bn.Segment(pe.base, pe.base + 0x20000)]
    target, problem = adapter.pointer_target(pe.bv, pe.at(0x18000))
    assert target is not None and target.kind == "global" and problem == ""


def test_manual_names_for_variables_and_call_sites():
    pe, main = basic_pe()
    variable_target, _ = adapter.pointer_target(pe.bv, pe.at(0x1038))
    summary = adapter.apply_manual_name(pe.bv, variable_target, "VirtualFree", "kernel32")
    assert main.get_variable_by_name("VirtualFree") is not None and summary.locals_named == 1
    main.il.call(pe.at(0x104C), main.il.load(main.il.add(main.il.var("rbx"), main.il.const(8))), [])
    call_target, _ = adapter.pointer_target(pe.bv, pe.at(0x104C))
    typed = adapter.apply_manual_name(pe.bv, call_target, "Sleep", "kernel32")
    assert str(main.call_type_adjustments[pe.at(0x104C)]) == "int32_t(int64_t)" and typed.calls_typed == 1
    assert list(typed.outcomes.values()) == ["typed call site as Sleep"]
    unknown = adapter.apply_manual_name(pe.bv, call_target, "NoSuchApi")
    assert list(unknown.outcomes.values()) == ["no prototype known: the call type was not changed"]
    applied = json.loads(pe.bv.query_metadata(adapter.METADATA_APPLIED))
    assert applied["calls"] == {f"{main.start:x}:{pe.at(0x104C):x}": "Sleep"}


def test_candidate_sources_carry_the_module():
    pe, _main = basic_pe()
    pe.bv.store_metadata(adapter.METADATA_RESULTS, json.dumps({
        "format": "api-typer-results", "version": 1,
        "resolved": [{"call_site": 1, "name": "VirtualAlloc", "module": "kernel32", "confidence": 1.0}]}))
    sources = adapter.api_candidate_sources(pe.bv)
    assert sources["VirtualAlloc"][0] == ("kernel32, earlier result", "kernel32")
    assert ("kernel32.dll", "kernel32") in sources["VirtualAlloc"]
    assert sources["GetProcAddress"][0] == ("resolution API", None)
    assert adapter.api_candidates(pe.bv)[0] == "VirtualAlloc"


def test_documents_from_an_analysis_round_trip_through_the_view():
    pe, _main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry)
    document = adapter.document_from_analysis(analysis, summary, {"scope": "binary"})
    adapter.store_document(pe.bv, document)
    loaded = adapter.load_results(pe.bv)
    assert loaded.outcomes == document.outcomes and loaded.function_names == analysis.function_names
    assert adapter.result_from_document(loaded).resolved == analysis.result.resolved
    stub = StubFunc(1, "Sleep", None, 1.0, 2)
    target = CallTarget(3, "Sleep", None, 1.0, Value.local("x"))
    stored = adapter.store_results(pe.bv, ResolutionResult(stubs=(stub,), call_targets=(target,)), {"a": 1})
    assert adapter.load_results(pe.bv).stubs == (stub,) and json.loads(stored)["meta"] == {"a": 1}
    assert isinstance(adapter.document_from_analysis(analysis), ResultDocument)
