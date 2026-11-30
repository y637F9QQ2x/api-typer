"""Commands: declaring resolvers, removing annotations, safe imports, exports, merged runs, run management."""

import csv
import io
import json

import binaryninja as bn

from api_typer import bn_adapter as adapter
from api_typer import plugin
from api_typer.core.models import Dest, ResolvedAPI
from api_typer.core.serialize import ResultDocument, dump_document, loads
from test_adapter import basic_pe
from test_plugin import registered, set_setting  # noqa: F401  (fixture)
from views import FakePE

NO = bn.MessageBoxButtonResult.NoButton


def stored(pe):
    return loads(pe.bv.query_metadata(adapter.METADATA_RESULTS))


# --------------------------------------------------------------------------- settings


def test_new_settings_are_read(registered, tmp_path):
    ordinals = tmp_path / "ordinals.json"
    ordinals.write_text(json.dumps({"MFC42.DLL": {"1576": "AfxWinMain"}}), encoding="utf-8")
    for name, value in (("tableMaxGap", 99), ("tableMinEntries", 0), ("addTags", False), ("renameWrappers", False),
                        ("typeCallSites", False), ("detectCustomResolvers", False), ("ordinalFile", str(ordinals))):
        set_setting(name, value)
    options = plugin.Options.from_settings(None)
    assert (options.table_max_gap, options.table_min_entries) == (16, 1)
    assert (options.tags, options.rename_wrappers, options.type_call_sites, options.detect_custom_resolvers) == \
        (False, False, False, False)
    assert options.user_ordinals == {"mfc42": {1576: "AfxWinMain"}}
    assert options.apply_options.tags is False and options.analysis_options.user_ordinals == options.user_ordinals
    ordinals.write_text("{broken", encoding="utf-8")
    assert plugin.Options.from_settings(None).user_ordinals == {}
    set_setting("ordinalFile", str(tmp_path / "missing.json"))
    assert plugin.Options.from_settings(None).user_ordinals == {}
    assert sum("ordinalFile: cannot use" in text for _level, text, _logger in bn.LOG) == 2


def test_user_ordinal_file_names_ordinals(registered, tmp_path):
    pe = FakePE()
    load, gpa = pe.iat("LoadLibraryA"), pe.iat("GetProcAddress")
    func = pe.function(0x1000)
    il = func.il
    il.call(pe.at(0x1004), il.imp(load), [il.const_ptr(pe.string("mfc42.dll"))], output="rax")
    il.call(pe.at(0x1010), il.imp(gpa), [il.var("rax"), il.const(1576)], output="rax_1")
    ordinals = tmp_path / "ordinals.json"
    ordinals.write_text(json.dumps({"mfc42.dll": {"1576": "AfxWinMain"}}), encoding="utf-8")
    set_setting("ordinalFile", str(ordinals))
    task = plugin.resolve_view(pe.bv)
    assert task.completed and stored(pe).resolved[0].name == "AfxWinMain"


# --------------------------------------------------------------------------- treat function as resolver


def custom_resolver_pe():
    pe = FakePE()
    resolver = pe.function(0x3000, params=["arg1", "arg2"])
    caller = pe.function(0x1000)
    caller.il.call(pe.at(0x1004), caller.il.const_ptr(resolver.start),
                   [caller.il.const(0), caller.il.const_ptr(pe.string("VirtualAlloc"))], output="rax")
    caller.il.store(pe.at(0x1008), caller.il.const_ptr(pe.at(0x6000)), caller.il.var("rax"))
    return pe, resolver


def test_treat_function_as_resolver_declares_it_and_runs(registered):
    pe, resolver = custom_resolver_pe()
    command = registered["Treat Function as Resolver..."]
    assert command["is_valid"](pe.bv, resolver)
    for answer in (0, 1, 0, 1):  # by name, arg2, char*, module arg1
        bn.queue_response("get_choice_input", answer)
    entry = command["action"](pe.bv, resolver)
    assert entry == "name=sub_140003000, arg=2, module=1, addr=0x140003000"
    assert bn.Settings().get_string_list("api_typer.extraResolvers", pe.bv) == [entry]
    # the run started right away found the resolution through the declared function
    assert pe.bv.get_symbol_at(pe.at(0x6000)).name == "VirtualAlloc"
    # declaring it again replaces the entry instead of adding a duplicate
    for answer in (2, 0, 1):  # loader, arg1, wchar_t*
        bn.queue_response("get_choice_input", answer)
    bn.queue_response("show_message_box", NO)
    entry = command["action"](pe.bv, resolver)
    assert entry == "name=sub_140003000, role=load, arg=1, enc=utf16, addr=0x140003000"
    assert bn.Settings().get_string_list("api_typer.extraResolvers", pe.bv) == [entry]


def test_treat_function_as_hash_resolver_and_cancel_paths(registered):
    pe, resolver = custom_resolver_pe()
    action = registered["Treat Function as Resolver..."]["action"]
    algorithms = sorted(plugin.ALGORITHMS)
    for answer in (1, 0, algorithms.index("ror13"), 0):
        bn.queue_response("get_choice_input", answer)
    bn.queue_response("show_message_box", NO)
    assert action(pe.bv, resolver) == "name=sub_140003000, role=hash, hash=1, algo=ror13, module=-, addr=0x140003000"
    for answers in ((None,), (0, None), (0, 0, None), (0, 0, 0, None), (1, None), (1, 0, None), (1, 0, 0, None),
                    (2, None), (2, 0, None)):
        for answer in answers:
            bn.queue_response("get_choice_input", answer)
        assert action(pe.bv, resolver) is None, answers
    for answer in (0, 1, 0, 2):  # module argument equal to the name argument
        bn.queue_response("get_choice_input", answer)
    assert action(pe.bv, resolver) is None
    assert any("cannot be the same argument" in text for _level, text, _logger in bn.LOG)


def test_treat_function_with_an_unusual_name(registered, monkeypatch):
    pe, resolver = custom_resolver_pe()
    pe.bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, resolver.start, "Loader::operator()"))
    for answer in (0, 1, 0, 0):
        bn.queue_response("get_choice_input", answer)
    bn.queue_response("show_message_box", NO)
    entry = registered["Treat Function as Resolver..."]["action"](pe.bv, resolver)
    assert entry.startswith("name=sub_140003000, ") and entry.endswith("addr=0x140003000")
    monkeypatch.setattr(bn.Settings, "set_string_list", lambda *args, **kwargs: False)
    for answer in (0, 1, 0, 0):
        bn.queue_response("get_choice_input", answer)
    assert registered["Treat Function as Resolver..."]["action"](pe.bv, resolver) is None
    assert any("add this entry by hand" in text for _level, text, _logger in bn.LOG)


# --------------------------------------------------------------------------- reports and stored results


def test_no_seeds_guidance_and_custom_resolver_candidates(registered):
    pe = FakePE()
    walker = pe.function(0x3000, params=["arg1"])
    for offset in (0x3C, 0x78, 0x1C, 0x20):
        walker.il.set_var(pe.at(0x3000 + offset), f"v{offset}",
                          walker.il.load(walker.il.add(walker.il.var("arg1"), walker.il.const(offset))))
    registered["Resolve APIs"]["action"](pe.bv)
    (_owner, _title, markdown, plaintext), = bn.REPORTS
    assert "No calls to a known resolution API" in plaintext and "Treat Function as Resolver..." in plaintext
    assert "## Possible custom resolvers" in markdown and "sub\\_140003000" in markdown
    assert stored(pe).candidates[0][0] == walker.start


def test_function_run_updates_the_whole_binary_results(registered):
    pe, main = basic_pe()
    other = pe.function(0x2000)
    other.il.call(pe.at(0x2004), other.il.imp(pe.at(0x3008)), [other.il.const(0),
                                                                other.il.const_ptr(pe.string("Beep"))])
    registered["Resolve APIs"]["action"](pe.bv)
    assert len(stored(pe).resolved) == 4
    registered["Resolve APIs in Current Function"]["action"](pe.bv, other)
    document = stored(pe)
    assert len(document.resolved) == 4 and document.meta["scope"] == "binary"
    assert document.meta["updated"] == "function sub_140002000 at 0x140002000"
    report = bn.REPORTS[-1][2]
    assert "The stored results of earlier runs were updated with this function's entries" in report
    bn.REPORTS.clear()
    markdown = registered["Show Last Report"]["action"](pe.bv)
    assert "- Last updated by: function sub\\_140002000 at 0x140002000 (applied: " in markdown
    assert "| Result |" in markdown and "named global VirtualAlloc" in markdown
    # the whole-binary run's own lines stay; the threshold line matches the original report
    assert "- Minimum confidence: 0.60" in markdown and "- Applied: 2 global(s)" in markdown


def test_show_last_report_names_functions_from_the_view(registered):
    pe, main = basic_pe()
    pe.bv.store_metadata(adapter.METADATA_RESULTS, dump_document(ResultDocument(
        (ResolvedAPI(pe.at(0x1010), "VirtualAlloc", "kernel32", 0.7, Dest.global_(pe.at(0x6000)),
                     function=main.start),), meta={"min_confidence": 0.8, "scope": "imported from x.json"})))
    markdown = registered["Show Last Report"]["action"](pe.bv)
    assert "sub\\_140001000 (0x140001000)" in markdown  # the name comes from the view
    assert "(0 at or above the minimum confidence 0.80)" in markdown  # the threshold the run used


def test_export_json_csv_and_feedback(registered, tmp_path):
    pe, _main = basic_pe()
    registered["Resolve APIs"]["action"](pe.bv)
    bn.STATE["ui"] = True
    bn.queue_response("get_save_filename_input", str(tmp_path / "out.csv"))
    path = registered["Export Results..."]["action"](pe.bv)
    (_name, (prompt, ext, default)), = [p for p in bn.PROMPTS if p[0] == "get_save_filename_input"]
    assert default == "loader.api-typer.json" and "*.csv" in ext and "binary, 3 resolutions" in prompt
    rows = list(csv.reader(io.StringIO((tmp_path / "out.csv").read_text(encoding="utf-8"))))
    assert rows[1][3] == "VirtualAlloc" and rows[1][7].startswith("named global VirtualAlloc")
    assert bn.MESSAGES[-1][1] == f"Wrote 3 resolutions to {path}."
    bn.queue_response("get_save_filename_input", str(tmp_path / "plain.txt"))
    assert registered["Export Results..."]["action"](pe.bv).endswith("plain.txt.json")


# --------------------------------------------------------------------------- imports


def exported(pe, tmp_path, **meta_changes):
    registered_document = stored(pe)
    meta = dict(registered_document.meta)
    meta.update(meta_changes)
    path = tmp_path / "results.json"
    path.write_text(dump_document(ResultDocument(registered_document.resolved, meta=meta)), encoding="utf-8")
    return path


def fresh_copy():
    pe, _main = basic_pe()
    pe.bv.file.raw = bn.BinaryView(b"MZ-sample", filename="loader.exe")
    return pe


def test_import_checks_the_binary_identity(registered, tmp_path):
    source = fresh_copy()
    registered["Resolve APIs"]["action"](source.bv)
    target = fresh_copy()
    path = exported(source, tmp_path, sha256="0" * 64, file="other.exe")
    bn.queue_response("get_open_filename_input", str(path))
    bn.queue_response("show_message_box", NO)
    assert registered["Apply Results from File..."]["action"](target.bv) is None
    assert target.bv.user_symbols == {}
    prompt = [text for _title, text, buttons, _icon in bn.MESSAGES if buttons == bn.MessageBoxButtonSet.YesNoButtonSet]
    assert "made for other.exe" in prompt[-1]
    bn.queue_response("get_open_filename_input", str(path))
    summary = registered["Apply Results from File..."]["action"](target.bv)  # the user accepts the risk
    assert summary.globals_named == 2 and target.bv.get_symbol_at(target.at(0x6000)).name == "VirtualAlloc"


def test_import_relocates_a_rebased_view(registered, tmp_path):
    source = fresh_copy()
    registered["Resolve APIs"]["action"](source.bv)
    path = exported(source, tmp_path, image_base=source.base - 0x10000)
    target = fresh_copy()
    bn.queue_response("get_open_filename_input", str(path))
    registered["Apply Results from File..."]["action"](target.bv)
    assert target.bv.get_symbol_at(target.at(0x16000)).name == "VirtualAlloc"
    bn.queue_response("get_open_filename_input", str(path))
    bn.queue_response("show_message_box", NO)
    assert registered["Apply Results from File..."]["action"](fresh_copy().bv) is None


def test_import_confirms_and_merges(registered, tmp_path):
    source = fresh_copy()
    registered["Resolve APIs"]["action"](source.bv)
    target = fresh_copy()
    path = exported(source, tmp_path)
    bn.queue_response("get_open_filename_input", str(path))
    bn.queue_response("show_message_box", NO)  # "Apply 3 resolutions ...?" -> No
    assert registered["Apply Results from File..."]["action"](target.bv) is None and target.bv.user_symbols == {}
    target.bv.store_metadata(adapter.METADATA_RESULTS, dump_document(ResultDocument(
        (ResolvedAPI(target.at(0x1900), "Kept", None, 1.0),))))
    bn.queue_response("get_open_filename_input", str(path))
    set_setting("showReport", False)
    bn.STATE["ui"] = True
    summary = registered["Apply Results from File..."]["action"](target.bv)
    assert summary is not None and bn.MESSAGES[-1][1].startswith("Applied 3 resolutions from results.json")
    document = stored(target)
    assert [item.name for item in document.resolved] == ["VirtualAlloc", "VirtualProtect", "Sleep", "Kept"]
    assert document.meta["scope"] == "imported from results.json" and document.outcomes
    unknown = tmp_path / "unknown.json"
    unknown.write_text(dump_document(ResultDocument(stored(source).resolved)), encoding="utf-8")
    bn.queue_response("get_open_filename_input", str(unknown))
    bn.queue_response("show_message_box", NO)
    assert registered["Apply Results from File..."]["action"](fresh_copy().bv) is None
    assert "does not say which binary" in [text for _t, text, buttons, _i in bn.MESSAGES
                                           if buttons == bn.MessageBoxButtonSet.YesNoButtonSet][-1]


# --------------------------------------------------------------------------- removal and run management


def test_remove_annotations_command(registered):
    pe, main = basic_pe()
    remove = registered["Remove Annotations..."]["action"]
    assert remove(pe.bv) is None
    assert any("has not changed this view" in text for _level, text, _logger in bn.LOG)
    registered["Resolve APIs"]["action"](pe.bv)
    bn.queue_response("show_message_box", NO)
    assert remove(pe.bv) is None and pe.bv.get_symbol_at(pe.at(0x6000)).name == "VirtualAlloc"
    summary = remove(pe.bv)
    assert summary.globals == 2 and pe.bv.get_symbol_at(pe.at(0x6000)) is None
    assert any("API Typer annotations removed" in text for _level, text, _logger in bn.LOG)
    assert stored(pe).resolved  # the results stay available


def test_only_one_run_per_view(registered):
    pe, main = basic_pe()

    class Running:
        finished = False

    plugin._RUNNING[plugin._view_key(pe.bv)] = Running()
    try:
        assert registered["Resolve APIs"]["action"](pe.bv) is None
        assert registered["Apply Results from File..."]["action"](pe.bv) is None
        assert registered["Remove Annotations..."]["action"](pe.bv) is None
        assert registered["Name Pointer as API..."]["action"](pe.bv, pe.at(0x6000)) is None
        assert sum("still working" in text or "already resolving" in text for _l, text, _g in bn.LOG) == 4
    finally:
        plugin._RUNNING.clear()
    Running.finished = True
    plugin._RUNNING[plugin._view_key(pe.bv)] = Running()
    assert registered["Resolve APIs"]["action"](pe.bv).completed  # a finished task does not block
    assert plugin._view_key(pe.bv) not in plugin._RUNNING


def test_task_waits_for_analysis_and_reports_failures(registered, monkeypatch):
    pe, _main = basic_pe()
    pe.bv.analysis_state = bn.AnalysisState.AnalyzeState
    task = plugin.resolve_view(pe.bv)
    assert task.completed and pe.bv.analysis_waits == 1
    assert "waiting for Binary Ninja's analysis to finish" in " ".join(task.progress_history)
    bn.STATE["ui"] = True
    monkeypatch.setattr(adapter, "analyze", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("boom")))
    failed = plugin.resolve_view(pe.bv)
    assert failed.error == "boom" and not failed.completed
    assert bn.MESSAGES[-1][1] == "Resolution failed: boom. The details are in the log."


def test_damaged_results_are_replaced_by_a_function_run(registered):
    pe, main = basic_pe()
    pe.bv.store_metadata(adapter.METADATA_RESULTS, "{broken")
    registered["Resolve APIs in Current Function"]["action"](pe.bv, main)
    assert len(stored(pe).resolved) == 3
    assert any("replacing the damaged stored results" in text for _level, text, _logger in bn.LOG)


# --------------------------------------------------------------------------- picker


def test_name_pointer_targets_and_labels(registered):
    pe, main = basic_pe()
    action = registered["Name Pointer as API..."]["action"]
    pe.bv.sections = {".text": bn.Section(".text", pe.at(0x1000), 0x1000,
                                          bn.SectionSemantics.ReadOnlyCodeSectionSemantics)}
    main.il.nop(pe.at(0x1050))
    assert action(pe.bv, pe.at(0x1050)) is None  # an instruction that uses no pointer
    assert action(pe.bv, pe.at(0x1F00)) is None  # code bytes outside any function's IL
    messages = [text for _level, text, _logger in bn.LOG]
    assert any(text.startswith("Place the cursor") for text in messages)
    assert any("is in the code section .text" in text for text in messages)
    assert not bn.PROMPTS  # nothing was asked
    bn.queue_response("get_text_line_input", b"valloc")
    bn.queue_response("get_choice_input", 0)
    assert action(pe.bv, pe.at(0x1038)) == "VirtualAlloc"  # the call through rax_3
    (_name, (prompt, title, choices)), = [p for p in bn.PROMPTS if p[0] == "get_choice_input"]
    assert choices[0] == "VirtualAlloc  (kernel32.dll)" and "module in brackets" in prompt
    text_prompt = [p for p in bn.PROMPTS if p[0] == "get_text_line_input"][0][1]
    assert "variable rax_3 in sub_140001000" in text_prompt[0] and text_prompt[1].endswith("rax_3 in sub_140001000")
    assert main.get_variable_by_name("VirtualAlloc") is not None
    assert any(text.startswith("variable rax_3 in sub_140001000: named variable VirtualAlloc (prototype applied)")
               for _level, text, _logger in bn.LOG)
