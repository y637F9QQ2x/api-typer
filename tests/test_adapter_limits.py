"""Limits that drop data are reported, the analysis wait and the annotation pass are cancellable, and the
custom-resolver search has a deterministic work budget."""

import json

import binaryninja as bn
import pytest

from api_typer import bn_adapter as adapter
from api_typer import plugin
from api_typer.core.serialize import loads
from test_adapter import basic_pe
from test_adapter_heuristics import hash_pe
from test_plugin import registered  # noqa: F401  (fixture)
from views import FakePE


def warnings():
    return [text for level, text, _logger in bn.LOG if level == "warn"]


# --------------------------------------------------------------------------- limits that drop data


def test_a_default_run_reports_no_limit():
    pe, _main = basic_pe()
    assert adapter.analyze(pe.bv).notices == []


def test_the_symbol_limit_is_reported(monkeypatch):
    pe, _main = basic_pe()
    assert len(pe.bv.get_symbols()) > 1
    monkeypatch.setattr(adapter, "MAX_SYMBOLS", 1)
    notices = []
    adapter.resolver_seeds(pe.bv, None, notices)
    adapter.own_exports(pe.bv, notices)
    assert notices == ["the view has more than 1 symbols; only the first 1 were checked for resolution APIs",
                       "the view has more than 1 symbols; only the first 1 were checked for exports"]
    adapter.resolver_seeds(pe.bv, None, notices)  # the same note is added once
    assert len(notices) == 2 and notices[0] in warnings()
    assert notices[0] in adapter.analyze(pe.bv).notices


def test_the_code_reference_limit_is_reported_as_at_least(monkeypatch):
    pe, main = basic_pe()
    other = pe.function(0x2000)
    pe.bv.add_code_ref(other, pe.at(0x2004), pe.at(0x3000))  # a second reference to LoadLibraryA
    monkeypatch.setattr(adapter, "MAX_REFS_PER_ADDRESS", 1)
    notices = []
    assert adapter.functions_referencing(pe.bv, [pe.at(0x3000)], notices) == {main.start: main}
    assert notices == [f"at least 1 code references to {pe.at(0x3000):#x}; only the first 1 were followed"]
    monkeypatch.setattr(adapter, "MAX_REFS_PER_ADDRESS", 1000)
    assert adapter.functions_referencing(pe.bv, [pe.at(0x3000)], notices) == {main.start: main,
                                                                               other.start: other}
    assert len(notices) == 1


def test_exactly_the_code_reference_limit_is_not_reported(monkeypatch):
    pe, main = basic_pe()
    other = pe.function(0x2000)
    pe.bv.add_code_ref(other, pe.at(0x2004), pe.at(0x3000))
    monkeypatch.setattr(adapter, "MAX_REFS_PER_ADDRESS", 2)  # exactly two references: none left out
    notices = []
    assert adapter.functions_referencing(pe.bv, [pe.at(0x3000)], notices) == {main.start: main,
                                                                               other.start: other}
    assert notices == []
    pe2, main2 = basic_pe()
    monkeypatch.setattr(adapter, "MAX_REFS_PER_ADDRESS", 1)  # one reference, cap one: nothing dropped
    assert adapter.functions_referencing(pe2.bv, [pe2.at(0x3000)], notices) == {main2.start: main2}
    assert notices == []


def test_the_instruction_limit_of_a_function_is_reported(monkeypatch):
    pe, main = basic_pe()
    monkeypatch.setattr(adapter, "MAX_INSTRUCTIONS", 2)
    analysis = adapter.analyze(pe.bv)
    assert analysis.notices == [f"1 function(s) have more than 2 MLIL instructions; only the first 2 of each were "
                                f"scanned (sub_140001000 at {main.start:#x})"]
    assert f"{main.start:#x} has more than 2 MLIL instructions; only the first 2 were scanned" in warnings()
    assert len(analysis.result.resolved) < 3  # the calls after the limit are not seen


def test_the_instruction_limit_note_lists_at_most_five_functions(monkeypatch):
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    name = pe.string("Sleep")
    for index in range(7):
        func = pe.function(0x1000 + 0x100 * index)
        func.il.nop(pe.at(0x1000 + 0x100 * index))
        func.il.call(pe.at(0x1010 + 0x100 * index), func.il.imp(gpa), [func.il.const(0), func.il.const_ptr(name)])
    monkeypatch.setattr(adapter, "MAX_INSTRUCTIONS", 1)
    (notice,) = adapter.analyze(pe.bv).notices
    assert notice.startswith("7 function(s) have more than 1 MLIL instructions") and notice.endswith(", ...)")
    assert notice.count(" at 0x") == 5


def test_the_type_library_limits_are_reported(monkeypatch):
    pe, _specs = hash_pe()
    monkeypatch.setattr(adapter, "MAX_TYPE_LIBRARIES", 1)
    notices = []
    assert [library.name for library in adapter.hash_libraries(pe.bv, ["*"], notices)] == ["kernel32.dll"]
    assert notices == ["the platform has more than 1 type libraries; '*' in Hash libraries selected only the first 1"]
    notices = []
    assert [library.name for library in adapter.hash_libraries(pe.bv, ["amsi.dll"], notices)] == ["kernel32.dll"]
    assert notices == ["more than 1 type libraries; only the first 1 were used for matching API hashes"]
    notices = []
    assert len(adapter._type_libraries(pe.bv, notices)) == 1
    assert notices == ["more than 1 type libraries; only the first 1 were used for prototypes and ordinal tables"]
    monkeypatch.setattr(adapter, "MAX_TYPE_LIBRARIES", 0)
    notices = []
    assert adapter._picker_libraries(pe.bv, notices) == []
    assert notices == ["more than 0 type libraries; only the first 0 were used for the API picker"]


def test_a_run_reports_the_type_library_limit(monkeypatch):
    pe, specs = hash_pe()
    monkeypatch.setattr(adapter, "MAX_TYPE_LIBRARIES", 1)
    options = adapter.AnalysisOptions(extra_specs=specs, hash_libraries=("*",))
    notices = adapter.analyze(pe.bv, options=options).notices
    assert "the platform has more than 1 type libraries; '*' in Hash libraries selected only the first 1" in notices
    assert "more than 1 type libraries; only the first 1 were used for prototypes and ordinal tables" in notices


def test_the_export_name_limits_are_reported(monkeypatch):
    pe, _specs = hash_pe()
    monkeypatch.setattr(adapter, "MAX_CANDIDATES", 1)
    notices = []
    assert adapter.export_names(pe.bv, ["amsi.dll"], notices)["amsi.dll"] == ["AmsiScanBuffer"]
    assert "hash libraries: amsi.dll has more than 1 named objects; only the first 1 were matched against API " \
           "hashes" in notices
    monkeypatch.setattr(adapter, "MAX_CANDIDATES", 100)
    monkeypatch.setattr(adapter, "MAX_EXPORT_NAMES", 3)
    notices = []
    assert sorted(adapter.export_names(pe.bv, ["*"], notices)) == ["kernel32.dll"]
    assert notices == ["hash libraries: more than 3 export names; amsi.dll and the libraries after it are not "
                       "searched"]


def test_the_api_picker_limit_is_logged():
    pe = FakePE()
    assert len(adapter.api_candidate_sources(pe.bv)) > 3
    assert not any(text.startswith("API picker:") for text in warnings())
    assert len(adapter.api_candidate_sources(pe.bv, limit=3)) == 3
    assert any(text.startswith("API picker: the list stopped at its limit of 3 names") for text in warnings())


def test_the_api_picker_limit_per_library_is_logged():
    pe = FakePE(libraries=[bn.TypeLibrary("kernel32.dll", {f"Api{index}": None for index in range(6)})])
    sources = adapter.api_candidate_sources(pe.bv, limit=len(adapter.BUILTIN_SPECS) + 40)
    assert "Api5" in sources and not any(text.startswith("API picker:") for text in warnings())
    builtin = len({spec.name for spec in adapter.BUILTIN_SPECS})
    sources = adapter.api_candidate_sources(pe.bv, limit=builtin + 2)
    assert [name for name in sources if name.startswith("Api")] == ["Api0", "Api1"]
    assert any(text.startswith("API picker:") for text in warnings())


def test_the_stored_hash_library_list_says_when_it_is_shortened():
    names = [f"library{index:03}.dll" for index in range(400)]
    text = plugin._shortened_list(names, plugin.MAX_HASH_LIBRARY_TEXT)
    assert len(text) <= plugin.MAX_HASH_LIBRARY_TEXT
    kept = text.split(", ... (")[0].split(", ")
    assert kept == names[:len(kept)] and text.endswith(f"... ({400 - len(kept)} more not listed)")
    assert plugin._shortened_list(names[:3], 3000) == "library000.dll, library001.dll, library002.dll"
    assert plugin._shortened_list(["x" * 50], 20) == "... (1 more not listed)"


def test_a_long_hash_library_list_is_stored_with_its_marker(registered, monkeypatch):
    pe, _main = basic_pe()
    task = plugin.ResolveTask(pe.bv)
    analysis = adapter.analyze(pe.bv)
    analysis.hash_libraries = [f"library{index:03}.dll" for index in range(400)]
    meta = task._meta(analysis, adapter.ApplySummary())
    assert meta["hash_library_count"] == 400 and meta["hash_libraries"].endswith("more not listed)")
    assert len(meta["hash_libraries"]) <= plugin.MAX_HASH_LIBRARY_TEXT


# --------------------------------------------------------------------------- custom-resolver work budget


def walkers(count):
    pe = FakePE()
    found = []
    for index in range(count):
        walker = pe.function(0x3000 + 0x100 * index, params=["arg1"])
        for offset in (0x3C, 0x88, 0x20, 0x24):
            walker.il.set_var(pe.at(0x3000 + 0x100 * index + offset), f"v{offset}",
                              walker.il.load(walker.il.add(walker.il.var("arg1"), walker.il.const(offset))))
        found.append(walker)
    return pe, found


def test_the_custom_resolver_search_stops_at_a_deterministic_work_limit(monkeypatch):
    pe, found = walkers(3)
    assert len(adapter.detect_custom_resolvers(pe.bv)) == 3
    assert adapter._walker_check(found[0]) == (adapter._walker_reason(found[0]), 4)
    monkeypatch.setattr(adapter, "WALKER_WORK", 5)  # more than one walker, less than two
    runs = []
    for _run in range(2):
        notices = []
        runs.append(([start for start, _name, _reason in adapter.detect_custom_resolvers(pe.bv, notices=notices)],
                     notices))
    assert runs[0] == runs[1]  # the same binary gives the same answer
    assert runs[0] == ([found[0].start, found[1].start],
                       ["the search for hand-written resolvers stopped after examining 8 MLIL instructions (its work "
                        "limit is 5; 2 of 3 functions checked)"])
    assert adapter.detect_custom_resolvers(pe.bv) == adapter.detect_custom_resolvers(pe.bv)  # without notices


def test_the_walker_check_counts_no_work_for_skipped_functions():
    pe, (walker,) = walkers(1)
    walker.basic_blocks = list(range(adapter.MAX_WALKER_BLOCKS + 1))
    assert adapter._walker_check(walker) == (None, 0)

    class NoIL:
        basic_blocks = []
        mlil_if_available = None

        @property
        def mlil(self):
            raise RuntimeError("no IL")

    assert adapter._walker_check(NoIL()) == (None, 0)

    class BrokenIL:
        basic_blocks = []

        class mlil_if_available:
            @property
            def instructions(self):
                raise RuntimeError("broken")

        mlil_if_available = mlil_if_available()

    assert adapter._walker_check(BrokenIL()) == (None, 0)


# --------------------------------------------------------------------------- waiting for the analysis


def test_waiting_polls_the_analysis_state_with_progress(monkeypatch):
    pe, _main = basic_pe()
    bv = pe.bv
    started = []
    bv.update_analysis = lambda: started.append(True)
    states = iter([("AnalyzeState", None, None), ("AnalyzeState", None, None), ("ExtendedAnalyzeState", 3, 10),
                   ("IdleState", None, None)])
    monkeypatch.setattr(adapter, "_analysis_state", lambda view: next(states))
    monkeypatch.setattr(adapter, "ANALYSIS_POLL", 0.0)
    progress = []
    assert adapter.wait_for_analysis(bv, progress.append, lambda: False) is True
    assert started == [True] and bv.analysis_waits == 0  # the blocking wait is not used
    assert progress == ["waiting for Binary Ninja's analysis to finish",
                        "waiting for Binary Ninja's analysis to finish (Analyze)",
                        "waiting for Binary Ninja's analysis to finish (ExtendedAnalyze, 3 of 10)"]


def test_waiting_can_be_cancelled(monkeypatch):
    pe, _main = basic_pe()
    pe.bv.analysis_state = bn.AnalysisState.AnalyzeState
    pe.bv.update_analysis = lambda: None
    monkeypatch.setattr(adapter, "ANALYSIS_POLL", 0.0)
    asked = []

    def cancelled():
        asked.append(True)
        return len(asked) > 2

    assert adapter.wait_for_analysis(pe.bv, None, cancelled) is False
    assert len(asked) == 3 and pe.bv.analysis_waits == 0


def test_waiting_without_anything_to_wait_for():
    pe, _main = basic_pe()
    progress = []
    assert adapter.wait_for_analysis(pe.bv, progress.append) is True and progress == []
    pe.bv.analysis_state = bn.AnalysisState.HoldState
    assert adapter.wait_for_analysis(pe.bv, progress.append) is True and progress == []
    pe.bv.analysis_state = bn.AnalysisState.AnalyzeState
    assert adapter.wait_for_analysis(object(), progress.append) is True  # no state: nothing to wait for
    view = bn.BinaryView(b"")
    view.analysis_state = bn.AnalysisState.AnalyzeState
    view.update_analysis_and_wait = None  # neither way to wait: go on
    assert adapter.wait_for_analysis(view) is True


def test_the_analysis_state_of_odd_views():
    class Broken:
        @property
        def analysis_progress(self):
            raise RuntimeError("closed")

    assert adapter._analysis_state(Broken()) == ("IdleState", None, None)

    class Odd:
        class analysis_progress:
            state = None
            count = True
            total = "x"

    assert adapter._analysis_state(Odd()) == ("IdleState", None, None)


def test_a_resolution_cancelled_while_waiting_annotates_nothing(registered, monkeypatch):
    pe, _main = basic_pe()
    pe.bv.analysis_state = bn.AnalysisState.AnalyzeState
    pe.bv.update_analysis = lambda: None
    monkeypatch.setattr(adapter, "ANALYSIS_POLL", 0.0)
    monkeypatch.setattr(plugin.ResolveTask, "_is_cancelled", lambda self: True)
    task = plugin.resolve_view(pe.bv)
    assert not task.completed and task.analysis is None and pe.bv.user_symbols == {}
    assert "cancelled while waiting for Binary Ninja's analysis; nothing was annotated" in warnings()


# --------------------------------------------------------------------------- cancelling the annotation pass


def cancel_after(count):
    asked = []

    def cancelled():
        asked.append(True)
        return len(asked) > count

    return cancelled


def test_the_annotation_pass_reports_progress(monkeypatch):
    pe, _main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    progress = []
    monkeypatch.setattr(adapter, "APPLY_PROGRESS_EVERY", 2)
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(),
                                    analysis.registry, progress=progress.append, cancelled=lambda: False)
    total = (len(analysis.result.resolved) + len(analysis.result.unresolved) + len(analysis.result.wrappers)
             + len(analysis.result.stubs) + len(analysis.tables) + len(analysis.result.call_targets))
    assert progress == [f"item {index} of {total}" for index in range(1, total + 1, 2)]
    assert summary.cancelled_after is None and summary.cancel_notice is None
    assert "cancelled" not in summary.describe()


def test_a_cancelled_annotation_pass_keeps_what_it_applied(monkeypatch):
    pe, _main = basic_pe()
    bv = pe.bv
    analysis = adapter.analyze(bv)
    resolved = analysis.result.resolved
    summary = adapter.apply_results(bv, analysis.result, analysis.tables, adapter.ApplyOptions(), analysis.registry,
                                    cancelled=cancel_after(1))
    assert summary.cancelled_after == 1 and summary.planned > 3
    assert summary.outcomes[resolved[0].key].startswith("named global VirtualAlloc")
    assert [summary.outcomes[item.key] for item in resolved[1:]] == ["not applied (cancelled)"] * 2
    assert bv.get_symbol_at(pe.at(0x6000)).name == "VirtualAlloc"
    assert bv.get_symbol_at(pe.at(0x6008)) is None or bv.get_symbol_at(pe.at(0x6008)).name != "VirtualProtect"
    assert bv.undo_transactions == 1  # still one undo step
    applied = json.loads(bv.query_metadata(adapter.METADATA_APPLIED))
    assert applied["globals"] == {f"{pe.at(0x6000):x}": "VirtualAlloc"}  # recorded: Remove Annotations finds it
    assert summary.describe().endswith(f"(cancelled after 1 of {summary.planned} items)")
    assert summary.cancel_notice == (f"annotating was cancelled after 1 of {summary.planned} items; the rest were "
                                     f"not applied (their outcome says 'not applied (cancelled)')")
    assert summary.cancel_notice in warnings()
    assert "api_table_140006000" not in bv.types  # the tables come later


def test_a_cancelled_pass_keeps_the_threshold_reason_of_items_it_did_not_reach():
    pe, _main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    resolved = analysis.result.resolved
    options = adapter.ApplyOptions(min_confidence=1.5)  # every resolution is below the threshold
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, options, analysis.registry,
                                    cancelled=cancel_after(1))
    assert summary.cancelled_after == 1 and len(resolved) == 3
    assert summary.below_threshold == 3  # before: 1 (only the item reached before the cancel)
    assert [summary.outcomes[item.key] for item in resolved] == [
        f"below the confidence threshold ({item.confidence:.2f} < 1.50)" for item in resolved]
    pe2, _main = basic_pe()
    analysis2 = adapter.analyze(pe2.bv)
    summary2 = adapter.apply_results(pe2.bv, analysis2.result, analysis2.tables, adapter.ApplyOptions(),
                                     analysis2.registry, cancelled=cancel_after(1))
    assert summary2.below_threshold == 0  # items above the threshold still say "not applied (cancelled)"
    assert [summary2.outcomes[item.key] for item in analysis2.result.resolved[1:]] == ["not applied (cancelled)"] * 2


@pytest.mark.parametrize("struct_mode, type_call_sites, apply_types", [
    ("off", True, True), ("types", False, True), ("types", True, False), ("off", False, False)])
def test_the_progress_total_counts_only_the_items_the_pass_visits(monkeypatch, struct_mode, type_call_sites,
                                                                  apply_types):
    pe, _main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    result = analysis.result
    assert analysis.tables and result.call_targets  # both would be counted by mistake
    progress = []
    monkeypatch.setattr(adapter, "APPLY_PROGRESS_EVERY", 1)
    options = adapter.ApplyOptions(struct_mode=struct_mode, type_call_sites=type_call_sites,
                                   apply_types=apply_types)
    total = len(result.resolved) + len(result.unresolved) + len(result.wrappers) + len(result.stubs)
    if struct_mode != "off":
        total += len(analysis.tables)
    if type_call_sites and apply_types:
        total += len(result.call_targets)
    adapter.apply_results(pe.bv, result, analysis.tables, options, analysis.registry, progress=progress.append,
                          cancelled=lambda: False)
    assert progress == [f"item {index} of {total}" for index in range(1, total + 1)]  # ends at "N of N"
    pe2, _main = basic_pe()
    analysis2 = adapter.analyze(pe2.bv)
    summary = adapter.apply_results(pe2.bv, analysis2.result, analysis2.tables, options, analysis2.registry,
                                    cancelled=cancel_after(1))
    assert summary.planned == total


@pytest.mark.parametrize("count", range(0, 12))
def test_cancelling_at_any_item_closes_the_undo_group(count):
    pe, _main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    summary = adapter.apply_results(pe.bv, analysis.result, analysis.tables, adapter.ApplyOptions(),
                                    analysis.registry, cancelled=cancel_after(count))
    assert pe.bv.undo_transactions == 1 and summary.errors == 0
    assert set(summary.outcomes) == {item.key for item in analysis.result.resolved}
    if summary.cancelled_after is not None:
        assert summary.cancelled_after == count < summary.planned


def test_a_resolution_cancelled_while_annotating_stores_what_was_applied(registered, monkeypatch):
    pe, _main = basic_pe()
    monkeypatch.setattr(adapter, "APPLY_PROGRESS_EVERY", 1)
    monkeypatch.setattr(plugin.ResolveTask, "_is_cancelled", lambda self: "(item 1 of" in self.progress)
    task = plugin.resolve_view(pe.bv)
    assert task.completed and task.summary.cancelled_after == 1
    assert any(text.startswith("API Typer: annotating 3 resolutions (item 1 of ") for text in task.progress_history)
    document = loads(pe.bv.query_metadata(adapter.METADATA_RESULTS))
    assert document.notices[0] == task.summary.cancel_notice
    assert list(document.outcomes.values()).count("not applied (cancelled)") == 2
    assert document.meta["applied"].endswith(f"(cancelled after 1 of {task.summary.planned} items)")
    (_owner, _title, markdown, _plaintext), = bn.REPORTS
    assert "annotating was cancelled after 1 of" in markdown


def test_an_import_cancelled_while_annotating_says_so(registered, monkeypatch, tmp_path):
    source, _main = basic_pe()
    registered["Resolve APIs"]["action"](source.bv)
    path = tmp_path / "results.json"
    path.write_text(source.bv.query_metadata(adapter.METADATA_RESULTS), encoding="utf-8")
    target, _main = basic_pe()
    bn.REPORTS.clear()
    monkeypatch.setattr(adapter, "APPLY_PROGRESS_EVERY", 1)
    monkeypatch.setattr(plugin._ImportTask, "_is_cancelled", lambda self: "(item 2 of" in self.progress)
    bn.queue_response("get_open_filename_input", str(path))
    task = registered["Apply Results from File..."]["action"](target.bv)
    summary = task.result
    assert summary.cancelled_after == 2
    assert any(text.startswith("API Typer: annotating 3 resolutions from results.json (item 2 of ")
               for text in task.progress_history)
    document = loads(target.bv.query_metadata(adapter.METADATA_RESULTS))
    assert document.notices[0] == summary.cancel_notice
    (_owner, _title, markdown, _plaintext), = bn.REPORTS
    assert "annotating was cancelled after 2 of" in markdown
