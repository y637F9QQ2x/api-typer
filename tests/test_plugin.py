import json

import binaryninja as bn
import pytest

from api_typer import bn_adapter as adapter
from api_typer import plugin
from api_typer.core.serialize import dumps, loads
from api_typer.core.models import Dest, ResolvedAPI
from test_adapter import basic_pe


@pytest.fixture
def registered(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    return {command["name"].split("\\", 1)[1]: command for command in bn.PluginCommand.registered}


def finished(task):
    """What a command that works in a background task produced (the fake runs the task synchronously)."""
    assert isinstance(task, bn.BackgroundTaskThread), task
    assert task.can_cancel and task.started and task.finished
    return task.result


def set_setting(name, value):
    settings = bn.Settings()
    key = f"{plugin.SETTINGS_GROUP}.{name}"
    kind = dict(plugin.SETTINGS)[name]["type"]
    if kind == "boolean":
        assert settings.set_bool(key, value)
    elif kind == "number":
        assert settings.set_double(key, value)
    elif kind == "array":
        assert settings.set_string_list(key, value)
    else:
        return settings.set_string(key, value)
    return True


# --------------------------------------------------------------------------- settings


def test_options_defaults_without_registration():
    options = plugin.Options.from_settings(None)
    assert options == plugin.Options()
    assert options.apply_options == adapter.ApplyOptions()
    assert options.analysis_options.max_wrapper_depth == 4


def test_options_from_settings(registered):
    set_setting("minConfidence", 5.0)
    set_setting("maxWrapperDepth", 99)
    set_setting("renameLocals", False)
    set_setting("namePrefix", "  p_  ")
    set_setting("extraResolvers", ["my_gpa", "bad name", "find:1:-"])
    assert set_setting("structMode", "nonsense") is False  # rejected by the enum
    set_setting("structMode", "apply")
    options = plugin.Options.from_settings(bn.BinaryView(b""))
    assert (options.min_confidence, options.max_wrapper_depth, options.rename_locals) == (1.0, 8, False)
    assert (options.name_prefix, options.struct_mode) == ("p_", "apply")
    assert sorted(options.extra_specs) == ["find", "my_gpa"]
    assert any("api_typer.extraResolvers" in text and "bad name" in text for _level, text, _logger in bn.LOG)
    set_setting("minConfidence", -3.0)
    set_setting("maxWrapperDepth", -1)
    options = plugin.Options.from_settings(None)
    assert (options.min_confidence, options.max_wrapper_depth) == (0.0, 0)


def test_options_tolerate_broken_settings(registered, monkeypatch):
    monkeypatch.setattr(bn.Settings, "get_string", lambda self, key, resource=None: "bogus")
    monkeypatch.setattr(bn.Settings, "get_double", lambda self, key, resource=None: "x")
    monkeypatch.setattr(bn.Settings, "get_integer", lambda self, key, resource=None: (_ for _ in ()).throw(
        RuntimeError("api")))
    options = plugin.Options.from_settings(None)
    assert (options.struct_mode, options.min_confidence, options.max_wrapper_depth) == ("types", 0.6, 4)
    assert options.name_prefix == "bogus"


def test_setting_registration_reports_failures(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin.register()
    assert sum("could not be registered" in text for _level, text, _logger in bn.LOG) == len(plugin.SETTINGS)


# --------------------------------------------------------------------------- resolve commands


def test_resolve_view_command(registered):
    pe, main = basic_pe()
    command = registered["Resolve APIs"]
    assert command["is_valid"](pe.bv)
    task = command["action"](pe.bv)
    assert task.completed and task.finished and task.summary.globals_named == 2
    assert pe.bv.get_symbol_at(pe.at(0x6000)).name == "VirtualAlloc"
    (owner, title, markdown, plaintext), = bn.REPORTS
    assert owner is pe.bv and title == "API Typer: loader.exe"
    assert "## Resolved APIs" in markdown and "sub\\_140001000 (0x140001000)" in markdown
    assert "Functions scanned: 1 (5 calls, 1 rounds)" in markdown and "kernel32!VirtualAlloc" in plaintext
    stored = loads(pe.bv.query_metadata(adapter.METADATA_RESULTS))
    assert len(stored.resolved) == 3 and stored.meta["scope"] == "binary" and stored.meta["functions"] == 1
    assert any("loader.exe: 3 resolved" in text for _level, text, _logger in bn.LOG)
    assert task.progress_history[-1].startswith("API Typer: annotating 3 resolutions")


def test_resolve_function_command_without_report(registered):
    set_setting("showReport", False)
    pe, main = basic_pe()
    task = registered["Resolve APIs in Current Function"]["action"](pe.bv, main)
    assert task.completed and bn.REPORTS == []
    assert loads(pe.bv.query_metadata(adapter.METADATA_RESULTS)).meta["scope"] == "function sub_140001000 at " \
                                                                                  "0x140001000"
    assert registered["Resolve APIs in Current Function"]["is_valid"](pe.bv, main)


def test_cancelled_and_truncated_runs(registered, monkeypatch):
    pe, _main = basic_pe()
    real = adapter.analyze

    def cancelled(bv, **kwargs):
        analysis = real(bv, **kwargs)
        analysis.cancelled = True
        return analysis

    monkeypatch.setattr(adapter, "analyze", cancelled)
    task = plugin.resolve_view(pe.bv)
    assert not task.completed and pe.bv.user_symbols == {}
    assert any("cancelled; nothing was annotated" in text for _level, text, _logger in bn.LOG)

    def truncated(bv, **kwargs):
        analysis = real(bv, **kwargs)
        analysis.truncated = True
        return analysis

    monkeypatch.setattr(adapter, "analyze", truncated)
    assert plugin.resolve_view(pe.bv).completed
    assert any("limit reached" in text for _level, text, _logger in bn.LOG)


def test_task_reports_its_own_cancellation():
    pe, _main = basic_pe()
    task = plugin.ResolveTask(pe.bv, options=plugin.Options())
    task.cancel()
    task.start()
    assert task.analysis.cancelled and not task.completed


# --------------------------------------------------------------------------- picker


def test_name_pointer_picker(registered):
    pe, _main = basic_pe()
    bn.queue_response("get_text_line_input", b"valloc")
    bn.queue_response("get_choice_input", 0)
    assert finished(registered["Name Pointer as API..."]["action"](pe.bv, pe.at(0x6600))) == "VirtualAlloc"
    assert pe.bv.get_symbol_at(pe.at(0x6600)).name == "VirtualAlloc"
    (_name, (prompt, title, choices)), = [p for p in bn.PROMPTS if p[0] == "get_choice_input"]
    assert choices[0].startswith("VirtualAlloc  (") and len(choices) <= plugin.PICKER_RESULTS
    assert title == "API Typer" and "valloc" in prompt


def test_name_pointer_cancel_paths(registered):
    pe, _main = basic_pe()
    action = registered["Name Pointer as API..."]["action"]
    assert action(pe.bv, pe.at(0x6600)) is None  # no text entered: no task is started
    bn.queue_response("get_text_line_input", b"zzzzqqqq")
    assert finished(action(pe.bv, pe.at(0x6600))) is None
    assert any("No known API matches 'zzzzqqqq'" in text for _level, text, _logger in bn.LOG)
    bn.STATE["ui"] = True
    bn.queue_response("get_text_line_input", b"qqqqzzzz")
    assert finished(action(pe.bv, pe.at(0x6600))) is None and bn.MESSAGES
    bn.queue_response("get_text_line_input", b"sleep")
    bn.queue_response("get_choice_input", None)
    assert finished(action(pe.bv, pe.at(0x6600))) is None and pe.bv.user_symbols == {}


# --------------------------------------------------------------------------- stored results


def test_show_last_report(registered):
    pe, _main = basic_pe()
    show = registered["Show Last Report"]["action"]
    assert finished(show(pe.bv)) is None
    assert any("No results stored yet" in text for _level, text, _logger in bn.LOG)
    registered["Resolve APIs"]["action"](pe.bv)
    bn.REPORTS.clear()
    markdown = finished(show(pe.bv))
    assert markdown.startswith("# API Typer: last results for loader.exe")
    # the re-shown report has the same header lines as the original one
    assert "- Scope: binary" in markdown and "## Pointer tables" in markdown
    assert "- Functions scanned: 1 (5 calls, 1 rounds)" in markdown and "- Applied: " in markdown
    assert bn.REPORTS[0][1] == "API Typer: last results for loader.exe"
    pe.bv.store_metadata(adapter.METADATA_RESULTS, '{"format": "api-typer-results", "version": 9}')
    assert finished(show(pe.bv)) is None
    assert any(level == "error" and "written by a newer version of API Typer" in text and "version 9" in text
               for level, text, _logger in bn.LOG)
    pe.bv.store_metadata(adapter.METADATA_RESULTS, '{"format": "api-typer-results", "version": 0}')
    assert finished(show(pe.bv)) is None
    assert any(level == "error" and "damaged" in text and "version 0" in text for level, text, _logger in bn.LOG)


def test_export_results(registered, tmp_path):
    pe, _main = basic_pe()
    export = registered["Export Results..."]["action"]
    assert finished(export(pe.bv)) is None
    registered["Resolve APIs"]["action"](pe.bv)
    assert finished(export(pe.bv)) is None  # dialog cancelled
    target = tmp_path / "out"
    bn.queue_response("get_save_filename_input", str(target))
    path = finished(export(pe.bv))
    assert path == str(target) + ".json"
    assert loads((tmp_path / "out.json").read_text(encoding="utf-8")).resolved == \
        loads(pe.bv.query_metadata(adapter.METADATA_RESULTS)).resolved
    bn.queue_response("get_save_filename_input", str(tmp_path / "second.JSON"))
    assert finished(export(pe.bv)).endswith("second.JSON")
    pe.bv.store_metadata(adapter.METADATA_RESULTS, "{broken")
    assert finished(export(pe.bv)) is None
    assert any(level == "error" and "damaged" in text for level, text, _logger in bn.LOG)


def test_import_results(registered, tmp_path, monkeypatch):
    pe, _main = basic_pe()
    apply_file = registered["Apply Results from File..."]["action"]
    assert apply_file(pe.bv) is None  # no file chosen: no task is started
    document = tmp_path / "results.json"
    document.write_text(dumps([ResolvedAPI(1, "VirtualAlloc", "kernel32", 1.0, Dest.global_(pe.at(0x6700))),
                               ResolvedAPI(2, "VirtualFree", "kernel32", 1.0, Dest.global_(pe.at(0x6708)))]),
                        encoding="utf-8")
    bn.queue_response("get_open_filename_input", str(document))
    summary = finished(apply_file(pe.bv))
    assert summary.globals_named == 2 and summary.structs_defined == 1
    assert pe.bv.get_symbol_at(pe.at(0x6708)).name == "VirtualFree"
    assert loads(pe.bv.query_metadata(adapter.METADATA_RESULTS)).meta["scope"] == "imported from results.json"
    broken = tmp_path / "broken.json"
    broken.write_text(json.dumps({"format": "api-typer-results", "version": 1, "resolved": [{"call_site": -1}]}))
    bn.queue_response("get_open_filename_input", str(broken))
    assert finished(apply_file(pe.bv)) is None
    bn.queue_response("get_open_filename_input", str(tmp_path / "missing.json"))
    assert finished(apply_file(pe.bv)) is None
    monkeypatch.setattr(plugin, "MAX_DOCUMENT_BYTES", 10)
    bn.queue_response("get_open_filename_input", str(document))
    assert finished(apply_file(pe.bv)) is None
    errors = [text for level, text, _logger in bn.LOG if level == "error" and text.startswith("Cannot use")]
    assert len(errors) == 3 and "larger than 10 bytes" in errors[-1]


def test_command_failures_are_reported_in_the_ui(registered, monkeypatch):
    bn.STATE["ui"] = True
    monkeypatch.setattr(adapter, "load_results", lambda bv: (_ for _ in ()).throw(RuntimeError("kaboom")))
    task = registered["Show Last Report"]["action"](bn.BinaryView(b""))
    assert finished(task) is None and task.error == "kaboom"
    assert bn.MESSAGES[-1][1] == "kaboom (details in the log)"
    assert registered["Show Last Report"]["is_valid"](None) is False
    assert registered["Name Pointer as API..."]["is_valid"](bn.BinaryView(b""), "0x10") is False


def test_storing_results_may_fail_without_losing_the_run(registered, monkeypatch):
    pe, _main = basic_pe()
    monkeypatch.setattr(adapter, "store_document", lambda *args, **kwargs: (_ for _ in ()).throw(
        RuntimeError("metadata full")))
    task = plugin.resolve_view(pe.bv)
    assert task.completed and bn.REPORTS and pe.bv.get_symbol_at(pe.at(0x6000)).name == "VirtualAlloc"
    assert any("could not store the results in the view: metadata full" in text for _level, text, _logger in bn.LOG)
