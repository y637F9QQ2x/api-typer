"""Show Last Report repeats the run's report; the Hash libraries setting; README statements that the code backs."""

from pathlib import Path

import binaryninja as bn

from api_typer import bn_adapter as adapter
from api_typer import plugin
from api_typer.core.serialize import ResultDocument, dump_document, loads
from test_adapter import basic_pe
from test_adapter_apply_ext import context_pe
from test_adapter_heuristics import hash_pe
from test_plugin import finished, registered, set_setting  # noqa: F401  (fixture)
from views import FakePE

README = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")


def stored(pe):
    return loads(pe.bv.query_metadata(adapter.METADATA_RESULTS))


def wrapper_pe():
    pe = FakePE()
    gpa = pe.iat("GetProcAddress")
    wrapper = pe.function(0x2000, params=["arg1"])
    wrapper.il.tailcall(pe.at(0x2004), wrapper.il.imp(gpa), [wrapper.il.const(0), wrapper.il.var("arg1")])
    caller = pe.function(0x3000)
    caller.il.call(pe.at(0x3004), caller.il.const_ptr(wrapper.start), [caller.il.const_ptr(pe.string("Sleep"))])
    return pe


def test_last_report_repeats_the_warnings_of_an_incomplete_run(registered, monkeypatch):
    pe = wrapper_pe()
    monkeypatch.setattr(adapter, "MAX_ROUNDS", 1)
    monkeypatch.setattr(adapter, "WALKER_BUDGET", -1.0)
    registered["Resolve APIs"]["action"](pe.bv)
    (_owner, _title, after_run, _plain), = bn.REPORTS
    warnings = [line for line in after_run.splitlines() if line.startswith("- Warning:")]
    assert len(warnings) == 2 and "widening stopped after 1 rounds" in warnings[0]
    assert "search for hand-written resolvers stopped" in warnings[1]
    assert len(stored(pe).notices) == 2
    markdown = finished(registered["Show Last Report"]["action"](pe.bv))
    assert [line for line in markdown.splitlines() if line.startswith("- Warning:")] == warnings
    plaintext = bn.REPORTS[-1][3]
    assert sum(line.startswith("Warning: ") for line in plaintext.splitlines()) == 2


def test_last_report_repeats_the_truncation_notice(registered, monkeypatch):
    pe = wrapper_pe()
    original = adapter.analyze

    def limited(bv, **kwargs):
        options = kwargs.pop("options")
        return original(bv, options=adapter.dataclasses.replace(options, max_functions=1), **kwargs)

    monkeypatch.setattr(adapter, "analyze", limited)
    registered["Resolve APIs"]["action"](pe.bv)
    assert any("results are incomplete" in notice for notice in stored(pe).notices)
    assert "results are incomplete" in finished(registered["Show Last Report"]["action"](pe.bv))


def test_run_notices_add_the_truncation_line_once():
    analysis = adapter.Analysis(adapter.ResolutionResult(), [], adapter.VariableRegistry(), functions=7,
                                truncated=True)
    assert plugin._run_notices(analysis) == ["the scan stopped after 7 functions (limit reached); the results are "
                                             "incomplete"]
    analysis.notices.append("the scan stopped after 7 functions (limit reached: 7); the results are incomplete")
    assert len(plugin._run_notices(analysis)) == 1


def test_last_report_repeats_the_no_resolver_guidance(registered):
    pe = FakePE()
    pe.function(0x1000)
    registered["Resolve APIs"]["action"](pe.bv)
    assert stored(pe).guidance == (plugin.NO_SEEDS_GUIDANCE,)
    markdown = finished(registered["Show Last Report"]["action"](pe.bv))
    assert "No calls to a known resolution API" in markdown and "Treat Function as Resolver..." in markdown
    function_run = basic_pe()
    registered["Resolve APIs in Current Function"]["action"](function_run[0].bv, function_run[1])
    assert stored(function_run[0]).guidance == ()  # only whole-binary runs without resolvers give it


def test_last_report_shows_the_tables_of_the_run(registered):
    pe, _main, _init_k32, _init_ntdll = context_pe()
    registered["Resolve APIs"]["action"](pe.bv)
    after_run = bn.REPORTS[-1][2]
    assert after_run.count("```c") == 1 and "NtClose" in after_run.split("```c")[1]
    document = stored(pe)
    assert len(document.aliases) == 2
    assert (document.meta["table_min_entries"], document.meta["table_max_gap"]) == (2, 2)
    set_setting("tableMinEntries", 5)  # changed after the run
    markdown = finished(registered["Show Last Report"]["action"](pe.bv))
    assert markdown.split("## Pointer tables", 1)[1] == after_run.split("## Pointer tables", 1)[1]
    pe2, _main = basic_pe()
    registered["Resolve APIs"]["action"](pe2.bv)  # stored with tableMinEntries = 5: no global table
    assert "## Pointer tables" not in finished(registered["Show Last Report"]["action"](pe2.bv))


def test_documents_without_table_settings_use_the_current_ones(registered):
    pe, main = basic_pe()
    analysis = adapter.analyze(pe.bv)
    pe.bv.store_metadata(adapter.METADATA_RESULTS, dump_document(ResultDocument(
        analysis.result.resolved, meta={"scope": "binary", "table_min_entries": True, "table_max_gap": 99})))
    assert "## Pointer tables" in finished(registered["Show Last Report"]["action"](pe.bv))
    set_setting("tableMinEntries", 3)
    assert "## Pointer tables" not in finished(registered["Show Last Report"]["action"](pe.bv))


def test_imports_keep_the_report_sections(registered, tmp_path):
    pe, _main, _init_k32, _init_ntdll = context_pe()
    registered["Resolve APIs"]["action"](pe.bv)
    document = stored(pe)
    path = tmp_path / "results.json"
    path.write_text(dump_document(ResultDocument(document.resolved, document.wrappers, document.unresolved,
                                                 document.meta, notices=("incomplete",), aliases=document.aliases)),
                    encoding="utf-8")
    fresh, _main, _a, _b = context_pe()
    bn.queue_response("get_open_filename_input", str(path))
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.YesButton)
    registered["Apply Results from File..."]["action"](fresh.bv)
    report = bn.REPORTS[-1][2]
    assert "- Warning: incomplete" in report and report.count("```c") == 1
    imported = stored(fresh)
    assert imported.notices == ("incomplete",) and imported.aliases == document.aliases


def test_hash_libraries_setting_and_report_line(registered):
    set_setting("hashLibraries", ["amsi.dll", " ", "amsi.dll", "dbgcore"])
    options = plugin.Options.from_settings(None)
    assert options.hash_libraries == ("amsi.dll", "dbgcore")
    assert options.analysis_options.hash_libraries == ("amsi.dll", "dbgcore")
    pe, _specs = hash_pe()
    set_setting("extraResolvers", ["name=by_hash, role=hash, hash=1, algo=ror13"])
    registered["Resolve APIs"]["action"](pe.bv)
    document = stored(pe)
    assert [item.qualified_name for item in document.resolved] == ["amsi!AmsiScanBuffer"]
    assert document.meta["hash_library_count"] == 3
    line = ("Hashes matched against the export names of 3 type libraries: amsi.dll, dbgcore.dll, kernel32.dll "
            "(Settings > API Typer > Hash libraries adds others)")
    assert f"- {line}" in bn.REPORTS[-1][2].replace("\\", "")
    assert line in finished(registered["Show Last Report"]["action"](pe.bv)).replace("\\", "")
    assert plugin._hash_line({"hash_library_count": 1}) == ("Hashes matched against the export names of 1 type "
                                                             "library (Settings > API Typer > Hash libraries adds "
                                                             "others)")
    assert plugin._hash_line({"hash_library_count": True}) is None and plugin._hash_line({}) is None


def test_settings_and_readme_describe_the_real_behaviour():
    settings = dict(plugin.SETTINGS)
    description = settings["hashLibraries"]["description"]
    assert all(name in description for name in adapter.PICKER_LIBRARIES)
    assert f"{len(adapter.PICKER_LIBRARIES)} common" in README.replace("\n", " ")
    flat = README.replace("\n  ", " ").replace("\n", " ")
    for name in adapter.PICKER_LIBRARIES:
        assert f"`{name.removesuffix('.dll')}`" in flat, name
    assert "api_typer.hashLibraries" in README
    assert "sub_401000" in settings["renameWrappers"]["description"]
    assert "default name `sub_<address>`" in flat
    assert "the same report as after the run, with its warnings" in flat
    assert "a fingerprint recorded when API Typer set them" in flat
    assert "gs:[0x60]" in flat
