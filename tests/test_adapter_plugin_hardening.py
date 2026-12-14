"""Regression tests: cancellation reaches the resolver, copy cycles, address lookups on the UI thread,
dlsym platforms, results files that are no regular files, and stored results that cannot be written."""

import types

import binaryninja as bn

from api_typer import bn_adapter as adapter
from api_typer import plugin
from api_typer.core import resolver
from api_typer.core.errors import LimitError
from api_typer.core.models import Dest, ResolvedAPI
from api_typer.core.serialize import MAX_META_KEYS, ResultDocument, dump_document, loads
from test_adapter import basic_pe
from test_plugin import finished, registered  # noqa: F401  (fixture)


# --------------------------------------------------------------------------- cancellation


def test_analyze_does_not_resolve_after_a_cancel_during_the_scan(monkeypatch):
    pe, _main = basic_pe()
    state = {"cancel": False}
    real_calls = adapter._FunctionScanner.calls

    def scan_then_cancel(self):
        found = real_calls(self)
        state["cancel"] = True  # Cancel pressed while the last function was scanned
        return found

    resolves = []
    real_resolve = adapter.ResolutionEngine.resolve
    monkeypatch.setattr(adapter._FunctionScanner, "calls", scan_then_cancel)
    monkeypatch.setattr(adapter.ResolutionEngine, "resolve",
                        lambda self, *args, **kwargs: resolves.append(1) or real_resolve(self, *args, **kwargs))
    analysis = adapter.analyze(pe.bv, cancelled=lambda: state["cancel"])
    assert analysis.cancelled and resolves == [] and analysis.tables == []


def test_analyze_stops_a_resolve_that_is_cancelled_while_it_runs(monkeypatch):
    pe, _main = basic_pe()
    state = {"cancel": False}
    real_detect = resolver.ResolutionEngine._detect_wrappers

    def detect_then_cancel(self, ctx):
        state["cancel"] = True  # Cancel pressed during the resolver's first pass
        return real_detect(self, ctx)

    monkeypatch.setattr(resolver.ResolutionEngine, "_detect_wrappers", detect_then_cancel)
    analysis = adapter.analyze(pe.bv, cancelled=lambda: state["cancel"])
    assert analysis.cancelled and analysis.result.resolved == () and analysis.tables == []
    monkeypatch.undo()
    assert len(adapter.analyze(pe.bv).result.resolved) == 3


# --------------------------------------------------------------------------- Name Pointer as API


def test_pointer_target_survives_a_copy_cycle(monkeypatch):
    pe, _main = basic_pe()
    func = pe.function(0x1100)
    il = func.il
    il.set_var(pe.at(0x1104), "v1", il.var("v2"))
    il.set_var(pe.at(0x1108), "v2", il.var("v1"))
    il.store(pe.at(0x110C), il.add(il.const_ptr(pe.at(0x6100)), il.var("v1")), il.const(0))
    depth = []
    real = adapter._FunctionScanner._scaled_index
    monkeypatch.setattr(adapter._FunctionScanner, "_scaled_index",
                        lambda self, *args: depth.append(1) or real(self, *args))
    target, problem = adapter.pointer_target(pe.bv, pe.at(0x110C))
    assert target is not None or problem
    # before: v1 -> v2 -> v1 ... until the recursion limit (a RecursionError, swallowed or not)
    assert len(depth) <= adapter.MAX_EXPR_DEPTH + 2


def _no_walk(monkeypatch):
    def walked(self):
        raise AssertionError("the whole function was walked")

    monkeypatch.setattr(bn.MediumLevelILFunction, "instructions", property(walked))


def test_pointer_target_looks_up_the_instructions_at_the_address(monkeypatch):
    pe, _main = basic_pe()
    _no_walk(monkeypatch)  # before: every MLIL instruction of the function was wrapped on the UI thread
    target, problem = adapter.pointer_target(pe.bv, pe.at(0x1018))
    assert target is not None and target.address == pe.at(0x6000), problem


def test_pointer_target_uses_the_llil_mapping_and_falls_back_to_a_walk(monkeypatch):
    pe, main = basic_pe()
    store = next(instr for instr in main.mlil.instructions if instr.address == pe.at(0x1018))
    monkeypatch.setattr(bn.MediumLevelILFunction, "get_instruction_start", lambda self, addr, arch=None: None)
    main.get_llils_at = lambda addr, arch=None: [types.SimpleNamespace(mlils=[store])] \
        if addr == pe.at(0x1018) else []
    assert adapter.pointer_target(pe.bv, pe.at(0x1018))[0].address == pe.at(0x6000)
    del main.get_llils_at
    assert adapter.pointer_target(pe.bv, pe.at(0x1018))[0] is None  # no instruction at the address
    monkeypatch.undo()
    monkeypatch.delattr(bn.MediumLevelILFunction, "get_instruction_start")
    assert adapter.pointer_target(pe.bv, pe.at(0x1018))[0].address == pe.at(0x6000)  # walked


# --------------------------------------------------------------------------- platforms


def test_platform_family_tells_freebsd_and_android_apart():
    pe, _main = basic_pe()
    for name, family in (("freebsd-x86_64", "freebsd"), ("android-armv7", "android"),
                         ("linux-armv7", "linux")):
        pe.bv.platform = bn.Platform(name)
        assert adapter.platform_family(pe.bv) == family
    interp = pe.string("/system/bin/linker")
    pe.bv.sections[".interp"] = bn.Section(".interp", interp, 19)
    assert adapter.platform_family(pe.bv) == "android"  # bionic's dynamic linker
    glibc = pe.string("/lib/ld-linux-armhf.so.3")
    pe.bv.sections[".interp"] = bn.Section(".interp", glibc, 25)
    assert adapter.platform_family(pe.bv) == "linux"
    pe.bv.sections[".interp"] = bn.Section(".interp", glibc, 0)
    assert adapter.platform_family(pe.bv) == "linux"
    pe.bv.sections = None
    assert adapter.platform_family(pe.bv) == "linux"


# --------------------------------------------------------------------------- results files and storage


def test_import_refuses_a_path_that_is_not_a_regular_file(registered, tmp_path):  # noqa: F811
    pe, _main = basic_pe()
    bn.queue_response("get_open_filename_input", str(tmp_path))  # a directory; a FIFO or /dev/zero alike
    assert finished(registered["Apply Results from File..."]["action"](pe.bv)) is None
    assert any("is not a regular file" in text for _level, text, _logger in bn.LOG)


def _foreign_meta():
    return {f"k{index:02d}": index for index in range(MAX_META_KEYS)}


def test_import_of_a_file_with_the_most_meta_keys_is_stored(registered, tmp_path):  # noqa: F811
    pe, _main = basic_pe()
    path = tmp_path / "many.json"
    resolved = (ResolvedAPI(1, "VirtualAlloc", "kernel32", 1.0, Dest.global_(pe.at(0x6700))),)
    path.write_text(dump_document(ResultDocument(resolved, (), (), _foreign_meta())), encoding="utf-8")
    bn.queue_response("get_open_filename_input", str(path))
    assert finished(registered["Apply Results from File..."]["action"](pe.bv)).globals_named == 1
    stored = loads(pe.bv.query_metadata(adapter.METADATA_RESULTS))  # the LimitError left nothing before
    assert stored.meta["scope"] == "imported from many.json" and len(stored.meta) <= MAX_META_KEYS
    assert not any("could not store the results" in text for _level, text, _logger in bn.LOG)


def test_function_run_merges_into_results_with_the_most_meta_keys(registered):  # noqa: F811
    pe, main = basic_pe()
    adapter.store_document(pe.bv, ResultDocument((), (), (), _foreign_meta()))
    task = registered["Resolve APIs in Current Function"]["action"](pe.bv, main)
    assert task.completed
    stored = loads(pe.bv.query_metadata(adapter.METADATA_RESULTS))
    assert "updated" in stored.meta and len(stored.resolved) == 3 and len(stored.meta) <= MAX_META_KEYS


def test_results_too_large_to_store_do_not_leave_older_ones_behind(registered, monkeypatch):  # noqa: F811
    pe, _main = basic_pe()
    assert plugin.resolve_view(pe.bv).completed
    assert adapter.METADATA_RESULTS in pe.bv.metadata

    def too_large(*_args, **_kwargs):
        raise LimitError("results document larger than 16777216 bytes")

    monkeypatch.setattr(adapter, "store_document", too_large)
    assert plugin.resolve_view(pe.bv).completed
    assert adapter.METADATA_RESULTS not in pe.bv.metadata  # before: the previous run stayed as the latest
    assert any("could not be stored in the view" in text for _level, text, _logger in bn.LOG)
    pe.bv.remove_metadata = None  # a view that cannot remove metadata: logged, never raised
    adapter.clear_results(pe.bv)
    assert any("cannot remove" in text for _level, text, _logger in bn.LOG)
