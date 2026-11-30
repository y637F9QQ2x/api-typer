"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_COMMANDS = {
    "API Typer\\Resolve APIs": "view",
    "API Typer\\Resolve APIs in Current Function": "function",
    "API Typer\\Name Pointer as API...": "address",
    "API Typer\\Treat Function as Resolver...": "function",
    "API Typer\\Show Last Report": "view",
    "API Typer\\Export Results...": "view",
    "API Typer\\Apply Results from File...": "view",
    "API Typer\\Remove Annotations...": "view",
}
EXPECTED_SETTINGS = {"minConfidence", "renameGlobals", "renameLocals", "applyTypes", "addComments", "structMode",
                     "maxWrapperDepth", "namePrefix", "extraResolvers", "showReport", "typeCallSites", "addTags",
                     "renameWrappers", "tableMaxGap", "tableMinEntries", "ordinalFile", "detectCustomResolvers",
                     "hashLibraries"}


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [key for key in sys.modules if key == name or key.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    registered = {command["name"]: command["kind"] for command in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert all(callable(command["action"]) and callable(command["is_valid"])
               for command in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.api_typer.plugin"]
    assert sys.modules[f"{name}.api_typer.bn_adapter"] is plugin.adapter
    assert f"{name}.api_typer.core.resolver" in sys.modules  # relative imports resolved inside the package
    settings = bn.Settings()
    assert {key.split(".", 1)[1] for key in settings.keys() if key.startswith("api_typer.")} == EXPECTED_SETTINGS


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.api_typer.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.api_typer.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.api_typer.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_wrappers_are_safe(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {command["name"]: command for command in bn.PluginCommand.registered}
    resolve = commands["API Typer\\Resolve APIs"]
    assert resolve["is_valid"](None) is False and resolve["is_valid"](bn.BinaryView(b"")) is True
    by_function = commands["API Typer\\Resolve APIs in Current Function"]
    assert by_function["is_valid"](None, None) is False
    picker = commands["API Typer\\Name Pointer as API..."]
    assert picker["is_valid"](bn.BinaryView(b"\0" * 16, start=0x1000), 0x1000) is True
    assert picker["is_valid"](bn.BinaryView(b""), 0x1000) is False  # not an address of the view
    assert picker["is_valid"](bn.BinaryView(b""), None) is False
    assert by_function["action"](bn.BinaryView(b""), None) is None  # the failure is logged, not raised
    assert any(level == "error" and "resolve_function failed" in text for level, text, _logger in bn.LOG)
    adapter = sys.modules[f"{name}.api_typer.bn_adapter"]
    original = adapter.analyze
    adapter.analyze = lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("analysis exploded"))
    try:
        task = resolve["action"](bn.BinaryView(b""))  # fails inside the background task, which logs it
    finally:
        adapter.analyze = original
    assert task is not None and not task.completed and task.finished
    assert any(level == "error" and "API resolution failed" in text and "analysis exploded" in text
               for level, text, _logger in bn.LOG)
