"""Engineering rules: a pure, stdlib-only core and relative imports everywhere in the package."""

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "api_typer"
CORE = PACKAGE / "core"
CORE_FILES = sorted(CORE.glob("*.py"))
PACKAGE_FILES = sorted(PACKAGE.rglob("*.py"))
STDLIB = set(getattr(sys, "stdlib_module_names", ())) or {
    "__future__", "bisect", "dataclasses", "json", "math", "re", "types", "typing", "string", "enum"}


def imports(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield 0, alias.name, node
        elif isinstance(node, ast.ImportFrom):
            yield node.level, node.module or "", node


def test_core_files_exist():
    names = {path.name for path in CORE_FILES}
    assert {"models.py", "normalizer.py", "resolver.py", "struct_builder.py", "fuzzy_rank.py", "reader.py",
            "errors.py", "serialize.py"} <= names


@pytest.mark.parametrize("path", CORE_FILES, ids=lambda path: path.name)
def test_core_imports_only_the_standard_library(path):
    for level, module, _node in imports(path):
        if level:
            assert level == 1, f"{path.name}: core modules import only from the core package"
            continue
        top = module.partition(".")[0]
        assert top != "binaryninja", f"{path.name} imports binaryninja"
        assert top in STDLIB, f"{path.name} imports the non-stdlib module {module}"


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=lambda path: str(path.relative_to(ROOT)))
def test_package_imports_are_relative(path):
    for level, module, _node in imports(path):
        if not level:
            assert module.partition(".")[0] != "api_typer", f"{path} uses an absolute import of the package"


@pytest.mark.parametrize("path", CORE_FILES, ids=lambda path: path.name)
def test_core_has_no_mutable_module_state(path):
    """Module-level names bound to dict/list/set displays must be private build inputs, never public state."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        mutable = isinstance(value, (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp))
        for target in targets:
            if mutable and isinstance(target, ast.Name):
                assert target.id.startswith("_"), f"{path.name}: public mutable module state {target.id}"
            if isinstance(node, ast.Global):  # pragma: no cover - ast.Global is not an assignment
                raise AssertionError


def test_no_global_statements_in_core():
    for path in CORE_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        assert not [node for node in ast.walk(tree) if isinstance(node, ast.Global)], path.name


def test_private_tables_are_exposed_read_only():
    from api_typer.core import normalizer, ordinals, specs

    for table in (normalizer.ALIAS_TABLE, ordinals.KNOWN_ORDINALS, specs._SPECS_BY_NAME):
        with pytest.raises(TypeError):
            table["x"] = "y"  # type: ignore[index]
    assert isinstance(specs.BUILTIN_SPECS, tuple)


def test_no_dangerous_calls_anywhere():
    banned = {"eval", "exec", "compile", "__import__"}
    for path in PACKAGE_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in banned, f"{path}: {node.func.id}()"
        for _level, module, _node in imports(path):
            assert module.partition(".")[0] not in {"subprocess", "socket", "urllib", "http", "pickle",
                                                    "marshal", "ctypes"}, f"{path} imports {module}"
