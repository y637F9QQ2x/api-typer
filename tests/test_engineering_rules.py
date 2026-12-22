"""Static checks of the repository's engineering rules (no plugin code is executed)."""

from __future__ import annotations

import ast
import io
import os
import sys
import tokenize
import unicodedata

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "api_typer")


def _python_files(base: str) -> list:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = sorted(name for name in subdirectories if name not in ("__pycache__", ".pytest_cache"))
        found.extend(os.path.join(directory, name) for name in sorted(files) if name.endswith(".py"))
    return found


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))
BN_FILES = {os.path.join(PACKAGE, name) for name in ("bn_adapter.py", "plugin.py")}
CORE_MODULES = ("errors", "fuzzy_rank", "hashes", "models", "normalizer", "ordinals", "reader", "report", "resolver",
                "serialize", "specs", "struct_builder")


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list:
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.extend((0, alias.name, []) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


def test_the_required_layout_exists():
    names = {_rel(path) for path in PACKAGE_FILES}
    assert {"__init__.py", "api_typer/__init__.py", "api_typer/bn_adapter.py", "api_typer/plugin.py",
            "api_typer/core/__init__.py"} | {f"api_typer/core/{m}.py" for m in CORE_MODULES} <= names
    tests = {_rel(path) for path in TEST_FILES}
    assert {"tests/conftest.py", "tests/fake_binaryninja/binaryninja/__init__.py", "tests/test_adapter.py",
            "tests/test_plugin.py", "tests/test_manifest.py", "tests/test_registration.py",
            "tests/test_core_fuzz.py", "tests/test_api_conformance.py"} <= tests
    for module in CORE_MODULES:
        if module != "errors":  # several modules share a test file (test_core_ordinals_specs.py)
            assert any(name.startswith("tests/test_core_") and module in name for name in tests), module


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_imports_only_the_standard_library(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            assert level == 1, f"{_rel(path)}: core modules import only their siblings"
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names, f"{_rel(path)} imports the non-stdlib module {module}"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_never_mentions_binaryninja_imports(path):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    assert "import binaryninja" not in source and "from binaryninja" not in source


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_package_imports_are_relative(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "api_typer", f"{_rel(path)} imports its own package absolutely"
        if top == "binaryninja":
            assert path in BN_FILES, f"{_rel(path)} must not import binaryninja"
        else:
            assert top != "binaryninjaui", f"{_rel(path)} must not import binaryninjaui"
            assert top in sys.stdlib_module_names, f"{_rel(path)} imports {module}"


def test_entry_point_has_the_required_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == "api_typer.plugin"
    assert [(alias.name, alias.asname) for alias in first.names] == [("register", "_r")]
    call = handler.body[1]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call) and call.value.func.id == "_r"
    (except_handler,) = handler.handlers
    assert isinstance(except_handler.type, ast.Name) and except_handler.type.id == "ImportError"
    assert except_handler.name == "_exc" and isinstance(except_handler.body[0], ast.If)  # only a missing BN passes


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {"subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "xmlrpc",
                     "requests", "pickle", "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "asyncio"}
DANGEROUS_OS = {"system", "popen", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp",
                "spawnvpe", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
                "startfile", "fork", "forkpty", "remove", "unlink"}


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_network_or_telemetry(path):
    tree = _tree(path)
    for level, module, _ in _imports(tree):
        assert level or module.split(".")[0] not in DANGEROUS_MODULES, f"{_rel(path)} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in DANGEROUS_CALLS, f"{_rel(path)}:{node.lineno} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                if func.value.id == "os":
                    assert func.attr not in DANGEROUS_OS, f"{_rel(path)}:{node.lineno} calls os.{func.attr}"
                if func.value.id == "importlib":
                    assert func.attr != "import_module", f"{_rel(path)}:{node.lineno}"


def _aliased_violations(tree: ast.AST) -> list:
    """Forbidden calls reached through an alias: ``import os as o; o.system()``, ``from os import system as s``,
    ``import importlib as il; il.import_module()``, ``from builtins import eval as e`` (``(line, text)`` pairs)."""
    modules = {}  # local name -> module it is bound to
    functions = {}  # local name -> "module.function" it is bound to
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else \
                    alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            for alias in node.names:
                functions[alias.asname or alias.name] = f"{node.module}.{alias.name}"
                modules.setdefault(alias.asname or alias.name, f"{node.module}.{alias.name}")
    forbidden = {f"os.{name}" for name in DANGEROUS_OS} | {"importlib.import_module"} | \
        {f"builtins.{name}" for name in DANGEROUS_CALLS}
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        target = None
        if isinstance(func, ast.Name) and func.id in functions:
            target = functions[func.id]
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in modules:
            target = f"{modules[func.value.id]}.{func.attr}"
        if target in forbidden:
            found.append((node.lineno, target))
    return found


def test_the_alias_check_finds_forbidden_calls_through_aliases():
    source = ("import os as o\nfrom os import system as s\nimport importlib as il\nfrom importlib import "
              "import_module as im\nfrom builtins import eval as e\nimport os.path\n"
              "o.system('x')\ns('x')\nil.import_module('x')\nim('x')\ne('1')\nos.unlink('x')\n"
              "o.path.join('a')\nprint(o.getcwd())\n")
    assert [target for _line, target in _aliased_violations(ast.parse(source))] == [
        "os.system", "os.system", "importlib.import_module", "importlib.import_module", "builtins.eval",
        "os.unlink"]


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_forbidden_calls_through_aliases(path):
    assert _aliased_violations(_tree(path)) == [], _rel(path)


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_does_no_file_io(path):
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id != "open", f"{_rel(path)}:{node.lineno} opens a file"
        if isinstance(node, ast.Attribute):
            assert node.attr not in ("write_text", "write_bytes", "read_text", "read_bytes", "mkdir"), _rel(path)


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_has_no_module_level_mutable_state(path):
    """Module-level names in the core are bound once to immutable values (or functions/classes)."""
    tree = _tree(path)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if names == ["__all__"]:
            continue
        assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
            f"{_rel(path)}:{node.lineno} binds a mutable container at module level")
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            assert value.func.id not in {"list", "dict", "set", "bytearray", "defaultdict"}, f"{_rel(path)}:{node.lineno}"
    for node in ast.walk(tree):
        assert not isinstance(node, (ast.Global,)), f"{_rel(path)}:{node.lineno} uses global state"
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id == "__all__":
            raise AssertionError(f"{_rel(path)} extends __all__ at run time")


def _parse_error_classes() -> set:
    """``ParseError`` and the classes of ``core/errors.py`` derived from it (read from the source)."""
    tree = _tree(os.path.join(PACKAGE, "core", "errors.py"))
    bases = {node.name: {base.id for base in node.bases if isinstance(base, ast.Name)}
             for node in tree.body if isinstance(node, ast.ClassDef)}
    own = {"ParseError"}
    for _ in range(len(bases)):
        own |= {name for name, parents in bases.items() if parents & own}
    return own


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_raises_only_its_own_errors_or_argument_errors(path):
    own = _parse_error_classes()
    assert {"ParseError", "LimitError", "NewerVersionError"} <= own
    allowed = own | {"TypeError", "ValueError"}
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Raise) and node.exc is not None:
            target = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            name = target.id if isinstance(target, ast.Name) else getattr(target, "attr", "")
            assert name in allowed, f"{_rel(path)}:{node.lineno} raises {name}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_sources_parse_with_the_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename=path, feature_version=(3, 10))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Match)], "keep to if/elif"


NEWER_NAMES = {
    ("typing", "Self"), ("typing", "override"), ("typing", "Never"), ("typing", "LiteralString"),
    ("typing", "assert_never"), ("typing", "reveal_type"), ("typing", "TypeVarTuple"), ("typing", "Unpack"),
    ("typing", "TypeAliasType"), ("datetime", "UTC"), ("itertools", "batched"), ("enum", "StrEnum"),
    ("contextlib", "chdir"), ("hashlib", "file_digest"), ("asyncio", "TaskGroup"),
}


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_no_apis_newer_than_python_310(path):
    tree = _tree(path)
    for _, module, names in _imports(tree):
        assert module.split(".")[0] != "tomllib", f"{_rel(path)} imports tomllib"
        for name in names:
            assert (module, name) not in NEWER_NAMES, f"{_rel(path)} imports {module}.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in NEWER_NAMES, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"{_rel(path)}:{node.lineno} uses PEP 695 generics"
        assert type(node).__name__ not in {"TypeAlias", "TryStar"}, f"{_rel(path)}:{node.lineno}"


def _quote(token_text: str) -> str:
    return token_text.lstrip("rRbBuUfF")[:1]


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"),
                    reason="Python < 3.12 already refuses to compile PEP 701 f-strings")
@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_fstrings_are_python_310_compatible(path):
    """No PEP 701 f-strings: no reused quote character or backslash inside a replacement field."""
    problems = []
    quotes = []
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.FSTRING_START:
            if quotes and _quote(token.string) == quotes[-1]:
                problems.append((token.start, token.string))
            quotes.append(_quote(token.string))
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            if _quote(token.string) == quotes[-1] or "\\" in token.string:
                problems.append((token.start, token.string))
    assert not problems, problems


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_modules_with_code_postpone_annotations(path):
    tree = _tree(path)
    if not any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body):
        return
    assert any(isinstance(node, ast.ImportFrom) and node.module == "__future__" and
               any(a.name == "annotations" for a in node.names) for node in tree.body), _rel(path)


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_no_invisible_or_bidi_characters_in_sources(path):
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    assert not [(i, hex(ord(c))) for i, c in enumerate(text) if unicodedata.category(c) == "Cf"]


def test_text_files_are_utf8_lf_without_bom():
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or \
                    name in ("LICENSE", ".gitignore", ".gitattributes"):
                with open(os.path.join(directory, name), "rb") as handle:
                    raw = handle.read()
                assert not raw.startswith(b"\xef\xbb\xbf"), name
                assert b"\r" not in raw, f"{name} has CR line endings"
                raw.decode("utf-8")


ATTRIBUTION_PHRASES = ("co-auth" + "ored-by", "generated with " + "cl" + "aude", "anth" + "ropic", "cl" + "aude.ai")
"""Spelled in pieces so that this file does not match itself."""


def test_no_ai_attribution_anywhere():
    paths = PACKAGE_FILES + TEST_FILES + [os.path.join(ROOT, name) for name in ("README.md", "plugin.json",
                                                                             "pyproject.toml")]
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            lowered = handle.read().lower()
        for phrase in ATTRIBUTION_PHRASES:
            assert phrase not in lowered, f"{_rel(path)} mentions {phrase!r}"


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))


CLOCKS = {"perf_counter", "monotonic", "process_time", "time"}
PERF_GATE = "API_TYPER_PERF"


def _is_clock_delta(node: ast.AST) -> bool:
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Sub) and any(
        isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) and item.func.attr in CLOCKS
        for item in ast.walk(node.left))


def _ungated_clock_asserts(source: str) -> list:
    """Line numbers of clock deltas compared with a number outside an ``API_TYPER_PERF`` gate."""
    tree = ast.parse(source)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    deltas = {target.id for node in ast.walk(tree) if isinstance(node, ast.Assign) and _is_clock_delta(node.value)
              for target in node.targets if isinstance(target, ast.Name)}
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        sides = [node.left] + list(node.comparators)
        timed = any(_is_clock_delta(side) or (isinstance(side, ast.Name) and side.id in deltas) for side in sides)
        numeric = any(isinstance(side, ast.Constant) and isinstance(side.value, (int, float)) for side in sides)
        if not timed or not numeric:
            continue
        gated, current = False, node
        while current in parents and not gated:
            current = parents[current]
            if isinstance(current, ast.If) and PERF_GATE in ast.unparse(current.test):
                gated = True
            elif isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                gated = any(PERF_GATE in ast.unparse(decorator) for decorator in current.decorator_list)
        if not gated:
            found.append(node.lineno)
    return found


def test_the_clock_check_finds_an_ungated_budget():
    sample = ("import os, time\nstarted = time.perf_counter()\nelapsed = time.perf_counter() - started\n"
              "assert elapsed < 30\nassert time.perf_counter() - started < 5\n"
              "if os.environ.get('API_TYPER_PERF') == '1':\n    assert elapsed < 30\n")
    assert _ungated_clock_asserts(sample) == [4, 5]


@pytest.mark.parametrize("path", TEST_FILES, ids=_rel)
def test_no_wall_clock_budget_outside_the_perf_gate(path):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    assert _ungated_clock_asserts(source) == [], f"{_rel(path)}: gate the clock comparison behind {PERF_GATE}"
