"""plugin.json must satisfy the Binary Ninja extension-repository rules."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VALID_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
MIT_TEXT = """MIT License

Copyright (c) 2026 Kazuma Matsumoto

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _no_duplicates(pairs):
    keys = [key for key, _value in pairs]
    assert len(keys) == len(set(keys)), f"duplicate keys: {keys}"
    return dict(pairs)


@pytest.fixture(scope="module")
def manifest():
    return json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, key
        assert isinstance(manifest[key], kind) and not isinstance(manifest[key], bool), key


def test_metadata_values(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= VALID_TYPES
    assert manifest["platforms"] == ["Darwin", "Linux", "Windows"]
    assert set(manifest["installinstructions"]) == set(manifest["platforms"])
    assert all(isinstance(text, str) and text for text in manifest["installinstructions"].values())
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert manifest["author"] == "Kazuma Matsumoto"


def test_long_description_is_accurate_markdown(manifest):
    """Shown by the Extension Manager instead of the README (whose relative links would break there)."""
    from api_typer import plugin

    text = manifest["longdescription"]
    assert len(text) >= 100 and "\n## Features\n" in text and "\n## Usage\n" in text
    assert "](" not in text  # no links at all, so none can be relative
    for _method, name, _description, _action, _check in plugin.COMMANDS:
        assert name in text, name
    assert "not affiliated with or endorsed by" in text and "Kazuma Matsumoto" not in text
    for word in ("first", "only", "best", "better", "faster", "superior"):
        assert f" {word} " not in f" {text.lower()} ".replace(".", " ").replace(",", " "), word


def test_name_and_description(manifest):
    name = manifest["name"]
    assert name == "API Typer" and 1 <= len(name) <= 64
    assert not [word for word in FORBIDDEN_NAME_WORDS if word in name.lower()]
    assert manifest["description"] == "Name and type runtime-resolved APIs automatically"
    assert 0 < len(manifest["description"]) <= 50 and "\n" not in manifest["description"]


def test_version(manifest):
    assert manifest["version"] == "1.0.5" and VERSION_RE.match(manifest["version"])
    from api_typer import __version__

    assert __version__ == manifest["version"]


def test_license(manifest):
    assert (ROOT / "LICENSE").read_text(encoding="utf-8") == MIT_TEXT
    assert manifest["license"] == {"name": "MIT", "text": MIT_TEXT}


def test_repository_files():
    for name in ("README.md", "LICENSE", "plugin.json", "__init__.py", ".gitignore", "pyproject.toml",
                 "api_typer/__init__.py", "api_typer/core/__init__.py", "api_typer/bn_adapter.py",
                 "api_typer/plugin.py", "tests/conftest.py", "tests/fake_binaryninja/binaryninja/__init__.py"):
        assert (ROOT / name).is_file(), name
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= set(gitignore)
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "[tool.pytest.ini_options]" in pyproject
    assert 'testpaths = ["tests"]' in pyproject and 'addopts = "--import-mode=importlib -q"' in pyproject
    entry = (ROOT / "__init__.py").read_text(encoding="utf-8")
    assert "from .api_typer.plugin import register as _r" in entry and "except ImportError" in entry


INSTALL = "Install via the Extension Manager (Plugins > Manage Extensions)."


def test_install_instructions_and_line_endings(manifest):
    assert manifest["installinstructions"] == {platform: INSTALL for platform in ("Darwin", "Linux", "Windows")}
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"


def test_pyproject_configures_the_tools_and_enforces_core_coverage():
    lines = (ROOT / "pyproject.toml").read_text(encoding="utf-8").splitlines()
    assert lines[0] == "# API Typer is a Binary Ninja plugin, not an installable Python distribution."
    assert lines[1] == "# This file only configures the development tools."
    assert "[project]" not in lines
    report = lines[lines.index("[tool.coverage.report]"):]
    assert 'include = ["api_typer/core/*"]' in report and "fail_under = 90" in report
    assert "show_missing = true" in report
    run = lines[lines.index("[tool.coverage.run]"):lines.index("[tool.coverage.report]")]
    assert 'source = ["api_typer"]' in run and "branch = true" in run


def test_ci_runs_the_suite_on_every_platform_and_python():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()  # macOS runners are scarce: a queued job is cancelled and fails the run
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci and "fail-fast: false" in ci
    assert "python -m coverage run -m pytest tests/ -v" in ci and "python -m coverage report" in ci
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "uses: Vector35/plugin_actions@v1" in release


def test_readme_documents_installation_commands_and_settings():
    from api_typer import plugin

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "\n## Installation\n" in readme and "Plugins > Manage Extensions" in readme
    assert "Plugins > Open Plugin Folder..." in readme
    for _method, name, _description, _action, _check in plugin.COMMANDS:
        assert f"Plugins > {plugin.MENU} > {name}" in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`{plugin.SETTINGS_GROUP}.{key}`" in readme and f"| {properties['title']} |" in readme, key
    assert "python -m coverage run -m pytest tests/ -v" in readme and "python -m coverage report" in readme
    assert "`BN_PYTHON_DIR`" in readme and "`API_TYPER_PERF=1`" in readme


def test_readme_credits_the_prior_art():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "\n## Prior art\n" in readme
    prior_art = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    for project in ("github.com/mandiant/flare-ida", "github.com/OALabs/hashdb", "github.com/cxiao/hashdb_bn",
                    "github.com/danielplohmann/apiscout", "github.com/rapid7/metasploit-framework"):
        assert project in prior_art, project
    flowing = " ".join(prior_art.split())
    for credit in ("Mandiant FLARE team (Apache-2.0)", "OALabs (Apache-2.0)", "cxiao (BSD-3-Clause)",
                   "Daniel Plohmann (BSD-2-Clause)", "Stephen Fewer", "Rapid7, BSD-3-Clause", "skape"):
        assert credit in flowing, credit
    assert "No code from these projects is used; this implementation follows the public PE/ELF export and " \
           "loader documentation." in flowing
    assert "not affiliated with or endorsed by" in flowing
    words = set(prior_art.lower().replace(".", " ").replace(",", " ").split())
    assert not words & {"first", "only", "best", "better", "faster", "superior"}  # no claim of superiority


def test_readme_license_section_and_limitations():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    license_section = readme.split("\n## License\n", 1)[1]
    assert readme.endswith("\n\nMIT, see [LICENSE](LICENSE).\n") and "\n## " not in license_section
    flowing = " ".join(license_section.split())
    assert "The plugin bundles no third-party code or data." in flowing
    assert "github.com/Vector35/binaryninja-api), Vector35, MIT license)" in flowing  # the fake API's source
    assert "Kazuma Matsumoto" not in readme  # formal metadata only (LICENSE, plugin.json)
    limitations = readme.split("\n## Limitations\n", 1)[1].split("\n## ", 1)[0]
    assert "No ordinal tables are bundled" in limitations and "export forwarders" in limitations
