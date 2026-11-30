import os
import sys

# Put the fake Binary Ninja API and the repository root (for the plugin package) on sys.path BEFORE
# any test module is imported, and drop a real Binary Ninja that may already be loaded, so that every
# test runs against tests/fake_binaryninja.
_TESTS = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_TESTS)
_FAKE = os.path.join(_TESTS, "fake_binaryninja")
for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    del sys.modules[_name]
for _path in (_TESTS, _ROOT, _FAKE):
    if _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)

import binaryninja  # noqa: E402  (the fake; asserted below)
import pytest  # noqa: E402

assert os.path.dirname(os.path.dirname(os.path.abspath(binaryninja.__file__))) == _FAKE, \
    "tests must run against tests/fake_binaryninja, not a real Binary Ninja installation"


@pytest.fixture(autouse=True)
def _reset_fake_binaryninja():
    binaryninja._reset_all()
    yield
    binaryninja._reset_all()
