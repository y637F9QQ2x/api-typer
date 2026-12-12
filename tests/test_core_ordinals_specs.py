import pytest

from api_typer.core.errors import LimitError, ParseError
from api_typer.core.ordinals import KNOWN_ORDINALS, lookup_ordinal, ordinal_placeholder, parse_ordinal_table
from api_typer.core.specs import (
    BUILTIN_SPECS,
    ENC_ANSI_STRING,
    ENC_ASCII,
    ENC_UNICODE_STRING,
    ENC_UTF16,
    ROLE_LOAD,
    ROLE_RESOLVE,
    ROLE_STRING_INIT,
    ResolverSpec,
    lookup_spec,
    parse_extra_resolver,
    parse_extra_resolvers,
)


# --------------------------------------------------------------------------- ordinals


#: Synthetic tables: the plugin bundles no ordinal tables, so every module and name here is made up.
TABLES = {"demo": {1: "DemoOpen", 2: "DemoClose", 115: "DemoStart"}, "mylib": {7: "Seven"}}


@pytest.mark.parametrize("module,ordinal,name", [("demo", 1, "DemoOpen"), ("demo", 115, "DemoStart"),
                                                 ("mylib", 7, "Seven")])
def test_lookup_ordinal_in_supplied_tables(module, ordinal, name):
    assert lookup_ordinal(module, ordinal, TABLES) == name
    assert lookup_ordinal(module.upper() + ".DLL", ordinal, TABLES) == name
    assert lookup_ordinal("C:\\x\\" + module + ".dll", ordinal, TABLES) == name


def test_no_ordinal_tables_are_bundled():
    # tables taken from vendor DLLs are not shipped: without supplied tables no ordinal is named
    assert dict(KNOWN_ORDINALS) == {}
    with pytest.raises(TypeError):
        KNOWN_ORDINALS["x"] = {}  # type: ignore[index]
    for module, ordinal in (("ws2_32", 115), ("wsock32", 1), ("oleaut32", 2), ("shell32", 155), ("shlwapi", 437),
                            ("comctl32", 17)):
        assert lookup_ordinal(module, ordinal) is None and lookup_ordinal(module, ordinal, {}) is None


def test_lookup_ordinal_misses():
    assert lookup_ordinal("demo", 3, TABLES) is None and lookup_ordinal("unknown", 1, TABLES) is None
    assert lookup_ordinal("demo", 0, TABLES) is None and lookup_ordinal("demo", 0x10000, TABLES) is None
    assert lookup_ordinal(None, 1, TABLES) is None and lookup_ordinal("", 1, TABLES) is None
    assert lookup_ordinal("demo", True, TABLES) is None  # type: ignore[arg-type]
    for table in ({}, {1: ""}, {1: 5}):
        assert lookup_ordinal("demo", 1, {"demo": table}) is None  # type: ignore[dict-item]


def test_ordinal_placeholder():
    assert ordinal_placeholder("WS2_32.dll", 200) == "Ordinal_ws2_32_200"
    assert ordinal_placeholder("api-ms-win-x.dll", 5) == "Ordinal_api_ms_win_x_5"
    assert ordinal_placeholder(None, 5) == "Ordinal_5" and ordinal_placeholder("", 5) == "Ordinal_5"
    with pytest.raises(ValueError):
        ordinal_placeholder("x", -1)


def test_parse_ordinal_table_from_metadata():
    raw = {"9": "htons", 10: "ioctlsocket", "0": "zero", "x": "bad", "70000": "big", "11": "bad name",
           "12": 5, "-1": "neg", "000013": "toolong"}
    assert parse_ordinal_table(raw) == {9: "htons", 10: "ioctlsocket"}
    with pytest.raises(ParseError):
        parse_ordinal_table(["9", "htons"])
    with pytest.raises(LimitError):
        parse_ordinal_table({str(i): "a" for i in range(1, 0x10002)})


# --------------------------------------------------------------------------- specs


@pytest.mark.parametrize("name,role,name_index,module_index,out_index,encoding", [
    ("GetProcAddress", ROLE_RESOLVE, 1, 0, None, ENC_ASCII),
    ("LdrGetProcedureAddress", ROLE_RESOLVE, 1, 0, 3, ENC_ANSI_STRING),
    ("dlsym", ROLE_RESOLVE, 1, 0, None, ENC_ASCII),
    ("MmGetSystemRoutineAddress", ROLE_RESOLVE, 0, None, None, ENC_UNICODE_STRING),
    ("LoadLibraryA", ROLE_LOAD, 0, None, None, ENC_ASCII),
    ("LoadLibraryExW", ROLE_LOAD, 0, None, None, ENC_UTF16),
    ("GetModuleHandleExA", ROLE_LOAD, 1, None, 2, ENC_ASCII),
    ("LdrLoadDll", ROLE_LOAD, 2, None, 3, ENC_UNICODE_STRING),
    ("LdrGetDllHandleEx", ROLE_LOAD, 3, None, 4, ENC_UNICODE_STRING),
    ("RtlInitAnsiString", ROLE_STRING_INIT, 1, None, None, ENC_ASCII),
    ("RtlInitUnicodeString", ROLE_STRING_INIT, 1, None, None, ENC_UTF16),
])
def test_spec_layouts(name, role, name_index, module_index, out_index, encoding):
    spec = lookup_spec(name)
    assert spec is not None and spec.name == name and spec.role == role
    assert (spec.name_index, spec.module_index, spec.out_index, spec.encoding) == \
        (name_index, module_index, out_index, encoding)
    assert spec.returns_result == (out_index is None)


def test_spec_lookup_accepts_decorations():
    for spelling in ("GetProcAddress", "_GetProcAddress@8", "__imp__GetProcAddress@8", "__imp_GetProcAddress",
                     "KERNEL32!GetProcAddress", "_dlsym"):
        assert lookup_spec(spelling) is not None, spelling
    assert lookup_spec("GetProcAddressX") is None and lookup_spec("") is None and lookup_spec(None) is None
    assert lookup_spec("getprocaddress") is None  # export names are case-sensitive
    assert lookup_spec("GetProcAddress").allows_ordinal and not lookup_spec("dlsym").allows_ordinal
    assert lookup_spec("MmGetSystemRoutineAddress").fixed_module == "ntoskrnl"
    assert lookup_spec("GetModuleHandleExW").flags_index == 0
    assert len({spec.name for spec in BUILTIN_SPECS}) == len(BUILTIN_SPECS)


def test_spec_validation():
    for bad in (dict(name="1bad"), dict(role="x"), dict(encoding="x"), dict(name_index=40),
                dict(name_index=1, module_index=1), dict(role=ROLE_STRING_INIT), dict(fixed_module=3),
                dict(allows_ordinal=1), dict(name_index=True)):
        values = dict(name="Resolve", role=ROLE_RESOLVE, name_index=1)
        values.update(bad)
        with pytest.raises(ValueError):
            ResolverSpec(**values)


def test_parse_extra_resolver_formats():
    spec = parse_extra_resolver("my_resolve")
    assert (spec.name, spec.name_index, spec.module_index, spec.encoding) == ("my_resolve", 1, 0, ENC_ASCII)
    assert spec.allows_ordinal
    spec = parse_extra_resolver(" find_api : 1 : - ")
    assert (spec.name_index, spec.module_index) == (0, None)
    spec = parse_extra_resolver("find_api:3:2:unicode_string")
    assert (spec.name_index, spec.module_index, spec.encoding) == (2, 1, ENC_UNICODE_STRING)
    assert not spec.allows_ordinal
    assert parse_extra_resolver("f:1").module_index is None  # the default module argument would collide
    assert parse_extra_resolver("f:3").module_index == 0
    assert parse_extra_resolver("f:2:0").module_index is None


@pytest.mark.parametrize("line", ["", "   ", "1bad", "f:x", "f:0", "f:-", "f:1:1", "f:99", "f:1:2:ebcdic",
                                  "f:1:2:ascii:extra", "a" * 600, "bad name"])
def test_parse_extra_resolver_rejects(line):
    with pytest.raises(ParseError):
        parse_extra_resolver(line)


def test_parse_extra_resolvers_collects_errors():
    specs, errors = parse_extra_resolvers(["my_gpa", "", "bad name", "other:1:-", 5])  # type: ignore[list-item]
    assert sorted(specs) == ["my_gpa", "other"]
    assert len(errors) == 2
    assert lookup_spec("my_gpa", specs) is specs["my_gpa"]
    assert lookup_spec("GetProcAddress", specs).name == "GetProcAddress"
    many, errors = parse_extra_resolvers([f"f{i}" for i in range(300)])
    assert len(many) == 256 and errors



def test_lookup_spec_ignores_blank_names():
    assert lookup_spec("   ") is None
