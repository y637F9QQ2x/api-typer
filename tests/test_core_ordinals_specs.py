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


# Export directories of ws2_32.dll / wsock32.dll / oleaut32.dll (x86 and x64, Windows 10.0.26300) and the
# ordinal metadata of Binary Ninja's type libraries ({"9": "htons"} is also the API documentation's example).
@pytest.mark.parametrize("module,ordinal,name", [
    ("ws2_32", 1, "accept"), ("ws2_32", 3, "closesocket"), ("ws2_32", 4, "connect"), ("ws2_32", 9, "htons"),
    ("ws2_32", 10, "ioctlsocket"), ("ws2_32", 11, "inet_addr"), ("ws2_32", 16, "recv"), ("ws2_32", 19, "send"),
    ("ws2_32", 23, "socket"), ("ws2_32", 52, "gethostbyname"), ("ws2_32", 111, "WSAGetLastError"),
    ("ws2_32", 115, "WSAStartup"), ("ws2_32", 116, "WSACleanup"), ("ws2_32", 151, "__WSAFDIsSet"),
    ("wsock32", 10, "inet_addr"), ("wsock32", 12, "ioctlsocket"), ("wsock32", 1141, "AcceptEx"),
    ("oleaut32", 2, "SysAllocString"), ("oleaut32", 6, "SysFreeString"), ("oleaut32", 8, "VariantInit"),
    ("oleaut32", 9, "VariantClear"), ("oleaut32", 161, "LoadTypeLib"),
])
def test_known_ordinals(module, ordinal, name):
    assert lookup_ordinal(module, ordinal) == name
    assert lookup_ordinal(module.upper() + ".DLL", ordinal) == name


def test_ordinal_tables_are_read_only_and_conservative():
    assert set(KNOWN_ORDINALS) == {"comctl32", "oleaut32", "shell32", "shlwapi", "ws2_32", "wsock32"}
    # the alphabetical, linker-assigned ranges change between builds: never listed
    assert not [o for o in KNOWN_ORDINALS["shell32"] if 255 <= o < 614]
    assert not [o for o in KNOWN_ORDINALS["shlwapi"] if o >= 500]
    assert not [o for o in KNOWN_ORDINALS["comctl32"] if 18 <= o < 100]
    with pytest.raises(TypeError):
        KNOWN_ORDINALS["x"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        KNOWN_ORDINALS["ws2_32"][1] = "x"  # type: ignore[index]
    # ws2_32 ordinals outside the Windows Sockets 1.1 set differ between builds: not listed
    assert lookup_ordinal("ws2_32", 41) is None
    assert all(name and isinstance(name, str) for table in KNOWN_ORDINALS.values() for name in table.values())


def test_lookup_ordinal_precedence_and_misses():
    custom = {"ws2_32": {115: "Overridden"}, "mylib": {7: "Seven"}}
    assert lookup_ordinal("ws2_32", 115, custom) == "Overridden"
    assert lookup_ordinal("ws2_32", 116, custom) == "WSACleanup"
    assert lookup_ordinal("MyLib.dll", 7, custom) == "Seven"
    assert lookup_ordinal("ws2_32", 0) is None and lookup_ordinal("ws2_32", 0x10000) is None
    assert lookup_ordinal(None, 115) is None and lookup_ordinal("ws2_32", True) is None  # type: ignore[arg-type]
    assert lookup_ordinal("unknown", 1) is None
    assert lookup_ordinal("ws2_32", 3, {"ws2_32": {3: ""}}) == "closesocket"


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
