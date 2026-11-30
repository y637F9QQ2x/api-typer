import pytest

from api_typer.core.normalizer import (
    ALIAS_TABLE,
    MAX_NAME_LEN,
    c_identifier,
    canonical_api_name,
    canonical_module,
    is_plausible_api_name,
    is_plausible_module_name,
    normalize_api_name,
    split_qualified_name,
    strip_charset_suffix,
    strip_ex_suffix,
    undecorate,
    zw_to_nt,
)


# --------------------------------------------------------------------------- known names (task vectors)


@pytest.mark.parametrize("name,expected", [
    ("GetProcAddress", "GetProcAddress"),
    ("NtCreateFile", "NtCreateFile"),
    ("ZwCreateFile", "NtCreateFile"),
    ("_sprintf@8", "sprintf"),
])
def test_known_names(name, expected):
    assert normalize_api_name(name) == expected


# Microsoft C++ docs, "Format of a C decorated name": __cdecl -> _name, __stdcall -> _name@N,
# __fastcall -> @name@N, __vectorcall -> name@@N (x64 C names are not decorated).
@pytest.mark.parametrize("decorated,plain", [
    ("_printf", "printf"),
    ("_GetProcAddress@8", "GetProcAddress"),
    ("_MessageBoxA@16", "MessageBoxA"),
    ("@FastFunc@12", "FastFunc"),
    ("VectorFunc@@24", "VectorFunc"),
    ("__imp__GetProcAddress@8", "GetProcAddress"),
    ("__imp_GetProcAddress", "GetProcAddress"),
    ("_imp__LoadLibraryA@4", "LoadLibraryA"),
    ("KERNEL32!GetProcAddress", "GetProcAddress"),
    ("kernel32.dll!VirtualAlloc", "VirtualAlloc"),
    ("dlsym@@GLIBC_2.34", "dlsym"),
    ("dlopen@GLIBC_2.2.5", "dlopen"),
    ("printf@plt", "printf"),
    ("  GetProcAddress  ", "GetProcAddress"),
    (b"_GetProcAddress@8", "GetProcAddress"),
])
def test_undecorate_vectors(decorated, plain):
    assert undecorate(decorated) == plain


def test_undecorate_keeps_cxx_and_degenerate_names():
    assert undecorate("?Foo@@YAXXZ") == "?Foo@@YAXXZ"
    assert undecorate("__imp_?Foo@@YAXXZ") == "?Foo@@YAXXZ"
    for name in ("", "_", "__", "@", "@@", "!", " "):
        assert undecorate(name) == name.strip()
    assert undecorate("__imp_") == "imp_"  # a bare prefix is not stripped down to nothing
    long_name = "_" + "a" * MAX_NAME_LEN
    assert undecorate(long_name) == long_name
    with pytest.raises(TypeError):
        undecorate(5)  # type: ignore[arg-type]


@pytest.mark.parametrize("name,expected", [
    ("CreateFileA", "CreateFile"), ("CreateFileW", "CreateFile"), ("LoadLibraryExW", "LoadLibrary"),
    ("VirtualAllocEx", "VirtualAlloc"), ("DnsQuery_A", "DnsQuery"), ("DnsQuery_UTF8", "DnsQuery"),
    ("CreateDCW", "CreateDC"), ("WNetAddConnection2A", "WNetAddConnection2"),
    ("RegOpenKeyExA", "RegOpenKey"), ("ZwAllocateVirtualMemory", "NtAllocateVirtualMemory"),
    ("ZwCreateThreadEx", "NtCreateThread"), ("_ZwCloseA", "NtClose"),
    # left alone
    ("WSA", "WSA"), ("WSAStartup", "WSAStartup"), ("GetIndex", "GetIndex"), ("ShowWindow", "ShowWindow"),
    ("MSA", "MSA"), ("ABCW", "ABCW"), ("FoA", "FoA"), ("Ex", "Ex"), ("_Ex", "Ex"),
])
def test_family_keys(name, expected):
    assert normalize_api_name(name) == expected


def test_suffix_helpers():
    assert strip_charset_suffix("MessageBoxW") == "MessageBox"
    assert strip_charset_suffix("Foo__A") == "Foo__A"
    assert strip_charset_suffix("W") == "W"
    assert strip_ex_suffix("MapViewOfFileEx") == "MapViewOfFile"
    assert strip_ex_suffix("Fo_Ex") == "Fo_Ex"
    assert zw_to_nt("ZwClose") == "NtClose" and zw_to_nt("Zwsomething") == "Zwsomething" and zw_to_nt("Zw") == "Zw"


def test_canonical_api_name_resolves_exact_aliases_only():
    assert canonical_api_name("ZwClose") == "NtClose"
    assert canonical_api_name("ZwCreateFile") == "NtCreateFile"
    assert canonical_api_name("HeapAlloc") == "RtlAllocateHeap"
    assert canonical_api_name("CreateFileW") == "CreateFileW"
    assert canonical_api_name("_GetProcAddress@8") == "GetProcAddress"
    assert canonical_api_name("?x@@YAXXZ") == "?x@@YAXXZ"
    assert canonical_api_name("") == ""


# --------------------------------------------------------------------------- alias table


def test_alias_table_is_read_only_and_contains_the_documented_entries():
    assert ALIAS_TABLE["ZwCreateFile"] == "NtCreateFile"
    assert ALIAS_TABLE["RtlInitUnicodeString"] == "RtlInitUnicodeString"
    with pytest.raises(TypeError):
        ALIAS_TABLE["x"] = "y"  # type: ignore[index]


# kernel32.dll export forwarders (export directory of kernel32.dll, Windows 10.0.26300, x86 and x64).
@pytest.mark.parametrize("export,target", [
    ("HeapAlloc", "RtlAllocateHeap"),
    ("HeapReAlloc", "RtlReAllocateHeap"),
    ("HeapSize", "RtlSizeHeap"),
    ("EnterCriticalSection", "RtlEnterCriticalSection"),
    ("ExitThread", "RtlExitUserThread"),
    ("AddVectoredExceptionHandler", "RtlAddVectoredExceptionHandler"),
    ("FlushProcessWriteBuffers", "NtFlushProcessWriteBuffers"),
])
def test_forwarder_aliases(export, target):
    assert ALIAS_TABLE[export] == target
    assert normalize_api_name(export) == normalize_api_name(target)


def test_every_alias_shares_its_targets_family_key():
    for alias, target in ALIAS_TABLE.items():
        assert normalize_api_name(alias) == normalize_api_name(target), alias
        assert normalize_api_name(normalize_api_name(alias)) == normalize_api_name(alias)
        if alias.startswith("Zw"):
            assert target == "Nt" + alias[2:]
    pinned = [name for name, target in ALIAS_TABLE.items() if name == target]
    for name in pinned:
        assert normalize_api_name(name) == name


def test_pinned_names_stop_suffix_stripping():
    assert normalize_api_name("RtlInitUnicodeString") == "RtlInitUnicodeString"
    assert normalize_api_name("RtlInitUnicodeStringEx") == "RtlInitUnicodeString"


# --------------------------------------------------------------------------- modules


@pytest.mark.parametrize("name,expected", [
    ("KERNEL32.DLL", "kernel32"),
    ("kernel32.dll", "kernel32"),
    ("kernel32", "kernel32"),
    ("C:\\Windows\\System32\\ntdll.dll", "ntdll"),
    ("\\??\\C:\\Windows\\System32\\USER32.dll", "user32"),
    ("/usr/lib/x86_64-linux-gnu/libc.so.6", "libc"),
    ("libdl.so.2", "libdl"),
    ("libSystem.B.dylib", "libsystem.b"),
    ("kernel32.dll.", "kernel32"),
    ("  \"User32.dll\"  ", "user32"),
    ("ntoskrnl.exe", "ntoskrnl"),
    ("tcpip.sys", "tcpip"),
    ("api-ms-win-core-synch-l1-2-0.dll", "api-ms-win-core-synch-l1-2-0"),
    ("foo.dll.dll", "foo"),
    (".dll", ".dll"),
    ("", ""),
    (b"WS2_32.DLL", "ws2_32"),
])
def test_canonical_module(name, expected):
    assert canonical_module(name) == expected
    assert canonical_module(canonical_module(name)) == canonical_module(name)


def test_canonical_module_long_input_and_types():
    assert canonical_module("C:\\" + "d\\" * 2000 + "advapi32.dll") == "advapi32"
    with pytest.raises(TypeError):
        canonical_module(None)  # type: ignore[arg-type]


def test_split_qualified_name():
    assert split_qualified_name("KERNEL32!GetProcAddress") == ("kernel32", "GetProcAddress")
    assert split_qualified_name("GetProcAddress") == (None, "GetProcAddress")
    assert split_qualified_name("bad module!x") == (None, "bad module!x")
    assert split_qualified_name("!x") == (None, "!x")
    assert split_qualified_name(".dll!x") == (".dll", "x")


# --------------------------------------------------------------------------- plausibility / identifiers


@pytest.mark.parametrize("name", ["GetProcAddress", "?Foo@@YAXXZ", "_ZN3foo3barEv", "__WSAFDIsSet", "a", "x.y$z"])
def test_plausible_api_names(name):
    assert is_plausible_api_name(name)


@pytest.mark.parametrize("name", ["", "1abc", "123", "Get Proc", "Get\x00Proc", "é", "\x9a\x13", "@@@@", "a" * 1025,
                                  "foo/bar", None, 5])
def test_implausible_api_names(name):
    assert not is_plausible_api_name(name)  # type: ignore[arg-type]


def test_plausible_module_names():
    assert is_plausible_module_name("kernel32") and is_plausible_module_name("api-ms-win-core-l1-1-0")
    for bad in ("", "a" * 256, "ker\x01nel", "a<b", "...", None, "a|b"):
        assert not is_plausible_module_name(bad)  # type: ignore[arg-type]


def test_c_identifier():
    assert c_identifier("VirtualAlloc") == "VirtualAlloc"
    assert c_identifier("?Foo@@YAXXZ") == "_Foo__YAXXZ"
    assert c_identifier("123abc") == "_123abc"
    assert c_identifier("") == "_" and c_identifier("", default="x") == "x"
    assert c_identifier("int") == "int_" and c_identifier("struct") == "struct_"
    assert c_identifier("é-x") == "__x"
    assert len(c_identifier("a" * 1000)) == 255 and len(c_identifier("9" * 300, max_len=10)) == 10
    with pytest.raises(TypeError):
        c_identifier(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        c_identifier("a", max_len=1)
