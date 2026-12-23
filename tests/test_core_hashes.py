"""API-name hashing: published test vectors, variations and the reverse index."""

import binascii

import pytest

from api_typer.core.errors import LimitError, ParseError
from api_typer.core.hashes import ALGORITHMS, HashIndex, HashSpec, compute_hash, module_hash, parse_hash_spec


@pytest.mark.parametrize("algorithm,name,module,expected", [
    # the classic shellcode ror13 (Skape, "Understanding Windows Shellcode")
    ("ror13", "LoadLibraryA", None, 0xEC0E4E8E),
    ("ror13", "GetProcAddress", None, 0x7C0DFCAA),
    ("ror13", "VirtualAlloc", None, 0x91AFCA54),
    ("ror13", "ExitProcess", None, 0x73E2D87E),
    # Metasploit block_api (module hash + function hash)
    ("ror13_module", "LoadLibraryA", "kernel32.dll", 0x0726774C),
    ("ror13_module", "GetProcAddress", "kernel32.dll", 0x7802F749),
    ("ror13_module", "ExitProcess", "kernel32.dll", 0x56A2B5F0),
    ("ror13_module", "WinExec", "kernel32.dll", 0x876F8B31),
    # FNV-1a reference vectors (http://www.isthe.com/chongo/tech/comp/fnv/)
    ("fnv1a_32", "a", None, 0xE40C292C),
    ("fnv1a_32", "foobar", None, 0xBF9CF968),
    ("fnv1a_64", "a", None, 0xAF63DC4C8601EC8C),
    ("fnv1a_64", "foobar", None, 0x85944171F73967E8),
    ("fnv1_32", "a", None, 0x050C5D7E),
    # djb2 of "a": 5381 * 33 + 97
    ("djb2", "a", None, 5381 * 33 + 97),
    ("djb2_xor", "a", None, (5381 * 33) ^ 97),
    ("sdbm", "ab", None, 98 + (97 << 6) + (97 << 16) - 97),
    # Jenkins one-at-a-time of "a" (computed from the published algorithm)
    ("jenkins", "a", None, 0xCA2E9442),
])
def test_published_vectors(algorithm, name, module, expected):
    assert compute_hash(HashSpec(algorithm), name, module) == expected


def test_crc32_and_ror_variants():
    assert compute_hash(HashSpec("crc32"), "LoadLibraryA") == binascii.crc32(b"LoadLibraryA")
    plain, with_nul = compute_hash(HashSpec("ror13"), "Sleep"), compute_hash(HashSpec("ror13_nul"), "Sleep")
    assert with_nul == ((plain >> 13) | (plain << 19)) & 0xFFFFFFFF  # one more rotation by the NUL
    assert compute_hash(HashSpec("ror7"), "Sleep") != plain
    assert set(ALGORITHMS) >= {"ror13", "ror13_nul", "ror13_module", "ror7", "crc32", "djb2", "djb2_xor", "sdbm",
                               "fnv1_32", "fnv1a_32", "fnv1a_64", "jenkins"}


def test_variations_case_wide_seed_xor():
    base = HashSpec("djb2")
    assert compute_hash(HashSpec("djb2", case="lower"), "SLEEP") == compute_hash(base, "sleep")
    assert compute_hash(HashSpec("djb2", case="upper"), "sleep") == compute_hash(base, "SLEEP")
    assert compute_hash(HashSpec("djb2", wide=True), "a") == (((5381 * 33) + 97) * 33) & 0xFFFFFFFF
    assert compute_hash(HashSpec("djb2", seed=0), "a") == 97
    assert compute_hash(HashSpec("djb2", xor=0xFF), "a") == (5381 * 33 + 97) ^ 0xFF
    spec = HashSpec("crc32", case="lower", wide=True, seed=1, xor=2)
    assert spec.describe() == "crc32, lower, utf16, seed 0x1, xor 0x2" and spec.bits == 32 and not spec.uses_module
    assert HashSpec("fnv1a_64").mask == (1 << 64) - 1 and HashSpec("ror13_module").uses_module


@pytest.mark.parametrize("kwargs", [dict(algorithm="md5"), dict(algorithm="ror13", case="title"),
                                    dict(algorithm="ror13", wide=1), dict(algorithm="ror13", seed=-1),
                                    dict(algorithm="ror13", xor=1 << 32), dict(algorithm="ror13", seed=True)])
def test_spec_validation(kwargs):
    with pytest.raises(ValueError):
        HashSpec(**kwargs)


def test_compute_and_module_hash_errors():
    with pytest.raises(ValueError):
        compute_hash(HashSpec("ror13"), "")
    with pytest.raises(ValueError, match="needs a module"):
        compute_hash(HashSpec("ror13_module"), "Sleep")
    with pytest.raises(ValueError):
        module_hash(HashSpec("ror13"), "")
    assert module_hash(HashSpec("ror13", xor=1), "kernel32.dll") == compute_hash(HashSpec("ror13", xor=1),
                                                                                  "kernel32.dll")


def test_hash_index_lookups():
    spec = HashSpec("ror13")
    index = HashIndex(spec, {"kernel32.dll": ["LoadLibraryA", "Sleep", "Sleep", ""], "user32.dll": ["MessageBoxA"],
                             "kernelbase.dll": ["Sleep"], 5: ["x"], "": ["y"]})  # type: ignore[dict-item]
    assert index.lookup(0xEC0E4E8E) == [("kernel32.dll", "LoadLibraryA")]
    sleep = compute_hash(spec, "Sleep")
    assert sorted(index.lookup(sleep)) == [("kernel32.dll", "Sleep"), ("kernelbase.dll", "Sleep")]
    assert index.lookup(sleep, ["KERNELBASE"]) == [("kernelbase.dll", "Sleep")]
    assert index.lookup(sleep | (1 << 40)) == index.lookup(sleep)  # sign-extended 64-bit constants match
    assert index.lookup(True) == [] and index.lookup_module("x") == []  # type: ignore[arg-type]
    assert index.lookup_module(module_hash(spec, "USER32.DLL")) == ["user32.dll"]
    assert index.names() == {"LoadLibraryA", "Sleep", "MessageBoxA"} and len(index) == 4
    with pytest.raises(TypeError):
        HashIndex("ror13", {})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        HashIndex(spec, [])  # type: ignore[arg-type]


def test_hash_index_filters_versioned_shared_objects():
    spec = HashSpec("ror13")
    index = HashIndex(spec, {"libc.so.6": ["open", "close"], "libfoo.so.1": ["open"], "/usr/lib/libm.so": ["sin"]})
    value = compute_hash(spec, "open")
    assert sorted(index.lookup(value)) == [("libc.so.6", "open"), ("libfoo.so.1", "open")]
    # the resolver passes canonical module names ("libc"); the index keys are file names
    assert index.lookup(value, ["libc"]) == [("libc.so.6", "open")]
    assert index.lookup(value, ["libc.so.6"]) == [("libc.so.6", "open")]
    assert index.lookup(compute_hash(spec, "sin"), ["libm"]) == [("/usr/lib/libm.so", "sin")]
    assert index.lookup(value, ["libbar"]) == []


def _block_api_module_hash(module):
    """Metasploit block_api's module hash byte by byte: ``cmp al, 'a'; jl`` compares signed bytes."""
    value = 0
    for byte in (module + "\0").encode("utf-16-le"):
        signed = byte - 0x100 if byte >= 0x80 else byte
        if signed >= 0x61:
            byte -= 0x20
        value = ((((value >> 13) | (value << 19)) & 0xFFFFFFFF) + byte) & 0xFFFFFFFF
    return value


def test_block_api_module_hash_keeps_bytes_above_0x7f():
    spec = HashSpec("ror13_module")
    for module in ("kernel32.dll", "KERNEL32.DLL", "café.dll", "ÿmodà.dll", "wß2_32.dll"):
        assert module_hash(spec, module) == _block_api_module_hash(module), module
    assert module_hash(spec, "café.dll") != module_hash(spec, "CAFÉ.DLL")  # 0xE9 is not folded
    assert compute_hash(spec, "LoadLibraryA", "kernel32.dll") == 0x0726774C  # the published vector is unchanged


def test_hash_index_limits(monkeypatch):
    import api_typer.core.hashes as module

    monkeypatch.setattr(module, "MAX_NAMES", 2)
    with pytest.raises(LimitError):
        HashIndex(HashSpec("ror13"), {"a.dll": ["A", "B", "C"]})
    monkeypatch.setattr(module, "MAX_MATCHES", 1)
    monkeypatch.setattr(module, "MAX_NAMES", 100)
    clash = HashIndex(HashSpec("crc32", xor=0), {"a.dll": ["X"], "b.dll": ["X"]})
    assert len(clash.lookup(compute_hash(HashSpec("crc32"), "X"))) == 1


def test_parse_hash_spec():
    spec = parse_hash_spec(" ROR13 ", case="Upper", seed="0x10", xor="255")
    assert spec == HashSpec("ror13", "upper", False, 0x10, 255)
    assert parse_hash_spec("crc32").xor == 0
    for bad in (dict(algorithm="nope"), dict(algorithm="ror13", seed="x"), dict(algorithm="ror13", xor="1" * 30),
                dict(algorithm="ror13", case="odd")):
        algorithm = bad.pop("algorithm")
        with pytest.raises(ParseError):
            parse_hash_spec(algorithm, **bad)


def test_hash_index_keeps_every_module_of_a_crowded_hash(monkeypatch):
    import api_typer.core.hashes as module

    spec = HashSpec("crc32")
    names = {f"lib{index:03}.dll": ["DllMain"] for index in range(40)}  # one hash, forty exporters
    index = HashIndex(spec, names)
    value = compute_hash(spec, "DllMain")
    assert len(index) == 40 and len(index.lookup(value)) == module.MAX_MATCHES  # the cap applies to the answer
    assert index.lookup(value, ["LIB039.DLL"]) == [("lib039.dll", "DllMain")]  # past the first sixteen
    assert index.names() == frozenset({"DllMain"})
    monkeypatch.setattr(module, "MAX_MATCHES", 3)
    assert [pair[0] for pair in index.lookup(value)] == ["lib000.dll", "lib001.dll", "lib002.dll"]


def test_lookup_names_caps_distinct_names_not_pairs(monkeypatch):
    import api_typer.core.hashes as module

    spec = HashSpec("djb2")
    first, second = "Ez", "FY"  # djb2 collision: the same hash
    value = compute_hash(spec, first)
    assert compute_hash(spec, second) == value
    names = {f"lib{index:03}.dll": [first] for index in range(module.MAX_MATCHES + 4)}
    names["late.dll"] = [second]  # a colliding name behind more than MAX_MATCHES exporters of the first
    index = HashIndex(spec, names)
    assert {name for _module, name in index.lookup(value)} == {first}  # the pair cap hides the second name
    pairs, truncated = index.lookup_names(value)
    assert {name for _module, name in pairs} == {first, second} and not truncated
    assert len(pairs) == module.MAX_MATCHES + 5
    assert index.lookup_names(value, ["late"]) == ([("late.dll", second)], False)
    assert index.lookup_names(True) == ([], False)  # type: ignore[arg-type]
    monkeypatch.setattr(module, "MAX_MATCHES", 1)  # a second distinct name stops the lookup
    pairs, truncated = index.lookup_names(value)
    assert truncated and {name for _module, name in pairs} == {first}
    monkeypatch.setattr(module, "MAX_MATCHES", 16)
    monkeypatch.setattr(module, "MAX_LOOKUP_PAIRS", 3)  # the hard pair cap
    pairs, truncated = index.lookup_names(value)
    assert truncated and len(pairs) == 3
