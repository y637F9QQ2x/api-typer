"""Seeded fuzzing of every parser and of the engine: malformed input may raise ParseError, never crash."""

import json
import os
import random
import string
import time

import pytest

from api_typer.core import serialize
from api_typer.core.errors import ParseError
from api_typer.core.hashes import ALGORITHMS, HashSpec, parse_hash_spec
from api_typer.core.fuzzy_rank import rank_api_matches, score_match
from api_typer.core.models import (
    MAX_PARAMS,
    Dest,
    ResolutionCall,
    ResolvedAPI,
    Unresolved,
    Value,
    WrapperFunc,
)
from api_typer.core.normalizer import (
    canonical_api_name,
    canonical_module,
    is_plausible_api_name,
    is_plausible_module_name,
    normalize_api_name,
    split_qualified_name,
    undecorate,
)
from api_typer.core.ordinals import parse_ordinal_file, parse_ordinal_table
from api_typer.core.reader import (
    CFSTRING_UTF16_FLAGS,
    ByteReader,
    MemoryImage,
    read_c_string,
    read_cfstring,
    read_counted_string,
    read_pointer,
    read_wide_string,
)
from api_typer.core.resolver import EngineLimits, ResolutionEngine
from api_typer.core.serialize import dumps, loads, parse_json
from api_typer.core.specs import (
    BUILTIN_SPECS,
    ResolverSpec,
    format_extra_resolver,
    parse_extra_resolver,
    parse_extra_resolvers,
)
from api_typer.core.struct_builder import detect_pointer_table

ITERATIONS = 2000
SEED = 42

_PREFIXES = ["", "_", "__", "___", "__imp_", "__imp__", "_imp__", "@", "?", "KERNEL32!", "mod.dll!", " ", "Zw",
             "Nt", "!"]
_SUFFIXES = ["", "A", "W", "Ex", "ExA", "ExW", "@8", "@@16", "@GLIBC_2.2.5", "@plt", "_A", "_W", "_UTF8", " ",
             "@", "@@", "AW", "ExEx", "\x00", "é"]
_WORDS = ["Get", "Proc", "Address", "Load", "Library", "Virtual", "Alloc", "Create", "File", "Rtl", "Init",
          "Unicode", "String", "Heap", "Close", "x", "WSA", "Startup", "DC", "Ex", "A", "W", "Zw", "Nt"]


def random_name(rng: random.Random) -> str:
    roll = rng.random()
    if roll < 0.15:
        return "".join(chr(rng.randrange(0, 0x3000)) for _ in range(rng.randrange(0, 12)))
    if roll < 0.25:
        return "".join(rng.choice(string.printable) for _ in range(rng.randrange(0, 40)))
    body = "".join(rng.choice(_WORDS) for _ in range(rng.randrange(0, 5)))
    return rng.choice(_PREFIXES) + body + rng.choice(_SUFFIXES) + (rng.choice(_SUFFIXES) if rng.random() < 0.3 else "")


@pytest.mark.parametrize("seed", [SEED, 7])
def test_fuzz_normalizer_is_total_and_idempotent(seed):
    rng = random.Random(seed)
    for _ in range(ITERATIONS):
        name = random_name(rng)
        key = normalize_api_name(name)
        assert isinstance(key, str)
        assert normalize_api_name(key) == key, name
        plain = undecorate(name)
        assert undecorate(plain) == plain, name
        assert isinstance(canonical_api_name(name), str)
        module = canonical_module(name)
        assert canonical_module(module) == module, name
        qualifier, rest = split_qualified_name(name)
        assert qualifier is None or isinstance(qualifier, str)
        assert isinstance(rest, str)
        assert isinstance(is_plausible_api_name(name), bool)
        assert isinstance(is_plausible_module_name(module), bool)
        assert normalize_api_name(name.encode("utf-8", "surrogatepass")) == \
            normalize_api_name(name.encode("utf-8", "surrogatepass").decode("latin-1"))


def random_bytes(rng: random.Random, low: int = 0, high: int = 64) -> bytes:
    size = rng.randrange(low, high + 1)
    roll = rng.random()
    if roll < 0.3:
        return bytes(rng.choice((0, 0x41, 0x7A, 0xFF)) for _ in range(size))
    if roll < 0.5:
        return "".join(rng.choice(string.ascii_letters + "\0") for _ in range(size)).encode()
    return bytes(rng.randrange(256) for _ in range(size))


def test_fuzz_byte_reader():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        data = random_bytes(rng)
        base = rng.choice((0, 0x1000, (1 << 64) - 0x100, rng.randrange(1 << 32)))
        reader = ByteReader(data, base, big_endian=rng.random() < 0.5)
        address = base + rng.randrange(-4, len(data) + 4)
        for operation in range(6):
            try:
                if operation == 0:
                    assert len(reader.read(address, rng.randrange(0, 12))) >= 0
                elif operation == 1:
                    reader.uint(address, rng.choice((1, 2, 4, 8)))
                elif operation == 2:
                    reader.pointer(address, rng.choice((4, 8)))
                elif operation == 3:
                    assert b"\0" not in reader.c_string(address, rng.randrange(0, 70))
                elif operation == 4:
                    assert "\0" not in reader.wide_string(address, rng.randrange(0, 40))
                else:
                    reader.contains(address, rng.randrange(-2, 10))
            except ParseError:
                pass


def random_image(rng: random.Random) -> MemoryImage:
    regions = []
    position = rng.randrange(0, 0x100)
    for _ in range(rng.randrange(0, 4)):
        data = random_bytes(rng, 0, 48)
        regions.append((position, data))
        position += len(data) + rng.randrange(0, 8)
    return MemoryImage(regions)


def test_fuzz_memory_parsers():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        image = random_image(rng)
        address = rng.randrange(0, 0x200)
        pointer_size = rng.choice((4, 8))
        big = rng.random() < 0.3
        for parser in range(4):
            try:
                if parser == 0:
                    read_c_string(image, address, max_len=rng.randrange(0, 64))
                elif parser == 1:
                    read_wide_string(image, address, max_chars=rng.randrange(0, 32), big_endian=big)
                elif parser == 2:
                    result = read_counted_string(image, address, pointer_size=pointer_size, wide=rng.random() < 0.5,
                                                 big_endian=big, max_bytes=rng.randrange(0, 128))
                    assert result.length <= result.maximum_length
                else:
                    read_pointer(image, address, pointer_size, big_endian=big)
            except ParseError:
                pass
        assert len(image.read(address, rng.randrange(0, 64))) <= 64


def test_fuzz_memory_image_construction():
    rng = random.Random(SEED)
    built = 0
    for _ in range(ITERATIONS):
        regions = [(rng.randrange(0, 0x80), random_bytes(rng, 0, 16)) for _ in range(rng.randrange(0, 5))]
        try:
            image = MemoryImage(regions)
        except ParseError:
            continue
        built += 1
        for start, data in regions:
            assert image.read(start, len(data))[:len(data)] == data[:len(image.read(start, len(data)))]
    assert built > ITERATIONS // 10


def random_value(rng: random.Random) -> Value:
    kind = rng.randrange(9)
    if kind == 0:
        return Value.const(rng.choice((0, 1, 7, 115, 0xFFFF, 0x10000, rng.randrange(0, 0x600), (1 << 64) - 1,
                                       -1, rng.randrange(1 << 64))))
    if kind == 1:
        return Value.string(rng.choice(("kernel32.dll", "VirtualAlloc", "", "ws2_32", "x y", random_name(rng)))[:200])
    if kind == 2:
        return Value.param(rng.randrange(0, 4))
    if kind == 3:
        return Value.call(rng.randrange(0x1000, 0x1040))
    if kind == 4:
        return Value.load(rng.randrange(0, 0x600))
    if kind == 5:
        return Value.local(rng.choice(("a", "b", "h", "s")))
    if kind == 6:
        return Value.addr_of(rng.choice(("a", "b", "h", "s")))
    return Value()


def random_dest(rng: random.Random) -> Dest:
    kind = rng.randrange(6)
    if kind == 0:
        return Dest.global_(rng.randrange(0, 0x600, 4))
    if kind == 1:
        return Dest.local(rng.choice(("a", "b", "h", "p")))
    if kind == 2:
        return Dest.field(random_value(rng), rng.randrange(-16, 64, 4))
    if kind == 3:
        return Dest.returned()
    return Dest.none()


_CALLEES = [spec.name for spec in BUILTIN_SPECS] + ["", "sub_1100", "resolve", "_GetProcAddress@8"]


def random_calls(rng: random.Random):
    calls = []
    functions = [None, 0x1100, 0x1200, 0x1300]
    for _ in range(rng.randrange(0, 14)):
        calls.append(ResolutionCall(
            rng.randrange(0x1000, 0x1040),
            rng.choice(_CALLEES),
            args=[random_value(rng) for _ in range(rng.randrange(0, 6))],
            dest_var=random_dest(rng),
            function=rng.choice(functions),
            target=rng.choice((None, 0x1100, 0x1200, 0x1300, 0x9999)),
            target_value=rng.choice((None, random_value(rng))),
            name_arg=rng.choice((None, None, random_value(rng))),
        ))
    return calls


def test_fuzz_resolution_engine():
    rng = random.Random(SEED)
    resolved_total = 0
    for iteration in range(ITERATIONS):
        image = random_image(rng)
        if rng.random() < 0.5:
            blob = bytearray(0x600)
            for text in ("kernel32.dll", "VirtualAlloc", "ws2_32.dll", "ntdll.dll", "NtClose"):
                offset = rng.randrange(0, 0x5F0 - len(text))
                blob[offset:offset + len(text) + 1] = text.encode() + b"\0"
            image = MemoryImage([(0, bytes(blob))])
        engine = ResolutionEngine(image, pointer_size=rng.choice((4, 8)),
                                  limits=EngineLimits(max_wrapper_depth=rng.randrange(0, 4),
                                                      max_iterations=rng.randrange(1, 5)))
        calls = random_calls(rng)
        result = engine.resolve(calls)
        assert result == engine.resolve(list(reversed(calls))) or len({c.addr for c in calls}) < len(calls)
        sites = [item.call_site for item in result.resolved]
        unresolved_sites = [item.call_site for item in result.unresolved]
        assert sites == sorted(set(sites)) and unresolved_sites == sorted(set(unresolved_sites))
        assert not set(sites) & set(unresolved_sites)
        for item in result.resolved:
            assert isinstance(item, ResolvedAPI) and 0.0 <= item.confidence <= 1.0
            assert is_plausible_api_name(item.name)
        for wrapper in result.wrappers:
            assert isinstance(wrapper, WrapperFunc) and 1 <= wrapper.depth <= 3
        resolved_total += len(sites)
        if iteration % 50 == 0:
            assert detect_pointer_table(result.resolved, pointer_size=engine.pointer_size) is not None
    assert resolved_total > 100


def random_resolved(rng: random.Random) -> ResolvedAPI:
    return ResolvedAPI(
        rng.randrange(0, 1 << 64),
        rng.choice(("VirtualAlloc", "x", "?Foo@@YAXXZ", "Ordinal_7", "a" * rng.randrange(1, 300))),
        rng.choice((None, "kernel32", "ws2_32", "é")),
        rng.choice((0.0, 1.0, 0.5, rng.random())),
        random_dest(rng),
        rng.choice((None, rng.randrange(0, 0x10000))),
        rng.choice(("", "GetProcAddress")),
        rng.choice((None, rng.randrange(0, 1 << 64))),
        tuple(rng.randrange(0, 1 << 64) for _ in range(rng.randrange(0, 4))),
        tuple(random_name(rng) for _ in range(rng.randrange(0, 3))),
    )


def random_wrapper(rng: random.Random) -> WrapperFunc:
    keys = rng.sample(("name", "module", "out", "ordinal"), rng.randrange(0, 5))
    return WrapperFunc(rng.randrange(0, 1 << 64), rng.choice(("GetProcAddress", "sub_401000")),
                       {key: rng.randrange(0, MAX_PARAMS) for key in keys}, rng.choice((None, "resolve")),
                       rng.choice(("resolve", "load")), rng.randrange(1, 9), rng.choice((None, "ntdll")),
                       rng.choice((None, "Sleep")), rng.random() < 0.5,
                       rng.choice(("ascii", "utf16", "ansi_string", "unicode_string")),
                       rng.choice((None, "ascii", "utf16")), rng.choice((None, 5)), rng.choice((None, 6)))


def test_fuzz_serializer_round_trip():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        resolved = [random_resolved(rng) for _ in range(rng.randrange(0, 4))]
        wrappers = [random_wrapper(rng) for _ in range(rng.randrange(0, 3))]
        unresolved = [Unresolved(rng.randrange(0, 1 << 64), "GetProcAddress", random_name(rng))
                      for _ in range(rng.randrange(0, 3))]
        meta = {"n": rng.randrange(-5, 5), "t": random_name(rng)[:100], "b": rng.random() < 0.5}
        text = dumps(resolved, wrappers, unresolved, meta)
        document = loads(text)
        assert list(document.resolved) == resolved and list(document.wrappers) == wrappers
        assert list(document.unresolved) == unresolved and dict(document.meta) == meta
        assert dumps(document.resolved, document.wrappers, document.unresolved, document.meta) == text


def mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randrange(1, 6)):
        if not chars:
            break
        roll = rng.random()
        index = rng.randrange(len(chars))
        if roll < 0.3:
            chars[index] = rng.choice('{}[]",:0123456789-+.eE truefalsnul\\\x00￿')
        elif roll < 0.5:
            del chars[index:index + rng.randrange(1, 8)]
        elif roll < 0.7:
            chars.insert(index, rng.choice(('"', "[", "{", "1e999", "-", "NaN", "\\u0000", "[[[[[[[[[[[[[[[[[[")))
        elif roll < 0.85:
            chars = chars[:index]
        else:
            chars[index:index] = list(rng.choice(('"kind":"x"', '"data":true', '"version":2', '"call_site":-1')))
    return "".join(chars)


def test_fuzz_serializer_rejects_malformed_documents():
    rng = random.Random(SEED)
    base = dumps([random_resolved(rng) for _ in range(3)], [random_wrapper(rng)],
                 [Unresolved(1, "GetProcAddress", "why")], {"tool": "api-typer"})
    accepted = 0
    for _ in range(ITERATIONS):
        candidate = mutate(rng, base)
        try:
            document = loads(candidate if rng.random() < 0.8 else candidate.encode("utf-8", "surrogatepass"))
        except ParseError:
            continue
        accepted += 1
        assert all(isinstance(item, ResolvedAPI) for item in document.resolved)
    assert accepted < ITERATIONS


def test_fuzz_json_garbage():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        raw = random_bytes(rng, 0, 80)
        if rng.random() < 0.5:
            raw = json.dumps(json.loads(json.dumps([rng.random(), random_name(rng), {"a": [1]}]))).encode() + raw
        try:
            loads(raw)
        except ParseError:
            pass


def test_fuzz_ordinal_tables_and_resolver_definitions():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        table = {rng.choice((str(rng.randrange(-5, 0x11000)), rng.randrange(0, 0x11000), random_name(rng), None,
                             3.5)): rng.choice((random_name(rng), "send", 5, None))
                 for _ in range(rng.randrange(0, 8))}
        parsed = parse_ordinal_table(table)
        assert all(0 < key <= 0xFFFF and is_plausible_api_name(value) for key, value in parsed.items())
        line = rng.choice((random_name(rng), ":".join(random_name(rng)[:6] for _ in range(rng.randrange(1, 6))),
                           f"f:{rng.randrange(-2, 40)}:{rng.randrange(-2, 40)}", "f:1:-:" + random_name(rng)[:8]))
        try:
            spec = parse_extra_resolver(line)
            assert spec.name_index is not None
        except ParseError:
            pass
        specs, errors = parse_extra_resolvers([line, random_name(rng)])
        assert len(specs) + len(errors) <= 2


def test_fuzz_struct_builder():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        items = []
        for _ in range(rng.randrange(0, 12)):
            item = random_resolved(rng)
            if rng.random() < 0.6:
                item = ResolvedAPI(item.call_site, item.name[:40], item.module, item.confidence,
                                   Dest.global_(0x5000 + 8 * rng.randrange(0, 6)), function=item.function)
            items.append(item)
        tables = detect_pointer_table(items, pointer_size=rng.choice((4, 8)), min_entries=rng.randrange(1, 3),
                                      max_gap=rng.randrange(0, 3))
        for table in tables:
            offsets = [entry.offset for entry in table.entries]
            assert offsets == sorted(set(offsets)) and offsets[0] >= 0
            assert table.to_c().endswith("};") and len(table.member_names()) == len(table.entries)


def test_fuzz_fuzzy_ranking():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        candidates = [random_name(rng) for _ in range(rng.randrange(0, 10))]
        query = rng.choice((random_name(rng), rng.choice(candidates) if candidates else "", "va", ""))
        limit = rng.choice((None, 3))
        results = rank_api_matches(query, candidates, limit=limit)
        scores = [score for _name, score in results]
        assert all(0.0 <= score <= 1.0 for score in scores)
        assert scores == sorted(scores, reverse=True)
        assert results == rank_api_matches(query, list(reversed(candidates)), limit=limit) or not query.strip()
        for name, score in results:
            assert name in candidates
            if query.strip():
                assert score_match(query, name) == score


def _flipped(rng: random.Random, data: bytes) -> bytes:
    """``data`` with a few bit flips and, sometimes, truncated."""
    raw = bytearray(data)
    for _ in range(rng.randrange(0, 3)):
        if raw:
            raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
    if raw and rng.random() < 0.2:
        del raw[rng.randrange(len(raw)):]
    return bytes(raw)


def test_fuzz_cfstring_records():
    rng = random.Random(SEED)
    decoded = 0
    for _ in range(ITERATIONS):
        pointer_size, big = rng.choice((4, 8)), rng.random() < 0.3
        order = "big" if big else "little"
        top = (1 << (8 * pointer_size)) - 1
        chars = random_bytes(rng, 0, 40)
        flags = rng.choice((CFSTRING_UTF16_FLAGS, 0x7C8, 0x7D0 | 0x10000, rng.randrange(1 << 32)))
        length = rng.choice((len(chars), len(chars), len(chars) // 2, rng.randrange(0, 64), top, 0x10000))  # inflated
        data = 0x100 if rng.random() < 0.6 else rng.choice((0, 0x100 + rng.randrange(-8, 64), top))
        record = (rng.randrange(top + 1).to_bytes(pointer_size, order) + flags.to_bytes(4, order).ljust(pointer_size,
                  b"\0") + data.to_bytes(pointer_size, order) + length.to_bytes(pointer_size, order))
        if rng.random() < 0.5:
            record = _flipped(rng, record)
        image = MemoryImage([(0, record), (0x100, chars)])
        address = 0 if rng.random() < 0.8 else rng.choice((1, 0xF0))
        try:
            text = read_cfstring(image, address, pointer_size=pointer_size, big_endian=big,
                                 max_bytes=rng.choice((0, 16, 4096, 4096)))
        except ParseError:
            continue
        assert isinstance(text, str) and len(text) <= 4096
        decoded += 1
    assert decoded > ITERATIONS // 20


def test_fuzz_ordinal_files():
    rng = random.Random(SEED)
    valid = json.dumps({"MFC42.DLL": {"1576": "AfxWinMain", "2": "Second"}, "msvbvm60.dll": {"100": "ThunRTMain"},
                        "C:\\\\Windows\\\\x.dll": {"7": "Seven"}})
    parsed = 0
    for _ in range(ITERATIONS):
        roll = rng.random()
        if roll < 0.5:
            candidate = mutate(rng, valid)
        elif roll < 0.7:
            candidate = json.dumps({random_name(rng)[:20] or "m": {str(rng.choice((0, 1, 0xFFFF, 0x10000, -1,
                                                                                 1 << 70))): random_name(rng)}})
        elif roll < 0.85:
            candidate = json.dumps({"a.dll": {"1": {"nested": [1, [2, {"3": "x"}]]}}, "b.dll": [1, 2]})
        else:
            candidate = valid[:rng.randrange(len(valid))]
        data = candidate.encode("utf-8", "surrogatepass") if rng.random() < 0.5 else candidate
        try:
            tables = parse_ordinal_file(data)
        except ParseError:
            continue
        parsed += 1
        assert isinstance(tables, dict)
        for module, table in tables.items():
            assert isinstance(module, str) and module and isinstance(table, dict)
            assert all(0 < ordinal <= 0xFFFF and is_plausible_api_name(name) for ordinal, name in table.items())
    assert parsed > 100


def test_fuzz_hash_specs():
    rng = random.Random(SEED)
    built = 0
    numbers = ("0", "1", "0x10", "0X5A5A5A5A", "4294967295", "0xffffffffffffffff", "18446744073709551616", "-1",
               "x", "", " 0x1 ", "1" * 25, "0x", "1e3")
    for _ in range(ITERATIONS):
        algorithm = rng.choice(sorted(ALGORITHMS) + ["", "md5", " ROR13 ", "Crc32", random_name(rng)])
        case = rng.choice(("none", "upper", "lower", "UPPER", " lower ", "title", ""))
        seed = rng.choice((None, rng.choice(numbers)))
        xor = rng.choice((None, rng.choice(numbers)))
        try:
            spec = parse_hash_spec(algorithm, case=case, wide=rng.random() < 0.5, seed=seed, xor=xor)
        except ParseError:
            continue
        built += 1
        assert isinstance(spec, HashSpec) and spec.algorithm in ALGORITHMS
        assert 0 <= spec.xor <= spec.mask and (spec.seed is None or 0 <= spec.seed <= spec.mask)
    assert built > ITERATIONS // 10


_KEYED_KEYS = ("name", "function", "func", "role", "kind", "arg", "namearg", "module", "handle", "module_enc", "out",
               "ordinal", "enc", "encoding", "module_name", "hash", "module_hash", "algo", "case", "wide", "seed",
               "xor", "addr", "bogus", "Name", "MODULE-ENC")
_KEYED_VALUES = {
    "role": ("resolve", "load", "hash", "loader", "x", ""),
    "enc": ("ascii", "utf16", "ansi_string", "unicode_string", "cfstring", "ebcdic"),
    "algo": ("ror13", "crc32", "djb2", "fnv1a_64", "md5", ""),
    "case": ("upper", "lower", "none", "title"),
    "wide": ("yes", "no", "1", "0", "maybe", ""),
}


def test_fuzz_keyed_resolver_definitions_round_trip():
    rng = random.Random(SEED)
    accepted = 0
    for _ in range(ITERATIONS * 2):
        parts = []
        if rng.random() < 0.9:
            parts.append("name=" + rng.choice(("f", "Loader::Resolve", "sub_401000", "a b", "~X", "", random_name(rng))))
        for _ in range(rng.randrange(0, 7)):
            key = rng.choice(_KEYED_KEYS)
            canonical = key.lower().replace("_", "").replace("-", "")
            pool = _KEYED_VALUES.get({"encoding": "enc", "moduleenc": "enc", "kind": "role"}.get(canonical, canonical))
            if pool and rng.random() < 0.8:
                value = rng.choice(pool)
            else:
                value = rng.choice((str(rng.randrange(-2, 20)), "-", "0x401000", hex(rng.randrange(1 << 70)), "ntdll",
                                    "", '"quoted"', random_name(rng)[:10]))
            parts.append(f"{key}={value}")
        line = rng.choice((", ", "; ", ",")).join(parts)
        try:
            spec = parse_extra_resolver(line)
        except ParseError:
            continue
        assert isinstance(spec, ResolverSpec)
        accepted += 1
        assert parse_extra_resolver(format_extra_resolver(spec)) == spec, line
    assert accepted > 100


def test_fuzz_json_precheck_with_escape_runs_and_window_boundaries(monkeypatch):
    rng = random.Random(SEED)
    monkeypatch.setattr(serialize, "_PRECHECK_WINDOW", 64)  # many window boundaries
    pieces = ('"', '\\"', "\\\\", "\\", "[", "]", "{", "}", "1" * 20, "9" * 41, ",", ":", " ", "x", '"a"')
    started = time.perf_counter()
    for iteration in range(ITERATIONS):
        parts = []
        for _ in range(rng.randrange(1, 12)):
            parts.append(rng.choice(pieces) * rng.randrange(1, 40))
        if iteration % 400 == 0:
            parts.append('"' + '\\"' * 200_000)  # a long unterminated run of escaped quotes
        text = "".join(parts)
        for candidate in (text, "[" + text + "]", '{"k":' + text + "}"):
            try:
                parse_json(candidate)
            except ParseError:
                pass
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert time.perf_counter() - started < 30  # linear: the earlier regex pre-check was quadratic here


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_fuzz_engine_with_wrapper_chains(seed):
    """Random but well-formed wrapper chains always resolve through every level."""
    rng = random.Random(seed)
    for _ in range(ITERATIONS // 3):
        depth = rng.randrange(1, 5)
        blob = bytearray(b"\0VirtualAlloc\0kernel32.dll\0")
        image = MemoryImage([(0x10000, bytes(blob))])
        calls = [ResolutionCall(0x2000, "GetProcAddress", args=[Value.string("kernel32"), Value.param(0)],
                                dest_var=Dest.returned(), function=0x2000)]
        for level in range(1, depth):
            calls.append(ResolutionCall(0x2000 + level * 0x100, "", args=[Value.param(0)], dest_var=Dest.returned(),
                                        function=0x2000 + level * 0x100, target=0x2000 + (level - 1) * 0x100))
        outer = 0x2000 + (depth - 1) * 0x100
        calls.append(ResolutionCall(0x1000, "", args=[Value.const(0x10001)], dest_var=Dest.global_(0x5000),
                                    function=0x1000, target=outer))
        rng.shuffle(calls)
        result = ResolutionEngine(image, limits=EngineLimits(max_wrapper_depth=4)).resolve(calls)
        item = result.by_call_site()[0x1000]
        assert (item.name, len(item.via)) == ("VirtualAlloc", depth)
        assert item.confidence == pytest.approx(0.95 ** depth, abs=1e-4)
