"""Fuzzing the engine and the serializer with the new value kinds, destinations, stack and control-flow facts."""

import random

from api_typer.core.errors import ParseError
from api_typer.core.hashes import HashSpec, compute_hash
from api_typer.core.models import (
    Dest,
    FunctionFacts,
    PointerCopy,
    ResolutionCall,
    ResolvedAPI,
    StackArg,
    Value,
)
from api_typer.core.normalizer import is_plausible_api_name
from api_typer.core.reader import MemoryImage
from api_typer.core.resolver import EngineLimits, ResolutionEngine
from api_typer.core.serialize import ResultDocument, dump_document, loads
from api_typer.core.specs import BUILTIN_SPECS, parse_extra_resolvers
from api_typer.core.struct_builder import detect_pointer_table

SEED = 20261129
ITERATIONS = 600
FUNCTIONS = (None, 0x1100, 0x1200, 0x1300)
SPECS, _ERRORS = parse_extra_resolvers(["name=by_hash, role=hash, hash=1, algo=ror13",
                                        "name=walker, role=hash, hash=2, module_hash=1, algo=crc32, case=lower",
                                        "name=Loader::Resolve, arg=2, module=1, out=3", "name=getmod, role=load, arg=1"])
EXPORTS = {"kernel32.dll": ["LoadLibraryA", "VirtualAlloc", "Sleep"], "ntdll.dll": ["NtClose"]}
_CALLEES = [spec.name for spec in BUILTIN_SPECS] + list(SPECS) + ["", "sub_1100"]


def base_value(rng):
    kind = rng.randrange(8)
    if kind == 0:
        return Value.const(rng.choice((0, 1, 7, rng.randrange(0, 0x600), (1 << 64) - 1, (1 << 64) - 2)))
    if kind == 1:
        return Value.param(rng.randrange(0, 3))
    if kind == 2:
        return Value.call(rng.randrange(0x1000, 0x1040))
    if kind == 3:
        return Value.load(rng.randrange(0, 0x600))
    if kind == 4:
        return Value.local(rng.choice(("a", "h", "s")))
    if kind == 5:
        return Value.addr_of(rng.choice(("a", "h", "s")), rng.choice((0, 0, 8)))
    if kind == 6:
        return Value.string(rng.choice(("kernel32.dll", "Sleep", "x y", "")))
    return Value()


def random_value(rng, depth=0):
    kind = rng.randrange(10)
    if kind < 6 or depth > 2:
        return base_value(rng)
    if kind < 8:
        base = random_value(rng, depth + 1)
        return Value.field(base, rng.randrange(-8, 0x40, 8)) if not base.is_unknown else base
    if kind == 8:
        return Value.table(rng.randrange(0, 0x500, 8), rng.choice((8, 16)))
    return Value.const(compute_hash(HashSpec("ror13"), rng.choice(("Sleep", "VirtualAlloc", "NtClose"))))


def random_dest(rng):
    kind = rng.randrange(8)
    if kind == 0:
        return Dest.global_(rng.randrange(0, 0x600, 8))
    if kind == 1:
        return Dest.local(rng.choice(("a", "h", "p")), shared=rng.random() < 0.3)
    if kind == 2:
        base = random_value(rng, 1)
        return Dest.field(base, rng.randrange(-16, 64, 8)) if base.depth < 4 else Dest.none()
    if kind == 3:
        return Dest.table(rng.randrange(0, 0x500, 8), 8, indirect=rng.random() < 0.5)
    if kind == 4:
        return Dest.returned()
    return Dest.none()


def random_stack(rng, count):
    stack = {}
    for index in range(count):
        if rng.random() < 0.2:
            data = rng.choice((b"Sleep\0", b"VirtualAlloc\0", "ntdll.dll\0".encode("utf-16-le"), b"\x1e\0\x20\0",
                               bytes(rng.randrange(256) for _ in range(rng.randrange(1, 12)))))
            forward = random_dest(rng) if rng.random() < 0.3 else None
            stack[index] = StackArg(((rng.choice((0, 0, 2)), data),), forward)
    return stack


def random_calls(rng):
    calls = []
    for order in range(rng.randrange(0, 16)):
        args = [random_value(rng) for _ in range(rng.randrange(0, 5))]
        calls.append(ResolutionCall(
            rng.randrange(0x1000, 0x1040), rng.choice(_CALLEES), args=args, dest_var=random_dest(rng),
            function=rng.choice(FUNCTIONS), target=rng.choice((None, 0x1100, 0x1200, 0x1300)),
            target_value=rng.choice((None, random_value(rng))), block=rng.choice((None, 0, 1, 2, 3)),
            order=rng.choice((None, order)), stack_args=random_stack(rng, len(args))))
    return calls


def random_facts(rng):
    facts = []
    for start in (0x1100, 0x1200, 0x1300):
        if rng.random() < 0.6:
            blocks = {block: tuple(rng.sample(range(4), rng.randrange(0, 3))) for block in range(4)}
            copies = [PointerCopy(random_dest(rng), random_value(rng), rng.choice(("", "GetProcAddress", "x")),
                                  rng.randrange(0x1000, 0x1040), rng.choice((None, 0, 1)), rng.randrange(0, 20))
                      for _ in range(rng.randrange(0, 3))]
            facts.append(FunctionFacts(start, blocks, [random_value(rng) for _ in range(rng.randrange(0, 3))],
                                       copies))
    return facts


def test_fuzz_engine_with_new_facts_never_crashes():
    rng = random.Random(SEED)
    blob = bytearray(0x600)
    for text in ("kernel32.dll", "VirtualAlloc", "Sleep", "ntdll.dll", "NtClose"):
        offset = rng.randrange(0, 0x5F0 - len(text))
        blob[offset:offset + len(text) + 1] = text.encode() + b"\0"
    image = MemoryImage([(0, bytes(blob))])
    total = 0
    for _ in range(ITERATIONS):
        engine = ResolutionEngine(image, pointer_size=rng.choice((4, 8)), extra_specs=SPECS, export_names=EXPORTS,
                                  platform=rng.choice((None, "linux", "darwin", "windows")),
                                  own_exports={7: "MyExport"},
                                  limits=EngineLimits(max_wrapper_depth=rng.randrange(0, 3), max_iterations=3))
        calls, facts = random_calls(rng), random_facts(rng)
        result = engine.resolve(calls, facts)
        assert result == engine.resolve(calls, facts)  # deterministic
        for item in result.resolved:
            assert isinstance(item, ResolvedAPI) and 0.0 <= item.confidence <= 1.0
            assert is_plausible_api_name(item.name)
        keys = [item.key for item in result.resolved]
        assert len(keys) == len(set(keys))
        for target in result.call_targets:
            assert 0.0 <= target.confidence <= 1.0
        detect_pointer_table(result.resolved, pointer_size=engine.pointer_size, min_field_entries=1, calls=calls)
        document = ResultDocument(result.resolved, result.wrappers, result.unresolved, stubs=result.stubs,
                                  call_targets=result.call_targets)
        assert loads(dump_document(document)) == document
        total += len(result.resolved)
    assert total > 20  # the random programs do resolve APIs (the engine is exercised, not only rejected)


LIMITED_ITERATIONS = 2000
NAME_TABLE = 0x400


def test_fuzz_engine_never_exceeds_the_resolution_limit():
    rng = random.Random(SEED + 1)
    blob = bytearray(0x600)
    names = []
    for offset, text in ((0x40, "VirtualAlloc"), (0x60, "Sleep"), (0x80, "NtClose"), (0xA0, "kernel32.dll")):
        blob[offset:offset + len(text) + 1] = text.encode() + b"\0"
        names.append(offset)
    for slot in range(16):  # a name table read in loops: 16 plausible names, then the end
        blob[NAME_TABLE + 8 * slot:NAME_TABLE + 8 * slot + 8] = names[slot % 3].to_bytes(8, "little")
    image = MemoryImage([(0, bytes(blob))])
    limited = rejected = 0
    for _ in range(LIMITED_ITERATIONS):
        limits = EngineLimits(max_wrapper_depth=rng.randrange(0, 3), max_iterations=2,
                              max_resolved=rng.randint(1, 8))
        engine = ResolutionEngine(image, pointer_size=rng.choice((4, 8)), extra_specs=SPECS, export_names=EXPORTS,
                                  platform=rng.choice((None, "linux", "darwin", "windows")), limits=limits)
        calls = random_calls(rng)
        for _loop in range(rng.randrange(0, 3)):  # table loops that hit the limit
            calls.append(ResolutionCall(rng.randrange(0x1000, 0x1040), "GetProcAddress",
                                        args=[Value.string("kernel32.dll"), Value.table(NAME_TABLE, 8)],
                                        dest_var=random_dest(rng), function=rng.choice(FUNCTIONS)))
        try:
            result = engine.resolve(calls, random_facts(rng))
        except ParseError:  # LimitError included: the only exceptions allowed out
            rejected += 1
            continue
        assert len(result.resolved) <= limits.max_resolved
        assert all(isinstance(item, ResolvedAPI) and is_plausible_api_name(item.name) for item in result.resolved)
        limited += any(text.startswith(f"more than {limits.max_resolved} resolutions") for text in result.warnings)
    assert limited > 200 and rejected < LIMITED_ITERATIONS  # the limit is reached often, runs are not rejected
