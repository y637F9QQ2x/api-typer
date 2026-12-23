"""Resolution engine: control flow, stack objects, fields, table loops, hashes, pseudo-handles, stubs, copies."""

import itertools
import os
import random
import struct
import time

import pytest

from api_typer.core.hashes import MAX_MATCHES, HashSpec, compute_hash, module_hash
from api_typer.core.models import (
    NOTE_SHARED_DEST,
    Dest,
    FunctionFacts,
    PointerCopy,
    ResolutionCall,
    StackArg,
    Value,
)
from api_typer.core.resolver import (
    AMBIGUOUS_MODULE_FACTOR,
    HASH_FACTOR,
    REUSED_STRUCT_FACTOR,
    STACK_STRING_FACTOR,
    TABLE_FACTOR,
    UNKNOWN_MODULE_FACTOR,
    WRAPPER_FACTOR,
    EngineLimits,
    ResolutionEngine,
    _Cfg,
    _Write,
)
from api_typer.core.specs import parse_extra_resolvers
from synth import Blob

MAIN, WRAP, OTHER, STUB = 0x401000, 0x402000, 0x405000, 0x406000
DIAMOND = FunctionFacts(MAIN, {0: (1, 2), 1: (3,), 2: (3,), 3: ()})


def call(addr, name="", *args, dest=None, function=MAIN, target=None, target_value=None, block=None, order=None,
         stack=None):
    return ResolutionCall(addr, name, args=list(args), dest_var=dest, function=function, target=target,
                          target_value=target_value, block=block, order=order, stack_args=stack or ())


@pytest.fixture
def blob():
    return Blob(0x10000000)


def engine(blob, **kw):
    return ResolutionEngine(blob.image(), **kw)


def one(result, site, index=None):
    matches = [item for item in result.resolved if item.call_site == site and item.index == index]
    assert len(matches) == 1, result
    return matches[0]


def put_pointers(blob, offset, values):
    return blob.put(offset, struct.pack("<" + "Q" * len(values), *values))


# --------------------------------------------------------------------------- reaching definitions


def branch_calls(blob, first, second):
    a, b, alloc = blob.wstr(first), blob.wstr(second), blob.cstr("VirtualAlloc")
    return [
        call(0x401010, "GetModuleHandleExW", Value.const(0), Value.const(a), Value.addr_of("h"), block=1, order=1),
        call(0x401020, "GetModuleHandleExW", Value.const(0), Value.const(b), Value.addr_of("h"), block=2, order=2),
        call(0x401030, "GetProcAddress", Value.local("h"), Value.const(alloc), block=3, order=3),
    ]


def test_handles_written_on_two_branches_are_ambiguous(blob):
    calls = branch_calls(blob, "kernel32.dll", "kernelbase.dll")
    item = one(engine(blob).resolve(calls, [DIAMOND]), 0x401030)
    assert item.module is None and item.confidence == AMBIGUOUS_MODULE_FACTOR
    assert "several modules reach this handle" in item.notes
    # without the control-flow graph the last write in address order is used (the old behaviour)
    assert one(engine(blob).resolve(calls), 0x401030).module == "kernelbase"


def test_same_module_on_both_branches_is_known(blob):
    calls = branch_calls(blob, "kernel32.dll", "KERNEL32.DLL")
    item = one(engine(blob).resolve(calls, [DIAMOND]), 0x401030)
    assert (item.module, item.confidence) == ("kernel32", 1.0)


def test_same_block_and_loop_reaching_definitions(blob):
    k32, ntdll, close = blob.wstr("kernel32.dll"), blob.wstr("ntdll.dll"), blob.cstr("NtClose")
    load = "GetModuleHandleExW"
    # block 0: h = k32; block 1 (loop body): GetProcAddress(h); h = ntdll; loop back to 1, exit to 2
    loop = FunctionFacts(MAIN, {0: (1,), 1: (1, 2), 2: ()})
    calls = [
        call(0x401000, load, Value.const(0), Value.const(k32), Value.addr_of("h"), block=0, order=0),
        call(0x401010, "GetProcAddress", Value.local("h"), Value.const(close), block=1, order=1),
        call(0x401020, load, Value.const(0), Value.const(ntdll), Value.addr_of("h"), block=1, order=2),
        call(0x401030, "GetProcAddress", Value.local("h"), Value.const(close), block=1, order=3),
        call(0x401040, "GetProcAddress", Value.local("h"), Value.const(close), block=2, order=4),
    ]
    result = engine(blob).resolve(calls, [loop])
    assert one(result, 0x401010).module is None  # k32 on the first iteration, ntdll on the next ones
    assert one(result, 0x401030).module == "ntdll"  # the write just before it in the same block
    assert one(result, 0x401040).module == "ntdll"
    unreachable = FunctionFacts(MAIN, {0: (), 1: (2,), 2: ()})
    calls = [call(0x401000, load, Value.const(0), Value.const(k32), Value.addr_of("h"), block=0, order=0),
             call(0x401010, "GetProcAddress", Value.local("h"), Value.const(close), block=2, order=1)]
    assert one(engine(blob).resolve(calls, [unreachable]), 0x401010).module is None  # no write reaches it


def test_large_graphs_fall_back_to_address_order(blob, monkeypatch):
    import api_typer.core.resolver as module

    monkeypatch.setattr(module, "MAX_CFG_BLOCKS", 2)
    calls = branch_calls(blob, "kernel32.dll", "kernelbase.dll")
    assert one(engine(blob).resolve(calls, [DIAMOND]), 0x401030).module == "kernelbase"


def backward_chain(blocks):
    """Block 0 jumps to the last block, which falls through block by block down to block 1: a graph laid out
    against the flow (as in obfuscated code), the worst case of a round-robin fixpoint in block order."""
    successors = {0: (blocks - 1,), 1: ()}
    for block in range(2, blocks):
        successors[block] = (block - 1,)
    return FunctionFacts(MAIN, dict(sorted(successors.items())))


def chain_calls(blob, blocks, step):
    """A handle written in the last block (kernel32) and in the middle one (ntdll), and the resolver calls in
    every ``step``-th block with the module each one sees: kernel32 before the middle block, ntdll after it."""
    k32, ntdll, alloc = blob.wstr("kernel32.dll"), blob.wstr("ntdll.dll"), blob.cstr("VirtualAlloc")
    middle = blocks // 2
    flow = {0: 0}
    flow.update({block: rank for rank, block in enumerate(range(blocks - 1, 0, -1), start=1)})

    def site(block):
        return 0x500000 + 0x10 * block

    calls = [call(site(block), "GetModuleHandleExW", Value.const(0), Value.const(name), Value.addr_of("h"),
                  block=block, order=10 * flow[block]) for block, name in ((blocks - 1, k32), (middle, ntdll))]
    expected = {}
    for block in range(1, blocks - 1, step):
        if block != middle:
            expected[site(block)] = "kernel32" if block > middle else "ntdll"
            calls.append(call(site(block), "GetProcAddress", Value.local("h"), Value.const(alloc), block=block,
                              order=10 * flow[block]))
    return calls, expected


def test_reaching_definitions_on_a_long_backward_chain(blob):
    blocks = 2000
    calls, expected = chain_calls(blob, blocks, 50)
    started = time.perf_counter()
    result = engine(blob).resolve(calls, [backward_chain(blocks)])
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert time.perf_counter() - started < 30  # a regression guard: the round-robin fixpoint was quadratic
    assert {site: one(result, site).module for site in expected} == expected
    # address order (no control flow) would see only the ntdll write, and only after it
    assert any(module == "kernel32" for module in expected.values())


def test_reaching_definitions_fall_back_to_address_order_beyond_their_budget(blob, monkeypatch):
    import api_typer.core.resolver as module

    calls = branch_calls(blob, "kernel32.dll", "kernelbase.dll")
    assert one(engine(blob).resolve(calls, [DIAMOND]), 0x401030).module is None  # both writes reach the call
    chain, expected = chain_calls(blob, 30, 1)
    assert {site: one(engine(blob).resolve(chain, [backward_chain(30)]), site).module
            for site in expected} == expected
    with monkeypatch.context() as patched:
        patched.setattr(module, "MAX_REACHING_CACHE_BLOCKS", 1)  # the cache is emptied before every answer
        assert {site: one(engine(blob).resolve(chain, [backward_chain(30)]), site).module
                for site in expected} == expected
    monkeypatch.setattr(module, "REACHING_VISITS_PER_BLOCK", 0)
    assert one(engine(blob).resolve(calls, [DIAMOND]), 0x401030).module == "kernelbase"  # the last in address order
    monkeypatch.setattr(module, "REACHING_VISITS_PER_BLOCK", 1)  # the chain needs a second pass: over budget
    fallback = engine(blob).resolve(chain, [backward_chain(30)])
    late = [site for site, name in expected.items() if name == "kernel32"]
    assert late and all(one(fallback, site).module == "ntdll" for site in late)


def old_reaching_into(cfg, writes, target):
    """The round-robin fixpoint of earlier builds (block order, recomputed per target): the oracle."""
    last = {}
    for index, write in enumerate(writes):
        current = last.get(write.block)
        if current is None or write.order > writes[current].order:
            last[write.block] = index
    out = {block: frozenset({last[block]}) if block in last else frozenset() for block in cfg.blocks}
    changed = True
    rounds = 0
    while changed and rounds <= len(cfg.blocks) + 2:
        changed = False
        rounds += 1
        for block in cfg.order:
            if block in last:
                continue
            incoming = frozenset().union(*(out[pred] for pred in cfg.preds[block])) if cfg.preds[block] \
                else frozenset()
            if incoming != out[block]:
                out[block] = incoming
                changed = True
    preds = cfg.preds[target]
    return frozenset().union(*(out[pred] for pred in preds)) if preds else frozenset()


def test_reaching_definitions_match_the_round_robin_fixpoint():
    rng = random.Random(20261211)
    for _ in range(2000):
        count = rng.randint(1, 10)
        layout = list(range(count))
        rng.shuffle(layout)  # the entry block is the first one listed; loops and unreachable blocks happen
        successors = {block: tuple(rng.sample(range(count), rng.randint(0, min(3, count)))) for block in layout}
        cfg = _Cfg(FunctionFacts(MAIN, [(block, successors[block]) for block in layout]))
        assert sorted(cfg.rpo) == sorted(cfg.blocks)
        writes = [_Write(0x1000 + index, rng.randrange(count), rng.randrange(8), None)
                  for index in range(rng.randint(1, 4))]
        out = ResolutionEngine._reaching_out(cfg, writes)
        assert out is not None
        for target in range(count):
            preds = cfg.preds[target]
            incoming = frozenset().union(*(out[pred] for pred in preds)) if preds else frozenset()
            assert incoming == old_reaching_into(cfg, writes, target), (layout, successors, writes, target)


def test_counted_strings_filled_on_different_paths(blob):
    close, open_ = blob.cstr("NtClose"), blob.cstr("NtOpenProcess")

    def calls(second):
        return [
            call(0x401010, "RtlInitAnsiString", Value.addr_of("s"), Value.const(close), block=1, order=1),
            call(0x401020, "RtlInitAnsiString", Value.addr_of("s"), Value.const(second), block=2, order=2),
            call(0x401030, "LdrGetProcedureAddress", Value.string("ntdll"), Value.addr_of("s"), Value.const(0),
                 Value.addr_of("p"), block=3, order=3),
        ]
    result = engine(blob).resolve(calls(open_), [DIAMOND])
    assert result.unresolved[0].reason == "different strings reach this structure on different paths"
    item = one(engine(blob).resolve(calls(close), [DIAMOND]), 0x401030)
    assert item.name == "NtClose" and item.confidence == pytest.approx(REUSED_STRUCT_FACTOR)


# --------------------------------------------------------------------------- stack objects


def stack(data, offset=0):
    return {1: StackArg(((offset, data),))}


def test_stack_strings(blob):
    calls = [
        call(0x401010, "GetProcAddress", Value.string("kernel32"), Value.addr_of("buf"),
             stack=stack(b"VirtualAlloc\0junk")),
        call(0x401020, "LoadLibraryW", Value.addr_of("w"), stack={0: StackArg(((0, "user32.dll\0".encode(
            "utf-16-le")),))}, dest=Dest.local("h")),
        call(0x401030, "GetProcAddress", Value.call(0x401020), Value.const(blob.cstr("MessageBoxW"))),
        call(0x401040, "GetProcAddress", Value.string("k"), Value.addr_of("b2"), stack=stack(b"Virtual")),
        call(0x401050, "GetProcAddress", Value.string("k"), Value.addr_of("b3"), stack=stack(b"\0")),
        call(0x401060, "GetProcAddress", Value.string("k"), Value.addr_of("b4"), stack=stack(b"Vir", 4)),
        call(0x401070, "LoadLibraryW", Value.addr_of("w2"), stack={0: StackArg(((0, b"u\0s\0"),))}),
        call(0x401080, "LoadLibraryW", Value.addr_of("w3"), stack={0: StackArg(((0, b"\x00\xd8\0\0"),))}),
        call(0x401090, "CFBundleGetFunctionPointerForName", Value.string("b"), Value.addr_of("c"),
             stack=stack(b"abc\0")),
    ]
    result = engine(blob).resolve(calls)
    item = one(result, 0x401010)
    assert item.name == "VirtualAlloc" and item.confidence == pytest.approx(STACK_STRING_FACTOR)
    assert "name built on the stack in &buf" in item.notes
    assert one(result, 0x401030).qualified_name == "user32!MessageBoxW"
    reasons = {entry.call_site: entry.reason for entry in result.unresolved}
    assert "not completely known before this call (7 constant bytes" in reasons[0x401040]
    assert reasons[0x401050] == "the name stored in &b3 is empty"
    assert reasons[0x401060] == "the name is built in a stack buffer (&b4) whose first bytes are not constants"
    assert reasons[0x401090] == "a CFString cannot be built in a stack buffer"
    assert dict(result.module_loads)[0x401070] is None and dict(result.module_loads)[0x401080] is None


def unicode_header(length, maximum, buffer, pointer_size=8):
    if pointer_size == 8:
        return ((0, struct.pack("<HH", length, maximum)), (8, struct.pack("<Q", buffer)))
    return ((0, struct.pack("<HHI", length, maximum, buffer)),)


def test_unicode_string_filled_field_by_field(blob):
    name = "PsGetProcessPeb"
    buffer = blob.wstr(name)
    good = StackArg(unicode_header(2 * len(name), 2 * len(name) + 2, buffer))
    calls = [
        call(0x401010, "MmGetSystemRoutineAddress", Value.addr_of("us"), stack={0: good}),
        call(0x401020, "MmGetSystemRoutineAddress", Value.addr_of("us2"),
             stack={0: StackArg(((0, struct.pack("<HH", 4, 6)),))}),
        call(0x401030, "MmGetSystemRoutineAddress", Value.addr_of("us3"),
             stack={0: StackArg(unicode_header(8, 4, buffer))}),
        call(0x401040, "MmGetSystemRoutineAddress", Value.addr_of("us4")),
    ]
    result = engine(blob).resolve(calls)
    item = one(result, 0x401010)
    assert (item.qualified_name, item.confidence) == ("ntoskrnl!PsGetProcessPeb", 1.0)
    assert "UNICODE_STRING structure filled field by field in &us" in item.notes
    reasons = {entry.call_site: entry.reason for entry in result.unresolved}
    assert reasons[0x401020] == "the UNICODE_STRING structure in &us2 is not filled with constants before this call"
    assert "is invalid" in reasons[0x401030] and "exceeds MaximumLength" in reasons[0x401030]
    assert reasons[0x401040] == "no string is stored in us4 before this call"
    small = Blob(0x10000000)
    buffer32 = small.wstr("NtClose")
    header = StackArg(unicode_header(14, 16, buffer32, pointer_size=4))
    calls32 = [call(0x401000, "LdrGetProcedureAddress", Value.string("ntdll"), Value.addr_of("s"), Value.const(0),
                    Value.addr_of("p"), stack={1: StackArg(((0, struct.pack("<HHI", 7, 8, small.cstr("NtClose"))),))})]
    item32 = one(ResolutionEngine(small.image(), pointer_size=4).resolve(calls32), 0x401000)
    assert item32.name == "NtClose" and header.read(4, 4) is not None


def test_out_parameter_copied_to_a_global(blob):
    close = blob.counted("NtClose", wide=False)
    ntdll = blob.cstr("ntdll.dll")
    forward = {3: StackArg(forward=Dest.global_(0x409000))}
    handle_forward = {2: StackArg(forward=Dest.global_(0x409100))}
    calls = [
        call(0x401000, "GetModuleHandleExA", Value.const(0), Value.const(ntdll), Value.addr_of("h"),
             stack=handle_forward),
        call(0x401010, "LdrGetProcedureAddress", Value.local("h"), Value.const(close), Value.const(0),
             Value.addr_of("p"), stack=forward),
        call(0x401020, "", Value.const(1), target_value=Value.local("p")),
        call(0x405010, "GetProcAddress", Value.load(0x409100), Value.const(blob.cstr("NtOpenFile")), function=OTHER),
    ]
    result = engine(blob).resolve(calls)
    item = one(result, 0x401010)
    assert (item.qualified_name, item.dest) == ("ntdll!NtClose", Dest.global_(0x409000))
    assert one(result, 0x405010).module == "ntdll"  # the handle was copied to [0x409100] after the call
    assert [(target.call_site, target.name) for target in result.call_targets] == [(0x401020, "NtClose")]


# --------------------------------------------------------------------------- context structures


def test_api_context_structure_through_a_parameter(blob):
    ctx = Value.param(0)
    k32, alloc, load_name = blob.cstr("kernel32.dll"), blob.cstr("VirtualAlloc"), blob.cstr("LoadLibraryA")
    calls = [
        call(0x401000, "LoadLibraryA", Value.const(k32), dest=Dest.field(ctx, 0x10)),
        call(0x401010, "GetProcAddress", Value.field(ctx, 0x10), Value.const(alloc), dest=Dest.field(ctx, 0x18)),
        call(0x401020, "GetProcAddress", Value.field(ctx, 0x10), Value.const(load_name),
             dest=Dest.field(ctx, 0x20)),
        call(0x401030, "", Value.const(blob.cstr("user32.dll")), target_value=Value.field(ctx, 0x20),
             dest=Dest.local("hu")),
        call(0x401040, "GetProcAddress", Value.call(0x401030), Value.const(blob.cstr("MessageBoxA"))),
        call(0x401050, "", Value.const(0), target_value=Value.field(ctx, 0x18)),
        # another function's first parameter is another object
        call(0x405010, "GetProcAddress", Value.field(ctx, 0x10), Value.const(alloc), function=OTHER),
    ]
    result = engine(blob).resolve(calls)
    assert one(result, 0x401010).qualified_name == "kernel32!VirtualAlloc"
    assert one(result, 0x401040).qualified_name == "user32!MessageBoxA"  # api->pLoadLibraryA("user32.dll")
    assert one(result, 0x405010).module is None
    targets = {target.call_site: target.name for target in result.call_targets}
    assert targets == {0x401030: "LoadLibraryA", 0x401050: "VirtualAlloc"}


def test_fields_of_a_global_object_are_shared_between_functions(blob):
    api = Value.load(0x409000)  # g_api->hK32 = LoadLibraryA(...)
    calls = [
        call(0x401000, "LoadLibraryA", Value.const(blob.cstr("kernel32.dll")), dest=Dest.field(api, 8)),
        call(0x405010, "GetProcAddress", Value.field(api, 8), Value.const(blob.cstr("Sleep")), function=OTHER),
        call(0x405020, "GetProcAddress", Value.field(Value.const(0x409100), 0), Value.const(blob.cstr("Beep")),
             function=OTHER),
        call(0x401030, "LoadLibraryA", Value.const(blob.cstr("ntdll.dll")), dest=Dest.global_(0x409100)),
    ]
    result = engine(blob).resolve(calls)
    assert one(result, 0x405010).module == "kernel32"
    assert one(result, 0x405020).module == "ntdll"  # a field of a constant base is the global itself


def test_stack_structure_fields(blob):
    calls = [
        call(0x401000, "LoadLibraryA", Value.const(blob.cstr("kernel32.dll")),
             dest=Dest.field(Value.addr_of("t"), 8)),
        call(0x401010, "GetProcAddress", Value.field(Value.addr_of("t"), 8), Value.const(blob.cstr("Sleep")),
             dest=Dest.field(Value.addr_of("t", 0x10), 0)),
        call(0x401020, "", target_value=Value.field(Value.addr_of("t"), 0x10)),
        call(0x401030, "GetProcAddress", Value.addr_of("t", 8), Value.const(blob.cstr("Beep"))),
    ]
    result = engine(blob).resolve(calls)
    item = one(result, 0x401010)
    assert item.module == "kernel32" and item.dest == Dest.field(Value.addr_of("t"), 0x10)
    assert [target.name for target in result.call_targets] == ["Sleep"]
    assert one(result, 0x401030).module == "kernel32"  # &t + 8 used as the handle value reads the same slot


# --------------------------------------------------------------------------- table loops


def test_name_table_resolved_in_a_loop(blob):
    names = [blob.cstr(text) for text in ("VirtualAlloc", "VirtualFree", "Sleep")]
    table = put_pointers(blob, 0x1000, names + [0])
    k32 = blob.cstr("kernel32.dll")
    calls = [
        call(0x401000, "LoadLibraryA", Value.const(k32), dest=Dest.local("h")),
        call(0x401010, "GetProcAddress", Value.call(0x401000), Value.table(table, 8),
             dest=Dest.table(0x409000, 8)),
    ]
    result = engine(blob).resolve(calls)
    items = [item for item in result.resolved if item.call_site == 0x401010]
    assert [(item.name, item.index, item.dest) for item in items] == [
        ("VirtualAlloc", 0, Dest.global_(0x409000)), ("VirtualFree", 1, Dest.global_(0x409008)),
        ("Sleep", 2, Dest.global_(0x409010))]
    assert all(item.confidence == pytest.approx(TABLE_FACTOR) and item.module == "kernel32" for item in items)
    assert f"name 2 of the table at {table:#x} resolved in a loop" in items[1].notes
    assert result.by_call_site()[0x401010].index == 0


def test_record_table_with_slot_pointers_and_stops(blob):
    names = [blob.cstr("send"), blob.cstr("recv")]
    records = put_pointers(blob, 0x1000, [names[0], 0x409000, names[1], 0x409010, blob.cstr("bad name"), 0x409020])
    calls = [call(0x401010, "GetProcAddress", Value.string("ws2_32"), Value.table(records, 16),
                  dest=Dest.table(records + 8, 16, indirect=True))]
    result = engine(blob).resolve(calls)
    assert [(item.name, item.dest) for item in result.resolved] == [("send", Dest.global_(0x409000)),
                                                                  ("recv", Dest.global_(0x409010))]
    broken = put_pointers(blob, 0x1100, [blob.cstr("Sleep"), 0x0F000000])  # slot pointer unreadable -> no dest
    unreadable = engine(blob).resolve([call(0x401020, "GetProcAddress", Value.string("k"), Value.table(broken, 16),
                                            dest=Dest.table(0x7FFF0000, 16, indirect=True))])
    assert [(item.name, item.dest) for item in unreadable.resolved] == [("Sleep", Dest.none())]


def test_table_without_names_and_shared_destination(blob):
    garbage = put_pointers(blob, 0x1000, [blob.cstr("x y"), 0])
    names = put_pointers(blob, 0x1100, [blob.cstr("Sleep"), blob.cstr("Beep"), 0])
    calls = [
        call(0x401010, "GetProcAddress", Value.string("k"), Value.table(garbage, 8)),
        call(0x401020, "GetProcAddress", Value.string("k"), Value.table(0x7FFF0000, 8)),
        call(0x401030, "GetProcAddress", Value.string("k"), Value.table(names, 8), dest=Dest.local("p")),
        call(0x401040, "LoadLibraryA", Value.table(names, 8)),
    ]
    result = engine(blob).resolve(calls)
    reasons = {item.call_site: item.reason for item in result.unresolved}
    assert reasons[0x401010] == f"the name table at {garbage:#x} read in a loop holds no plausible names"
    assert 0x401020 in reasons
    shared = [item for item in result.resolved if item.call_site == 0x401030]
    assert len(shared) == 2 and all(NOTE_SHARED_DEST in item.notes for item in shared)
    assert dict(result.module_loads)[0x401040] is None


LIMIT_WARNING = "more than {} resolutions; the remaining resolver calls and table elements were not resolved"


def test_table_loops_stop_at_the_resolution_limit():
    blob = Blob(0x10000000, size=0x4000)
    table = put_pointers(blob, 0x1000, [blob.cstr("VirtualAlloc")] * 1024)  # 8 KiB of names, one string
    sites = [0x401010 + 0x10 * number for number in range(5)]
    calls = [call(site, "GetProcAddress", Value.string("kernel32"), Value.table(table, 8)) for site in sites]
    calls.append(call(0x401100, "GetProcAddress", Value.string("kernel32"), Value.const(blob.cstr("Sleep"))))
    limited = engine(blob, limits=EngineLimits(max_resolved=3000))
    result = limited.resolve(calls)
    assert len(result.resolved) == 3000
    per_site = {site: [item.index for item in result.resolved if item.call_site == site] for site in sites}
    assert per_site[sites[0]] == per_site[sites[1]] == list(range(1024))
    assert per_site[sites[2]] == list(range(952))  # the third table is cut part-way through
    assert per_site[sites[3]] == per_site[sites[4]] == []
    # the calls after the cut (a table loop and a plain call) are neither resolved nor reported unresolved
    assert result.unresolved == () and 0x401100 not in result.by_call_site()
    assert result.warnings == (LIMIT_WARNING.format(3000),)
    rng = random.Random(7)
    for _ in range(3):
        shuffled = calls[:]
        rng.shuffle(shuffled)
        assert limited.resolve(shuffled) == result  # the cut does not depend on the input order


def test_resolution_limit_on_a_table_that_fits_exactly(blob):
    names = [blob.cstr(text) for text in ("VirtualAlloc", "VirtualFree", "Sleep")]
    table = put_pointers(blob, 0x1000, names + [0])
    calls = [call(0x401010, "GetProcAddress", Value.string("kernel32"), Value.table(table, 8))]
    default = engine(blob).resolve(calls)
    assert len(default.resolved) == 3 and default.warnings == ()
    exact = engine(blob, limits=EngineLimits(max_resolved=3)).resolve(calls)
    assert exact == default  # the budget ends where the table ends: nothing was left out
    cut = engine(blob, limits=EngineLimits(max_resolved=2)).resolve(calls)
    assert [item.name for item in cut.resolved] == ["VirtualAlloc", "VirtualFree"]
    assert cut.warnings == (LIMIT_WARNING.format(2),)


def test_resolution_limit_counts_forwarded_symbol_addresses(blob):
    calls = [
        call(0x401010, "NSLookupSymbolInImage", Value.load(0x409000), Value.const(blob.cstr("_malloc")),
             Value.const(0), dest=Dest.local("sym")),
        call(0x401020, "NSAddressOfSymbol", Value.call(0x401010), dest=Dest.global_(0x409100)),
    ]
    full = engine(blob).resolve(calls)
    assert [item.resolver for item in full.resolved] == ["NSLookupSymbolInImage", "NSAddressOfSymbol"]
    assert full.warnings == ()
    limited = engine(blob, limits=EngineLimits(max_resolved=1)).resolve(calls)
    assert [item.resolver for item in limited.resolved] == ["NSLookupSymbolInImage"]
    assert limited.unresolved == () and limited.warnings == (LIMIT_WARNING.format(1),)


def test_name_reasons_for_fields_and_tables(blob):
    calls = [call(0x401010, "GetProcAddress", Value.string("k"), Value.field(Value.param(0), 8)),
             call(0x401020, "RtlInitAnsiString", Value.addr_of("s"), Value.table(0x1000, 8)),
             call(0x401030, "LdrGetProcedureAddress", Value.string("k"), Value.addr_of("s"), Value.const(0),
                  Value.addr_of("p"))]
    reasons = {item.call_site: item.reason for item in engine(blob).resolve(calls).unresolved}
    assert reasons[0x401010] == "the name pointer is loaded from [arg1 + 0x8] at run time"
    assert reasons[0x401030] == "the name comes from a table read in a loop ([0x1000 + i*0x8])"


# --------------------------------------------------------------------------- hashes


EXPORTS = {"kernel32.dll": ["LoadLibraryA", "VirtualAlloc", "Sleep", "Ez", "FY"], "kernelbase.dll": ["Sleep"],
           "user32.dll": ["MessageBoxA"]}


def hash_engine(blob, *lines, **kw):
    specs, errors = parse_extra_resolvers(lines)
    assert not errors
    return engine(blob, extra_specs=specs, export_names=EXPORTS, **kw)


def test_hash_resolver_matches_known_exports(blob):
    ror13 = HashSpec("ror13")
    eng = hash_engine(blob, "name=resolve_hash, role=hash, hash=1, algo=ror13",
                      "name=djb, role=hash, hash=1, algo=djb2")
    calls = [
        call(0x401010, "resolve_hash", Value.const(0xEC0E4E8E), dest=Dest.global_(0x409000)),
        call(0x401020, "resolve_hash", Value.const(compute_hash(ror13, "Sleep") | 0xFFFFFFFF00000000)),
        call(0x401030, "resolve_hash", Value.const(0x12345678)),
        call(0x401040, "resolve_hash", Value.param(0), function=None),
        call(0x401050, "djb", Value.const(compute_hash(HashSpec("djb2"), "Ez"))),
    ]
    result = eng.resolve(calls)
    item = one(result, 0x401010)
    assert (item.qualified_name, item.confidence) == ("kernel32!LoadLibraryA", HASH_FACTOR)
    assert "by hash 0xec0e4e8e (ror13)" in item.notes and item.dest == Dest.global_(0x409000)
    sleep = one(result, 0x401020)  # exported by two modules: the module stays unknown
    assert sleep.name == "Sleep" and sleep.module is None
    assert sleep.confidence == pytest.approx(HASH_FACTOR * UNKNOWN_MODULE_FACTOR)
    reasons = {entry.call_site: entry.reason for entry in result.unresolved}
    assert reasons[0x401030] == "no export of the 3 searched libraries has the hash 0x12345678 (ror13)"
    assert reasons[0x401040] == "the hash is not a constant (arg1)"
    assert reasons[0x401050] == f"the hash {compute_hash(HashSpec('djb2'), 'Ez'):#x} matches several exports: Ez, FY"


def test_hash_matches_at_the_lookup_limit_say_at_least(blob):
    # djb2 is h * 33 + c: "Ez" and "FY" leave the same state, so every sequence of them collides
    names = ["".join(parts) for parts in itertools.product(("Ez", "FY"), repeat=5)]
    djb2 = HashSpec("djb2")
    value = compute_hash(djb2, names[0])
    assert len(names) > MAX_MATCHES and all(compute_hash(djb2, name) == value for name in names)
    specs, errors = parse_extra_resolvers(["name=djb, role=hash, hash=1, algo=djb2"])
    assert not errors
    eng = engine(blob, extra_specs=specs, export_names={"many.dll": names})
    (entry,) = eng.resolve([call(0x401050, "djb", Value.const(value))]).unresolved
    assert entry.reason.startswith(f"the hash {value:#x} matches several exports: ")
    assert entry.reason.endswith(f", ... (at least {MAX_MATCHES} module exports; the lookup stops there)")
    few = engine(blob, extra_specs=specs, export_names={"few.dll": names[:MAX_MATCHES - 1]})
    (entry,) = few.resolve([call(0x401050, "djb", Value.const(value))]).unresolved
    assert "at least" not in entry.reason


def test_a_name_exported_by_many_modules_does_not_hide_a_colliding_name(blob):
    names = ["".join(parts) for parts in itertools.product(("Ez", "FY"), repeat=5)]
    djb2 = HashSpec("djb2")
    value = compute_hash(djb2, names[0])
    specs, errors = parse_extra_resolvers(["name=djb, role=hash, hash=1, algo=djb2"])
    assert not errors
    exports = {f"lib{index:03}.dll": [names[0]] for index in range(MAX_MATCHES + 2)}
    exports["late.dll"] = [names[1]]  # collides with names[0], behind more than MAX_MATCHES exporters
    eng = engine(blob, extra_specs=specs, export_names=exports)
    result = eng.resolve([call(0x401050, "djb", Value.const(value))])
    assert not result.resolved  # before: resolved as names[0] although names[1] has the same hash
    (entry,) = result.unresolved
    assert entry.reason == f"the hash {value:#x} matches several exports: {', '.join(sorted(names[:2]))}"
    exactly = engine(blob, extra_specs=specs, export_names={"many.dll": names[:MAX_MATCHES]})
    (entry,) = exactly.resolve([call(0x401050, "djb", Value.const(value))]).unresolved
    assert "at least" not in entry.reason  # exactly MAX_MATCHES names: none left out


def test_a_lookup_stopped_by_the_pair_cap_never_resolves_as_unique(blob, monkeypatch):
    import api_typer.core.hashes as hashes

    monkeypatch.setattr(hashes, "MAX_LOOKUP_PAIRS", 3)
    djb2 = HashSpec("djb2")
    value = compute_hash(djb2, "Ez")
    specs, errors = parse_extra_resolvers(["name=djb, role=hash, hash=1, algo=djb2"])
    assert not errors
    eng = engine(blob, extra_specs=specs, export_names={f"lib{index}.dll": ["Ez"] for index in range(5)})
    result = eng.resolve([call(0x401050, "djb", Value.const(value))])
    assert not result.resolved
    (entry,) = result.unresolved
    assert entry.reason == (f"the hash {value:#x} matches several exports: Ez, ... "
                            "(at least 3 module exports; the lookup stops there)")


def test_the_truncated_hash_reason_counts_module_exports_not_names(blob):
    # 16 distinct colliding names, the first exported by 5 modules, plus a 17th name: the
    # distinct-name cap stops the lookup after 20 (module, name) pairs, and the reason says so
    names = ["".join(parts) for parts in itertools.product(("Ez", "FY"), repeat=5)]
    djb2 = HashSpec("djb2")
    value = compute_hash(djb2, names[0])
    specs, errors = parse_extra_resolvers(["name=djb, role=hash, hash=1, algo=djb2"])
    assert not errors
    exports = {f"dup{index}.dll": [names[0]] for index in range(5)}
    exports["many.dll"] = names[1:MAX_MATCHES + 1]
    eng = engine(blob, extra_specs=specs, export_names=exports)
    result = eng.resolve([call(0x401050, "djb", Value.const(value))])
    assert not result.resolved
    (entry,) = result.unresolved
    pairs = 5 + MAX_MATCHES - 1
    assert entry.reason.endswith(f", ... (at least {pairs} module exports; the lookup stops there)")
    assert f"at least {pairs} matches" not in entry.reason


def test_hash_resolver_with_module_hash_handle_and_metasploit(blob):
    ror13 = HashSpec("ror13")
    kb = blob.cstr("kernelbase.dll")
    eng = hash_engine(blob, "name=by_two, role=hash, hash=2, module_hash=1, algo=ror13",
                      "name=by_handle, role=hash, hash=2, module=1, algo=ror13",
                      "name=block_api, role=hash, hash=1, algo=ror13_module")
    calls = [
        call(0x401010, "by_two", Value.const(module_hash(ror13, "KERNELBASE.DLL")),
             Value.const(compute_hash(ror13, "Sleep"))),
        call(0x401020, "by_two", Value.const(0x1111), Value.const(compute_hash(ror13, "VirtualAlloc"))),
        call(0x401030, "LoadLibraryA", Value.const(kb), dest=Dest.local("h")),
        call(0x401040, "by_handle", Value.call(0x401030), Value.const(compute_hash(ror13, "Sleep"))),
        call(0x401050, "by_handle", Value.call(0x401030), Value.const(compute_hash(ror13, "MessageBoxA"))),
        call(0x401060, "block_api", Value.const(0x0726774C)),
    ]
    result = eng.resolve(calls)
    assert one(result, 0x401010).qualified_name == "kernelbase!Sleep"
    unknown_module = one(result, 0x401020)
    assert unknown_module.qualified_name == "kernel32!VirtualAlloc"
    assert "module hash 0x1111 matches no known module" in unknown_module.notes
    assert one(result, 0x401040).qualified_name == "kernelbase!Sleep"
    outside = one(result, 0x401050)
    assert outside.module == "kernelbase" and "not exported by kernelbase as far as the type libraries know" in \
        outside.notes
    assert one(result, 0x401060).qualified_name == "kernel32!LoadLibraryA"


def test_hash_wrapper_and_missing_export_names(blob):
    lines = ("name=resolve_hash, role=hash, hash=1, algo=ror13",)
    calls = [
        call(0x402010, "resolve_hash", Value.param(0), dest=Dest.returned(), function=WRAP),
        call(0x401010, "", Value.const(0x91AFCA54), target=WRAP),
    ]
    result = hash_engine(blob, *lines).resolve(calls)
    assert [(wrapper.addr, dict(wrapper.param_mapping)) for wrapper in result.wrappers] == [(WRAP, {"hash": 0})]
    item = one(result, 0x401010)
    assert item.name == "VirtualAlloc" and item.confidence == pytest.approx(HASH_FACTOR * WRAPPER_FACTOR)
    specs, _errors = parse_extra_resolvers(lines)
    bare = engine(blob, extra_specs=specs).resolve([call(0x401010, "resolve_hash", Value.const(1))])
    assert "no export names are known" in bare.unresolved[0].reason


def test_hash_module_filter_matches_versioned_shared_objects(blob):
    specs, errors = parse_extra_resolvers(["name=by_handle, role=hash, hash=2, module=1, algo=ror13"])
    assert not errors
    exports = {"libc.so.6": ["open", "close"], "libfoo.so.1": ["open"]}  # "open" in two libraries
    libc = blob.cstr("libc.so.6")
    eng = engine(blob, extra_specs=specs, export_names=exports, platform="linux")
    calls = [call(0x401000, "dlopen", Value.const(libc), Value.const(2), dest=Dest.local("h")),
             call(0x401010, "by_handle", Value.call(0x401000), Value.const(compute_hash(HashSpec("ror13"), "open")))]
    item = one(eng.resolve(calls), 0x401010)
    assert (item.name, item.module) == ("open", "libc")  # the traced module picks libc.so.6's export
    assert not any("not exported by" in note for note in item.notes)


# --------------------------------------------------------------------------- pseudo-handles


def test_dlsym_pseudo_handles(blob):
    malloc = blob.cstr("malloc")
    mask = (1 << 64) - 1

    def results(platform):
        calls = [call(0x401000 + 0x10 * index, "dlsym", Value.const(handle), Value.const(malloc))
                 for index, handle in enumerate((0, mask, mask - 1, mask - 2, mask - 4))]
        calls.append(call(0x401100, "GetProcAddress", Value.const(0), Value.const(malloc)))
        return engine(blob, platform=platform).resolve(calls)

    linux = results("linux")
    assert "global symbol scope (RTLD_DEFAULT)" in one(linux, 0x401000).notes
    assert one(linux, 0x401000).confidence == 1.0
    assert "next object in the search order (RTLD_NEXT)" in one(linux, 0x401010).notes
    assert one(linux, 0x401020).confidence == UNKNOWN_MODULE_FACTOR  # -2 means nothing on Linux
    assert "main module" in one(linux, 0x401100).notes
    darwin = results("darwin")
    assert "global symbol scope (RTLD_DEFAULT)" in one(darwin, 0x401020).notes
    assert "the calling image (RTLD_SELF)" in one(darwin, 0x401030).notes
    assert "main module" in one(darwin, 0x401040).notes
    with pytest.raises(ValueError):
        ResolutionEngine(platform="beos")


# --------------------------------------------------------------------------- wrappers, stubs, call targets


def test_fallback_wrapper_and_main_module_wrapper(blob):
    k32, ntdll = blob.cstr("kernel32.dll"), blob.cstr("ntdll.dll")
    calls = [
        call(0x402000, "LoadLibraryA", Value.const(k32), function=WRAP),
        call(0x402010, "GetProcAddress", Value.call(0x402000), Value.param(0), dest=Dest.returned(), function=WRAP),
        call(0x402020, "LoadLibraryA", Value.const(ntdll), function=WRAP),
        call(0x402030, "GetProcAddress", Value.call(0x402020), Value.param(0), dest=Dest.returned(), function=WRAP),
        call(0x403010, "GetProcAddress", Value.const(0), Value.param(0), dest=Dest.returned(), function=0x403000),
        call(0x401010, "", Value.const(blob.cstr("NtClose")), target=WRAP),
        call(0x401020, "", Value.const(blob.cstr("MyExport")), target=0x403000),
    ]
    result = engine(blob).resolve(calls)
    wrappers = {wrapper.addr: wrapper for wrapper in result.wrappers}
    assert (wrappers[WRAP].module, wrappers[WRAP].module_status) == (None, "ambiguous")
    assert wrappers[0x403000].module_status == "main"
    fallback = one(result, 0x401010)
    assert fallback.module is None
    assert fallback.confidence == pytest.approx(WRAPPER_FACTOR * AMBIGUOUS_MODULE_FACTOR)
    assert "the wrapper falls back between several modules" in fallback.notes
    main = one(result, 0x401020)
    assert "main module" in main.notes and main.confidence == pytest.approx(WRAPPER_FACTOR)


def test_caching_wrapper_returns_the_cached_pointer(blob):
    calls = [
        call(0x402010, "GetProcAddress", Value.load(0x409100), Value.param(0), dest=Dest.global_(0x409200),
             function=WRAP),
        call(0x401010, "", Value.const(blob.cstr("VirtualAlloc")), target=WRAP, dest=Dest.local("q")),
    ]
    cached = engine(blob).resolve(calls, [FunctionFacts(WRAP, returns=[Value.load(0x409200)])])
    assert cached.wrappers[0].returns is True
    assert one(cached, 0x401010).dest == Dest.local("q")
    plain = engine(blob).resolve(calls)
    assert plain.wrappers[0].returns is False and one(plain, 0x401010).dest == Dest.none()


def test_lazy_binding_stub(blob):
    sleep = blob.cstr("Sleep")
    calls = [
        call(0x406000, "LoadLibraryA", Value.const(blob.cstr("kernel32.dll")), function=STUB),
        call(0x406010, "GetProcAddress", Value.call(0x406000), Value.const(sleep), dest=Dest.global_(0x409300),
             function=STUB),
        call(0x406020, "", Value.param(0), target_value=Value.load(0x409300), dest=Dest.returned(), function=STUB),
        # not stubs: the arguments are not forwarded, or the result is not returned
        call(0x407010, "GetProcAddress", Value.string("k"), Value.const(sleep), dest=Dest.global_(0x409400),
             function=0x407000),
        call(0x407020, "", Value.const(5), target_value=Value.load(0x409400), dest=Dest.returned(),
             function=0x407000),
        call(0x408010, "GetProcAddress", Value.string("k"), Value.const(sleep), function=0x408000),
        call(0x408020, "", Value.param(0), target_value=Value.call(0x408010), function=0x408000),
    ]
    result = engine(blob).resolve(calls)
    assert [(stub.addr, stub.api, stub.module, stub.call_site) for stub in result.stubs] == [
        (STUB, "Sleep", "kernel32", 0x406010)]


def test_stub_detection_scales_with_the_number_of_calls(blob):
    """2000 functions with one resolution each (half of them stubs) among 100k unrelated calls: the stub search
    looks at each function's own indirect calls only (it used to scan every call of the run per function)."""
    sleep = blob.cstr("Sleep")
    calls = []
    for number in range(2000):
        function, slot = 0x600000 + 0x100 * number, 0x900000 + 8 * number
        calls.append(call(function + 0x10, "GetProcAddress", Value.string("kernel32"), Value.const(sleep),
                          dest=Dest.global_(slot), function=function))
        forwarded = Value.param(0) if number % 2 == 0 else Value.const(5)  # odd ones do not forward: no stub
        calls.append(call(function + 0x20, "", forwarded, target_value=Value.load(slot), dest=Dest.returned(),
                          function=function))
    calls += [call(0x2000000 + 0x10 * number, "", Value.const(number), function=OTHER) for number in range(100_000)]
    started = time.perf_counter()
    result = engine(blob).resolve(calls)
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert time.perf_counter() - started < 30  # a regression guard: this was functions x calls
    assert [stub.addr for stub in result.stubs] == [0x600000 + 0x100 * number for number in range(0, 2000, 2)]
    assert all(stub.call_site == stub.addr + 0x10 and stub.api == "Sleep" for stub in result.stubs)


def test_call_targets_through_a_reused_local(blob):
    facts = FunctionFacts(MAIN, {0: (1, 2), 1: (3,), 2: (3,), 3: ()})
    reused = Dest.local("rax", shared=True)
    calls = [
        call(0x401010, "GetProcAddress", Value.string("kernel32"), Value.const(blob.cstr("Sleep")), dest=reused,
             block=1, order=1),
        call(0x401018, "", Value.const(1), target_value=Value.local("rax"), block=1, order=2),
        call(0x401020, "GetProcAddress", Value.string("kernel32"), Value.const(blob.cstr("Beep")), dest=reused,
             block=2, order=3),
        call(0x401028, "", Value.const(1), target_value=Value.local("rax"), block=2, order=4),
        call(0x401030, "", target_value=Value.local("rax"), block=3, order=5),  # either API: not typed
    ]
    result = engine(blob).resolve(calls, [facts])
    assert all(NOTE_SHARED_DEST in item.notes for item in result.resolved)
    assert [(target.call_site, target.qualified if hasattr(target, "qualified") else target.name, target.module)
            for target in result.call_targets] == [(0x401018, "Sleep", "kernel32"), (0x401028, "Beep", "kernel32")]


def test_pointer_copies(blob):
    load_name, box = blob.cstr("LoadLibraryA"), blob.cstr("MessageBoxA")
    facts = FunctionFacts(MAIN, copies=[
        PointerCopy(Dest.global_(0x409000), Value.load(0x403000), "__imp_GetProcAddress", 0x401004),
        PointerCopy(Dest.global_(0x409020), Value.load(0x409010), "", 0x401008),  # copy of a resolved pointer
        PointerCopy(Dest.global_(0x409030), Value.load(0x409020), "", 0x40100C),  # copy of the copy
        PointerCopy(Dest.global_(0x409100), Value.load(0x409040), "", 0x401010),  # copy of a module handle
        PointerCopy(Dest.global_(0x409200), Value.load(0x409999), "", 0x401014),  # nothing known: ignored
    ])
    calls = [
        call(0x401020, "", Value.string("kernel32"), Value.const(load_name), target_value=Value.load(0x409000),
             dest=Dest.global_(0x409010)),
        call(0x405010, "", Value.const(blob.cstr("user32.dll")), target_value=Value.load(0x409030),
             function=OTHER, dest=Dest.local("hu")),
        call(0x405020, "GetProcAddress", Value.call(0x405010), Value.const(box), function=OTHER),
        call(0x401030, "LoadLibraryA", Value.const(blob.cstr("ntdll.dll")), dest=Dest.global_(0x409040)),
        call(0x405030, "GetProcAddress", Value.load(0x409100), Value.const(blob.cstr("NtClose")), function=OTHER),
    ]
    result = engine(blob).resolve(calls, [facts])
    assert one(result, 0x401020).resolver == "GetProcAddress"  # called through the copied import slot
    assert one(result, 0x405020).qualified_name == "user32!MessageBoxA"
    assert one(result, 0x405030).module == "ntdll"
    assert (0x409000, "GetProcAddress") in result.pointer_slots and (0x409010, "LoadLibraryA") in result.pointer_slots


def test_symbol_lookup_and_address_of_symbol(blob):
    calls = [
        call(0x401010, "NSLookupSymbolInImage", Value.load(0x409000), Value.const(blob.cstr("_malloc")),
             Value.const(0), dest=Dest.local("sym")),
        call(0x401020, "NSAddressOfSymbol", Value.call(0x401010), dest=Dest.global_(0x409100)),
        call(0x401030, "NSAddressOfSymbol", Value.local("other")),
        call(0x401040, "", target_value=Value.call(0x401010)),  # a symbol handle is not a function pointer
    ]
    result = engine(blob).resolve(calls)
    lookup = one(result, 0x401010)
    assert lookup.dest == Dest.none() and any("symbol handle" in note for note in lookup.notes)
    address = one(result, 0x401020)
    assert (address.name, address.dest, address.resolver) == ("_malloc", Dest.global_(0x409100), "NSAddressOfSymbol")
    assert result.unresolved[0].reason == "the symbol handle does not come from a resolved lookup"
    assert result.call_targets == ()


def test_core_foundation_bundles(blob):
    bundle = blob.cfstring("com.apple.CoreFoundation")
    calls = [
        call(0x401000, "CFBundleGetBundleWithIdentifier", Value.const(bundle), dest=Dest.local("b")),
        call(0x401010, "CFBundleGetFunctionPointerForName", Value.call(0x401000), Value.const(blob.cfstring(
            "CFRelease"))),
        call(0x401020, "CFBundleGetFunctionPointerForName", Value.call(0x401000), Value.const(blob.cfstring(
            "CFRetain", wide=True))),
        call(0x401030, "CFBundleGetFunctionPointerForName", Value.call(0x401000), Value.const(0x7FFF0000)),
    ]
    result = engine(blob).resolve(calls)
    assert one(result, 0x401010).qualified_name == "com.apple.corefoundation!CFRelease"
    assert one(result, 0x401020).name == "CFRetain"
    assert result.unresolved[0].reason.startswith("no CFString at 0x7fff0000")


def test_own_exports_and_address_bound_resolvers(blob):
    specs, _errors = parse_extra_resolvers(["name=sub_405000, addr=0x405000, arg=1"])
    sleep = blob.cstr("Sleep")
    eng = engine(blob, own_exports={7: "MyExport", 8: "bad name", "x": "y"}, extra_specs=specs)
    calls = [
        call(0x401000, "GetModuleHandleA", Value.const(0), dest=Dest.local("h")),
        call(0x401010, "GetProcAddress", Value.call(0x401000), Value.const(7)),
        call(0x401020, "GetProcAddress", Value.call(0x401000), Value.const(8)),
        call(0x401030, "renamed_later", Value.const(sleep), target=0x405000),
    ]
    result = eng.resolve(calls)
    item = one(result, 0x401010)
    assert (item.name, item.module, item.notes[-1]) == ("MyExport", None, "by ordinal 7")
    assert one(result, 0x401020).name == "Ordinal_8"
    assert one(result, 0x401030).resolver == "sub_405000"


def test_two_address_bound_resolvers_with_the_same_name(blob):
    specs, errors = parse_extra_resolvers(["name=resolve, addr=0x405000, arg=1", "name=resolve, addr=0x406000, arg=1"])
    assert not errors
    sleep, beep = blob.cstr("Sleep"), blob.cstr("Beep")
    calls = [call(0x401010, "", Value.const(sleep), target=0x405000),  # both functions renamed since
             call(0x401020, "", Value.const(beep), target=0x406000)]
    result = engine(blob, extra_specs=specs).resolve(calls)
    assert (one(result, 0x401010).name, one(result, 0x401020).name) == ("Sleep", "Beep")
    assert {one(result, site).resolver for site in (0x401010, 0x401020)} == {"resolve"}


def test_facts_validation(blob):
    with pytest.raises(TypeError):
        engine(blob).resolve([], facts="x")
    with pytest.raises(TypeError):
        engine(blob).resolve([], facts=[5])


def test_fields_filled_by_init_functions_are_seen_by_the_callers(blob):
    INIT_K32, INIT_NTDLL = 0x402000, 0x403000
    heap = Value.call(0x401004)
    calls = [
        call(0x401004, "HeapAlloc", Value.const(0), Value.const(0), Value.const(0x40), dest=Dest.local("rax")),
        call(0x401010, "", heap, target=INIT_K32),
        call(0x401020, "", heap, target=INIT_NTDLL),
        call(0x401030, "", Value.const(1000), target_value=Value.field(heap, 8)),
        call(0x402004, "LoadLibraryA", Value.const(blob.cstr("kernel32.dll")),
             dest=Dest.field(Value.param(0), 0x18), function=INIT_K32),
        call(0x402010, "GetProcAddress", Value.field(Value.param(0), 0x18), Value.const(blob.cstr("Sleep")),
             dest=Dest.field(Value.param(0), 8), function=INIT_K32),
        # the other init function uses the module handle the first one stored in the shared object
        call(0x403010, "GetProcAddress", Value.field(Value.param(0), 0x18), Value.const(blob.cstr("VirtualAlloc")),
             dest=Dest.field(Value.param(0), 0x10), function=INIT_NTDLL),
    ]
    result = engine(blob).resolve(calls)
    assert one(result, 0x403010).qualified_name == "kernel32!VirtualAlloc"
    assert [(target.call_site, target.name) for target in result.call_targets] == [(0x401030, "Sleep")]


def test_wrapper_with_two_identical_forwarding_calls(blob):
    k32 = blob.cstr("kernel32.dll")
    calls = [
        call(0x402000, "LoadLibraryA", Value.const(k32), function=WRAP),
        call(0x402010, "GetProcAddress", Value.call(0x402000), Value.param(0), dest=Dest.returned(), function=WRAP),
        call(0x402020, "GetProcAddress", Value.call(0x402000), Value.param(0), dest=Dest.returned(), function=WRAP),
        call(0x401010, "", Value.const(blob.cstr("Sleep")), target=WRAP),
    ]
    result = engine(blob).resolve(calls)
    assert (result.wrappers[0].module, result.wrappers[0].module_status) == ("kernel32", "")
    assert one(result, 0x401010).qualified_name == "kernel32!Sleep"
    # facts without returned values: a wrapper whose result goes nowhere returns nothing
    facts = FunctionFacts(WRAP, returns=[Value.const(0)])
    stored = [call(0x402010, "GetProcAddress", Value.string("k"), Value.param(0), dest=Dest.none(), function=WRAP),
              call(0x401010, "", Value.const(blob.cstr("Beep")), target=WRAP, dest=Dest.local("q"))]
    assert engine(blob).resolve(stored, [facts]).wrappers[0].returns is False


# --------------------------------------------------------------------------- limits and cancellation (review fixes)


def test_a_name_table_longer_than_the_element_cap_is_reported():
    from api_typer.core.resolver import MAX_TABLE_ELEMENTS

    blob = Blob(0x10000000, size=0x4000)
    table = put_pointers(blob, 0x1000, [blob.cstr("VirtualAlloc")] * (MAX_TABLE_ELEMENTS + 5) + [0])
    calls = [call(0x401010, "GetProcAddress", Value.string("kernel32"), Value.table(table, 8))]
    result = engine(blob).resolve(calls)
    assert len(result.resolved) == MAX_TABLE_ELEMENTS
    assert result.warnings == (f"name table at {table:#x}: at least {MAX_TABLE_ELEMENTS + 1} names, only the first "
                               f"{MAX_TABLE_ELEMENTS} resolved",)
    exact = Blob(0x10000000, size=0x4000)
    fits = put_pointers(exact, 0x1000, [exact.cstr("Sleep")] * MAX_TABLE_ELEMENTS + [0])
    whole = engine(exact).resolve([call(0x401010, "GetProcAddress", Value.string("kernel32"), Value.table(fits, 8))])
    assert len(whole.resolved) == MAX_TABLE_ELEMENTS and whole.warnings == ()  # the table ends at the cap


@pytest.mark.parametrize("where", ["dest", "forward"])
def test_stack_offsets_that_add_up_past_the_range_do_not_raise(blob, where):
    top = (1 << 31) - 1
    wide = Dest.field(Value.addr_of("v", top), top)  # each offset is valid, their sum is not
    name = blob.cstr("VirtualAlloc")
    if where == "dest":
        calls = [call(0x401010, "GetProcAddress", Value.string("kernel32"), Value.const(name), dest=wide)]
    else:
        calls = [call(0x401010, "GetModuleHandleExW", Value.const(0), Value.const(blob.wstr("kernel32.dll")),
                      Value.addr_of("h", 8), stack=[(2, StackArg(forward=wide))]),
                 call(0x401020, "GetProcAddress", Value.local("h"), Value.const(name))]
    result = engine(blob).resolve(calls)
    assert result.by_call_site()  # resolved or reported, never a raw ValueError
    if where == "dest":
        assert one(result, 0x401010).dest == Dest.none()


@pytest.mark.parametrize("phase", ["_detect_wrappers", "_scan_loaders", "_resolve_all", "_scan_string_inits"])
def test_cancel_is_polled_inside_every_phase(blob, monkeypatch, phase):
    from api_typer.core import resolver
    from api_typer.core.errors import AnalysisCancelled

    name = blob.cstr("VirtualAlloc")
    calls = [call(0x401000 + 0x10 * index, "GetProcAddress", Value.string("kernel32"), Value.const(name))
             for index in range(2 * resolver.CANCEL_POLL_CALLS)]
    calls += [call(0x500000 + 0x10 * index, "LoadLibraryA", Value.const(blob.cstr("user32.dll")))
              for index in range(4)]
    state = {"cancel": False, "inside": False}
    real = getattr(resolver.ResolutionEngine, phase)

    def cancel_inside(self, ctx, *args):
        state["cancel"] = True  # Cancel pressed while this phase runs
        try:
            return real(self, ctx, *args)
        except AnalysisCancelled:
            state["inside"] = True
            raise

    monkeypatch.setattr(resolver.ResolutionEngine, phase, cancel_inside)
    with pytest.raises(AnalysisCancelled):
        engine(blob, cancelled=lambda: state["cancel"]).resolve(calls)
    assert state["inside"], f"{phase} ran to its end without polling"


def test_many_writes_and_uses_of_one_local_give_the_per_use_answers(blob):
    k32, u32 = blob.cstr("kernel32.dll"), blob.cstr("user32.dll")
    alloc = blob.cstr("VirtualAlloc")
    count = 1500
    calls, blocks = [], {0: ()}
    for index in range(count):  # h = LoadLibraryA(...); p = GetProcAddress(h, ...) repeated in one block
        site = 0x401000 + 0x20 * index
        module = k32 if index % 2 else u32
        calls.append(call(site, "LoadLibraryA", Value.const(module), dest=Dest.local("h"), block=0, order=2 * index))
        calls.append(call(site + 0x10, "GetProcAddress", Value.local("h"), Value.const(alloc), block=0,
                          order=2 * index + 1))
    started = time.perf_counter()
    result = engine(blob).resolve(calls, [FunctionFacts(MAIN, blocks)])
    elapsed = time.perf_counter() - started
    modules = [one(result, 0x401010 + 0x20 * index).module for index in range(count)]
    assert modules == ["kernel32" if index % 2 else "user32" for index in range(count)]  # the latest write wins
    plain = engine(blob).resolve(calls)  # no control flow: the last write by address, found by bisection
    assert [one(plain, 0x401010 + 0x20 * index).module for index in range(count)] == modules
    if os.environ.get("API_TYPER_PERF") == "1":  # wall-clock budgets are opt-in (CI runners are slow)
        assert elapsed < 10  # a regression guard: every use rebuilt a key over every write


def test_a_module_hash_past_the_sixteenth_exporter_keeps_its_module(blob):
    crc = HashSpec("crc32")
    exports = {f"lib{index:02}.dll": ["DllGetClassObject"] for index in range(30)}
    specs, errors = parse_extra_resolvers(["name=by_handle, role=hash, hash=2, module=1, algo=crc32"])
    assert not errors
    calls = [call(0x401010, "LoadLibraryA", Value.const(blob.cstr("lib29.dll"))),
             call(0x401020, "by_handle", Value.call(0x401010), Value.const(compute_hash(crc, "DllGetClassObject")))]
    item = one(engine(blob, extra_specs=specs, export_names=exports).resolve(calls), 0x401020)
    assert item.qualified_name == "lib29!DllGetClassObject"
    assert not any(note.startswith("not exported by") for note in item.notes)
