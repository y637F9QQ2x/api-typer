"""Regression tests: hostile names stay cheap, the engine can be cancelled and caches its per-run work,
reports bound their pointer tables, dlsym pseudo-handles follow the platform's <dlfcn.h>."""

import random

import pytest

import api_typer.core.fuzzy_rank as fuzzy_rank
import api_typer.core.normalizer as normalizer
import api_typer.core.resolver as resolver
from api_typer.core.errors import AnalysisCancelled, ParseError
from api_typer.core.fuzzy_rank import SAME_FAMILY, rank_api_matches, score_match
from api_typer.core.hashes import HashSpec, compute_hash
from api_typer.core.models import Dest, ResolutionCall, ResolvedAPI, Value
from api_typer.core.report import MAX_TABLE_MEMBERS, results_markdown, results_plaintext
from api_typer.core.resolver import UNKNOWN_MODULE_FACTOR, ResolutionEngine, ResolutionResult
from api_typer.core.specs import parse_extra_resolvers
from api_typer.core.struct_builder import detect_pointer_table
from synth import Blob

MAIN = 0x401000
HOSTILE_QUALIFIED = "K!" * 511 + "x"


def call(addr, name="", *args, dest=None, function=MAIN, target=None):
    return ResolutionCall(addr, name, args=list(args), dest_var=dest, function=function, target=target)


@pytest.fixture
def blob():
    return Blob(0x10000000)


def one(result, site):
    matches = [item for item in result.resolved if item.call_site == site]
    assert len(matches) == 1, result
    return matches[0]


# --------------------------------------------------------------------------- normalizer cost


def _reference_undecorate(name):
    """The undecorate() loop before the single-scan front stripping (one rule per pass)."""
    text = normalizer._coerce(name).strip()
    if not text or len(text) > normalizer.MAX_NAME_LEN:
        return text
    for _ in range(len(text) + 1):
        stripped = normalizer._undecorate_once(text).strip()
        if not stripped or stripped == text:
            break
        text = stripped
    return text


def _reference_normalize(name):
    text = _reference_undecorate(name)
    if not text or len(text) > normalizer.MAX_NAME_LEN or text.startswith("?"):
        return text
    for _ in range(2 * len(text) + 8):
        if text in normalizer._PINNED:
            return text
        candidate = normalizer.ALIAS_TABLE.get(text, text)
        if candidate == text:
            candidate = _reference_undecorate(normalizer.strip_ex_suffix(normalizer.strip_charset_suffix(
                normalizer.zw_to_nt(text))))
        if candidate == text or not candidate:
            break
        text = candidate
    return text


_ATOMS = ("K!", "a!", "kernel32.dll!", "__imp_", "_imp__", "_imp_", "__imp__", "_", " ", "\t", " ", "@",
          "@@", "8", "12", "A", "W", "_A", "_W", "_UTF8", "Ex", "Zw", "Nt", "x", "foo", "?", "!", "b", "Get",
          "ProcAddress", "Rtl", "InitString", "v", ".", "-")


def test_undecorate_and_normalize_match_the_one_rule_per_pass_reference():
    rng = random.Random(20261214)
    for index in range(6000):
        count = rng.randint(1, 12) if index % 8 else rng.randint(30, 300)
        name = "".join(rng.choice(_ATOMS) for _ in range(count))
        assert normalizer.undecorate(name) == _reference_undecorate(name), name
        assert normalizer.normalize_api_name(name) == _reference_normalize(name), name
    for name in (HOSTILE_QUALIFIED, "a!" * 512, "_imp_" * 200 + "x", "_ " * 500 + "x", "foo00001A" + "W" * 1010,
                 "A" * 500 + "b" + "W" * 500, "x@8" + "W" * 1000, "_" * 500 + "a@b" + "W" * 400,
                 "Zw" + "Q" * 30 + "x" + "W" * 900 + "@8", "@ @8" + "W" * 990, "KERNEL32!_" + "W" * 1000 + "Ex"):
        assert normalizer.undecorate(name) == _reference_undecorate(name), name[:20]
        assert normalizer.normalize_api_name(name) == _reference_normalize(name), name[:20]


def test_hostile_qualifier_chain_is_undecorated_in_a_few_passes(monkeypatch):
    calls = []
    real = normalizer._undecorate_once
    monkeypatch.setattr(normalizer, "_undecorate_once", lambda name: calls.append(1) or real(name))
    assert normalizer.undecorate(HOSTILE_QUALIFIED) == "x"
    assert normalizer.canonical_api_name("a!" * 512) == "a!"
    assert len(calls) <= 8  # one pass per qualifier before: 511 + 512


def test_hostile_suffix_run_is_normalized_without_one_undecorate_per_suffix(monkeypatch):
    calls = []
    real = normalizer.undecorate
    monkeypatch.setattr(normalizer, "undecorate", lambda name: calls.append(1) or real(name))
    assert normalizer.normalize_api_name("foo00001A" + "W" * 1010) == "foo00001"
    assert normalizer.normalize_api_name("A" * 500 + "b" + "W" * 500) == "A" * 500 + "b"
    assert normalizer.normalize_api_name("x@8" + "W" * 1000) == "x"
    # the normal loop only runs once the name is as short as an alias key; before: one per suffix (about 2500)
    assert len(calls) <= 3 * (normalizer._MAX_ALIAS_KEY_LEN + 4)
    assert normalizer.normalize_api_name("VirtualAllocExW") == "VirtualAlloc"
    assert normalizer.normalize_api_name("ZwCreateFile") == "NtCreateFile"


def test_ranking_skips_the_family_key_of_names_that_cannot_share_it(monkeypatch):
    seen = []
    real = fuzzy_rank.normalize_api_name
    monkeypatch.setattr(fuzzy_rank, "normalize_api_name", lambda name: seen.append(name) or real(name))
    hostile = ["foo%05dA" % index + "W" * 1010 for index in range(500)]
    assert rank_api_matches("valloc", hostile, limit=25) == []
    assert len(seen) == 1  # the query only; before: once per candidate
    assert score_match("VirtualAlloc", "VirtualAllocExW") == SAME_FAMILY
    assert score_match("NtClose", "ZwClose") == SAME_FAMILY
    assert score_match("ZwClose", "NtClose") == SAME_FAMILY
    assert score_match("sprintf", "_sprintf@8") == SAME_FAMILY


# --------------------------------------------------------------------------- engine caches


def test_engine_looks_up_each_callee_name_once(blob, monkeypatch):
    seen = []
    real = resolver.lookup_spec
    monkeypatch.setattr(resolver, "lookup_spec", lambda name, extra=None: seen.append(name) or real(name, extra))
    name = blob.cstr("VirtualAlloc")
    calls = [call(0x500000 + 0x10 * index, HOSTILE_QUALIFIED, Value.local("x"), target=0x3000)
             for index in range(2000)]
    calls.append(call(0x401000, "GetProcAddress", Value.const(0), Value.const(name)))
    result = ResolutionEngine(blob.image()).resolve(calls)
    assert one(result, 0x401000).name == "VirtualAlloc"
    assert seen.count(HOSTILE_QUALIFIED) == 1  # before: once per call site and pass


def test_spec_cache_is_bounded(blob, monkeypatch):
    monkeypatch.setattr(resolver, "MAX_SPEC_CACHE", 4)
    engine = ResolutionEngine(blob.image())
    for index in range(10):
        assert engine._lookup_spec(f"name{index}") is None
    assert engine._lookup_spec("GetProcAddress").name == "GetProcAddress"
    assert engine._lookup_spec("GetProcAddress").name == "GetProcAddress"
    assert len(engine._spec_cache) <= 4
    assert engine._lookup_spec("") is None and engine._lookup_spec(None) is None


def test_hash_index_is_built_once_per_engine(blob, monkeypatch):
    builds = []

    class CountingIndex(resolver.HashIndex):
        def __init__(self, *args, **kwargs):
            builds.append(1)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(resolver, "HashIndex", CountingIndex)
    specs, errors = parse_extra_resolvers(["name=by_hash, role=hash, hash=1, algo=ror13"])
    assert not errors
    engine = ResolutionEngine(blob.image(), extra_specs=specs,
                              export_names={"kernel32.dll": ["Sleep", "VirtualAlloc"]})
    value = compute_hash(HashSpec("ror13"), "Sleep")
    for _round in range(3):  # analyze() resolves once per widening round
        result = engine.resolve([call(0x401010, "by_hash", Value.const(value))])
        assert one(result, 0x401010).name == "Sleep"
    assert len(builds) == 1  # before: one build per resolve()


# --------------------------------------------------------------------------- cancellation


def test_resolve_stops_when_cancelled(blob):
    name = blob.cstr("VirtualAlloc")
    calls = [call(0x401000, "GetProcAddress", Value.const(0), Value.const(name))]
    with pytest.raises(AnalysisCancelled):
        ResolutionEngine(blob.image(), cancelled=lambda: True).resolve(calls)
    assert issubclass(AnalysisCancelled, ParseError)
    assert one(ResolutionEngine(blob.image(), cancelled=lambda: False).resolve(calls), 0x401000).name \
        == "VirtualAlloc"


def test_resolve_polls_while_classifying_many_calls(blob):
    polls = []

    def cancelled():
        polls.append(1)
        return len(polls) > 3  # true while the first pass classifies the call sites

    calls = [call(0x500000 + 0x10 * index, "memset", Value.local("x")) for index in range(3 * 1024)]
    with pytest.raises(AnalysisCancelled):
        ResolutionEngine(blob.image(), cancelled=cancelled).resolve(calls)
    assert len(polls) == 4


# --------------------------------------------------------------------------- dlsym pseudo-handles


def _dlsym_notes(blob, platform, pointer_size, handles):
    malloc = blob.cstr("malloc")
    calls = [call(0x401000 + 0x10 * index, "dlsym", Value.const(handle), Value.const(malloc))
             for index, handle in enumerate(handles)]
    result = ResolutionEngine(blob.image(), platform=platform, pointer_size=pointer_size).resolve(calls)
    return [(one(result, 0x401000 + 0x10 * index).notes, one(result, 0x401000 + 0x10 * index).confidence)
            for index in range(len(handles))]


def test_freebsd_dlsym_pseudo_handles(blob):
    mask = (1 << 64) - 1
    notes = _dlsym_notes(blob, "freebsd", 8, (0, mask, mask - 1, mask - 2, mask - 4))
    assert "the calling image (RTLD_SELF)" in notes[0][0]  # a NULL handle is the caller on FreeBSD
    assert "next object in the search order (RTLD_NEXT)" in notes[1][0]
    assert "global symbol scope (RTLD_DEFAULT)" in notes[2][0] and notes[2][1] == 1.0
    assert "the calling image (RTLD_SELF)" in notes[3][0] and notes[3][1] == 1.0
    assert notes[4][1] == UNKNOWN_MODULE_FACTOR


def test_android_32_bit_dlsym_pseudo_handles(blob):
    notes = _dlsym_notes(blob, "android", 4, (0xFFFFFFFF, 0xFFFFFFFE, 0))
    assert "global symbol scope (RTLD_DEFAULT)" in notes[0][0]  # not RTLD_NEXT as with glibc
    assert "next object in the search order (RTLD_NEXT)" in notes[1][0] and notes[1][1] == 1.0
    assert "global symbol scope (RTLD_DEFAULT)" in notes[2][0]
    mask = (1 << 64) - 1
    lp64 = _dlsym_notes(blob, "android", 8, (0, mask))  # LP64 bionic matches glibc
    assert "global symbol scope (RTLD_DEFAULT)" in lp64[0][0]
    assert "next object in the search order (RTLD_NEXT)" in lp64[1][0]
    glibc32 = _dlsym_notes(blob, "linux", 4, (0xFFFFFFFF,))
    assert "next object in the search order (RTLD_NEXT)" in glibc32[0][0]


# --------------------------------------------------------------------------- report size


def test_report_bounds_the_pointer_table_members_it_renders():
    resolved = [ResolvedAPI(0x401000 + index, f"Api{index:05d}", "kernel32", 1.0,
                            Dest.global_(0x600000 + index * 8 + (index // 1000) * 0x10000))
                for index in range(10_000)]
    tables = detect_pointer_table(resolved, pointer_size=8, min_entries=2, max_gap=2)
    assert len(tables) == 10 and all(len(table.entries) == 1000 for table in tables)
    result = ResolutionResult(resolved=tuple(resolved))
    shown = MAX_TABLE_MEMBERS // 1000
    for text in (results_markdown(result, title="t", tables=tables), results_plaintext(result, title="t",
                                                                                       tables=tables)):
        assert sum(table.to_c() in text for table in tables) == shown
        assert f"{len(tables) - shown} more pointer tables not shown." in text
    big = detect_pointer_table(resolved[:4096], pointer_size=8, min_entries=2, max_gap=2)
    assert "more pointer tables" not in results_markdown(ResolutionResult(resolved=tuple(resolved[:4096])),
                                                         title="t", tables=big)
