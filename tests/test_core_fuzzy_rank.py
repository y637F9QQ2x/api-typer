import pytest

from api_typer.core.errors import LimitError
from api_typer.core.fuzzy_rank import (
    EXACT,
    EXACT_IGNORE_CASE,
    FUZZY_CEILING,
    MAX_QUERY_LEN,
    SAME_FAMILY,
    rank_api_matches,
    score_match,
)

CANDIDATES = [
    "VirtualAlloc", "VirtualAllocEx", "VirtualAllocExNuma", "VirtualFree", "VirtualProtect", "HeapAlloc",
    "RtlAllocateHeap", "GlobalAlloc", "LocalAlloc", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory",
    "CreateFileW", "CreateFileA", "CreateFile2", "NtCreateFile", "ZwCreateFile", "AllocConsole", "GetProcAddress",
    "LoadLibraryA", "LoadLibraryExW", "sprintf", "WSAStartup",
]


def names(results):
    return [name for name, _score in results]


def test_score_tiers():
    assert score_match("VirtualAlloc", "VirtualAlloc") == EXACT
    assert score_match("virtualalloc", "VirtualAlloc") == EXACT_IGNORE_CASE
    assert score_match("CreateFile", "CreateFileW") == SAME_FAMILY
    assert score_match("ZwClose", "NtClose") == SAME_FAMILY
    assert score_match("_sprintf@8", "sprintf") == SAME_FAMILY
    fuzzy = score_match("valloc", "VirtualAlloc")
    assert 0 < fuzzy < FUZZY_CEILING
    assert score_match("xyz", "VirtualAlloc") == 0.0
    assert score_match("allocv", "VirtualAlloc") == 0.0  # characters must appear in order


def test_exact_beats_family_beats_fuzzy():
    results = rank_api_matches("VirtualAlloc", CANDIDATES)
    # NtAllocateVirtualMemory has the letters, but not in this order: no match
    assert names(results) == ["VirtualAlloc", "VirtualAllocEx", "VirtualAllocExNuma"]
    assert results[0][1] == EXACT and results[1][1] == SAME_FAMILY
    assert all(score < FUZZY_CEILING for _name, score in results[2:])


def test_subsequence_match_with_length_penalty():
    results = rank_api_matches("valloc", CANDIDATES)
    assert names(results)[:3] == ["VirtualAlloc", "VirtualAllocEx", "VirtualAllocExNuma"]
    scores = [score for _name, score in results]
    assert scores == sorted(scores, reverse=True)
    assert names(rank_api_matches("gpa", CANDIDATES)) == ["GetProcAddress"]
    assert names(rank_api_matches("NtAllocVM", CANDIDATES))[0] == "NtAllocateVirtualMemory"
    assert score_match("lla", "LoadLibraryA") > score_match("lla", "LoadLibraryExW")


def test_word_boundaries_and_contiguity_score_higher():
    # Same length, same characters: matching word starts beats matching inside words.
    assert score_match("ab", "AxxBxx") > score_match("ab", "xaxxbx")
    assert score_match("abc", "abcxyz") > score_match("abc", "axbxcx")
    assert score_match("alloc", "AllocConsole") > score_match("alloc", "xAllocConsole")


def test_ties_are_broken_by_length_then_name():
    results = rank_api_matches("createfile", ["ZwCreateFile", "NtCreateFile", "CreateFileA", "CreateFileW"])
    assert names(results) == ["CreateFileA", "CreateFileW", "NtCreateFile", "ZwCreateFile"]
    assert results[0][1] == results[1][1] == SAME_FAMILY


def test_limits_duplicates_and_empty_queries():
    assert names(rank_api_matches("alloc", CANDIDATES, limit=2)) == names(rank_api_matches("alloc", CANDIDATES))[:2]
    assert rank_api_matches("alloc", CANDIDATES, limit=0) == []
    strong = rank_api_matches("valloc", CANDIDATES, min_score=0.7)
    assert strong and all(score >= 0.7 for _name, score in strong)
    assert rank_api_matches("VirtualAlloc", ["VirtualAlloc", "VirtualAlloc"]) == [("VirtualAlloc", 1.0)]
    assert rank_api_matches("", ["b", "a", "b"]) == [("b", 0.0), ("a", 0.0)]
    assert rank_api_matches("   ", ["a"], min_score=0.5) == []
    assert rank_api_matches("x" * (MAX_QUERY_LEN + 1), ["x" * (MAX_QUERY_LEN + 1)]) == []
    assert rank_api_matches("a", []) == []
    assert rank_api_matches("VirtualAlloc", ["  VirtualAlloc  "]) == [("  VirtualAlloc  ", 1.0)]
    assert score_match("  ", "x") == 0.0 and score_match("x", "   ") == 0.0
    assert score_match("a", "a" * 2000) == 0.0


def test_argument_validation():
    with pytest.raises(TypeError):
        rank_api_matches(5, CANDIDATES)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        rank_api_matches("a", "abc")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        rank_api_matches("a", ["a", 5])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        rank_api_matches("a", CANDIDATES, limit=-1)
    with pytest.raises(ValueError):
        rank_api_matches("a", CANDIDATES, limit=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        rank_api_matches("a", CANDIDATES, min_score=1.5)
    with pytest.raises(TypeError):
        score_match("a", None)  # type: ignore[arg-type]


def test_candidate_cap(monkeypatch):
    import api_typer.core.fuzzy_rank as module

    monkeypatch.setattr(module, "MAX_CANDIDATES", 3)
    with pytest.raises(LimitError):
        rank_api_matches("a", ["a", "b", "c", "d"])


def test_non_ascii_text_is_safe_and_deterministic():
    candidates = ["İstanbulAlloc", "ﬃAlloc", "VirtualAlloc", "Ωmega"]
    first = rank_api_matches("alloc", candidates)
    assert first == rank_api_matches("alloc", list(candidates))
    assert set(names(first)) == {"İstanbulAlloc", "ﬃAlloc", "VirtualAlloc"}
    assert score_match("İ", "İstanbul") == EXACT_IGNORE_CASE or score_match("İ", "İstanbul") > 0
