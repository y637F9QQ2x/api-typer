"""Fuzzy ranking of API names for an interactive picker.

:func:`rank_api_matches` scores every candidate against the query and returns
the matches best first.  Scores are tiered so that better kinds of match
always win:

* ``1.0``  -- exact match;
* ``0.99`` -- equal ignoring (ASCII) case;
* ``0.95`` -- same API family (:func:`~.normalizer.normalize_api_name`:
  ``CreateFile`` ~ ``CreateFileW``, ``ZwClose`` ~ ``NtClose``);
* below ``0.9`` -- the query is a case-insensitive *subsequence* of the
  candidate.  The best alignment is found by dynamic programming; matched
  characters earn a point each, plus bonuses for word starts (CamelCase
  humps, characters after ``_``/``.``/``@``, digit runs), for continuing the
  previous match and for matching the very first character.  The alignment
  quality is combined with a length penalty (query length / candidate
  length), so that ``VirtualAlloc`` ranks above ``VirtualAllocExNuma`` for
  ``valloc``.

Ties are broken by shorter candidate, then lexicographically, so the order is
deterministic.
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple

from .errors import LimitError
from .normalizer import normalize_api_name

__all__ = [
    "EXACT",
    "EXACT_IGNORE_CASE",
    "FUZZY_CEILING",
    "SAME_FAMILY",
    "rank_api_matches",
    "score_match",
]

MAX_QUERY_LEN = 256
MAX_CANDIDATE_LEN = 1024
MAX_CANDIDATES = 1_000_000

EXACT = 1.0
EXACT_IGNORE_CASE = 0.99
SAME_FAMILY = 0.95
FUZZY_CEILING = 0.9
#: Weight of the alignment quality versus the length coverage in fuzzy scores.
QUALITY_WEIGHT = 0.7
#: Multiplier for matches that only succeed with the query's family key.
NORMALIZED_QUERY_FACTOR = 0.9

_BOUNDARY_BONUS = 0.8
_CONSECUTIVE_BONUS = 1.0
_START_BONUS = 0.5
_SEPARATORS = frozenset("_.-@$?!: ")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _fold(text: str) -> str:
    """ASCII-only lower-casing (keeps the length, unlike ``str.lower``)."""
    return text.translate(_ASCII_LOWER)


def _boundaries(candidate: str) -> List[bool]:
    flags = [True]
    for index in range(1, len(candidate)):
        before, char = candidate[index - 1], candidate[index]
        flags.append(before in _SEPARATORS
                     or (before.islower() and char.isupper())
                     or (before.isalpha() and char.isdigit())
                     or (before.isdigit() and char.isalpha()))
    return flags


def _max_raw(length: int) -> float:
    return length + _BOUNDARY_BONUS + _START_BONUS + (length - 1) * _CONSECUTIVE_BONUS


def _alignment(query: str, candidate: str, folded: str) -> Optional[float]:
    """Best alignment score of the folded ``query`` as a subsequence of ``folded`` (or ``None``)."""
    position = 0
    for char in query:
        position = folded.find(char, position)
        if position < 0:
            return None
        position += 1
    boundary = _boundaries(candidate)
    previous: Dict[int, float] = {}
    for index, char in enumerate(query):
        positions = [i for i, c in enumerate(folded) if c == char]
        current: Dict[int, float] = {}
        if index == 0:
            for j in positions:
                current[j] = 1.0 + (_BOUNDARY_BONUS if boundary[j] else 0.0) + (_START_BONUS if j == 0 else 0.0)
        else:
            ordered = sorted(previous)
            best_before = None
            cursor = 0
            for j in positions:
                while cursor < len(ordered) and ordered[cursor] < j - 1:
                    value = previous[ordered[cursor]]
                    best_before = value if best_before is None or value > best_before else best_before
                    cursor += 1
                gain = 1.0 + (_BOUNDARY_BONUS if boundary[j] else 0.0)
                options = []
                if best_before is not None:
                    options.append(best_before + gain)
                if j - 1 in previous:
                    options.append(previous[j - 1] + gain + _CONSECUTIVE_BONUS)
                if options:
                    current[j] = max(options)
        if not current:  # pragma: no cover - unreachable: the subsequence check guarantees an alignment
            return None
        previous = current
    return max(previous.values())


class _Query:
    __slots__ = ("text", "folded", "family")

    def __init__(self, text: str) -> None:
        self.text = text
        self.folded = _fold(text)
        self.family = _fold(normalize_api_name(text))


def _may_share_family(family: str, folded: str) -> bool:
    """Cheap necessary condition for ``_fold(normalize_api_name(text)) == family``.

    Every normalisation step keeps a substring of the name, except that a ``Zw`` prefix becomes
    ``Nt``, so the family key is a substring of the folded name, or ``nt`` plus one.  Skipping
    normalize_api_name() for other candidates keeps hostile 1 KiB names from dominating a ranking.
    """
    return family in folded or (family.startswith("nt") and family[2:] in folded)


def _score(query: _Query, candidate: str) -> float:
    text = candidate.strip()
    if not text or len(text) > MAX_CANDIDATE_LEN:
        return 0.0
    if text == query.text:
        return EXACT
    folded = _fold(text)
    if folded == query.folded:
        return EXACT_IGNORE_CASE
    if query.family and _may_share_family(query.family, folded) and _fold(normalize_api_name(text)) == query.family:
        return SAME_FAMILY
    pattern = query.folded
    factor = 1.0
    raw = _alignment(pattern, text, folded)
    if raw is None and query.family and query.family != query.folded:
        pattern = query.family
        factor = NORMALIZED_QUERY_FACTOR
        raw = _alignment(pattern, text, folded)
    if raw is None:
        return 0.0
    quality = min(1.0, raw / _max_raw(len(pattern)))
    coverage = min(1.0, len(pattern) / len(text))
    return round(FUZZY_CEILING * factor * (QUALITY_WEIGHT * quality + (1.0 - QUALITY_WEIGHT) * coverage), 6)


def score_match(query: str, candidate: str) -> float:
    """Score of ``candidate`` for ``query`` in [0, 1]; 0 means no match (see the module docstring)."""
    if not isinstance(query, str) or not isinstance(candidate, str):
        raise TypeError("query and candidate must be strings")
    text = query.strip()
    if not text or len(text) > MAX_QUERY_LEN:
        return 0.0
    return _score(_Query(text), candidate)


def rank_api_matches(query: str, candidates: Iterable[str], *, limit: Optional[int] = None,
                     min_score: float = 0.0) -> List[Tuple[str, float]]:
    """``(candidate, score)`` pairs that match ``query``, best first.

    Duplicate candidates are reported once.  An empty query matches every
    candidate with score 0.0 (in input order); a query longer than
    :data:`MAX_QUERY_LEN` matches nothing.  ``limit`` caps the number of
    results, ``min_score`` drops weaker matches.
    """
    if not isinstance(query, str):
        raise TypeError("query must be a string")
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
        raise ValueError("limit must be a non-negative integer or None")
    if isinstance(min_score, bool) or not isinstance(min_score, (int, float)) or not 0.0 <= min_score <= 1.0:
        raise ValueError("min_score must be in [0, 1]")
    if isinstance(candidates, (str, bytes)) or not hasattr(candidates, "__iter__"):
        raise TypeError("candidates must be an iterable of strings")
    unique: List[str] = []
    seen = set()
    for candidate in candidates:
        if not isinstance(candidate, str):
            raise TypeError(f"candidates must be strings, got {type(candidate).__name__}")
        if candidate in seen:
            continue
        seen.add(candidate)
        unique.append(candidate)
        if len(unique) > MAX_CANDIDATES:
            raise LimitError(f"more than {MAX_CANDIDATES} candidates")
    text = query.strip()
    if not text:
        results = [(candidate, 0.0) for candidate in unique] if min_score <= 0.0 else []
    elif len(text) > MAX_QUERY_LEN:
        results = []
    else:
        prepared = _Query(text)
        results = []
        for candidate in unique:
            score = _score(prepared, candidate)
            if score > 0.0 and score >= min_score:
                results.append((candidate, score))
        results.sort(key=lambda item: (-item[1], len(item[0]), item[0]))
    return results if limit is None else results[:limit]
