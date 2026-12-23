"""API-name hashing for hash-based import resolution.

Malware and shellcode often resolve APIs by walking a module's export
directory and comparing a hash of every export name with a constant
(``resolve(0xEC0E4E8E)`` for ``LoadLibraryA``).  :class:`HashSpec` describes
one hash function (algorithm plus the usual variations: case folding, UTF-16
input, a seed and a final XOR key); :class:`HashIndex` maps hash values back
to ``(module, name)`` pairs for a set of known export names.

Algorithms (all inputs are the export name's bytes, see :class:`HashSpec`):

* ``ror13`` -- ``h = ror32(h, 13) + c`` per byte (the classic shellcode hash,
  ``LoadLibraryA`` -> ``0xEC0E4E8E``); ``ror13_nul`` also hashes the
  terminating NUL; ``ror7`` rotates by 7;
* ``ror13_module`` -- Metasploit ``block_api``: ``ror13_nul(name)`` plus the
  ror13 hash of the module's UTF-16 name in upper case including its
  terminator (``kernel32.dll!LoadLibraryA`` -> ``0x0726774C``);
* ``crc32`` -- the zlib/PKZIP CRC-32;
* ``djb2`` (``h * 33 + c``, seed 5381), ``djb2_xor`` (``h * 33 ^ c``);
* ``sdbm`` (``c + (h << 6) + (h << 16) - h``);
* ``fnv1_32``, ``fnv1a_32``, ``fnv1a_64`` -- Fowler-Noll-Vo;
* ``jenkins`` -- Bob Jenkins' one-at-a-time hash.
"""

from __future__ import annotations

import binascii
import itertools
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from .errors import LimitError, ParseError
from .normalizer import canonical_module

__all__ = [
    "ALGORITHMS",
    "CASES",
    "HashIndex",
    "HashSpec",
    "compute_hash",
    "module_hash",
]

_M32 = 0xFFFFFFFF
_M64 = 0xFFFFFFFFFFFFFFFF
#: Most names a :class:`HashIndex` accepts.
MAX_NAMES = 1_000_000
MAX_NAME_LEN = 512
#: Most candidates reported for one hash value (every pair is indexed; the cap applies to what is returned).
MAX_MATCHES = 16
#: Most ``(module, name)`` pairs :meth:`HashIndex.lookup_names` examines for one hash value.
MAX_LOOKUP_PAIRS = 4096
CASES = frozenset({"none", "upper", "lower"})


def _ror32(value: int, count: int) -> int:
    return ((value >> count) | (value << (32 - count))) & _M32


def _ror(count: int, nul: bool) -> Callable[[bytes, int], int]:
    def run(data: bytes, seed: int) -> int:
        value = seed & _M32
        for byte in data + (b"\0" if nul else b""):
            value = (_ror32(value, count) + byte) & _M32
        return value
    return run


def _crc32(data: bytes, seed: int) -> int:
    return binascii.crc32(data, seed & _M32) & _M32


def _djb2(data: bytes, seed: int) -> int:
    value = seed & _M32
    for byte in data:
        value = (value * 33 + byte) & _M32
    return value


def _djb2_xor(data: bytes, seed: int) -> int:
    value = seed & _M32
    for byte in data:
        value = ((value * 33) ^ byte) & _M32
    return value


def _sdbm(data: bytes, seed: int) -> int:
    value = seed & _M32
    for byte in data:
        value = (byte + (value << 6) + (value << 16) - value) & _M32
    return value


def _fnv1_32(data: bytes, seed: int) -> int:
    value = seed & _M32
    for byte in data:
        value = ((value * 0x01000193) & _M32) ^ byte
    return value


def _fnv1a_32(data: bytes, seed: int) -> int:
    value = seed & _M32
    for byte in data:
        value = ((value ^ byte) * 0x01000193) & _M32
    return value


def _fnv1a_64(data: bytes, seed: int) -> int:
    value = seed & _M64
    for byte in data:
        value = ((value ^ byte) * 0x100000001B3) & _M64
    return value


def _jenkins(data: bytes, seed: int) -> int:
    value = seed & _M32
    for byte in data:
        value = (value + byte) & _M32
        value = (value + (value << 10)) & _M32
        value ^= value >> 6
    value = (value + (value << 3)) & _M32
    value ^= value >> 11
    return (value + (value << 15)) & _M32


@dataclass(frozen=True)
class _Algorithm:
    run: Callable[[bytes, int], int]
    seed: int
    bits: int = 32
    with_module: bool = False


#: Algorithm name -> implementation (read-only).
ALGORITHMS: Mapping[str, _Algorithm] = MappingProxyType({
    "ror13": _Algorithm(_ror(13, False), 0),
    "ror13_nul": _Algorithm(_ror(13, True), 0),
    "ror7": _Algorithm(_ror(7, False), 0),
    "ror13_module": _Algorithm(_ror(13, True), 0, with_module=True),
    "crc32": _Algorithm(_crc32, 0),
    "djb2": _Algorithm(_djb2, 5381),
    "djb2_xor": _Algorithm(_djb2_xor, 5381),
    "sdbm": _Algorithm(_sdbm, 0),
    "fnv1_32": _Algorithm(_fnv1_32, 0x811C9DC5),
    "fnv1a_32": _Algorithm(_fnv1a_32, 0x811C9DC5),
    "fnv1a_64": _Algorithm(_fnv1a_64, 0xCBF29CE484222325, bits=64),
    "jenkins": _Algorithm(_jenkins, 0),
})


@dataclass(frozen=True)
class HashSpec:
    """One hash function: ``algorithm`` plus input and output variations.

    ``case`` folds the name to ``upper`` or ``lower`` case first, ``wide``
    hashes its UTF-16LE encoding instead of its 8-bit bytes, ``seed``
    replaces the algorithm's initial value and ``xor`` is applied to the
    result (many samples XOR their hash constants with a key).
    """

    algorithm: str
    case: str = "none"
    wide: bool = False
    seed: Optional[int] = None
    xor: int = 0

    def __post_init__(self) -> None:
        if self.algorithm not in ALGORITHMS:
            raise ValueError(f"unknown hash algorithm {self.algorithm!r} (known: {', '.join(sorted(ALGORITHMS))})")
        if self.case not in CASES:
            raise ValueError(f"case must be one of {sorted(CASES)}")
        if not isinstance(self.wide, bool):
            raise ValueError("wide must be a bool")
        limit = (1 << self.bits) - 1
        for what, value in (("seed", self.seed), ("xor", self.xor)):
            if value is None:
                continue
            if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= limit:
                raise ValueError(f"{what} must be an integer in [0, {limit:#x}]")

    @property
    def bits(self) -> int:
        return ALGORITHMS[self.algorithm].bits

    @property
    def mask(self) -> int:
        return (1 << self.bits) - 1

    @property
    def uses_module(self) -> bool:
        """True when the hash combines the module name with the API name (``ror13_module``)."""
        return ALGORITHMS[self.algorithm].with_module

    def describe(self) -> str:
        parts = [self.algorithm]
        if self.case != "none":
            parts.append(self.case)
        if self.wide:
            parts.append("utf16")
        if self.seed is not None:
            parts.append(f"seed {self.seed:#x}")
        if self.xor:
            parts.append(f"xor {self.xor:#x}")
        return ", ".join(parts)

    def _input(self, text: str) -> bytes:
        if self.case == "upper":
            text = text.upper()
        elif self.case == "lower":
            text = text.lower()
        return text.encode("utf-16-le" if self.wide else "latin-1", errors="replace")

    def raw(self, text: str) -> int:
        """The hash of ``text`` without the XOR key (and without a module part)."""
        algorithm = ALGORITHMS[self.algorithm]
        seed = algorithm.seed if self.seed is None else self.seed
        return algorithm.run(self._input(text), seed) & self.mask


def compute_hash(spec: HashSpec, name: str, module: Optional[str] = None) -> int:
    """The hash constant a sample using ``spec`` would compare with for ``module!name``.

    ``module`` is only used by algorithms that combine it with the name.
    """
    if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME_LEN:
        raise ValueError("name must be a non-empty string")
    value = spec.raw(name)
    if spec.uses_module:
        if not module:
            raise ValueError(f"{spec.algorithm} needs a module name")
        value = (value + module_hash(spec, module)) & spec.mask
    return value ^ spec.xor


def module_hash(spec: HashSpec, module: str) -> int:
    """The module-name part of :func:`compute_hash` (or the hash a module-hash argument is compared with)."""
    if not isinstance(module, str) or not 0 < len(module) <= MAX_NAME_LEN:
        raise ValueError("module must be a non-empty string")
    if spec.uses_module:
        # block_api: every byte of the UTF-16 BaseDllName including the terminator, letters folded to upper case
        # ("cmp al, 'a'; jl" is a signed comparison: bytes 0x80-0xFF are negative and stay as they are)
        value = 0
        for byte in (module + "\0").encode("utf-16-le", errors="replace"):
            if 0x61 <= byte < 0x80:
                byte -= 0x20
            value = (_ror32(value, 13) + byte) & _M32
        return value
    return spec.raw(module) ^ spec.xor


class HashIndex:
    """Hash value -> ``(module, name)`` pairs for the export names of known modules.

    ``names`` maps a module file name (``"kernel32.dll"``) to its export
    names.  Module-name hashes are indexed too (for samples that pass a
    separate module hash), using both the file name and its upper- and
    lower-case forms as the sample may have hashed any of them.
    """

    def __init__(self, spec: HashSpec, names: Mapping[str, Iterable[str]]) -> None:
        if not isinstance(spec, HashSpec):
            raise TypeError("spec must be a HashSpec")
        if not isinstance(names, Mapping):
            raise TypeError("names must map module names to export names")
        self.spec = spec
        # hash -> canonical module -> (module, name) pairs: a module filter sees every pair of its modules
        self._apis: Dict[int, Dict[str, Dict[Tuple[str, str], None]]] = {}  # (ordered sets of pairs)
        self._modules: Dict[int, List[str]] = {}
        count = 0
        for module, exports in names.items():
            if not isinstance(module, str) or not 0 < len(module) <= MAX_NAME_LEN:
                continue
            for spelling in sorted({module, module.lower(), module.upper()}):
                try:
                    value = module_hash(spec, spelling)
                except ValueError:  # pragma: no cover - checked above
                    continue
                bucket = self._modules.setdefault(value, [])
                if module not in bucket:
                    bucket.append(module)
            canonical = _canon(module)
            for name in exports:
                if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME_LEN:
                    continue
                count += 1
                if count > MAX_NAMES:
                    raise LimitError(f"more than {MAX_NAMES} export names")
                value = compute_hash(spec, name, module)
                pair = (module, name)
                self._apis.setdefault(value, {}).setdefault(canonical, {})[pair] = None

    def __len__(self) -> int:
        return sum(len(items) for bucket in self._apis.values() for items in bucket.values())

    def lookup(self, value: int, modules: Optional[Sequence[str]] = None) -> List[Tuple[str, str]]:
        """``(module, name)`` pairs whose hash is ``value``, optionally only from ``modules``."""
        if not isinstance(value, int) or isinstance(value, bool):
            return []
        bucket = self._apis.get(value & self.spec.mask, {})
        wanted = {_canon(module) for module in modules} if modules else None
        found: List[Tuple[str, str]] = []
        for canonical, pairs in bucket.items():
            if wanted is None or canonical in wanted:
                found.extend(itertools.islice(pairs, MAX_MATCHES - len(found)))
                if len(found) >= MAX_MATCHES:
                    break
        return found

    def lookup_names(self, value: int,
                     modules: Optional[Sequence[str]] = None) -> Tuple[List[Tuple[str, str]], bool]:
        """Like :meth:`lookup`, but capped on distinct names instead of pairs.

        Returns every pair of the first :data:`MAX_MATCHES` distinct names (at most
        :data:`MAX_LOOKUP_PAIRS` pairs) and whether the lookup stopped early, i.e. more pairs
        exist that were not returned (so another name may share the hash).
        """
        if not isinstance(value, int) or isinstance(value, bool):
            return [], False
        bucket = self._apis.get(value & self.spec.mask, {})
        wanted = {_canon(module) for module in modules} if modules else None
        found: List[Tuple[str, str]] = []
        seen: Set[str] = set()
        for canonical, pairs in bucket.items():
            if wanted is not None and canonical not in wanted:
                continue
            for pair in pairs:
                if len(found) >= MAX_LOOKUP_PAIRS or (pair[1] not in seen and len(seen) >= MAX_MATCHES):
                    return found, True
                seen.add(pair[1])
                found.append(pair)
        return found, False

    def lookup_module(self, value: int) -> List[str]:
        """Module names whose name hash is ``value``."""
        if not isinstance(value, int) or isinstance(value, bool):
            return []
        return list(self._modules.get(value & self.spec.mask, ()))

    def names(self) -> FrozenSet[str]:
        return frozenset(name for bucket in self._apis.values() for items in bucket.values()
                         for _module, name in items)


def _canon(module: str) -> str:
    """The module filter's key: the same canonical form the resolver gives traced modules
    (``"libc.so.6"`` -> ``"libc"``, ``"KERNEL32.DLL"`` -> ``"kernel32"``)."""
    return canonical_module(module)


def parse_hash_spec(algorithm: str, *, case: str = "none", wide: bool = False, seed: Optional[str] = None,
                    xor: Optional[str] = None) -> HashSpec:
    """A :class:`HashSpec` from setting text (numbers in decimal or ``0x`` hex); raises :class:`ParseError`."""
    def number(text: Optional[str], what: str) -> Optional[int]:
        if text is None:
            return None
        cleaned = text.strip().lower()
        try:
            if len(cleaned) > 20:
                raise ValueError
            return int(cleaned, 16) if cleaned.startswith("0x") else int(cleaned, 10)
        except ValueError:
            raise ParseError(f"{what} must be a number, got {text!r}") from None
    try:
        return HashSpec(algorithm.strip().lower(), case.strip().lower(), wide, number(seed, "seed"),
                        number(xor, "xor") or 0)
    except ValueError as exc:
        raise ParseError(str(exc)) from None
