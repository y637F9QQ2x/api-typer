"""Bounds-checked access to untrusted memory contents.

Everything the resolver reads from a binary (NUL-terminated strings, UTF-16
strings, ``ANSI_STRING``/``UNICODE_STRING`` structures, pointers) goes through
:class:`ByteReader` or the helpers in this module.  They raise
:class:`~.errors.ParseError` (or its subclass :class:`~.errors.LimitError`) for
bad input and nothing else: no ``IndexError``, ``struct.error`` or
``UnicodeDecodeError`` escapes.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Iterable, List, Protocol, Tuple, Union, runtime_checkable

from .errors import LimitError, ParseError

__all__ = [
    "MAX_ADDRESS",
    "MAX_READ",
    "MAX_STRING_BYTES",
    "ByteReader",
    "CountedString",
    "MemoryImage",
    "MemorySource",
    "counted_buffer_offset",
    "counted_header_size",
    "decode_counted_string",
    "read_c_string",
    "read_cfstring",
    "read_counted_string",
    "read_pointer",
    "read_wide_string",
    "safe_read",
]

MAX_ADDRESS = (1 << 64) - 1
#: Largest single read request (1 MiB).
MAX_READ = 1 << 20
#: Longest NUL-terminated string (in bytes) the helpers return.
MAX_STRING_BYTES = 4096
#: Largest :class:`MemoryImage` and its maximum number of regions.
MAX_IMAGE_BYTES = 512 << 20
MAX_REGIONS = 65536

BytesLike = Union[bytes, bytearray, memoryview]


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_request(address: object, size: object) -> None:
    if not _is_int(address) or not _is_int(size):
        raise ParseError("address and size must be integers")
    if not 0 <= address <= MAX_ADDRESS:  # type: ignore[operator]
        raise ParseError(f"address {address!r} is outside the 64-bit address space")
    if size < 0:  # type: ignore[operator]
        raise ParseError("size must not be negative")
    if size > MAX_READ:  # type: ignore[operator]
        raise LimitError(f"read of {size:#x} bytes exceeds the {MAX_READ:#x}-byte limit")


@runtime_checkable
class MemorySource(Protocol):
    """Anything with ``read(address, size) -> bytes``.

    A read may return fewer than ``size`` bytes (or ``b""``) where memory is
    not mapped; it never needs to raise.
    """

    def read(self, address: int, size: int) -> bytes:  # pragma: no cover - protocol
        ...


class ByteReader:
    """Bounds-checked reader over an immutable buffer whose first byte is at ``base``."""

    __slots__ = ("_data", "_base", "_big")

    def __init__(self, data: BytesLike, base: int = 0, *, big_endian: bool = False) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        if not _is_int(base) or not 0 <= base <= MAX_ADDRESS:
            raise ValueError("base must be an address in [0, 2**64)")
        blob = bytes(data)
        if blob and base + len(blob) - 1 > MAX_ADDRESS:
            raise ValueError("buffer extends past the end of the 64-bit address space")
        self._data = blob
        self._base = base
        self._big = bool(big_endian)

    # ------------------------------------------------------------------ geometry
    @property
    def base(self) -> int:
        return self._base

    @property
    def end(self) -> int:
        """Address one past the last byte."""
        return self._base + len(self._data)

    @property
    def big_endian(self) -> bool:
        return self._big

    @property
    def data(self) -> bytes:
        return self._data

    def __len__(self) -> int:
        return len(self._data)

    def contains(self, address: int, size: int = 1) -> bool:
        """True when ``size`` bytes starting at ``address`` lie inside the buffer."""
        if not _is_int(address) or not _is_int(size) or size < 0:
            return False
        return self._base <= address and address + size <= self.end

    def _offset(self, address: int, size: int) -> int:
        _check_request(address, size)
        if not self.contains(address, size):
            raise ParseError(f"read of {size} byte(s) at {address:#x} is outside {self._base:#x}-{self.end:#x}")
        return address - self._base

    # ------------------------------------------------------------------ scalars
    def read(self, address: int, size: int) -> bytes:
        offset = self._offset(address, size)
        return self._data[offset:offset + size]

    def uint(self, address: int, size: int) -> int:
        if size not in (1, 2, 4, 8):
            raise ValueError("integer size must be 1, 2, 4 or 8")
        return int.from_bytes(self.read(address, size), "big" if self._big else "little")

    def u8(self, address: int) -> int:
        return self.uint(address, 1)

    def u16(self, address: int) -> int:
        return self.uint(address, 2)

    def u32(self, address: int) -> int:
        return self.uint(address, 4)

    def u64(self, address: int) -> int:
        return self.uint(address, 8)

    def pointer(self, address: int, size: int) -> int:
        if size not in (4, 8):
            raise ValueError("pointer size must be 4 or 8")
        return self.uint(address, size)

    # ------------------------------------------------------------------ strings
    def c_string(self, address: int, max_len: int = MAX_STRING_BYTES) -> bytes:
        """Bytes from ``address`` up to (not including) the first NUL byte.

        Raises :class:`ParseError` when no NUL follows within ``max_len`` bytes
        or before the end of the buffer.
        """
        if not _is_int(max_len) or not 0 <= max_len < MAX_READ:
            raise ValueError("max_len must be in [0, MAX_READ)")
        offset = self._offset(address, 1)
        limit = min(len(self._data), offset + max_len + 1)
        nul = self._data.find(b"\0", offset, limit)
        if nul < 0:
            if limit - offset == max_len + 1:
                raise LimitError(f"string at {address:#x} is longer than {max_len} bytes")
            raise ParseError(f"string at {address:#x} is not NUL-terminated before {self.end:#x}")
        return self._data[offset:nul]

    def wide_string(self, address: int, max_chars: int = MAX_STRING_BYTES // 2) -> str:
        """UTF-16 text (in the reader's byte order) up to the first NUL code unit."""
        if not _is_int(max_chars) or not 0 <= max_chars < MAX_READ // 2:
            raise ValueError("max_chars must be in [0, MAX_READ / 2)")
        offset = self._offset(address, 2)
        units = min((len(self._data) - offset) // 2, max_chars + 1)
        limit = offset + 2 * units
        end = self._data.find(b"\0\0", offset, limit)
        while end >= 0 and (end - offset) % 2:
            end = self._data.find(b"\0\0", end + 1, limit)
        if end < 0:
            if units == max_chars + 1:
                raise LimitError(f"wide string at {address:#x} is longer than {max_chars} characters")
            raise ParseError(f"wide string at {address:#x} is not NUL-terminated before {self.end:#x}")
        raw = self._data[offset:end]
        try:
            return raw.decode("utf-16-be" if self._big else "utf-16-le")
        except UnicodeDecodeError as exc:
            raise ParseError(f"invalid UTF-16 at {address:#x}: {exc.reason}") from None


# ---------------------------------------------------------------------- MemorySource helpers


def safe_read(memory: MemorySource, address: int, size: int) -> bytes:
    """``memory.read(address, size)`` that only ever raises :class:`ParseError`.

    Exceptions of the source (for example an API error from Binary Ninja) and
    results that are not bytes become :class:`ParseError`; a source returning
    more than ``size`` bytes is truncated.
    """
    _check_request(address, size)
    if size == 0:
        return b""
    reader = getattr(memory, "read", None)
    if not callable(reader):
        raise ParseError("memory source has no read() method")
    try:
        data = reader(address, size)
    except ParseError:
        raise
    except Exception as exc:  # noqa: BLE001 - any failure of the source is a read error
        raise ParseError(f"cannot read {size:#x} bytes at {address:#x}: {type(exc).__name__}") from None
    if data is None:
        return b""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ParseError("memory source returned a non-bytes object")
    blob = bytes(data)
    return blob[:size]


def read_c_string(memory: MemorySource, address: int, *, max_len: int = MAX_STRING_BYTES) -> bytes:
    """NUL-terminated byte string at ``address`` (without the terminator)."""
    if not _is_int(max_len) or not 0 <= max_len < MAX_READ:
        raise ValueError("max_len must be in [0, MAX_READ)")
    data = safe_read(memory, address, max_len + 1)
    if not data:
        raise ParseError(f"no readable data at {address:#x}")
    return ByteReader(data, address).c_string(address, max_len)


def read_wide_string(memory: MemorySource, address: int, *, max_chars: int = MAX_STRING_BYTES // 2,
                     big_endian: bool = False) -> str:
    """NUL-terminated UTF-16 string at ``address``."""
    if not _is_int(max_chars) or not 0 <= max_chars < MAX_READ // 2:
        raise ValueError("max_chars must be in [0, MAX_READ / 2)")
    data = safe_read(memory, address, 2 * (max_chars + 1))
    if len(data) < 2:
        raise ParseError(f"no readable UTF-16 data at {address:#x}")
    return ByteReader(data, address, big_endian=big_endian).wide_string(address, max_chars)


def read_pointer(memory: MemorySource, address: int, size: int, *, big_endian: bool = False) -> int:
    """Pointer-sized unsigned integer at ``address``."""
    if size not in (4, 8):
        raise ValueError("pointer size must be 4 or 8")
    data = safe_read(memory, address, size)
    if len(data) != size:
        raise ParseError(f"cannot read a {size}-byte pointer at {address:#x}")
    return ByteReader(data, address, big_endian=big_endian).pointer(address, size)


@dataclass(frozen=True)
class CountedString:
    """A decoded ``ANSI_STRING``/``STRING`` or ``UNICODE_STRING`` structure."""

    length: int
    maximum_length: int
    buffer: int
    text: str


def read_counted_string(memory: MemorySource, address: int, *, pointer_size: int, wide: bool,
                        big_endian: bool = False, max_bytes: int = MAX_STRING_BYTES) -> CountedString:
    """Decode the counted string structure at ``address``.

    Layout (``ntdef.h``)::

        USHORT Length;          // bytes, without a terminator
        USHORT MaximumLength;
        [4 bytes padding]       // 64-bit only
        PCHAR / PWSTR Buffer;

    ``wide`` selects ``UNICODE_STRING`` (UTF-16 buffer) over ``ANSI_STRING``
    (8-bit buffer, decoded as Latin-1 so that every byte survives).
    """
    if pointer_size not in (4, 8):
        raise ValueError("pointer size must be 4 or 8")
    if not _is_int(max_bytes) or not 0 <= max_bytes <= 0xFFFF:
        raise ValueError("max_bytes must be in [0, 0xFFFF]")
    header_size = counted_header_size(pointer_size)
    header = safe_read(memory, address, header_size)
    if len(header) != header_size:
        raise ParseError(f"truncated counted-string header at {address:#x}")
    reader = ByteReader(header, address, big_endian=big_endian)
    length = reader.u16(address)
    maximum = reader.u16(address + 2)
    buffer = reader.pointer(address + counted_buffer_offset(pointer_size), pointer_size)
    return decode_counted_string(memory, length, maximum, buffer, wide=wide, big_endian=big_endian,
                                 max_bytes=max_bytes, where=f"{address:#x}")


def counted_buffer_offset(pointer_size: int) -> int:
    """Offset of ``Buffer`` in an ``ANSI_STRING``/``UNICODE_STRING`` (after the padding on 64-bit)."""
    return 8 if pointer_size == 8 else 4


def counted_header_size(pointer_size: int) -> int:
    return counted_buffer_offset(pointer_size) + pointer_size


def decode_counted_string(memory: MemorySource, length: int, maximum: int, buffer: int, *, wide: bool,
                          big_endian: bool = False, max_bytes: int = MAX_STRING_BYTES,
                          where: str = "the structure") -> CountedString:
    """Check the header fields of a counted string and read its ``Length`` bytes from ``buffer``."""
    for what, value in (("Length", length), ("MaximumLength", maximum)):
        if not _is_int(value) or not 0 <= value <= 0xFFFF:
            raise ParseError(f"counted string at {where}: {what} {value!r} is not a USHORT")
    if not _is_int(buffer) or not 0 <= buffer <= MAX_ADDRESS:
        raise ParseError(f"counted string at {where}: Buffer {buffer!r} is not an address")
    if not _is_int(max_bytes) or not 0 <= max_bytes <= 0xFFFF:
        raise ValueError("max_bytes must be in [0, 0xFFFF]")
    if length > maximum:
        raise ParseError(f"counted string at {where}: Length {length} exceeds MaximumLength {maximum}")
    if wide and length % 2:
        raise ParseError(f"UNICODE_STRING at {where} has an odd Length ({length})")
    if length > max_bytes:
        raise LimitError(f"counted string at {where} is longer than {max_bytes} bytes")
    if length == 0:
        return CountedString(length, maximum, buffer, "")
    if buffer == 0:
        raise ParseError(f"counted string at {where} has a NULL Buffer but Length {length}")
    raw = safe_read(memory, buffer, length)
    if len(raw) != length:
        raise ParseError(f"counted string buffer at {buffer:#x} is truncated")
    if wide:
        try:
            text = raw.decode("utf-16-be" if big_endian else "utf-16-le")
        except UnicodeDecodeError as exc:
            raise ParseError(f"invalid UTF-16 in the buffer at {buffer:#x}: {exc.reason}") from None
    else:
        text = raw.decode("latin-1")
    return CountedString(length, maximum, buffer, text)


#: ``__CFConstantStringClassReference`` flag value of a UTF-16 constant string (8-bit ones use 0x7C8).
CFSTRING_UTF16_FLAGS = 0x7D0


def read_cfstring(memory: MemorySource, address: int, *, pointer_size: int, big_endian: bool = False,
                  max_bytes: int = MAX_STRING_BYTES) -> str:
    """Text of a constant ``CFString`` record (``CFSTR("...")`` in ``__cfstring``).

    Layout: ``isa`` pointer, 32-bit flags (padded to a pointer on 64-bit), a
    pointer to the characters and a pointer-sized length (in characters).
    """
    if pointer_size not in (4, 8):
        raise ValueError("pointer size must be 4 or 8")
    size = 4 * pointer_size
    header = safe_read(memory, address, size)
    if len(header) != size:
        raise ParseError(f"truncated CFString record at {address:#x}")
    reader = ByteReader(header, address, big_endian=big_endian)
    flags = reader.u32(address + pointer_size)
    data = reader.pointer(address + 2 * pointer_size, pointer_size)
    length = reader.pointer(address + 3 * pointer_size, pointer_size)
    wide = (flags & 0xFFFF) == CFSTRING_UTF16_FLAGS
    count = length * (2 if wide else 1)
    if count > max_bytes:
        raise LimitError(f"CFString at {address:#x} is longer than {max_bytes} bytes")
    if count and data == 0:
        raise ParseError(f"CFString at {address:#x} has a NULL character pointer")
    raw = safe_read(memory, data, count) if count else b""
    if len(raw) != count:
        raise ParseError(f"CFString characters at {data:#x} are truncated")
    if wide:
        try:
            return raw.decode("utf-16-be" if big_endian else "utf-16-le")
        except UnicodeDecodeError as exc:
            raise ParseError(f"invalid UTF-16 in the CFString at {address:#x}: {exc.reason}") from None
    return raw.decode("latin-1")


# ---------------------------------------------------------------------- MemoryImage


class MemoryImage:
    """Sparse read-only memory made of non-overlapping regions (a :class:`MemorySource`).

    Reads that cross from one region into a directly adjacent one are joined;
    unmapped bytes end a read early.
    """

    __slots__ = ("_starts", "_regions", "_size")

    def __init__(self, regions: Iterable[Tuple[int, BytesLike]] = (), *, max_bytes: int = MAX_IMAGE_BYTES,
                 max_regions: int = MAX_REGIONS) -> None:
        items: List[Tuple[int, bytes]] = []
        total = 0
        for item in regions:
            if not isinstance(item, tuple) or len(item) != 2:
                raise TypeError("regions must be (address, bytes) pairs")
            address, data = item
            if not _is_int(address) or not 0 <= address <= MAX_ADDRESS:
                raise ValueError(f"region address {address!r} is outside the 64-bit address space")
            if not isinstance(data, (bytes, bytearray, memoryview)):
                raise TypeError("region contents must be bytes-like")
            blob = bytes(data)
            if not blob:
                continue
            if address + len(blob) - 1 > MAX_ADDRESS:
                raise ValueError(f"region at {address:#x} extends past the 64-bit address space")
            if len(items) >= max_regions:
                raise LimitError(f"more than {max_regions} memory regions")
            total += len(blob)
            if total > max_bytes:
                raise LimitError(f"memory image larger than {max_bytes:#x} bytes")
            items.append((address, blob))
        items.sort(key=lambda region: region[0])
        for (start, data), (next_start, _next) in zip(items, items[1:]):
            if start + len(data) > next_start:
                raise ParseError(f"memory regions at {start:#x} and {next_start:#x} overlap")
        self._regions: Tuple[Tuple[int, bytes], ...] = tuple(items)
        self._starts: Tuple[int, ...] = tuple(start for start, _data in items)
        self._size = total

    @classmethod
    def from_bytes(cls, data: BytesLike, base: int = 0) -> "MemoryImage":
        return cls([(base, data)])

    @property
    def regions(self) -> Tuple[Tuple[int, bytes], ...]:
        return self._regions

    def __len__(self) -> int:
        return self._size

    def contains(self, address: int, size: int = 1) -> bool:
        if not _is_int(address) or not _is_int(size) or size < 0 or address < 0 or address > MAX_ADDRESS or \
                size > MAX_READ:
            return False
        return len(self.read(address, size)) == size

    def read(self, address: int, size: int) -> bytes:
        _check_request(address, size)
        out = bytearray()
        position = address
        while len(out) < size:
            index = bisect.bisect_right(self._starts, position) - 1
            if index < 0:
                break
            start, data = self._regions[index]
            offset = position - start
            if offset >= len(data):
                break
            chunk = data[offset:offset + (size - len(out))]
            out += chunk
            position += len(chunk)
        return bytes(out)
