"""Builders for synthetic memory images, call graphs and fake Binary Ninja views (tests only)."""

from __future__ import annotations

import struct
from typing import Dict, Iterable, Optional, Tuple

from api_typer.core.reader import MemoryImage


class Blob:
    """A little-endian memory region that strings and structures are written into."""

    def __init__(self, base: int, size: int = 0x2000, *, big_endian: bool = False) -> None:
        self.base = base
        self.data = bytearray(size)
        self.cursor = 0x10
        self.big = big_endian

    def put(self, offset: int, raw: bytes) -> int:
        self.data[offset:offset + len(raw)] = raw
        return self.base + offset

    def _alloc(self, raw: bytes, align: int = 8) -> int:
        self.cursor = (self.cursor + align - 1) // align * align
        address = self.put(self.cursor, raw)
        self.cursor += len(raw) + 1
        return address

    def cstr(self, text: str) -> int:
        """A NUL-terminated string (after a NUL byte), returns its address."""
        return self._alloc(text.encode("latin-1") + b"\0")

    def wstr(self, text: str) -> int:
        return self._alloc(text.encode("utf-16-be" if self.big else "utf-16-le") + b"\0\0", align=2)

    def pointer(self, value: int, size: int = 8) -> int:
        fmt = (">" if self.big else "<") + ("Q" if size == 8 else "I")
        return self._alloc(struct.pack(fmt, value), align=size)

    def counted(self, text: str, *, wide: bool, pointer_size: int = 8, maximum: Optional[int] = None,
                length: Optional[int] = None) -> int:
        """An ANSI_STRING/UNICODE_STRING (ntdef.h layout) pointing to a fresh buffer; returns the struct address."""
        raw = text.encode("utf-16-le" if wide else "latin-1")
        buffer = self._alloc(raw + (b"\0\0" if wide else b"\0"), align=2)
        size = len(raw) if length is None else length
        maximum = size + (2 if wide else 1) if maximum is None else maximum
        if pointer_size == 8:
            header = struct.pack("<HHIQ", size, maximum, 0, buffer)
        else:
            header = struct.pack("<HHI", size, maximum, buffer)
        return self._alloc(header, align=pointer_size)

    def cfstring(self, text: str, *, wide: bool = False, pointer_size: int = 8) -> int:
        """A constant CFString record (isa, flags, characters, length) pointing to a fresh buffer."""
        raw = text.encode("utf-16-le" if wide else "latin-1")
        chars = self._alloc(raw + b"\0\0", align=2)
        flags = 0x7D0 if wide else 0x7C8
        if pointer_size == 8:
            record = struct.pack("<QQQQ", 0x1000, flags, chars, len(text))
        else:
            record = struct.pack("<IIII", 0x1000, flags, chars, len(text))
        return self._alloc(record, align=pointer_size)

    def image(self) -> MemoryImage:
        return MemoryImage([(self.base, bytes(self.data))])


def image_of(regions: Dict[int, bytes]) -> MemoryImage:
    return MemoryImage(list(regions.items()))


def strings_image(base: int, strings: Iterable[str]) -> Tuple[MemoryImage, Dict[str, int]]:
    blob = Blob(base)
    addresses = {text: blob.cstr(text) for text in strings}
    return blob.image(), addresses
