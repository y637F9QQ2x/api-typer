import struct

import pytest

from api_typer.core.errors import LimitError, ParseError
from api_typer.core.reader import (
    MAX_READ,
    ByteReader,
    CountedString,
    MemoryImage,
    MemorySource,
    read_c_string,
    read_counted_string,
    read_pointer,
    read_wide_string,
    safe_read,
)


# --------------------------------------------------------------------------- ByteReader


def test_byte_reader_scalars_little_and_big_endian():
    data = bytes(range(1, 17))
    little = ByteReader(data, 0x1000)
    assert (little.base, little.end, len(little)) == (0x1000, 0x1010, 16)
    assert little.u8(0x1000) == 0x01
    assert little.u16(0x1000) == 0x0201
    assert little.u32(0x1000) == 0x04030201
    assert little.u64(0x1000) == 0x0807060504030201
    assert little.pointer(0x1008, 4) == 0x0C0B0A09
    big = ByteReader(data, 0x1000, big_endian=True)
    assert big.big_endian and big.u32(0x1000) == 0x01020304
    assert big.u16(0x100E) == 0x0F10
    assert little.read(0x100C, 4) == bytes([13, 14, 15, 16])
    assert little.data == data


@pytest.mark.parametrize("address,size", [(0xFFF, 1), (0x100F, 2), (0x1010, 1), (0x1000, 17), (-1, 1)])
def test_byte_reader_rejects_out_of_bounds(address, size):
    reader = ByteReader(b"\0" * 16, 0x1000)
    assert not reader.contains(address, size)
    with pytest.raises(ParseError):
        reader.read(address, size)


def test_byte_reader_rejects_bad_requests():
    reader = ByteReader(b"\0" * 16, 0)
    with pytest.raises(ParseError):
        reader.read(0, -1)
    with pytest.raises(LimitError):
        reader.read(0, MAX_READ + 1)
    with pytest.raises(ParseError):
        reader.read("0", 1)  # type: ignore[arg-type]
    with pytest.raises(ParseError):
        reader.read(1 << 64, 1)
    with pytest.raises(ValueError):
        reader.uint(0, 3)
    with pytest.raises(ValueError):
        reader.pointer(0, 2)
    assert not reader.contains(True, 1)  # type: ignore[arg-type]
    assert reader.contains(16, 0)


def test_byte_reader_constructor_validation():
    with pytest.raises(TypeError):
        ByteReader("text")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ByteReader(b"", -1)
    with pytest.raises(ValueError):
        ByteReader(b"ab", (1 << 64) - 1)
    assert len(ByteReader(memoryview(b"abc"), 5)) == 3
    assert ByteReader(b"", (1 << 64) - 1).end == (1 << 64) - 1
    assert ByteReader(b"x", (1 << 64) - 1).end == 1 << 64


def test_c_string_terminated_unterminated_and_too_long():
    reader = ByteReader(b"kernel32.dll\0tail", 0x400000)
    assert reader.c_string(0x400000) == b"kernel32.dll"
    assert reader.c_string(0x40000C) == b""
    with pytest.raises(ParseError) as unterminated:
        reader.c_string(0x40000D)
    assert not isinstance(unterminated.value, LimitError)
    with pytest.raises(LimitError):
        reader.c_string(0x400000, max_len=4)
    assert reader.c_string(0x400000, max_len=12) == b"kernel32.dll"
    with pytest.raises(ValueError):
        reader.c_string(0x400000, max_len=-1)


def test_wide_string_alignment_and_errors():
    raw = "ntdll.dll".encode("utf-16-le") + b"\0\0"
    reader = ByteReader(raw + b"x", 0x2000)
    assert reader.wide_string(0x2000) == "ntdll.dll"
    # 'A' followed by a zero high byte and then a terminator: the odd NUL pair must not end the string
    assert ByteReader(b"A\0\0\0", 0).wide_string(0) == "A"
    assert ByteReader("é".encode("utf-16-be") + b"\0\0", 0, big_endian=True).wide_string(0) == "é"
    with pytest.raises(LimitError):
        reader.wide_string(0x2000, max_chars=3)
    with pytest.raises(ParseError):
        ByteReader("abc".encode("utf-16-le"), 0).wide_string(0)
    with pytest.raises(ParseError):
        ByteReader(b"\x00\xd8\0\0", 0).wide_string(0)  # lone high surrogate
    with pytest.raises(ValueError):
        reader.wide_string(0x2000, max_chars=-2)


# --------------------------------------------------------------------------- MemorySource helpers


class Exploding:
    def read(self, address, size):
        raise RuntimeError("boom")


class Weird:
    def __init__(self, result):
        self.result = result

    def read(self, address, size):
        return self.result


def test_safe_read_normalises_sources():
    assert isinstance(MemoryImage(), MemorySource)
    with pytest.raises(ParseError, match="RuntimeError"):
        safe_read(Exploding(), 0, 4)
    with pytest.raises(ParseError):
        safe_read(Weird("text"), 0, 4)
    with pytest.raises(ParseError):
        safe_read(object(), 0, 4)  # type: ignore[arg-type]
    assert safe_read(Weird(None), 0, 4) == b""
    assert safe_read(Weird(b"abcdefgh"), 0, 4) == b"abcd"
    assert safe_read(Weird(bytearray(b"ab")), 0, 4) == b"ab"
    assert safe_read(Exploding(), 0, 0) == b""
    with pytest.raises(LimitError):
        safe_read(Weird(b""), 0, MAX_READ + 1)
    with pytest.raises(ParseError):
        safe_read(Weird(b""), -5, 1)


def test_read_helpers_on_memory_image():
    image = MemoryImage([(0x1000, b"GetProcAddress\0"), (0x2000, "kernel32".encode("utf-16-le") + b"\0\0"),
                         (0x3000, struct.pack("<QI", 0x1122334455667788, 0xAABBCCDD))])
    assert read_c_string(image, 0x1000) == b"GetProcAddress"
    assert read_wide_string(image, 0x2000) == "kernel32"
    assert read_pointer(image, 0x3000, 8) == 0x1122334455667788
    assert read_pointer(image, 0x3008, 4) == 0xAABBCCDD
    with pytest.raises(ParseError):
        read_c_string(image, 0x5000)
    with pytest.raises(ParseError):
        read_wide_string(image, 0x5000)
    with pytest.raises(ParseError):
        read_pointer(image, 0x300A, 4)
    with pytest.raises(ValueError):
        read_pointer(image, 0x3000, 3)
    with pytest.raises(ValueError):
        read_c_string(image, 0x1000, max_len=MAX_READ)
    with pytest.raises(ValueError):
        read_wide_string(image, 0x2000, max_chars=MAX_READ)


# --------------------------------------------------------------------------- counted strings (ntdef.h layouts)


def _unicode_string(length, maximum, buffer, pointer_size):
    if pointer_size == 8:
        return struct.pack("<HHIQ", length, maximum, 0, buffer)
    return struct.pack("<HHI", length, maximum, buffer)


@pytest.mark.parametrize("pointer_size,header_size", [(8, 16), (4, 8)])
def test_unicode_string_layout_known_answer(pointer_size, header_size):
    # ntdef.h: USHORT Length; USHORT MaximumLength; PWSTR Buffer -> 16 bytes on x64 (4 bytes of padding), 8 on x86.
    text = "kernel32.dll".encode("utf-16-le")
    header = _unicode_string(len(text), len(text) + 2, 0x2000, pointer_size)
    assert len(header) == header_size
    image = MemoryImage([(0x1000, header), (0x2000, text + b"\0\0")])
    decoded = read_counted_string(image, 0x1000, pointer_size=pointer_size, wide=True)
    assert decoded == CountedString(24, 26, 0x2000, "kernel32.dll")


def test_ansi_string_decodes_every_byte():
    raw = b"Virtual\xe9Alloc"
    image = MemoryImage([(0x1000, _unicode_string(len(raw), len(raw) + 1, 0x2000, 8)), (0x2000, raw)])
    assert read_counted_string(image, 0x1000, pointer_size=8, wide=False).text == raw.decode("latin-1")


@pytest.mark.parametrize("length,maximum,buffer,wide,message", [
    (10, 4, 0x2000, False, "exceeds MaximumLength"),
    (3, 4, 0x2000, True, "odd Length"),
    (4, 4, 0, False, "NULL Buffer"),
    (64, 64, 0x2000, False, "truncated"),
])
def test_counted_string_rejects_malformed_structures(length, maximum, buffer, wide, message):
    image = MemoryImage([(0x1000, _unicode_string(length, maximum, buffer, 8)), (0x2000, b"abcd")])
    with pytest.raises(ParseError, match=message):
        read_counted_string(image, 0x1000, pointer_size=8, wide=wide)


def test_counted_string_edge_cases():
    empty = MemoryImage([(0x1000, _unicode_string(0, 0, 0, 8))])
    assert read_counted_string(empty, 0x1000, pointer_size=8, wide=True).text == ""
    truncated = MemoryImage([(0x1000, b"\x04\x00\x06\x00")])
    with pytest.raises(ParseError, match="header"):
        read_counted_string(truncated, 0x1000, pointer_size=8, wide=False)
    long = MemoryImage([(0x1000, _unicode_string(600, 602, 0x2000, 4)), (0x2000, b"a" * 600)])
    with pytest.raises(LimitError):
        read_counted_string(long, 0x1000, pointer_size=4, wide=False, max_bytes=512)
    bad_utf16 = MemoryImage([(0x1000, _unicode_string(2, 4, 0x2000, 8)), (0x2000, b"\x00\xdc")])
    with pytest.raises(ParseError, match="UTF-16"):
        read_counted_string(bad_utf16, 0x1000, pointer_size=8, wide=True)
    big = MemoryImage([(0x1000, struct.pack(">HHI", 4, 6, 0x2000)), (0x2000, "ab".encode("utf-16-be"))])
    assert read_counted_string(big, 0x1000, pointer_size=4, wide=True, big_endian=True).text == "ab"
    with pytest.raises(ValueError):
        read_counted_string(big, 0x1000, pointer_size=2, wide=True)
    with pytest.raises(ValueError):
        read_counted_string(big, 0x1000, pointer_size=4, wide=True, max_bytes=0x10000)


# --------------------------------------------------------------------------- MemoryImage


def test_memory_image_reads_across_adjacent_regions_only():
    image = MemoryImage([(0x2000, b"CD"), (0x1000, b"AB"), (0x1002, b"XY"), (0x3000, b"")])
    assert [start for start, _data in image.regions] == [0x1000, 0x1002, 0x2000]
    assert len(image) == 6
    assert image.read(0x1000, 4) == b"ABXY"
    assert image.read(0x1003, 10) == b"Y"
    assert image.read(0x0FFF, 2) == b""
    assert image.read(0x1FFF, 2) == b""
    assert image.read(0x2001, 1) == b"D"
    assert image.contains(0x1001, 3) and not image.contains(0x1001, 4)
    assert not image.contains(-1, 1) and not image.contains(0x1000, -1) and not image.contains("x")  # type: ignore
    assert MemoryImage.from_bytes(b"abc", 0x10).read(0x10, 3) == b"abc"


def test_memory_image_contains_answers_false_outside_the_address_space():
    image = MemoryImage.from_bytes(b"x")
    assert image.contains(0) and not image.contains(1 << 64) and not image.contains((1 << 64) + 5, 1)
    assert not image.contains((1 << 64) - 1, 2)  # MAX_ADDRESS: nothing is mapped there
    top = MemoryImage([((1 << 64) - 1, b"z")])
    assert top.contains((1 << 64) - 1) and not top.contains((1 << 64) - 1, 2)


def test_memory_image_validation():
    with pytest.raises(ParseError, match="overlap"):
        MemoryImage([(0x1000, b"abcd"), (0x1002, b"zz")])
    with pytest.raises(TypeError):
        MemoryImage([(0x1000, "text")])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        MemoryImage([0x1000])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        MemoryImage([(-1, b"a")])
    with pytest.raises(ValueError):
        MemoryImage([((1 << 64) - 1, b"ab")])
    with pytest.raises(LimitError):
        MemoryImage([(0, b"a" * 10), (100, b"b" * 10)], max_bytes=15)
    with pytest.raises(LimitError):
        MemoryImage([(i * 2, b"a") for i in range(5)], max_regions=4)
    with pytest.raises(LimitError):
        MemoryImage().read(0, MAX_READ + 1)



def test_safe_read_passes_parse_errors_through():
    class Strict:
        def read(self, address, size):
            raise LimitError("source limit")

    with pytest.raises(LimitError, match="source limit"):
        safe_read(Strict(), 0, 4)
