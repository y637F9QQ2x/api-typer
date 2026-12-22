"""Counted-string decoding, CFString records and user ordinal files."""

import json
import struct

import pytest

from api_typer.core.errors import LimitError, ParseError
from api_typer.core.ordinals import lookup_ordinal, parse_ordinal_file
from api_typer.core.reader import (
    MemoryImage,
    counted_buffer_offset,
    counted_header_size,
    decode_counted_string,
    read_cfstring,
)


def test_counted_string_header_geometry():
    assert (counted_buffer_offset(8), counted_header_size(8)) == (8, 16)
    assert (counted_buffer_offset(4), counted_header_size(4)) == (4, 8)


def test_decode_counted_string():
    image = MemoryImage([(0x1000, "NtClose".encode("utf-16-le") + b"abc")])
    assert decode_counted_string(image, 14, 16, 0x1000, wide=True).text == "NtClose"
    assert decode_counted_string(image, 3, 3, 0x100E, wide=False).text == "abc"
    assert decode_counted_string(image, 0, 0, 0, wide=True).text == ""
    for args, error in (((16, 14, 0x1000), "exceeds MaximumLength"), ((3, 4, 0x1000), "odd Length"),
                        ((4, 4, 0), "NULL Buffer"), ((4, 4, 0x2000), "truncated"), ((-1, 4, 0x1000), "USHORT"),
                        ((4, 1 << 17, 0x1000), "USHORT"), ((4, 4, -5), "not an address")):
        with pytest.raises(ParseError, match=error):
            decode_counted_string(image, *args, wide=True)
    with pytest.raises(LimitError):
        decode_counted_string(image, 10, 10, 0x1000, wide=False, max_bytes=4)
    with pytest.raises(ValueError):
        decode_counted_string(image, 1, 1, 0x1000, wide=False, max_bytes=1 << 20)
    bad_utf16 = MemoryImage([(0x3000, b"\x00\xd8")])
    with pytest.raises(ParseError, match="invalid UTF-16"):
        decode_counted_string(bad_utf16, 2, 2, 0x3000, wide=True)


def cfstring_image(text, *, wide=False, size=8, chars=0x2000, length=None, flags=None):
    raw = text.encode("utf-16-le" if wide else "latin-1")
    flags = flags if flags is not None else (0x7D0 if wide else 0x7C8)
    count = len(text) if length is None else length
    fmt = "<QQQQ" if size == 8 else "<IIII"
    return MemoryImage([(0x1000, struct.pack(fmt, 0x5000, flags, chars, count)), (0x2000, raw)])


def test_read_cfstring():
    assert read_cfstring(cfstring_image("CFRelease"), 0x1000, pointer_size=8) == "CFRelease"
    assert read_cfstring(cfstring_image("CFRetain", wide=True), 0x1000, pointer_size=8) == "CFRetain"
    assert read_cfstring(cfstring_image("x", size=4), 0x1000, pointer_size=4) == "x"
    assert read_cfstring(cfstring_image("", length=0, chars=0), 0x1000, pointer_size=8) == ""
    with pytest.raises(ParseError, match="truncated CFString record"):
        read_cfstring(MemoryImage([(0x1000, b"\0" * 8)]), 0x1000, pointer_size=8)
    with pytest.raises(ParseError, match="NULL character pointer"):
        read_cfstring(cfstring_image("abc", chars=0), 0x1000, pointer_size=8)
    with pytest.raises(ParseError, match="truncated"):
        read_cfstring(cfstring_image("abc", length=50), 0x1000, pointer_size=8)
    with pytest.raises(LimitError):
        read_cfstring(cfstring_image("abc", length=5000), 0x1000, pointer_size=8)
    with pytest.raises(ParseError, match="invalid UTF-16"):
        read_cfstring(MemoryImage([(0x1000, struct.pack("<QQQQ", 0, 0x7D0, 0x2000, 1)), (0x2000, b"\x00\xd8")]),
                      0x1000, pointer_size=8)
    with pytest.raises(ValueError):
        read_cfstring(cfstring_image("x"), 0x1000, pointer_size=2)


def test_user_ordinal_file_names_ordinals():
    # synthetic module and names: a user file names the ordinals of libraries the type libraries lack
    tables = parse_ordinal_file(json.dumps({"DemoLib.dll": {"12": "DemoTwelve", "13": "Demo Thirteen"}}))
    assert lookup_ordinal("demolib.dll", 12, tables) == "DemoTwelve"
    assert lookup_ordinal("DEMOLIB", 13, tables) is None  # an implausible name is skipped


def test_parse_ordinal_file():
    text = json.dumps({"MFC42.DLL": {"1576": "AfxWinMain", "x": "skip"}, "C:\\x\\vb.dll": {"100": "ThunRTMain"}})
    assert parse_ordinal_file(text) == {"mfc42": {1576: "AfxWinMain"}, "vb": {100: "ThunRTMain"}}
    assert parse_ordinal_file({"a.dll": {}}) == {"a": {}}
    assert parse_ordinal_file(text.encode("utf-8"))["mfc42"][1576] == "AfxWinMain"
    for bad, message in (("[1]", "must map module names"), ('{"a.dll": [1]}', "a.dll: an ordinal table must be"),
                         ('{"": {}}', "is not a module name"), ("{", "invalid JSON"),
                         ({5: {}}, "module names must be strings")):
        with pytest.raises(ParseError, match=message):
            parse_ordinal_file(bad)
    with pytest.raises(LimitError):
        parse_ordinal_file({f"m{i}.dll": {} for i in range(600)})


def test_ordinal_parsing_reports_what_it_skips_and_merges():
    from api_typer.core.ordinals import parse_ordinal_table

    problems = []
    table = parse_ordinal_table({"9": "htons", "0": "Zero", "x": "Bad", "10": "bad name", 9: "htons2"}, problems)
    assert table == {9: "htons2"}
    assert problems == ["4 of 5 ordinal entries were skipped (an invalid or repeated ordinal, or an implausible name)"]
    quiet = []
    assert parse_ordinal_table({"1": "One"}, quiet) == {1: "One"} and quiet == []
    found = []
    tables = parse_ordinal_file({"MFC42.DLL": {"1": "First", "2": "Two"}, "mfc42.dll": {"2": "Second", "3": "Third",
                                                                                         "4": "no good"}}, found)
    assert tables == {"mfc42": {1: "First", 2: "Second", 3: "Third"}}  # merged, not replaced
    assert found == ["mfc42.dll: 1 of 3 ordinal entries were skipped (an invalid or repeated ordinal, or an "
                     "implausible name)",
                     "MFC42.DLL and mfc42.dll are both the module 'mfc42': their tables were merged (1 ordinals "
                     "named differently use the names of mfc42.dll)"]
    assert parse_ordinal_file({"a.dll": {"1": "One"}, "A.DLL": {"2": "Two"}}) == {"a": {1: "One", 2: "Two"}}
