import json

import pytest

from api_typer.core.errors import LimitError, ParseError
from api_typer.core.models import Dest, ResolvedAPI, Unresolved, Value, WrapperFunc
from api_typer.core.serialize import (
    FORMAT_NAME,
    FORMAT_VERSION,
    MAX_DEPTH,
    MAX_DOCUMENT_BYTES,
    ResultDocument,
    decode_dest,
    decode_resolved,
    decode_value,
    dumps,
    from_document,
    loads,
    parse_json,
    to_document,
)

RESOLVED = (
    ResolvedAPI(0x401010, "VirtualAlloc", "kernel32", 1.0, Dest.global_(0x405000), resolver="GetProcAddress",
                function=0x401000),
    ResolvedAPI(0x401020, "WSAStartup", "ws2_32", 0.9, Dest.local("rax_1"), ordinal=115, resolver="GetProcAddress",
                function=0x401000, notes=("by ordinal 115",)),
    ResolvedAPI(0x401030, "send", None, 0.855, Dest.field(Value.call(0x401100), 0x18), resolver="GetProcAddress",
                via=(0x402000, 0x403000)),
    ResolvedAPI(0x401040, "NtClose", "ntdll", 0.5, Dest.returned()),
    ResolvedAPI(0x401050, "Ordinal_7", None, 0.45, Dest.field(Value.param(1), -8), ordinal=7),
    ResolvedAPI(0x401060, "x", "m", 0.0, Dest.field(Value.string("s"), 0)),
    ResolvedAPI(0x401070, "y", None, 1.0, Dest.field(Value.unknown(), 0)),
)
WRAPPERS = (
    WrapperFunc(0x402000, "GetProcAddress", {"name": 1, "module": 0}, name="resolve", call_site=0x402010),
    WrapperFunc(0x403000, "resolve", {"name": 0, "out": 1}, depth=2, module="ntdll", returns=False,
                name_encoding="ansi_string", module_encoding=None, inner_addr=0x402000),
    WrapperFunc(0x404000, "LoadLibraryA", {}, role="load", module="kernel32", api=None, module_encoding="utf16"),
)
UNRESOLVED = (Unresolved(0x401080, "GetProcAddress", "the name is computed by the call at 0x400000", 0x401000),)


def test_round_trip_objects_and_text():
    text = dumps(RESOLVED, WRAPPERS, UNRESOLVED, meta={"tool": "api-typer", "functions": 3, "ok": True,
                                                         "ratio": 0.5, "none": None})
    document = loads(text)
    assert document.resolved == RESOLVED and document.wrappers == WRAPPERS and document.unresolved == UNRESOLVED
    assert dict(document.meta) == {"tool": "api-typer", "functions": 3, "ok": True, "ratio": 0.5, "none": None}
    assert dumps(document.resolved, document.wrappers, document.unresolved, document.meta) == text
    assert loads(text.encode("utf-8")) == document
    assert loads("﻿" + text) == document
    assert json.loads(text)["format"] == FORMAT_NAME and json.loads(text)["version"] == FORMAT_VERSION


def test_canonical_output_is_compact_and_sorted():
    text = dumps(RESOLVED[:1])
    assert " " not in text.replace('"tool"', "")
    keys = list(json.loads(text)["resolved"][0])
    assert keys == sorted(keys)
    assert dumps() == '{"format":"api-typer-results","meta":{},"resolved":[],"unresolved":[],"version":1,' \
                      '"wrappers":[]}'
    assert loads(dumps()) == ResultDocument()


def test_unknown_keys_are_ignored_and_defaults_apply():
    document = {"format": FORMAT_NAME, "version": 1, "future": [1, 2], "resolved": [
        {"call_site": 1, "name": "A", "module": None, "confidence": 1, "extra": "x"}]}
    decoded = from_document(document)
    assert decoded.resolved == (ResolvedAPI(1, "A", None, 1.0),)
    assert decoded.wrappers == () and decoded.unresolved == ()
    wrapper = from_document({"format": FORMAT_NAME, "version": 1,
                             "wrappers": [{"addr": 5, "inner_func": "GetProcAddress"}]}).wrappers[0]
    assert wrapper == WrapperFunc(5, "GetProcAddress")


def resolved_doc(**fields):
    item = {"call_site": 1, "name": "A", "module": None, "confidence": 1.0}
    item.update(fields)
    return json.dumps({"format": FORMAT_NAME, "version": 1, "resolved": [item]})


@pytest.mark.parametrize("text,message", [
    ("", "invalid JSON"),
    ("{", "invalid JSON"),
    ("[]", "expected an object"),
    ('{"format": "other", "version": 1}', "not an api-typer-results document"),
    ('{"format": "api-typer-results"}', "version must be an integer"),
    ('{"format": "api-typer-results", "version": true}', "version must be an integer"),
    ('{"format": "api-typer-results", "version": 2}', "unsupported document version 2"),
    ('{"format": "api-typer-results", "version": 1, "resolved": {}}', "resolved: expected an array"),
    ('{"format": "api-typer-results", "version": 1, "meta": []}', "meta: expected an object"),
    ('{"format": "api-typer-results", "version": 1, "meta": {"k": [1]}}', "values must be"),
    ('{"format": "api-typer-results", "version": 1, "meta": {"": 1}}', "keys must be"),
    ('{"format": "api-typer-results", "version": 1, "meta": {"k": 1e400}}', "finite"),
    ('{"format": "api-typer-results", "version": 1, "version": 1}', "duplicate key"),
    ('{"format": "api-typer-results", "version": 1, "resolved": [NaN]}', "NaN is not allowed"),
    ('{"format": "api-typer-results", "version": 1, "resolved": [Infinity]}', "Infinity is not allowed"),
    ('{"format": "api-typer-results", "version": 1, "resolved": [5]}', r"resolved\[0\]: expected an object"),
    (resolved_doc(confidence=2), "confidence must be in"),
    (resolved_doc(confidence="1"), "expected integer/number"),
    (resolved_doc(confidence=True), "expected integer/number"),
    (resolved_doc(name=None), "expected string"),
    (resolved_doc(call_site=-1), "call site must be an address"),
    (resolved_doc(call_site=1.5), "expected integer"),
    (resolved_doc(module=1), "expected string/null"),
    (resolved_doc(via="x"), "via: expected an array"),
    (resolved_doc(via=[1.5]), r"via\[0\]: expected an integer"),
    (resolved_doc(notes=[1]), r"notes\[0\]: expected a string"),
    (resolved_doc(notes={}), "notes: expected an array"),
    (resolved_doc(dest={"kind": "global"}), "missing 'address'"),
    (resolved_doc(dest={"kind": "moon"}), "unknown destination kind"),
    (resolved_doc(dest={"kind": "field", "base": {"kind": "param", "data": 99}, "offset": 0}),
     "parameter index"),
    (resolved_doc(dest={"kind": "field", "base": 5, "offset": 0}), "base: expected an object"),
    (resolved_doc(dest={"kind": "local", "var": 5}), "expected string"),
    (resolved_doc(dest=[]), "dest: expected an object"),
    (resolved_doc(call_site=1 << 70), r"must be an address in \[0, 2\*\*64\)"),
    ('{"format": "api-typer-results", "version": 1, "wrappers": [{"addr": 1, "inner_func": "x", '
     '"param_mapping": {"name": "1"}}]}', "expected an integer"),
    ('{"format": "api-typer-results", "version": 1, "wrappers": [{"addr": 1, "inner_func": "x", '
     '"param_mapping": {"bogus": 1}}]}', "unknown parameter mapping key"),
    ('{"format": "api-typer-results", "version": 1, "wrappers": [{"addr": 1, "inner_func": "x", "returns": 1}]}',
     "expected boolean"),
    ('{"format": "api-typer-results", "version": 1, "unresolved": [{"call_site": 1}]}', "missing 'reason'"),
])
def test_malformed_documents_raise_parse_error(text, message):
    with pytest.raises(ParseError, match=message):
        loads(text)


def test_untrusted_input_limits():
    with pytest.raises(LimitError, match="nesting"):
        loads("[" * (MAX_DEPTH + 1) + "]" * (MAX_DEPTH + 1))
    with pytest.raises(LimitError, match="nesting"):
        loads("[" * 100000)
    assert parse_json(json.dumps(["[" * 40])) == ["[" * 40]  # brackets inside strings do not count
    with pytest.raises(LimitError, match="digits"):
        loads('{"a": ' + "1" * 41 + "}")
    with pytest.raises(LimitError):
        loads(" " * (MAX_DOCUMENT_BYTES + 1))
    with pytest.raises(LimitError):
        loads(b" " * (MAX_DOCUMENT_BYTES + 1))
    with pytest.raises(ParseError, match="UTF-8"):
        loads(b'{"a": "\xff"}')
    with pytest.raises(ParseError, match="expected JSON text"):
        loads(5)  # type: ignore[arg-type]
    with pytest.raises(LimitError):
        loads(json.dumps({"format": FORMAT_NAME, "version": 1, "meta": {str(i): i for i in range(65)}}))


def test_item_count_limits(monkeypatch):
    import api_typer.core.serialize as module

    monkeypatch.setattr(module, "MAX_ITEMS", 2)
    with pytest.raises(LimitError):
        dumps(RESOLVED)
    with pytest.raises(LimitError):
        from_document({"format": FORMAT_NAME, "version": 1, "unresolved": [{}] * 3})


def test_encoder_validation():
    with pytest.raises(TypeError):
        to_document(resolved=[UNRESOLVED[0]])  # type: ignore[list-item]
    with pytest.raises(ParseError):
        to_document(meta={"k": object()})
    with pytest.raises(ParseError):
        to_document(meta={"k": float("nan")})
    with pytest.raises(ParseError):
        to_document(meta={"k": 1 << 70})
    with pytest.raises(ParseError):
        to_document(meta={"k": "x" * 5000})
    with pytest.raises(ParseError):
        to_document(meta=["x"])  # type: ignore[arg-type]


def test_component_decoders():
    assert decode_value({"kind": "load", "data": 16}) == Value.load(16)
    assert decode_value({"kind": "unknown"}) == Value()
    assert decode_dest({"kind": "return"}) == Dest.returned()
    with pytest.raises(ParseError):
        decode_value({"kind": "const", "data": None})
    with pytest.raises(ParseError):
        decode_value({"data": 1})
    with pytest.raises(ParseError):
        decode_resolved({"call_site": 1, "name": "x", "module": None})



def test_output_size_limit_and_type_names(monkeypatch):
    import api_typer.core.serialize as module

    with pytest.raises(ParseError, match="expected string, got object"):
        loads(resolved_doc(name={}))
    monkeypatch.setattr(module, "MAX_DOCUMENT_BYTES", 50)
    with pytest.raises(LimitError):
        dumps(RESOLVED)
