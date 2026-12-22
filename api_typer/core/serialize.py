"""Versioned JSON format for resolution results.

The plugin stores its last results in the view's metadata and can export or
import them as files.  The document is plain JSON::

    {
      "format": "api-typer-results",
      "version": 1,
      "meta": {"tool": "api-typer", ...},
      "resolved": [ {ResolvedAPI}, ... ],
      "wrappers": [ {WrapperFunc}, ... ],
      "unresolved": [ {Unresolved}, ... ],
      "outcomes": [ {"call_site", "index", "status"}, ... ],      (optional)
      "functions": [ {"addr", "name"}, ... ],                    (optional)
      "stubs": [ {StubFunc}, ... ],                              (optional)
      "call_targets": [ {CallTarget}, ... ],                     (optional)
      "skipped": [ {"addr", "name", "reason"}, ... ],            (optional)
      "candidates": [ {"addr", "name", "reason"}, ... ],         (optional)
      "notices": [ "warning text", ... ],                        (optional)
      "guidance": [ "advice text", ... ],                        (optional)
      "aliases": [ {"function", "base", "canonical_function",
                    "canonical"}, ... ]                          (optional)
    }

``notices`` are the run's warnings (an incomplete scan, ...), ``guidance``
the advice shown with the report, and ``aliases`` the object bases that the
pointer-table grouping merged (see
:func:`~.struct_builder.detect_pointer_table`), so that a stored report can
be shown again exactly as after the run.

Optional sections and optional fields (``Value.base``/``offset``,
``Dest.ident``/``shared``/``indirect``, ``ResolvedAPI.index``,
``WrapperFunc.module_status``) are only written when they carry
information, so documents without them stay byte-identical to the ones
earlier builds wrote.

:func:`dumps` writes canonical JSON (sorted keys, no whitespace), so
``dumps(loads(text)) == text`` for every canonical document and
``loads(dumps(...))`` restores equal objects.  :func:`loads` treats its input
as untrusted: size, nesting and number lengths are capped, duplicate keys,
``NaN``/``Infinity`` and every malformed field raise
:class:`~.errors.ParseError` (never ``ValueError``, ``KeyError``,
``RecursionError`` or ``UnicodeDecodeError``).  Unknown keys are ignored so
that later minor versions stay readable.
"""

from __future__ import annotations

import dataclasses
import json
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .errors import LimitError, NewerVersionError, ParseError
from .models import (
    CALL,
    CONST,
    DEST_FIELD,
    DEST_GLOBAL,
    DEST_LOCAL,
    DEST_TABLE,
    FIELD,
    LOAD,
    TABLE,
    CallTarget,
    Dest,
    ResolvedAPI,
    StubFunc,
    Unresolved,
    Value,
    WrapperFunc,
)

__all__ = [
    "FORMAT_NAME",
    "FORMAT_VERSION",
    "MAX_DOCUMENT_BYTES",
    "ResultDocument",
    "decode_dest",
    "decode_resolved",
    "decode_unresolved",
    "decode_value",
    "decode_wrapper",
    "dump_document",
    "dumps",
    "encode_dest",
    "encode_resolved",
    "encode_unresolved",
    "encode_value",
    "encode_wrapper",
    "loads",
    "merge_documents",
    "relocate_document",
]

FORMAT_NAME = "api-typer-results"
FORMAT_VERSION = 1
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
MAX_ITEMS = 200_000
MAX_DEPTH = 16
MAX_META_KEYS = 64
MAX_META_TEXT = 4096
MAX_NUMBER_DIGITS = 40

#: Characters examined by one regular-expression call of :func:`_precheck`, so that no single C call holds
#: the GIL over a whole large document.
_PRECHECK_WINDOW = 1 << 20
#: Outside a string: a quote, a bracket, or a number longer than the limit.
_OUTSIDE = re.compile(r'["\[\]{}]|[0-9]{%d}' % (MAX_NUMBER_DIGITS + 1))
#: Inside a string: everything up to the closing quote.  Nothing follows the pattern, so it never fails or
#: backtracks.
_STRING_BODY = re.compile(r'[^"\\]*(?:\\.[^"\\]*)*', re.S)
_SECTIONS = ("resolved", "wrappers", "unresolved")
MAX_NAME_TEXT = 1024
MAX_STATUS_TEXT = 512
#: Most notices / guidance texts kept in a document.
MAX_NOTICES = 64
_Key = Tuple[int, int]
_Listed = Tuple[int, str, str]
_Alias = Tuple[Optional[int], Value, Optional[int], Value]


@dataclass(frozen=True)
class ResultDocument:
    """A decoded results document.

    ``outcomes`` maps :attr:`ResolvedAPI.key` to what was done with the
    resolution (``"named global VirtualAlloc"``, ``"below the threshold"``,
    ...); ``function_names`` holds the names of the scanned functions;
    ``skipped`` and ``candidates`` list ``(address, name, reason)`` for
    functions that could not be scanned and for possible custom resolvers.
    ``notices`` and ``guidance`` are the run's warnings and advice;
    ``aliases`` holds ``(function, base, canonical function, canonical
    base)`` for every object base that the pointer-table grouping merged.
    """

    resolved: Tuple[ResolvedAPI, ...] = ()
    wrappers: Tuple[WrapperFunc, ...] = ()
    unresolved: Tuple[Unresolved, ...] = ()
    meta: Mapping[str, Any] = field(default_factory=dict)
    outcomes: Mapping[_Key, str] = field(default_factory=dict)
    function_names: Mapping[int, str] = field(default_factory=dict)
    stubs: Tuple[StubFunc, ...] = ()
    call_targets: Tuple[CallTarget, ...] = ()
    skipped: Tuple[_Listed, ...] = ()
    candidates: Tuple[_Listed, ...] = ()
    notices: Tuple[str, ...] = ()
    guidance: Tuple[str, ...] = ()
    aliases: Tuple[_Alias, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "resolved", tuple(self.resolved))
        object.__setattr__(self, "wrappers", tuple(self.wrappers))
        object.__setattr__(self, "unresolved", tuple(self.unresolved))
        object.__setattr__(self, "meta", MappingProxyType(dict(self.meta)))
        object.__setattr__(self, "outcomes", MappingProxyType(dict(self.outcomes)))
        object.__setattr__(self, "function_names", MappingProxyType(dict(self.function_names)))
        object.__setattr__(self, "stubs", tuple(self.stubs))
        object.__setattr__(self, "call_targets", tuple(self.call_targets))
        object.__setattr__(self, "skipped", tuple(tuple(item) for item in self.skipped))
        object.__setattr__(self, "candidates", tuple(tuple(item) for item in self.candidates))
        object.__setattr__(self, "notices", tuple(self.notices))
        object.__setattr__(self, "guidance", tuple(self.guidance))
        object.__setattr__(self, "aliases", tuple(tuple(item) for item in self.aliases))

    @property
    def alias_map(self) -> Dict[Tuple[Optional[int], Value], Tuple[Optional[int], Value]]:
        """``aliases`` as the mapping :func:`~.struct_builder.detect_pointer_table` takes."""
        return {(scope, base): (canonical_scope, canonical) for scope, base, canonical_scope, canonical in self.aliases}


# ---------------------------------------------------------------------- encoding


def encode_value(value: Value) -> Dict[str, Any]:
    encoded: Dict[str, Any] = {"kind": value.kind}
    if value.data is not None:
        encoded["data"] = value.data
    if value.base is not None:
        encoded["base"] = encode_value(value.base)
    if value.offset:
        encoded["offset"] = value.offset
    return encoded


def encode_dest(dest: Dest) -> Dict[str, Any]:
    if dest.kind == DEST_GLOBAL:
        return {"kind": dest.kind, "address": dest.address}
    if dest.kind == DEST_LOCAL:
        encoded: Dict[str, Any] = {"kind": dest.kind, "var": dest.var}
        if dest.ident is not None:
            encoded["ident"] = dest.ident
        if dest.shared:
            encoded["shared"] = True
        return encoded
    if dest.kind == DEST_FIELD:
        return {"kind": dest.kind, "base": encode_value(dest.base), "offset": dest.offset}  # type: ignore[arg-type]
    if dest.kind == DEST_TABLE:
        encoded = {"kind": dest.kind, "address": dest.address, "offset": dest.offset}
        if dest.indirect:
            encoded["indirect"] = True
        return encoded
    return {"kind": dest.kind}


def encode_resolved(item: ResolvedAPI) -> Dict[str, Any]:
    encoded = {
        "call_site": item.call_site,
        "name": item.name,
        "module": item.module,
        "confidence": item.confidence,
        "dest": encode_dest(item.dest),
        "ordinal": item.ordinal,
        "resolver": item.resolver,
        "function": item.function,
        "via": list(item.via),
        "notes": list(item.notes),
    }
    if item.index is not None:
        encoded["index"] = item.index
    return encoded


def encode_wrapper(wrapper: WrapperFunc) -> Dict[str, Any]:
    return {
        "addr": wrapper.addr,
        "inner_func": wrapper.inner_func,
        "param_mapping": dict(wrapper.param_mapping),
        "name": wrapper.name,
        "role": wrapper.role,
        "depth": wrapper.depth,
        "module": wrapper.module,
        "api": wrapper.api,
        "returns": wrapper.returns,
        "name_encoding": wrapper.name_encoding,
        "module_encoding": wrapper.module_encoding,
        "call_site": wrapper.call_site,
        "inner_addr": wrapper.inner_addr,
        **({"module_status": wrapper.module_status} if wrapper.module_status else {}),
    }


def encode_unresolved(item: Unresolved) -> Dict[str, Any]:
    return {"call_site": item.call_site, "resolver": item.resolver, "reason": item.reason, "function": item.function}


def encode_stub(stub: StubFunc) -> Dict[str, Any]:
    return {"addr": stub.addr, "api": stub.api, "module": stub.module, "confidence": stub.confidence,
            "call_site": stub.call_site, "name": stub.name}


def encode_call_target(item: CallTarget) -> Dict[str, Any]:
    return {"call_site": item.call_site, "name": item.name, "module": item.module, "confidence": item.confidence,
            "target": encode_value(item.target), "function": item.function}


def _check_meta(meta: Mapping[str, Any], path: str = "meta") -> Dict[str, Any]:
    if not isinstance(meta, Mapping):
        raise ParseError(f"{path}: expected an object")
    if len(meta) > MAX_META_KEYS:
        raise LimitError(f"{path}: more than {MAX_META_KEYS} entries")
    checked: Dict[str, Any] = {}
    for key, value in meta.items():
        if not isinstance(key, str) or not key or len(key) > 64:
            raise ParseError(f"{path}: keys must be strings of 1-64 characters")
        if isinstance(value, str):
            if len(value) > MAX_META_TEXT:
                raise ParseError(f"{path}.{key}: text longer than {MAX_META_TEXT} characters")
        elif isinstance(value, float):
            if value != value or value in (float("inf"), float("-inf")):
                raise ParseError(f"{path}.{key}: numbers must be finite")
        elif isinstance(value, int) and not isinstance(value, bool):
            if abs(value) >= 1 << 64:
                raise ParseError(f"{path}.{key}: integer out of range")
        elif value is not None and not isinstance(value, bool):
            raise ParseError(f"{path}.{key}: values must be strings, numbers, booleans or null")
        checked[key] = value
    return checked


def _check_listed(items: Iterable[Any], what: str) -> List[_Listed]:
    checked = []
    for item in items:
        if not isinstance(item, (tuple, list)) or len(item) != 3:
            raise TypeError(f"{what} entries must be (address, name, reason) triples")
        address, name, reason = item
        if not isinstance(address, int) or isinstance(address, bool) or not 0 <= address < 1 << 64:
            raise TypeError(f"{what} addresses must be 64-bit addresses")
        if not isinstance(name, str) or not isinstance(reason, str):
            raise TypeError(f"{what} names and reasons must be strings")
        checked.append((address, name[:MAX_NAME_TEXT], reason[:MAX_STATUS_TEXT]))
    return checked


def _check_texts(items: Iterable[Any], what: str) -> List[str]:
    if isinstance(items, (str, bytes)):
        raise TypeError(f"{what} must be a sequence of strings")
    texts: List[str] = []
    shortened = 0
    for item in items:
        if not isinstance(item, str):
            raise TypeError(f"{what} entries must be strings")
        text = item[:MAX_META_TEXT]
        if len(item) > MAX_META_TEXT:
            shortened += 1
        if text and text not in texts:
            texts.append(text)
    # nothing is dropped or shortened without saying so (the notes take slots of their own)
    extra = [f"{shortened} {what} entries were longer than {MAX_META_TEXT} characters and were shortened"] \
        if shortened else []
    if len(texts) + len(extra) > MAX_NOTICES:
        keep = MAX_NOTICES - len(extra) - 1
        extra.append(f"at least {len(texts) - keep} further {what} entries were dropped "
                     f"(at most {MAX_NOTICES} are kept)")
        texts = texts[:keep]
    return texts + [text for text in extra if text not in texts]


def _scope(value: Any) -> Optional[int]:
    if value is not None and (not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 1 << 64):
        raise TypeError("alias functions must be 64-bit addresses or None")
    return value


def _check_aliases(items: Iterable[Any]) -> List[_Alias]:
    checked = []
    for item in items:
        if not isinstance(item, (tuple, list)) or len(item) != 4:
            raise TypeError("aliases must be (function, base, canonical function, canonical base) tuples")
        scope, base, canonical_scope, canonical = item
        if not isinstance(base, Value) or not isinstance(canonical, Value):
            raise TypeError("alias bases must be Value objects")
        checked.append((_scope(scope), base, _scope(canonical_scope), canonical))
        if len(checked) > MAX_ITEMS:
            raise LimitError(f"more than {MAX_ITEMS} aliases")
    return checked


def to_document(resolved: Iterable[ResolvedAPI] = (), wrappers: Iterable[WrapperFunc] = (),
                unresolved: Iterable[Unresolved] = (), meta: Optional[Mapping[str, Any]] = None, *,
                outcomes: Optional[Mapping[_Key, str]] = None, function_names: Optional[Mapping[int, str]] = None,
                stubs: Iterable[StubFunc] = (), call_targets: Iterable[CallTarget] = (),
                skipped: Iterable[_Listed] = (), candidates: Iterable[_Listed] = (), notices: Iterable[str] = (),
                guidance: Iterable[str] = (), aliases: Iterable[_Alias] = ()) -> Dict[str, Any]:
    """The JSON-compatible document for the given results."""
    sections = {"resolved": list(resolved), "wrappers": list(wrappers), "unresolved": list(unresolved),
                "stubs": list(stubs), "call_targets": list(call_targets)}
    types = {"resolved": ResolvedAPI, "wrappers": WrapperFunc, "unresolved": Unresolved, "stubs": StubFunc,
             "call_targets": CallTarget}
    for name, items in sections.items():
        if len(items) > MAX_ITEMS:
            raise LimitError(f"more than {MAX_ITEMS} {name} entries")
        for item in items:
            if not isinstance(item, types[name]):
                raise TypeError(f"{name} entries must be {types[name].__name__} objects")
    document: Dict[str, Any] = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "meta": _check_meta(meta or {}),
        "resolved": [encode_resolved(item) for item in sections["resolved"]],
        "wrappers": [encode_wrapper(item) for item in sections["wrappers"]],
        "unresolved": [encode_unresolved(item) for item in sections["unresolved"]],
    }
    if outcomes:
        rows = []
        for key, status in sorted(outcomes.items()):
            if not isinstance(key, tuple) or len(key) != 2 or not isinstance(status, str):
                raise TypeError("outcomes must map (call site, index) to status text")
            site, index = key
            rows.append({"call_site": site, "index": None if index < 0 else index, "status": status[:MAX_STATUS_TEXT]})
        document["outcomes"] = rows
    if function_names:
        names = []
        for address, name in sorted(function_names.items()):
            if not isinstance(address, int) or not isinstance(name, str):
                raise TypeError("function_names must map addresses to names")
            names.append({"addr": address, "name": name[:MAX_NAME_TEXT]})
        document["functions"] = names
    if sections["stubs"]:
        document["stubs"] = [encode_stub(item) for item in sections["stubs"]]
    if sections["call_targets"]:
        document["call_targets"] = [encode_call_target(item) for item in sections["call_targets"]]
    for name, items in (("skipped", skipped), ("candidates", candidates)):
        listed = _check_listed(items, name)
        if listed:
            document[name] = [{"addr": address, "name": label, "reason": reason} for address, label, reason in listed]
    for name, texts in (("notices", notices), ("guidance", guidance)):
        checked = _check_texts(texts, name)
        if checked:
            document[name] = checked
    merged = _check_aliases(aliases)
    if merged:
        document["aliases"] = [{"function": scope, "base": encode_value(base), "canonical_function": canonical_scope,
                                "canonical": encode_value(canonical)}
                               for scope, base, canonical_scope, canonical in merged]
    return document


def dumps(resolved: Iterable[ResolvedAPI] = (), wrappers: Iterable[WrapperFunc] = (),
          unresolved: Iterable[Unresolved] = (), meta: Optional[Mapping[str, Any]] = None, **extra: Any) -> str:
    """Canonical JSON text of a results document (``extra``: the optional sections of :func:`to_document`)."""
    text = json.dumps(to_document(resolved, wrappers, unresolved, meta, **extra), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if len(text) > MAX_DOCUMENT_BYTES:
        raise LimitError(f"results document larger than {MAX_DOCUMENT_BYTES} bytes")
    return text


def dump_document(document: ResultDocument) -> str:
    """Canonical JSON text of a :class:`ResultDocument`."""
    return dumps(document.resolved, document.wrappers, document.unresolved, document.meta,
                 outcomes=document.outcomes, function_names=document.function_names, stubs=document.stubs,
                 call_targets=document.call_targets, skipped=document.skipped, candidates=document.candidates,
                 notices=document.notices, guidance=document.guidance, aliases=document.aliases)


# ---------------------------------------------------------------------- decoding


def _object(obj: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(obj, dict):
        raise ParseError(f"{path}: expected an object, got {_json_type(obj)}")
    return obj


def _json_type(obj: Any) -> str:
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "boolean"
    if isinstance(obj, (int, float)):
        return "number"
    if isinstance(obj, str):
        return "string"
    if isinstance(obj, list):
        return "array"
    return "object"


def _get(obj: Mapping[str, Any], key: str, path: str, default: Any = ..., kinds: Tuple[type, ...] = ()) -> Any:
    if key not in obj:
        if default is ...:
            raise ParseError(f"{path}: missing {key!r}")
        return default
    value = obj[key]
    if kinds and not (isinstance(value, kinds) and not (isinstance(value, bool) and bool not in kinds)):
        names = "/".join(_KIND_NAMES.get(kind, kind.__name__) for kind in kinds)
        raise ParseError(f"{path}.{key}: expected {names}, got {_json_type(value)}")
    return value


_KIND_NAMES = MappingProxyType({int: "integer", float: "number", str: "string", list: "array", dict: "object",
                                bool: "boolean", type(None): "null"})
_NULL = type(None)


def _build(factory: Callable[..., Any], path: str, *args: Any, **kwargs: Any) -> Any:
    try:
        return factory(*args, **kwargs)
    except (TypeError, ValueError) as exc:
        raise ParseError(f"{path}: {exc}") from None


def _int_list(values: Any, path: str) -> List[int]:
    if not isinstance(values, list):
        raise ParseError(f"{path}: expected an array")
    for index, value in enumerate(values):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ParseError(f"{path}[{index}]: expected an integer")
    return values


def _str_list(values: Any, path: str) -> List[str]:
    if not isinstance(values, list):
        raise ParseError(f"{path}: expected an array")
    for index, value in enumerate(values):
        if not isinstance(value, str):
            raise ParseError(f"{path}[{index}]: expected a string")
    return values


def decode_value(obj: Any, path: str = "value", depth: int = 0) -> Value:
    item = _object(obj, path)
    kind = _get(item, "kind", path, kinds=(str,))
    data = _get(item, "data", path, None, kinds=(int, str, _NULL))
    base: Optional[Value] = None
    if "base" in item:
        if depth >= MAX_DEPTH:
            raise LimitError(f"{path}: values nested too deeply")
        base = decode_value(item["base"], f"{path}.base", depth + 1)
    offset = _get(item, "offset", path, 0, kinds=(int,))
    return _build(Value, path, kind, data, base, offset)


def decode_dest(obj: Any, path: str = "dest") -> Dest:
    item = _object(obj, path)
    kind = _get(item, "kind", path, kinds=(str,))
    if kind == DEST_GLOBAL:
        return _build(Dest, path, kind, address=_get(item, "address", path, kinds=(int,)))
    if kind == DEST_LOCAL:
        return _build(Dest, path, kind, var=_get(item, "var", path, kinds=(str,)),
                      ident=_get(item, "ident", path, None, kinds=(int, _NULL)),
                      shared=_get(item, "shared", path, False, kinds=(bool,)))
    if kind == DEST_FIELD:
        base = decode_value(_get(item, "base", path), f"{path}.base")
        return _build(Dest, path, kind, base=base, offset=_get(item, "offset", path, kinds=(int,)))
    if kind == DEST_TABLE:
        return _build(Dest, path, kind, address=_get(item, "address", path, kinds=(int,)),
                      offset=_get(item, "offset", path, kinds=(int,)),
                      indirect=_get(item, "indirect", path, False, kinds=(bool,)))
    return _build(Dest, path, kind)


def decode_resolved(obj: Any, path: str = "resolved") -> ResolvedAPI:
    item = _object(obj, path)
    dest = decode_dest(item["dest"], f"{path}.dest") if "dest" in item else Dest()
    return _build(
        ResolvedAPI, path,
        call_site=_get(item, "call_site", path, kinds=(int,)),
        name=_get(item, "name", path, kinds=(str,)),
        module=_get(item, "module", path, None, kinds=(str, _NULL)),
        confidence=_get(item, "confidence", path, kinds=(int, float)),
        dest=dest,
        ordinal=_get(item, "ordinal", path, None, kinds=(int, _NULL)),
        resolver=_get(item, "resolver", path, "", kinds=(str,)),
        function=_get(item, "function", path, None, kinds=(int, _NULL)),
        via=tuple(_int_list(_get(item, "via", path, []), f"{path}.via")),
        notes=tuple(_str_list(_get(item, "notes", path, []), f"{path}.notes")),
        index=_get(item, "index", path, None, kinds=(int, _NULL)),
    )


def decode_wrapper(obj: Any, path: str = "wrapper") -> WrapperFunc:
    item = _object(obj, path)
    mapping = _object(_get(item, "param_mapping", path, {}), f"{path}.param_mapping")
    for key, value in mapping.items():
        if not isinstance(value, int) or isinstance(value, bool):
            raise ParseError(f"{path}.param_mapping.{key}: expected an integer")
    return _build(
        WrapperFunc, path,
        addr=_get(item, "addr", path, kinds=(int,)),
        inner_func=_get(item, "inner_func", path, kinds=(str,)),
        param_mapping=mapping,
        name=_get(item, "name", path, None, kinds=(str, _NULL)),
        role=_get(item, "role", path, "resolve", kinds=(str,)),
        depth=_get(item, "depth", path, 1, kinds=(int,)),
        module=_get(item, "module", path, None, kinds=(str, _NULL)),
        api=_get(item, "api", path, None, kinds=(str, _NULL)),
        returns=_get(item, "returns", path, True, kinds=(bool,)),
        name_encoding=_get(item, "name_encoding", path, "ascii", kinds=(str,)),
        module_encoding=_get(item, "module_encoding", path, None, kinds=(str, _NULL)),
        call_site=_get(item, "call_site", path, None, kinds=(int, _NULL)),
        inner_addr=_get(item, "inner_addr", path, None, kinds=(int, _NULL)),
        module_status=_get(item, "module_status", path, "", kinds=(str,)),
    )


def decode_unresolved(obj: Any, path: str = "unresolved") -> Unresolved:
    item = _object(obj, path)
    return _build(
        Unresolved, path,
        call_site=_get(item, "call_site", path, kinds=(int,)),
        resolver=_get(item, "resolver", path, "", kinds=(str,)),
        reason=_get(item, "reason", path, kinds=(str,)),
        function=_get(item, "function", path, None, kinds=(int, _NULL)),
    )


def decode_stub(obj: Any, path: str = "stub") -> StubFunc:
    item = _object(obj, path)
    return _build(
        StubFunc, path,
        addr=_get(item, "addr", path, kinds=(int,)),
        api=_get(item, "api", path, kinds=(str,)),
        module=_get(item, "module", path, None, kinds=(str, _NULL)),
        confidence=_get(item, "confidence", path, kinds=(int, float)),
        call_site=_get(item, "call_site", path, kinds=(int,)),
        name=_get(item, "name", path, None, kinds=(str, _NULL)),
    )


def decode_call_target(obj: Any, path: str = "call_target") -> CallTarget:
    item = _object(obj, path)
    return _build(
        CallTarget, path,
        call_site=_get(item, "call_site", path, kinds=(int,)),
        name=_get(item, "name", path, kinds=(str,)),
        module=_get(item, "module", path, None, kinds=(str, _NULL)),
        confidence=_get(item, "confidence", path, kinds=(int, float)),
        target=decode_value(_get(item, "target", path), f"{path}.target"),
        function=_get(item, "function", path, None, kinds=(int, _NULL)),
    )


def _address_value(value: Any, path: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 1 << 64:
        raise ParseError(f"{path}: expected an address")
    return value


def _decode_outcome(obj: Any, path: str) -> Tuple[_Key, str]:
    item = _object(obj, path)
    site = _address_value(_get(item, "call_site", path, kinds=(int,)), f"{path}.call_site")
    index = _get(item, "index", path, None, kinds=(int, _NULL))
    if index is not None and not 0 <= index < 1 << 31:
        raise ParseError(f"{path}.index: out of range")
    status = _get(item, "status", path, kinds=(str,))
    if len(status) > MAX_STATUS_TEXT:
        raise ParseError(f"{path}.status: longer than {MAX_STATUS_TEXT} characters")
    return (site, -1 if index is None else index), status


def _decode_listed(obj: Any, path: str) -> _Listed:
    item = _object(obj, path)
    address = _address_value(_get(item, "addr", path, kinds=(int,)), f"{path}.addr")
    name = _get(item, "name", path, "", kinds=(str,))
    reason = _get(item, "reason", path, "", kinds=(str,))
    if len(name) > MAX_NAME_TEXT or len(reason) > MAX_STATUS_TEXT:
        raise ParseError(f"{path}: text too long")
    return (address, name, reason)


def _decode_text(obj: Any, path: str) -> str:
    if not isinstance(obj, str):
        raise ParseError(f"{path}: expected a string, got {_json_type(obj)}")
    if len(obj) > MAX_META_TEXT:
        raise ParseError(f"{path}: longer than {MAX_META_TEXT} characters")
    return obj


def _decode_scope(item: Mapping[str, Any], key: str, path: str) -> Optional[int]:
    value = _get(item, key, path, None, kinds=(int, _NULL))
    return None if value is None else _address_value(value, f"{path}.{key}")


def _decode_alias(obj: Any, path: str) -> _Alias:
    item = _object(obj, path)
    return (_decode_scope(item, "function", path), decode_value(_get(item, "base", path), f"{path}.base"),
            _decode_scope(item, "canonical_function", path),
            decode_value(_get(item, "canonical", path), f"{path}.canonical"))


def _reject_constant(name: str) -> Any:
    raise ParseError(f"{name} is not allowed")


def _no_duplicates(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _precheck(text: str) -> None:
    """Reject numbers longer than :data:`MAX_NUMBER_DIGITS` and nesting deeper than :data:`MAX_DEPTH`.

    Brackets and digits inside strings do not count.  The scan is linear and keeps every regular-expression
    call within one window of :data:`_PRECHECK_WINDOW` characters; the state (inside a string or not, the
    nesting depth) carries over from one window to the next.  Outside a string, consecutive windows overlap
    by ``MAX_NUMBER_DIGITS`` characters (the longest match minus one), so a long number that crosses a
    window boundary is still found.  An unterminated string is left to ``json.loads``, which rejects it.
    """
    size = len(text)
    window = max(_PRECHECK_WINDOW, 2 * (MAX_NUMBER_DIGITS + 1))
    pos = 0
    depth = 0
    in_string = False
    while pos < size:
        end = min(size, pos + window)
        if in_string:
            match = _STRING_BODY.match(text, pos, end)
            stop = match.end() if match is not None else pos
            if stop < end and text[stop] == '"':
                in_string = False
                pos = stop + 1
            elif stop < end:
                # A backslash is the last character of the window; the character it escapes is in the next
                # one (or, at the end of the text, missing).
                pos = end + 1
            else:
                pos = end
            continue
        found = _OUTSIDE.search(text, pos, end)
        if found is None:
            pos = end if end == size else end - MAX_NUMBER_DIGITS
            continue
        token = found.group()
        if token == '"':
            in_string = True
        elif token in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise LimitError(f"nesting deeper than {MAX_DEPTH} levels")
        elif token in "]}":
            depth -= 1
        else:
            raise LimitError(f"numbers with more than {MAX_NUMBER_DIGITS} digits are not allowed")
        pos = found.end()


def parse_json(data: Union[str, bytes, bytearray], *, max_bytes: Optional[int] = None) -> Any:
    """``json.loads`` for untrusted text with the limits of this module.

    ``max_bytes`` replaces :data:`MAX_DOCUMENT_BYTES` as the size limit (for records that may be larger
    than a results document).
    """
    limit = MAX_DOCUMENT_BYTES if max_bytes is None else max_bytes
    if isinstance(data, (bytes, bytearray)):
        if len(data) > limit:
            raise LimitError(f"document larger than {limit} bytes")
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ParseError(f"document is not valid UTF-8: {exc.reason}") from None
    elif isinstance(data, str):
        text = data
    else:
        raise ParseError(f"expected JSON text, got {type(data).__name__}")
    if len(text) > limit:
        raise LimitError(f"document larger than {limit} characters")
    if text.startswith("\ufeff"):
        text = text[1:]
    _precheck(text)
    try:
        return json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_no_duplicates)
    except ParseError:
        raise
    except (ValueError, RecursionError, MemoryError) as exc:
        message = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        raise ParseError(f"invalid JSON: {message}") from None


def from_document(obj: Any) -> ResultDocument:
    """Decode a parsed JSON document (see :func:`loads`)."""
    document = _object(obj, "document")
    if document.get("format") != FORMAT_NAME:
        raise ParseError(f"not an {FORMAT_NAME} document")
    version = document.get("version")
    if not isinstance(version, int) or isinstance(version, bool):
        raise ParseError("document version must be an integer")
    if version > FORMAT_VERSION:
        raise NewerVersionError(f"unsupported document version {version}: written by a newer version of API Typer "
                                f"(this build reads version {FORMAT_VERSION})")
    if version != FORMAT_VERSION:
        raise ParseError(f"unsupported document version {version} (this build reads version {FORMAT_VERSION})")
    meta = _check_meta(_object(document.get("meta", {}), "meta"))
    decoders: Dict[str, Callable[[Any, str], Any]] = {
        "resolved": decode_resolved, "wrappers": decode_wrapper, "unresolved": decode_unresolved,
        "outcomes": _decode_outcome, "functions": _decode_listed, "stubs": decode_stub,
        "call_targets": decode_call_target, "skipped": _decode_listed, "candidates": _decode_listed,
        "notices": _decode_text, "guidance": _decode_text, "aliases": _decode_alias}
    sections: Dict[str, list] = {}
    for name in decoders:
        items = document.get(name, [])
        if not isinstance(items, list):
            raise ParseError(f"{name}: expected an array")
        limit = MAX_NOTICES if name in ("notices", "guidance") else MAX_ITEMS
        if len(items) > limit:
            raise LimitError(f"{name}: more than {limit} entries")
        sections[name] = [decoders[name](entry, f"{name}[{index}]") for index, entry in enumerate(items)]
    return ResultDocument(sections["resolved"], sections["wrappers"], sections["unresolved"], meta,
                          outcomes=dict(sections["outcomes"]),
                          function_names={address: name for address, name, _reason in sections["functions"]},
                          stubs=sections["stubs"], call_targets=sections["call_targets"],
                          skipped=sections["skipped"], candidates=sections["candidates"],
                          notices=sections["notices"], guidance=sections["guidance"], aliases=sections["aliases"])


def loads(data: Union[str, bytes, bytearray]) -> ResultDocument:
    """Decode a results document from untrusted JSON text or UTF-8 bytes."""
    return from_document(parse_json(data))


# ---------------------------------------------------------------------- merging and relocation


def merge_documents(old: ResultDocument, new: ResultDocument, *, functions: Optional[Iterable[int]] = None,
                    meta: Optional[Mapping[str, Any]] = None) -> ResultDocument:
    """``old`` updated with ``new``.

    With ``functions`` (a run restricted to some functions), every entry of
    ``old`` that belongs to one of them is replaced by ``new``'s entries;
    without, entries are replaced by call site (an imported file).  Wrappers
    and stubs are merged by address, aliases by base (``new`` wins), the
    other sections are united (notices and guidance without repeats; ``new``'s
    notices come first, so the cap drops the oldest).  With ``functions``,
    ``old``'s wrappers, stubs and skipped entries of those functions are
    dropped as well (the run rescanned them).  The result's metadata is
    ``meta`` (default: ``old``'s updated with ``new``'s).
    """
    if functions is not None:
        scope = set(functions)

        def replaced(function: Optional[int], _site: int) -> bool:
            return function in scope
    else:
        sites = {item.call_site for item in new.resolved} | {item.call_site for item in new.unresolved}

        def replaced(function: Optional[int], site: int) -> bool:
            return site in sites

    resolved = [item for item in old.resolved if not replaced(item.function, item.call_site)] + list(new.resolved)
    unresolved = [item for item in old.unresolved if not replaced(item.function, item.call_site)] + \
        list(new.unresolved)
    resolved.sort(key=lambda item: item.key)
    unresolved.sort(key=lambda item: item.call_site)
    kept_sites = {item.key for item in resolved}
    outcomes = {key: status for key, status in old.outcomes.items() if key in kept_sites}
    outcomes.update(new.outcomes)
    # a function-scoped run rescanned the functions in scope: what it no longer finds there is gone
    rescanned = scope if functions is not None else set()
    wrappers = {item.addr: item for item in old.wrappers if item.addr not in rescanned}
    wrappers.update({item.addr: item for item in new.wrappers})
    stubs = {item.addr: item for item in old.stubs if item.addr not in rescanned}
    stubs.update({item.addr: item for item in new.stubs})
    targets = [item for item in old.call_targets if not replaced(item.function, item.call_site)] + \
        list(new.call_targets)
    names = dict(old.function_names)
    names.update(new.function_names)
    skipped = {item[0]: item for item in old.skipped if item[0] not in rescanned}
    skipped.update({item[0]: item for item in new.skipped})
    candidates = {item[0]: item for item in old.candidates}
    candidates.update({item[0]: item for item in new.candidates})
    merged_meta = dict(old.meta)
    merged_meta.update(new.meta)
    aliases = {(scope, base): (scope, base, canonical_scope, canonical)
               for scope, base, canonical_scope, canonical in old.aliases + new.aliases}
    return ResultDocument(tuple(resolved), tuple(item for _a, item in sorted(wrappers.items())), tuple(unresolved),
                          merged_meta if meta is None else meta, outcomes=outcomes, function_names=names,
                          stubs=tuple(item for _a, item in sorted(stubs.items())),
                          call_targets=tuple(sorted(targets, key=lambda item: item.call_site)),
                          skipped=tuple(item for _a, item in sorted(skipped.items())),
                          candidates=tuple(item for _a, item in sorted(candidates.items())),
                          notices=_check_texts(new.notices + old.notices, "notices"),  # the newest run first
                          guidance=_check_texts(old.guidance + new.guidance, "guidance"),
                          aliases=tuple(aliases.values()))


def _shift(address: Optional[int], delta: int, mask: int) -> Optional[int]:
    return None if address is None else (address + delta) & mask


def _shift_value(value: Value, delta: int, mask: int) -> Value:
    if value.kind in (CALL, LOAD, TABLE):
        return dataclasses.replace(value, data=(value.data + delta) & mask)  # type: ignore[operator]
    if value.kind == CONST and isinstance(value.data, int) and value.data >= 0:
        return dataclasses.replace(value, data=(value.data + delta) & mask)
    if value.kind == FIELD and value.base is not None:
        return dataclasses.replace(value, base=_shift_value(value.base, delta, mask))
    return value


def _shift_dest(dest: Dest, delta: int, mask: int) -> Dest:
    if dest.kind in (DEST_GLOBAL, DEST_TABLE):
        return dataclasses.replace(dest, address=_shift(dest.address, delta, mask))
    if dest.kind == DEST_FIELD and dest.base is not None:
        return dataclasses.replace(dest, base=_shift_value(dest.base, delta, mask))
    return dest


def relocate_document(document: ResultDocument, delta: int, *, pointer_size: int = 8) -> ResultDocument:
    """``document`` with every address moved by ``delta`` (the file was exported from a view with another base)."""
    if pointer_size not in (4, 8):
        raise ValueError("pointer_size must be 4 or 8")
    mask = (1 << (8 * pointer_size)) - 1
    try:
        resolved = tuple(dataclasses.replace(
            item, call_site=_shift(item.call_site, delta, mask), function=_shift(item.function, delta, mask),
            dest=_shift_dest(item.dest, delta, mask), via=tuple(_shift(v, delta, mask) for v in item.via))
            for item in document.resolved)
        wrappers = tuple(dataclasses.replace(
            item, addr=_shift(item.addr, delta, mask), call_site=_shift(item.call_site, delta, mask),
            inner_addr=_shift(item.inner_addr, delta, mask)) for item in document.wrappers)
        unresolved = tuple(dataclasses.replace(
            item, call_site=_shift(item.call_site, delta, mask), function=_shift(item.function, delta, mask))
            for item in document.unresolved)
        stubs = tuple(dataclasses.replace(item, addr=_shift(item.addr, delta, mask),
                                          call_site=_shift(item.call_site, delta, mask)) for item in document.stubs)
        targets = tuple(dataclasses.replace(
            item, call_site=_shift(item.call_site, delta, mask), function=_shift(item.function, delta, mask),
            target=_shift_value(item.target, delta, mask)) for item in document.call_targets)
    except (TypeError, ValueError) as exc:
        raise ParseError(f"cannot relocate the results: {exc}") from None
    outcomes = {((site + delta) & mask, index): status for (site, index), status in document.outcomes.items()}
    names = {(address + delta) & mask: name for address, name in document.function_names.items()}
    aliases = tuple((_shift(scope, delta, mask), _shift_value(base, delta, mask),
                     _shift(canonical_scope, delta, mask), _shift_value(canonical, delta, mask))
                    for scope, base, canonical_scope, canonical in document.aliases)
    return ResultDocument(resolved, wrappers, unresolved, document.meta, outcomes=outcomes, function_names=names,
                          stubs=stubs, call_targets=targets,
                          skipped=tuple(((a + delta) & mask, n, r) for a, n, r in document.skipped),
                          candidates=tuple(((a + delta) & mask, n, r) for a, n, r in document.candidates),
                          notices=document.notices, guidance=document.guidance, aliases=aliases)
