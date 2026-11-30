"""Data model shared by the resolver, the struct builder, the serializer and the adapter.

All classes are frozen dataclasses that validate their fields on construction,
so a model object is always well formed no matter where its data came from.

* :class:`Value` describes what a call argument (or call target) evaluates to,
  as far as static analysis can tell: a constant, a string, one of the
  enclosing function's parameters, the result of another call, a load from a
  global, a load from a field of another value, an element of a pointer table
  read in a loop, a local variable or the address of one.
* :class:`Dest` describes where the result of a call ends up.
* :class:`StackArg` is what is known about a stack object whose address is
  passed to a call (constant bytes stored into it, where the callee's output
  is copied afterwards).
* :class:`ResolutionCall` is one call site handed to the resolver;
  :class:`FunctionFacts` adds per-function facts (control flow, returned
  values, pointer copies).
* :class:`WrapperFunc` is a function detected as a wrapper around a resolver
  (or module loader).
* :class:`ResolvedAPI` / :class:`Unresolved` are the resolver's verdicts;
  :class:`CallTarget` and :class:`StubFunc` describe indirect calls through
  resolved pointers and lazy-binding stubs.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping, Optional, Tuple, Union

__all__ = [
    "ADDR_OF",
    "CALL",
    "CONST",
    "DEST_FIELD",
    "DEST_GLOBAL",
    "DEST_KINDS",
    "DEST_LOCAL",
    "DEST_NONE",
    "DEST_RETURN",
    "DEST_TABLE",
    "FIELD",
    "LOAD",
    "LOCAL",
    "MAPPING_KEYS",
    "MAX_ADDRESS",
    "MAX_ARGS",
    "MAX_PARAMS",
    "MAX_STACK_OBJECT",
    "MAX_STRIDE",
    "MODULE_STATUSES",
    "NOTE_SHARED_DEST",
    "PARAM",
    "ROLE_LOAD",
    "ROLE_RESOLVE",
    "STRING",
    "TABLE",
    "UNKNOWN",
    "VALUE_KINDS",
    "CallTarget",
    "Dest",
    "FunctionFacts",
    "PointerCopy",
    "ResolutionCall",
    "ResolvedAPI",
    "StackArg",
    "StubFunc",
    "Unresolved",
    "Value",
    "WrapperFunc",
    "as_dest",
    "as_value",
]

MAX_ADDRESS = (1 << 64) - 1
MIN_CONSTANT = -(1 << 63)
#: Highest parameter index (exclusive) a :class:`Value` may refer to.
MAX_PARAMS = 64
#: Most arguments recorded per call.
MAX_ARGS = 32
MAX_TEXT = 4096
MAX_VAR_NAME = 256
MAX_FUNC_NAME = 1024
MAX_NOTES = 32
MAX_VIA = 16
MAX_FIELD_OFFSET = 1 << 31
#: Deepest nesting of field values (``ctx->api->table->fn`` is three levels).
MAX_VALUE_DEPTH = 4
#: Largest element stride of a pointer table read in a loop.
MAX_STRIDE = 4096
#: Largest stack object whose contents are tracked (bytes).
MAX_STACK_OBJECT = 4096
MAX_SEGMENTS = 1024
MAX_BLOCKS = 100_000
MAX_SUCCESSORS = 4096
MAX_COPIES = 100_000
MAX_RETURNS = 64

# Value kinds
CONST = "const"
STRING = "string"
PARAM = "param"
CALL = "call"
LOAD = "load"
FIELD = "field"
TABLE = "table"
LOCAL = "local"
ADDR_OF = "addr_of"
UNKNOWN = "unknown"
VALUE_KINDS = frozenset({CONST, STRING, PARAM, CALL, LOAD, FIELD, TABLE, LOCAL, ADDR_OF, UNKNOWN})

# Destination kinds
DEST_GLOBAL = "global"
DEST_LOCAL = "local"
DEST_FIELD = "field"
DEST_TABLE = "table"
DEST_RETURN = "return"
DEST_NONE = "none"
DEST_KINDS = frozenset({DEST_GLOBAL, DEST_LOCAL, DEST_FIELD, DEST_TABLE, DEST_RETURN, DEST_NONE})

# Wrapper roles
ROLE_RESOLVE = "resolve"
ROLE_LOAD = "load"
WRAPPER_ROLES = frozenset({ROLE_RESOLVE, ROLE_LOAD})
#: Keys of :attr:`WrapperFunc.param_mapping`.
MAPPING_KEYS = ("name", "module", "out", "ordinal", "hash", "module_hash")
ENCODINGS = frozenset({"ascii", "utf16", "ansi_string", "unicode_string", "cfstring"})
#: :attr:`WrapperFunc.module_status` values ("" = derived from :attr:`WrapperFunc.module`).
MODULE_STATUSES = frozenset({"", "ambiguous", "main"})

#: Note added to resolutions whose destination receives several different APIs.
NOTE_SHARED_DEST = "destination receives several different APIs"


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _address(value: object, what: str) -> int:
    if not _is_int(value) or not 0 <= value <= MAX_ADDRESS:  # type: ignore[operator]
        raise ValueError(f"{what} must be an address in [0, 2**64), got {value!r}")
    return value  # type: ignore[return-value]


def _optional_address(value: object, what: str) -> Optional[int]:
    return None if value is None else _address(value, what)


def _text(value: object, what: str, *, limit: int = MAX_TEXT, empty: bool = True) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string, got {type(value).__name__}")
    if len(value) > limit:
        raise ValueError(f"{what} is longer than {limit} characters")
    if not empty and not value:
        raise ValueError(f"{what} must not be empty")
    return value


def _optional_text(value: object, what: str, *, limit: int = MAX_TEXT) -> Optional[str]:
    return None if value is None else _text(value, what, limit=limit)


def _quote(text: str, limit: int = 64) -> str:
    shown = text if len(text) <= limit else text[:limit] + "..."
    return '"' + shown.encode("unicode_escape").decode("ascii").replace('"', '\\"') + '"'


# ---------------------------------------------------------------------- Value


def _offset(value: object, what: str = "offset") -> int:
    if not _is_int(value) or not -MAX_FIELD_OFFSET <= value < MAX_FIELD_OFFSET:  # type: ignore[operator]
        raise ValueError(f"{what} must be an integer in [-2**31, 2**31), got {value!r}")
    return value  # type: ignore[return-value]


def _stride(value: object) -> int:
    if not _is_int(value) or not 1 <= value <= MAX_STRIDE:  # type: ignore[operator]
        raise ValueError(f"table stride must be in [1, {MAX_STRIDE}], got {value!r}")
    return value  # type: ignore[return-value]


def _signed_hex(value: int) -> str:
    return f"- {-value:#x}" if value < 0 else f"+ {value:#x}"


@dataclass(frozen=True)
class Value:
    """What an argument evaluates to (see the module docstring).

    ``data`` holds the payload of the kind (the constant, the text, the
    parameter index, the call site, the loaded address, the variable name).
    ``base`` and ``offset`` are used by two kinds only: a ``field`` value is
    the pointer-sized value loaded from ``base + offset``, and an ``addr_of``
    value may point ``offset`` bytes into its variable.  A ``table`` value is
    element *k* of a pointer table read in a loop: the value loaded from
    ``data + k * offset``.
    """

    kind: str = UNKNOWN
    data: Union[int, str, None] = None
    base: Optional["Value"] = None
    offset: int = 0

    def __post_init__(self) -> None:
        kind, data = self.kind, self.data
        if kind not in VALUE_KINDS:
            raise ValueError(f"unknown value kind {kind!r}")
        if not _is_int(self.offset):
            raise ValueError("offset must be an integer")
        if self.base is not None and kind != FIELD:
            raise ValueError(f"a {kind!r} value has no base")
        if self.offset and kind not in (FIELD, ADDR_OF, TABLE):
            raise ValueError(f"a {kind!r} value has no offset")
        if kind == CONST:
            if not _is_int(data) or not MIN_CONSTANT <= data <= MAX_ADDRESS:  # type: ignore[operator]
                raise ValueError(f"constant must be an integer in [-2**63, 2**64), got {data!r}")
        elif kind == STRING:
            _text(data, "string value")
        elif kind == PARAM:
            if not _is_int(data) or not 0 <= data < MAX_PARAMS:  # type: ignore[operator]
                raise ValueError(f"parameter index must be in [0, {MAX_PARAMS}), got {data!r}")
        elif kind in (CALL, LOAD):
            _address(data, f"{kind} address")
        elif kind == FIELD:
            if not isinstance(self.base, Value) or self.base.is_unknown:
                raise ValueError("a field value needs a known base Value")
            if data is not None:
                raise ValueError("a field value carries its base, not data")
            _offset(self.offset)
            if self.depth > MAX_VALUE_DEPTH:
                raise ValueError(f"field values nest at most {MAX_VALUE_DEPTH} levels deep")
        elif kind == TABLE:
            _address(data, "table address")
            _stride(self.offset)
        elif kind in (LOCAL, ADDR_OF):
            _text(data, "variable name", limit=MAX_VAR_NAME, empty=False)
            _offset(self.offset)
        elif data is not None:
            raise ValueError("unknown values carry no data")

    @property
    def depth(self) -> int:
        """Nesting level: 1 for plain values, base depth + 1 for fields."""
        return self.base.depth + 1 if self.base is not None else 1

    # -- constructors
    @classmethod
    def const(cls, value: int) -> "Value":
        return cls(CONST, value)

    @classmethod
    def string(cls, text: str) -> "Value":
        return cls(STRING, text)

    @classmethod
    def param(cls, index: int) -> "Value":
        return cls(PARAM, index)

    @classmethod
    def call(cls, call_site: int) -> "Value":
        return cls(CALL, call_site)

    @classmethod
    def load(cls, address: int) -> "Value":
        return cls(LOAD, address)

    @classmethod
    def field(cls, base: "Value", offset: int = 0) -> "Value":
        return cls(FIELD, None, base, offset)

    @classmethod
    def table(cls, address: int, stride: int) -> "Value":
        return cls(TABLE, address, None, stride)

    @classmethod
    def local(cls, var: str) -> "Value":
        return cls(LOCAL, var)

    @classmethod
    def addr_of(cls, var: str, offset: int = 0) -> "Value":
        return cls(ADDR_OF, var, None, offset)

    @classmethod
    def unknown(cls) -> "Value":
        return cls()

    @property
    def is_unknown(self) -> bool:
        return self.kind == UNKNOWN

    def describe(self) -> str:
        """Short human-readable form (``0x401000``, ``"kernel32.dll"``, ``arg2``, ``[arg1 + 0x18]``, ...)."""
        kind, data = self.kind, self.data
        if kind == CONST:
            return f"-{-data:#x}" if data < 0 else f"{data:#x}"  # type: ignore[operator]
        if kind == STRING:
            return _quote(data)  # type: ignore[arg-type]
        if kind == PARAM:
            return f"arg{data + 1}"  # type: ignore[operator]
        if kind == CALL:
            return f"call@{data:#x}"
        if kind == LOAD:
            return f"[{data:#x}]"
        if kind == FIELD:
            return f"[{self.base.describe()} {_signed_hex(self.offset)}]"  # type: ignore[union-attr]
        if kind == TABLE:
            return f"[{data:#x} + i*{self.offset:#x}]"
        if kind == LOCAL:
            return str(data)
        if kind == ADDR_OF:
            return f"&{data}" + (f" {_signed_hex(self.offset)}" if self.offset else "")
        return "?"


def as_value(obj: object) -> Value:
    """Coerce ``int`` (constant), ``str`` (string), ``None`` (unknown) or a :class:`Value`."""
    if isinstance(obj, Value):
        return obj
    if obj is None:
        return Value()
    if _is_int(obj):
        return Value.const(obj)  # type: ignore[arg-type]
    if isinstance(obj, str):
        return Value.string(obj)
    raise TypeError(f"cannot use a {type(obj).__name__} as an argument value")


# ---------------------------------------------------------------------- Dest


@dataclass(frozen=True)
class Dest:
    """Where the result of a call is stored.

    * ``global``: the pointer slot at ``address``;
    * ``local``: the variable ``var`` of the calling function.  ``ident`` is
      the variable's identifier in the analysis tool (it survives renames and
      does not take part in comparisons); ``shared`` marks a variable that is
      also assigned elsewhere, which must therefore not be named after one
      API;
    * ``field``: the pointer-sized field at ``base + offset``;
    * ``table``: one slot per element of a table loop: slot *k* is at
      ``address + k * offset``, or -- when ``indirect`` -- is the pointer
      stored at ``address + k * offset`` (``{name, &slot}`` records);
    * ``return``: the calling function returns the value;
    * ``none``: unknown or discarded.
    """

    kind: str = DEST_NONE
    address: Optional[int] = None
    var: Optional[str] = None
    base: Optional[Value] = None
    offset: int = 0
    ident: Optional[int] = field(default=None, compare=False)
    shared: bool = False
    indirect: bool = False

    def __post_init__(self) -> None:
        kind = self.kind
        if kind not in DEST_KINDS:
            raise ValueError(f"unknown destination kind {kind!r}")
        if not _is_int(self.offset):
            raise ValueError("offset must be an integer")
        if not isinstance(self.shared, bool) or not isinstance(self.indirect, bool):
            raise ValueError("shared and indirect must be bools")
        if self.ident is not None and kind != DEST_LOCAL:
            raise ValueError("only a local destination has a variable identifier")
        if self.shared and kind != DEST_LOCAL:
            raise ValueError("only a local destination can be shared")
        if self.indirect and kind != DEST_TABLE:
            raise ValueError("only a table destination can be indirect")
        if kind == DEST_GLOBAL:
            _address(self.address, "global destination address")
            extra = (self.var, self.base)
            if any(item is not None for item in extra) or self.offset:
                raise ValueError("a global destination only has an address")
        elif kind == DEST_LOCAL:
            _text(self.var, "variable name", limit=MAX_VAR_NAME, empty=False)
            if self.address is not None or self.base is not None or self.offset:
                raise ValueError("a local destination only has a variable name")
            if self.ident is not None and (not _is_int(self.ident) or not 0 <= self.ident <= MAX_ADDRESS):
                raise ValueError("a variable identifier must be an unsigned 64-bit integer")
        elif kind == DEST_FIELD:
            if not isinstance(self.base, Value):
                raise ValueError("a field destination needs a base Value")
            if self.base.depth >= MAX_VALUE_DEPTH:
                raise ValueError(f"field destinations nest at most {MAX_VALUE_DEPTH} levels deep")
            _offset(self.offset, "field offset")
            if self.address is not None or self.var is not None:
                raise ValueError("a field destination only has a base and an offset")
        elif kind == DEST_TABLE:
            _address(self.address, "table address")
            _stride(self.offset)
            if self.var is not None or self.base is not None:
                raise ValueError("a table destination only has an address and a stride")
        elif self.address is not None or self.var is not None or self.base is not None or self.offset:
            raise ValueError(f"a {kind!r} destination carries no data")

    @classmethod
    def global_(cls, address: int) -> "Dest":
        return cls(DEST_GLOBAL, address=address)

    @classmethod
    def local(cls, var: str, *, ident: Optional[int] = None, shared: bool = False) -> "Dest":
        return cls(DEST_LOCAL, var=var, ident=ident, shared=shared)

    @classmethod
    def field(cls, base: Value, offset: int = 0) -> "Dest":
        return cls(DEST_FIELD, base=base, offset=offset)

    @classmethod
    def table(cls, address: int, stride: int, *, indirect: bool = False) -> "Dest":
        return cls(DEST_TABLE, address=address, offset=stride, indirect=indirect)

    @classmethod
    def returned(cls) -> "Dest":
        return cls(DEST_RETURN)

    @classmethod
    def none(cls) -> "Dest":
        return cls()

    def describe(self) -> str:
        if self.kind == DEST_GLOBAL:
            return f"[{self.address:#x}]"
        if self.kind == DEST_LOCAL:
            return f"{self.var} (reused variable)" if self.shared else str(self.var)
        if self.kind == DEST_FIELD:
            return f"[{self.base.describe()} {_signed_hex(self.offset)}]"  # type: ignore[union-attr]
        if self.kind == DEST_TABLE:
            slot = f"[{self.address:#x} + i*{self.offset:#x}]"
            return f"*{slot}" if self.indirect else slot
        if self.kind == DEST_RETURN:
            return "return value"
        return "-"


def as_dest(obj: object) -> Dest:
    """Coerce ``int`` (global address), ``str`` (local variable), ``None`` or a :class:`Dest`."""
    if isinstance(obj, Dest):
        return obj
    if obj is None:
        return Dest()
    if _is_int(obj):
        return Dest.global_(obj)  # type: ignore[arg-type]
    if isinstance(obj, str):
        return Dest.local(obj)
    raise TypeError(f"cannot use a {type(obj).__name__} as a destination")


# ---------------------------------------------------------------------- StackArg


def _optional_position(value: object, what: str) -> Optional[int]:
    if value is not None and (not _is_int(value) or not 0 <= value <= MAX_ADDRESS):  # type: ignore[operator]
        raise ValueError(f"{what} must be a non-negative integer or None")
    return value  # type: ignore[return-value]


@dataclass(frozen=True)
class StackArg:
    """What is known about a stack object whose address is passed to a call.

    ``segments`` are ``(offset, bytes)`` runs of constant bytes that the
    calling function stores into the object before the call (stack strings,
    ``UNICODE_STRING`` headers filled field by field); offsets count from the
    address that is passed.  ``forward`` is where a value the callee writes
    into the object is copied afterwards (``LdrGetProcedureAddress(h, &s, 0,
    &p); g_fn = p;`` -> the global ``g_fn``).
    """

    segments: Tuple[Tuple[int, bytes], ...] = ()
    forward: Optional[Dest] = None

    def __post_init__(self) -> None:
        if isinstance(self.segments, (str, bytes)) or not hasattr(self.segments, "__iter__"):
            raise TypeError("segments must be a sequence of (offset, bytes) pairs")
        items = []
        for item in self.segments:  # type: ignore[union-attr]
            if not isinstance(item, tuple) or len(item) != 2:
                raise ValueError("segments must be (offset, bytes) pairs")
            offset, data = item
            if not _is_int(offset) or not isinstance(data, (bytes, bytearray)):
                raise ValueError("segments must be (int, bytes) pairs")
            if not data:
                continue
            if offset < 0 or offset + len(data) > MAX_STACK_OBJECT:
                raise ValueError(f"segment bytes must lie in [0, {MAX_STACK_OBJECT})")
            items.append((offset, bytes(data)))
        if len(items) > MAX_SEGMENTS:
            raise ValueError(f"more than {MAX_SEGMENTS} segments")
        items.sort()
        merged: list = []
        for offset, data in items:
            if merged and offset < merged[-1][0] + len(merged[-1][1]):
                raise ValueError("segments must not overlap")
            if merged and offset == merged[-1][0] + len(merged[-1][1]):
                merged[-1] = (merged[-1][0], merged[-1][1] + data)
            else:
                merged.append((offset, data))
        object.__setattr__(self, "segments", tuple(merged))
        if self.forward is not None and not isinstance(self.forward, Dest):
            raise ValueError("forward must be a Dest or None")

    def read(self, offset: int, size: int) -> Optional[bytes]:
        """The ``size`` bytes at ``offset`` when all of them are known, else ``None``."""
        if not _is_int(offset) or not _is_int(size) or offset < 0 or size < 0:
            return None
        for start, data in self.segments:
            if start <= offset and offset + size <= start + len(data):
                return data[offset - start:offset - start + size]
        return None if size else b""

    def known_prefix(self) -> bytes:
        """The known bytes that start at offset 0 (empty when byte 0 is unknown)."""
        if self.segments and self.segments[0][0] == 0:
            return self.segments[0][1]
        return b""


# ---------------------------------------------------------------------- ResolutionCall


@dataclass(frozen=True)
class ResolutionCall:
    """One call site, as extracted from the binary.

    ``func_name`` is the callee's symbol name when it is known.  ``name_arg``
    and ``module_arg`` override the arguments the resolver would otherwise
    take from ``args`` (by the callee's known parameter positions);
    ``dest_var`` says where the result goes.  ``function`` is the start of the
    function containing the call (needed for wrapper detection), ``target``
    the callee's address for direct calls and ``target_value`` what an
    indirect call goes through.  ``block`` and ``order`` locate the call in
    its function's control-flow graph (basic block identifier and instruction
    index, see :class:`FunctionFacts`); without them the analysis of values
    written in several places falls back to address order.  ``stack_args``
    maps argument indexes to :class:`StackArg` facts.

    Plain ``int``/``str``/``None`` arguments are accepted and converted with
    :func:`as_value` / :func:`as_dest`.
    """

    addr: int
    func_name: str = ""
    name_arg: Optional[Value] = None
    module_arg: Optional[Value] = None
    dest_var: Dest = Dest()
    args: Tuple[Value, ...] = ()
    function: Optional[int] = None
    target: Optional[int] = None
    target_value: Optional[Value] = None
    block: Optional[int] = None
    order: Optional[int] = None
    stack_args: Tuple[Tuple[int, StackArg], ...] = ()

    def __post_init__(self) -> None:
        _address(self.addr, "call address")
        _text(self.func_name, "function name", limit=MAX_FUNC_NAME)
        set_field = object.__setattr__
        set_field(self, "name_arg", None if self.name_arg is None else as_value(self.name_arg))
        set_field(self, "module_arg", None if self.module_arg is None else as_value(self.module_arg))
        set_field(self, "dest_var", as_dest(self.dest_var))
        if isinstance(self.args, (str, bytes)) or not hasattr(self.args, "__iter__"):
            raise TypeError("args must be a sequence of values")
        args = tuple(as_value(arg) for arg in self.args)  # type: ignore[union-attr]
        if len(args) > MAX_ARGS:
            raise ValueError(f"more than {MAX_ARGS} arguments")
        set_field(self, "args", args)
        _optional_address(self.function, "function address")
        _optional_address(self.target, "target address")
        set_field(self, "target_value", None if self.target_value is None else as_value(self.target_value))
        _optional_position(self.block, "block")
        _optional_position(self.order, "order")
        raw = self.stack_args.items() if isinstance(self.stack_args, Mapping) else self.stack_args
        stack = {}
        for item in raw:  # type: ignore[union-attr]
            if not isinstance(item, tuple) or len(item) != 2:
                raise ValueError("stack_args must map argument indexes to StackArg objects")
            index, info = item
            if not _is_int(index) or not 0 <= index < MAX_ARGS or not isinstance(info, StackArg):
                raise ValueError("stack_args must map argument indexes to StackArg objects")
            stack[index] = info
        set_field(self, "stack_args", tuple(sorted(stack.items(), key=lambda pair: pair[0])))

    def arg(self, index: Optional[int]) -> Optional[Value]:
        """The argument at ``index``, or ``None`` when the call has no such argument."""
        if index is None or not 0 <= index < len(self.args):
            return None
        return self.args[index]

    def stack_arg(self, index: Optional[int]) -> Optional[StackArg]:
        """The :class:`StackArg` facts of argument ``index``, if any."""
        for position, info in self.stack_args:
            if position == index:
                return info
        return None


# ---------------------------------------------------------------------- FunctionFacts


@dataclass(frozen=True)
class PointerCopy:
    """A pointer copied from one slot to another (``g_gpa = __imp_GetProcAddress``, ``g2 = g1``).

    ``source_name`` is the symbol name at the source slot when it has one
    (an import address table entry, for example).
    """

    dest: Dest
    source: Value
    source_name: str = ""
    addr: int = 0
    block: Optional[int] = None
    order: Optional[int] = None

    def __post_init__(self) -> None:
        if not isinstance(self.dest, Dest) or not isinstance(self.source, Value):
            raise ValueError("a pointer copy needs a Dest and a source Value")
        _text(self.source_name, "source name", limit=MAX_FUNC_NAME)
        _address(self.addr, "copy address")
        _optional_position(self.block, "block")
        _optional_position(self.order, "order")


@dataclass(frozen=True)
class FunctionFacts:
    """Per-function facts beyond the call sites.

    ``blocks`` lists ``(block, successors)`` for every basic block of the
    function's control-flow graph (the entry block first); calls refer to
    blocks by :attr:`ResolutionCall.block`.  ``returns`` holds the values the
    function returns, ``copies`` the pointer copies it makes.
    """

    start: int
    blocks: Tuple[Tuple[int, Tuple[int, ...]], ...] = ()
    returns: Tuple[Value, ...] = ()
    copies: Tuple[PointerCopy, ...] = ()

    def __post_init__(self) -> None:
        _address(self.start, "function address")
        raw = self.blocks.items() if isinstance(self.blocks, Mapping) else self.blocks
        blocks = []
        seen = set()
        for item in raw:  # type: ignore[union-attr]
            if not isinstance(item, tuple) or len(item) != 2:
                raise ValueError("blocks must be (block, successors) pairs")
            block, successors = item
            _optional_position(block, "block")
            if block is None or block in seen:
                raise ValueError("block identifiers must be unique integers")
            seen.add(block)
            successors = tuple(successors)
            if len(successors) > MAX_SUCCESSORS:
                raise ValueError(f"more than {MAX_SUCCESSORS} successors")
            for successor in successors:
                _optional_position(successor, "successor")
                if successor is None:
                    raise ValueError("successors must be integers")
            blocks.append((block, successors))
        if len(blocks) > MAX_BLOCKS:
            raise ValueError(f"more than {MAX_BLOCKS} blocks")
        object.__setattr__(self, "blocks", tuple(blocks))
        returns = tuple(as_value(item) for item in self.returns)
        if len(returns) > MAX_RETURNS:
            raise ValueError(f"more than {MAX_RETURNS} returned values")
        object.__setattr__(self, "returns", returns)
        copies = tuple(self.copies)
        if len(copies) > MAX_COPIES:
            raise ValueError(f"more than {MAX_COPIES} pointer copies")
        if not all(isinstance(item, PointerCopy) for item in copies):
            raise ValueError("copies must be PointerCopy objects")
        object.__setattr__(self, "copies", copies)

    def successors(self) -> Mapping[int, Tuple[int, ...]]:
        """Block -> successor blocks (unknown successors are dropped)."""
        known = {block for block, _succ in self.blocks}
        return {block: tuple(item for item in succ if item in known) for block, succ in self.blocks}


# ---------------------------------------------------------------------- WrapperFunc


@dataclass(frozen=True)
class WrapperFunc:
    """A function that forwards one of its parameters to a resolver (or loader).

    ``param_mapping`` maps ``"name"``, ``"module"``, ``"out"`` and
    ``"ordinal"`` to the 0-based index of the wrapper parameter that feeds the
    inner call's API name, module (handle, or name when ``module_encoding`` is
    set), out-pointer and ordinal.  ``module`` / ``api`` are values fixed
    inside the wrapper (``GetModuleHandleA("ntdll.dll")``, or a getter that
    always resolves the same API).  ``returns`` tells whether the wrapper
    returns the result.  ``depth`` is 1 for wrappers that call the resolver
    directly, 2 for wrappers of those, and so on.  ``module_status`` is
    ``"ambiguous"`` when the wrapper falls back between several fixed modules
    and ``"main"`` when it always uses the main module's handle.
    """

    addr: int
    inner_func: str
    param_mapping: Mapping[str, int] = field(default_factory=dict)
    name: Optional[str] = None
    role: str = ROLE_RESOLVE
    depth: int = 1
    module: Optional[str] = None
    api: Optional[str] = None
    returns: bool = True
    name_encoding: str = "ascii"
    module_encoding: Optional[str] = None
    call_site: Optional[int] = None
    inner_addr: Optional[int] = None
    module_status: str = ""

    def __post_init__(self) -> None:
        _address(self.addr, "wrapper address")
        if self.module_status not in MODULE_STATUSES:
            raise ValueError(f"unknown module status {self.module_status!r}")
        if self.module_status and self.module is not None:
            raise ValueError("an ambiguous or main-module wrapper has no fixed module name")
        _text(self.inner_func, "inner function", limit=MAX_FUNC_NAME, empty=False)
        if not isinstance(self.param_mapping, Mapping):
            raise ValueError("param_mapping must be a mapping")
        mapping = {}
        for key, index in self.param_mapping.items():
            if key not in MAPPING_KEYS:
                raise ValueError(f"unknown parameter mapping key {key!r}")
            if not _is_int(index) or not 0 <= index < MAX_PARAMS:
                raise ValueError(f"parameter index for {key!r} must be in [0, {MAX_PARAMS})")
            mapping[key] = index
        object.__setattr__(self, "param_mapping", MappingProxyType(dict(sorted(mapping.items()))))
        _optional_text(self.name, "wrapper name", limit=MAX_FUNC_NAME)
        if self.role not in WRAPPER_ROLES:
            raise ValueError(f"unknown wrapper role {self.role!r}")
        if not _is_int(self.depth) or not 1 <= self.depth <= 64:
            raise ValueError("depth must be in [1, 64]")
        _optional_text(self.module, "module", limit=MAX_FUNC_NAME)
        _optional_text(self.api, "API name", limit=MAX_FUNC_NAME)
        if not isinstance(self.returns, bool):
            raise ValueError("returns must be a bool")
        if self.name_encoding not in ENCODINGS:
            raise ValueError(f"unknown name encoding {self.name_encoding!r}")
        if self.module_encoding is not None and self.module_encoding not in ENCODINGS:
            raise ValueError(f"unknown module encoding {self.module_encoding!r}")
        _optional_address(self.call_site, "call site")
        _optional_address(self.inner_addr, "inner wrapper address")

    def __hash__(self) -> int:
        return hash((self.addr, self.inner_func, tuple(self.param_mapping.items()), self.name, self.role,
                     self.depth, self.module, self.api, self.returns, self.name_encoding, self.module_encoding,
                     self.call_site, self.inner_addr, self.module_status))

    @property
    def label(self) -> str:
        """The wrapper's name, or ``sub_<address>`` when it has none."""
        return self.name or f"sub_{self.addr:x}"


# ---------------------------------------------------------------------- results


@dataclass(frozen=True)
class ResolvedAPI:
    """A call site whose result is (most likely) a pointer to ``module!name``.

    ``confidence`` is in [0, 1].  ``resolver`` names the innermost resolver
    API (``GetProcAddress``, ``dlsym``, ...), ``via`` lists the wrapper
    functions the call went through (outermost first) and ``notes`` explain
    deductions that lowered the confidence.  ``index`` is set for the
    resolutions of a table loop (one call site resolving every name of a
    table): it is the element number.
    """

    call_site: int
    name: str
    module: Optional[str]
    confidence: float
    dest: Dest = Dest()
    ordinal: Optional[int] = None
    resolver: str = ""
    function: Optional[int] = None
    via: Tuple[int, ...] = ()
    notes: Tuple[str, ...] = ()
    index: Optional[int] = None

    @property
    def key(self) -> Tuple[int, int]:
        """Unique identity within one result: ``(call site, element index or -1)``."""
        return (self.call_site, -1 if self.index is None else self.index)

    def __post_init__(self) -> None:
        if self.index is not None and (not _is_int(self.index) or not 0 <= self.index < MAX_STACK_OBJECT):
            raise ValueError(f"index must be in [0, {MAX_STACK_OBJECT})")
        _address(self.call_site, "call site")
        _text(self.name, "API name", limit=MAX_FUNC_NAME, empty=False)
        _optional_text(self.module, "module", limit=MAX_FUNC_NAME)
        confidence = self.confidence
        if not isinstance(confidence, (int, float)) or isinstance(confidence, bool):
            raise ValueError("confidence must be a number")
        if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
            raise ValueError(f"confidence must be in [0, 1], got {confidence!r}")
        object.__setattr__(self, "confidence", float(confidence))
        if not isinstance(self.dest, Dest):
            raise ValueError("dest must be a Dest")
        if self.ordinal is not None and (not _is_int(self.ordinal) or not 0 <= self.ordinal <= 0xFFFF):
            raise ValueError("ordinal must be in [0, 0xFFFF]")
        _text(self.resolver, "resolver", limit=MAX_FUNC_NAME)
        _optional_address(self.function, "function address")
        via = tuple(self.via)
        if len(via) > MAX_VIA:
            raise ValueError(f"more than {MAX_VIA} wrapper levels")
        for item in via:
            _address(item, "wrapper address")
        object.__setattr__(self, "via", via)
        notes = tuple(self.notes)
        if len(notes) > MAX_NOTES:
            raise ValueError(f"more than {MAX_NOTES} notes")
        for note in notes:
            _text(note, "note")
        object.__setattr__(self, "notes", notes)

    @property
    def qualified_name(self) -> str:
        """``module!name`` when the module is known, else ``name``."""
        return f"{self.module}!{self.name}" if self.module else self.name


@dataclass(frozen=True)
class Unresolved:
    """A resolver call whose API could not be determined, and why."""

    call_site: int
    resolver: str
    reason: str
    function: Optional[int] = None

    def __post_init__(self) -> None:
        _address(self.call_site, "call site")
        _text(self.resolver, "resolver", limit=MAX_FUNC_NAME)
        _text(self.reason, "reason")
        _optional_address(self.function, "function address")


def _confidence(value: object) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError("confidence must be a number")
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise ValueError(f"confidence must be in [0, 1], got {value!r}")
    return float(value)


@dataclass(frozen=True)
class CallTarget:
    """An indirect call through a pointer that holds one resolved API (``target`` is what the call goes through)."""

    call_site: int
    name: str
    module: Optional[str]
    confidence: float
    target: Value
    function: Optional[int] = None

    def __post_init__(self) -> None:
        _address(self.call_site, "call site")
        _text(self.name, "API name", limit=MAX_FUNC_NAME, empty=False)
        _optional_text(self.module, "module", limit=MAX_FUNC_NAME)
        object.__setattr__(self, "confidence", _confidence(self.confidence))
        if not isinstance(self.target, Value):
            raise ValueError("target must be a Value")
        _optional_address(self.function, "function address")


@dataclass(frozen=True)
class StubFunc:
    """A lazy-binding stub: it resolves ``api`` once (``call_site``) and forwards its own arguments to it."""

    addr: int
    api: str
    module: Optional[str]
    confidence: float
    call_site: int
    name: Optional[str] = None

    def __post_init__(self) -> None:
        _address(self.addr, "stub address")
        _text(self.api, "API name", limit=MAX_FUNC_NAME, empty=False)
        _optional_text(self.module, "module", limit=MAX_FUNC_NAME)
        object.__setattr__(self, "confidence", _confidence(self.confidence))
        _address(self.call_site, "call site")
        _optional_text(self.name, "stub name", limit=MAX_FUNC_NAME)

    @property
    def label(self) -> str:
        return self.name or f"sub_{self.addr:x}"
