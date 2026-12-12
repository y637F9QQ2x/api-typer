"""Offline stand-in for the parts of the Binary Ninja Python API used by API Typer (tests only).

Signatures follow the real API (checked against the Python sources of Binary
Ninja at API revision 775c3b5e) so that a wrong argument list fails here as it
would in the product; ``tests/test_api_conformance.py`` pins them.  Enum names
and values match the real ``enums.py``.  The real API is Vector35's
binaryninja-api (MIT license); this module reproduces only those interface
names, signatures and values, and contains no code from it.

Module-level lists record what the plugin did; ``_reset_all()`` clears every
piece of shared state between tests.  Helpers that only exist for tests
(building MLIL, adding symbols and references) are marked "test helper".
"""

from __future__ import annotations

import copy
import enum
import json
import threading
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

# --------------------------------------------------------------------------- enums (values as in enums.py)


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class RegisterValueType(enum.IntEnum):
    UndeterminedValue = 0
    EntryValue = 1
    ConstantValue = 2
    ConstantPointerValue = 3
    ExternalPointerValue = 4
    StackFrameOffset = 5
    ReturnAddressValue = 6
    ImportedAddressValue = 7
    ResultPointerValue = 8
    ParameterPointerValue = 9
    SignedRangeValue = 10
    UnsignedRangeValue = 11
    LookupTableValue = 12
    InSetOfValues = 13
    NotInSetOfValues = 14
    ConstantDataValue = 32768
    ConstantDataZeroExtendValue = 32769
    ConstantDataSignExtendValue = 32770
    ConstantDataAggregateValue = 32771


class MediumLevelILOperation(enum.IntEnum):
    """The subset of operations the plugin inspects (values from enums.py)."""

    MLIL_NOP = 0
    MLIL_SET_VAR = 1
    MLIL_SET_VAR_FIELD = 2
    MLIL_LOAD = 6
    MLIL_LOAD_STRUCT = 7
    MLIL_STORE = 8
    MLIL_STORE_STRUCT = 9
    MLIL_VAR = 10
    MLIL_VAR_FIELD = 11
    MLIL_ADDRESS_OF = 13
    MLIL_ADDRESS_OF_FIELD = 14
    MLIL_CONST = 17
    MLIL_CONST_DATA = 18
    MLIL_CONST_PTR = 19
    MLIL_EXTERN_PTR = 20
    MLIL_IMPORT = 22
    MLIL_ADD = 23
    MLIL_SUB = 25
    MLIL_LSL = 30
    MLIL_MUL = 37
    MLIL_SX = 50
    MLIL_ZX = 51
    MLIL_LOW_PART = 52
    MLIL_CALL = 56
    MLIL_CALL_UNTYPED = 57
    MLIL_CALL_PARAM = 58
    MLIL_RET = 64
    MLIL_TAILCALL = 83
    MLIL_TAILCALL_UNTYPED = 84
    MLIL_UNDEF = 89


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 16
    SegmentDenyWrite = 32
    SegmentDenyExecute = 64


class SectionSemantics(enum.IntEnum):
    DefaultSectionSemantics = 0
    ReadOnlyCodeSectionSemantics = 1
    ReadOnlyDataSectionSemantics = 2
    ReadWriteDataSectionSemantics = 3
    ExternalSectionSemantics = 4


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class StringType(enum.IntEnum):
    AsciiString = 0
    Utf16String = 1
    Utf32String = 2
    Utf8String = 3


class TypeClass(enum.IntEnum):
    VoidTypeClass = 0
    BoolTypeClass = 1
    IntegerTypeClass = 2
    FloatTypeClass = 3
    StructureTypeClass = 4
    EnumerationTypeClass = 5
    PointerTypeClass = 6
    ArrayTypeClass = 7
    FunctionTypeClass = 8
    VarArgsTypeClass = 9
    ValueTypeClass = 10
    NamedTypeReferenceClass = 11
    WideCharTypeClass = 12
    FragmentTypeClass = 13


class StructureVariant(enum.IntEnum):
    ClassStructureType = 0
    StructStructureType = 1
    UnionStructureType = 2


class VariableSourceType(enum.IntEnum):
    StackVariableSourceType = 0
    RegisterVariableSourceType = 1
    FlagVariableSourceType = 2
    CompositeReturnValueSourceType = 3
    CompositeParameterSourceType = 4


class MetadataStoreFlag(enum.IntFlag):
    MetadataStoreEphemeral = 0
    MetadataStorePersistent = 1
    MetadataStoreMarksAnalysisChanged = 2


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class AnalysisState(enum.IntEnum):
    InitialState = 0
    HoldState = 1
    IdleState = 2
    DiscoveryState = 3
    DisassembleState = 4
    AnalyzeState = 5
    ExtendedAnalyzeState = 6


# --------------------------------------------------------------------------- shared recorder state

LOG: List[tuple] = []  # (level, text, logger)
MESSAGES: List[tuple] = []  # (title, text, buttons, icon)
REPORTS: List[tuple] = []  # (view or None, title, contents, plaintext)
PROMPTS: List[tuple] = []  # (function name, args)
RESPONSES: Dict[str, List[Any]] = {}
STATE: Dict[str, Any] = {"ui": False}
MAIN_THREAD_CALLS: List[Callable[[], Any]] = []  # functions run through execute_on_main_thread_and_wait


def queue_response(function: str, value: Any) -> None:
    """Test helper: script the next answer of an interaction function (FIFO per function)."""
    RESPONSES.setdefault(function, []).append(value)


def _answer(function: str, args: tuple, default: Any = None) -> Any:
    PROMPTS.append((function, args))
    queue = RESPONSES.get(function)
    return queue.pop(0) if queue else default


def _reset_all() -> None:
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    PROMPTS.clear()
    RESPONSES.clear()
    MAIN_THREAD_CALLS.clear()
    STATE["ui"] = False
    PluginCommand.reset()
    Settings.reset()


# --------------------------------------------------------------------------- logging


def _logger(level: str) -> Callable[..., None]:
    def write(text: Any, logger: str = "") -> None:
        LOG.append((level, str(text), logger))
    write.__name__ = f"log_{level}"
    return write


log_debug = _logger("debug")
log_info = _logger("info")
log_warn = _logger("warn")
log_error = _logger("error")
log_alert = _logger("alert")


class Logger:
    def __init__(self, session_id: int = 0, logger_name: str = "") -> None:
        self.session_id = session_id
        self.name = logger_name

    def log_debug(self, text: Any) -> None:
        LOG.append(("debug", str(text), self.name))

    def log_info(self, text: Any) -> None:
        LOG.append(("info", str(text), self.name))

    def log_warn(self, text: Any) -> None:
        LOG.append(("warn", str(text), self.name))

    def log_error(self, text: Any) -> None:
        LOG.append(("error", str(text), self.name))


# --------------------------------------------------------------------------- plugin commands


class PluginCommand:
    registered: List[Dict[str, Any]] = []

    @classmethod
    def reset(cls) -> None:
        cls.registered = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable, is_valid: Optional[Callable]) -> None:
        if not isinstance(name, str) or not isinstance(description, str) or not callable(action):
            raise TypeError("PluginCommand registration needs (str, str, callable[, callable])")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable")
        cls.registered.append({"kind": kind, "name": name, "description": description, "action": action,
                               "is_valid": is_valid})

    @classmethod
    def register(cls, name: str, description: str, action: Callable, is_valid: Optional[Callable] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable,
                             is_valid: Optional[Callable] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable,
                           is_valid: Optional[Callable] = None) -> None:
        cls._add("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable,
                              is_valid: Optional[Callable] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> Dict[str, Any]:
        """Test helper: the one registered command called ``name``."""
        matches = [command for command in cls.registered if command["name"] == name]
        if len(matches) != 1:
            raise KeyError(f"{len(matches)} commands named {name!r}")
        return matches[0]


# --------------------------------------------------------------------------- settings


class Settings:
    """Dict-backed settings; values are stored per (key, resource id)."""

    _groups: Dict[str, str] = {}
    _schema: Dict[str, Dict[str, Any]] = {}
    _values: Dict[tuple, Any] = {}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    @classmethod
    def reset(cls) -> None:
        cls._groups = {}
        cls._schema = {}
        cls._values = {}

    def register_group(self, group: str, title: str) -> bool:
        self._groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        props = json.loads(properties)
        group = key.split(".", 1)[0]
        if group not in self._groups or "." not in key:
            return False
        for required in ("title", "type", "description"):
            if required not in props:
                raise ValueError(f"setting {key} lacks {required!r}")
        if props["type"] not in ("array", "boolean", "number", "string", "object"):
            raise ValueError(f"setting {key} has an invalid type")
        if "enum" in props:
            if props["type"] != "string" or props.get("default") not in props["enum"]:
                raise ValueError(f"setting {key}: the default must be one of its enum values")
            if "enumDescriptions" in props and len(props["enumDescriptions"]) != len(props["enum"]):
                raise ValueError(f"setting {key}: one description per enum value")
        if props["type"] == "array" and props.get("elementType") not in ("string", None):
            raise ValueError(f"setting {key}: unsupported elementType")
        self._schema[key] = props
        return True

    def contains(self, key: str) -> bool:
        return key in self._schema

    def keys(self) -> List[str]:
        return sorted(self._schema)

    @staticmethod
    def _resource_id(resource: Any) -> Any:
        return None if resource is None else id(resource)

    def _get(self, key: str, resource: Any, expected: str) -> Any:
        props = self._schema[key]  # KeyError for unregistered keys, like an invalid lookup
        if props["type"] != expected:
            raise TypeError(f"{key} is a {props['type']} setting, not {expected}")
        for scope in (self._resource_id(resource), None):
            if (key, scope) in self._values:
                return copy.deepcopy(self._values[(key, scope)])
        return copy.deepcopy(props.get("default"))

    def _set(self, key: str, value: Any, resource: Any, expected: str) -> bool:
        props = self._schema.get(key, {})
        if props.get("type") != expected:
            raise TypeError(f"{key} is not a {expected} setting")
        if "enum" in props and value not in props["enum"]:
            return False
        self._values[(key, self._resource_id(resource))] = value
        return True

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, resource, "boolean"))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, resource, "number"))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, resource, "number"))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, resource, "string"))

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        return list(self._get(key, resource, "array") or [])

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), resource, "boolean")

    def set_double(self, key: str, value: float, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value), resource, "number")

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value), resource, "number")

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), resource, "string")

    def set_string_list(self, key: str, value: List[str], resource: Any = None,
                        scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, [str(item) for item in value], resource, "array")


# --------------------------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self._can_cancel = can_cancel
        self._cancelled = False
        self._finished = False
        self.progress_history: List[str] = [initial_progress_text]

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = value
        self.progress_history.append(value)

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def finished(self) -> bool:
        return self._finished

    @finished.setter
    def finished(self, value: bool) -> None:
        self._finished = bool(value)

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        self._cancelled = bool(value)

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests can inspect the outcome right away."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        super().__init__(initial_progress_text, can_cancel)
        self.started = False

    def run(self) -> None:
        pass

    def start(self) -> None:
        if self.started:
            raise RuntimeError("Can not call run more than once per thread")
        self.started = True
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        return None


# --------------------------------------------------------------------------- main thread


def execute_on_main_thread_and_wait(func: Callable[[], Any]) -> None:
    """Runs ``func`` right away: the fake runs every task synchronously on the test's thread."""
    MAIN_THREAD_CALLS.append(func)
    func()


# --------------------------------------------------------------------------- interaction


def core_ui_enabled() -> bool:
    return bool(STATE["ui"])


def user_directory() -> Optional[str]:
    return None


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    """Like the real function, the answer is ``bytes`` (or ``None`` when cancelled)."""
    return _answer("get_text_line_input", (prompt, title))


def get_choice_input(prompt: str, title: str, choices: List[str]) -> Optional[int]:
    return _answer("get_choice_input", (prompt, title, list(choices)))


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    return _answer("get_open_filename_input", (prompt, ext))


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    return _answer("get_save_filename_input", (prompt, ext, default_name))


def show_message_box(title: str, text: str, buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
                     icon: MessageBoxIcon = MessageBoxIcon.InformationIcon) -> MessageBoxButtonResult:
    MESSAGES.append((title, text, buttons, icon))
    queue = RESPONSES.get("show_message_box")
    if queue:
        return queue.pop(0)
    return MessageBoxButtonResult.OKButton if buttons == MessageBoxButtonSet.OKButtonSet else \
        MessageBoxButtonResult.YesButton


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((None, title, contents, plaintext))


def show_plain_text_report(title: str, contents: str) -> None:
    REPORTS.append((None, title, contents, contents))


# --------------------------------------------------------------------------- architecture / platform


class Architecture:
    def __init__(self, name: str, address_size: int = 8, endianness: Endianness = Endianness.LittleEndian) -> None:
        self.name = name
        self.address_size = address_size
        self.endianness = endianness

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


# --------------------------------------------------------------------------- types


class Type:
    """Immutable type object (only what the plugin needs)."""

    def __init__(self, type_class: TypeClass, width: int, text: str) -> None:
        self.type_class = type_class
        self.width = width
        self._text = text

    def __str__(self) -> str:
        return self._text

    def __repr__(self) -> str:
        return f"<type: {self._text}>"

    def __len__(self) -> int:
        return self.width

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Type) and (self.type_class, str(self)) == (other.type_class, str(other))

    def __hash__(self) -> int:
        return hash((self.type_class, str(self)))

    def immutable_copy(self) -> "Type":
        return self

    @staticmethod
    def void() -> "Type":
        return Type(TypeClass.VoidTypeClass, 0, "void")

    @staticmethod
    def int(width: int, sign: bool = True, alternate_name: str = "") -> "Type":
        return Type(TypeClass.IntegerTypeClass, width, alternate_name or f"{'' if sign else 'u'}int{width * 8}_t")

    @staticmethod
    def char(alternate_name: str = "") -> "Type":
        return Type(TypeClass.IntegerTypeClass, 1, alternate_name or "char")

    @staticmethod
    def wide_char(width: int, alternate_name: str = "") -> "Type":
        return Type(TypeClass.WideCharTypeClass, width, alternate_name or f"wchar{width * 8}")

    @staticmethod
    def pointer(arch: Optional[Architecture], type: "Type", const: bool = False, volatile: bool = False,
                ref_type: Any = None, width: Optional[int] = None) -> "PointerType":
        if arch is None and width is None:
            raise ValueError("Must specify either an architecture or a width to create a pointer")
        if not isinstance(type, Type):
            raise TypeError("pointer target must be a Type")
        return PointerType(type, width if width is not None else arch.address_size, const)  # type: ignore

    @staticmethod
    def function(ret: Optional["Type"] = None, params: Optional[Sequence[Any]] = None,
                 calling_convention: Any = None, variable_arguments: Any = None,
                 stack_adjust: Any = None) -> "FunctionType":
        return FunctionType(ret or Type.void(), list(params or []), calling_convention)

    @staticmethod
    def structure_type(structure: "StructureBuilder") -> "StructureType":
        result = structure.immutable_copy()
        assert isinstance(result, StructureType)
        return result

    @staticmethod
    def named_type_from_type(name: Any, type: "Type") -> "NamedTypeReferenceType":
        return NamedTypeReferenceType(str(name), type)

    @staticmethod
    def named_type_from_registered_type(view: "BinaryView", name: Any) -> "NamedTypeReferenceType":
        return NamedTypeReferenceType(str(name), view.get_type_by_name(name))


class PointerType(Type):
    def __init__(self, target: Type, width: int, const: bool = False) -> None:
        text = f"{target} (*)" if isinstance(target, FunctionType) else f"{target}{' const' if const else ''}*"
        super().__init__(TypeClass.PointerTypeClass, width, text)
        self.target = target
        self.const = const


class FunctionType(Type):
    def __init__(self, return_value: Type, parameters: List[Any], calling_convention: Any = None) -> None:
        names = ", ".join(str(param[1] if isinstance(param, tuple) else param) for param in parameters)
        super().__init__(TypeClass.FunctionTypeClass, 0, f"{return_value}({names})")
        self.return_value = return_value
        self.parameters = parameters
        self.calling_convention = calling_convention


class StructureMember:
    def __init__(self, type: Type, name: str, offset: int) -> None:
        self.type = type
        self.name = name
        self.offset = offset

    def __repr__(self) -> str:
        return f"<member: {self.type} {self.name}, offset {self.offset:#x}>"


class StructureType(Type):
    def __init__(self, members: List[StructureMember], width: int, variant: StructureVariant) -> None:
        body = "; ".join(f"{member.type} {member.name}" for member in members)
        super().__init__(TypeClass.StructureTypeClass, width, f"struct {{ {body} }}")
        self.members = list(members)
        self.type = variant


class NamedTypeReferenceType(Type):
    def __init__(self, name: str, target: Optional[Type]) -> None:
        super().__init__(TypeClass.NamedTypeReferenceClass, len(target) if target is not None else 0,
                         f"struct {name}")
        self.name = name
        self.target = target


class StructureBuilder:
    def __init__(self, variant: StructureVariant = StructureVariant.StructStructureType, packed: bool = False,
                 width: Optional[int] = None) -> None:
        self._members: List[StructureMember] = []
        self.type = variant
        self.packed = packed
        self._width = width or 0

    @classmethod
    def create(cls, members: Optional[Sequence[Any]] = None,
               type: StructureVariant = StructureVariant.StructStructureType, packed: bool = False,
               width: Optional[int] = None, platform: Any = None, confidence: int = 255) -> "StructureBuilder":
        builder = cls(type, packed, width)
        for item in members or []:
            member_type, name = item if isinstance(item, tuple) else (item, "")
            builder.append(member_type, name)
        return builder

    @property
    def members(self) -> List[StructureMember]:
        return list(self._members)

    @property
    def width(self) -> int:
        end = max((member.offset + len(member.type) for member in self._members), default=0)
        return max(self._width, end)

    @width.setter
    def width(self, value: int) -> None:
        if not isinstance(value, int) or value < 0:
            raise ValueError("width must be a non-negative integer")
        self._width = value

    def add_member_at_offset(self, name: str, type: Type, offset: int, overwrite_existing: bool = True,
                             access: Any = None, scope: Any = None, bit_position: int = 0,
                             bit_width: int = 0) -> "StructureBuilder":
        if not isinstance(name, str) or not isinstance(type, Type):
            raise TypeError("add_member_at_offset(name: str, type: Type, offset: int)")
        if not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer")
        end = offset + max(1, len(type))
        overlapping = [member for member in self._members
                       if member.offset < end and offset < member.offset + max(1, len(member.type))]
        if overlapping and not overwrite_existing:
            raise ValueError("member overlaps an existing member")
        self._members = [member for member in self._members if member not in overlapping]
        self._members.append(StructureMember(type.immutable_copy(), name, offset))
        self._members.sort(key=lambda member: member.offset)
        return self

    def append(self, type: Type, name: str = "", access: Any = None, scope: Any = None) -> "StructureBuilder":
        return self.add_member_at_offset(name, type, self.width)

    def immutable_copy(self) -> StructureType:
        return StructureType(self._members, self.width, self.type)


class TypeLibrary:
    def __init__(self, name: str, objects: Optional[Dict[str, Type]] = None,
                 metadata: Optional[Dict[str, Any]] = None) -> None:
        self.name = name
        self.named_objects: Dict[str, Type] = dict(objects or {})
        self._metadata: Dict[str, Any] = copy.deepcopy(metadata or {})

    def __repr__(self) -> str:
        return f"<typelib '{self.name}'>"

    def get_named_object(self, name: Any) -> Optional[Type]:
        return self.named_objects.get(str(name))

    def get_named_type(self, name: Any) -> Optional[Type]:
        return None

    def query_metadata(self, key: str) -> Any:
        if key not in self._metadata:
            raise KeyError(key)  # Binary Ninja 5.3+ raises, like BinaryView.query_metadata
        return copy.deepcopy(self._metadata[key])

    def store_metadata(self, key: str, md: Any) -> None:
        self._metadata[key] = copy.deepcopy(md)


class Platform:
    def __init__(self, name: str, arch: Optional[Architecture] = None,
                 type_libraries: Sequence[TypeLibrary] = ()) -> None:
        self.name = name
        self.arch = arch
        self._type_libraries = list(type_libraries)

    @property
    def type_libraries(self) -> List[TypeLibrary]:
        return list(self._type_libraries)

    def get_type_libraries_by_name(self, name: str) -> List[TypeLibrary]:
        return [library for library in self._type_libraries if library.name == name]


# --------------------------------------------------------------------------- symbols / data


class Symbol:
    def __init__(self, sym_type: Union[SymbolType, str], addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Optional[SymbolBinding] = None, namespace: Any = None,
                 ordinal: int = 0) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        if not isinstance(addr, int) or not isinstance(short_name, str):
            raise TypeError("Symbol(sym_type, addr: int, short_name: str, ...)")
        self.type = sym_type
        self.address = addr
        self.short_name = short_name
        self.name = short_name
        self.full_name = full_name or short_name
        self.raw_name = raw_name or self.full_name
        self.binding = binding or SymbolBinding.NoBinding
        self.ordinal = ordinal
        self.auto = False

    def __repr__(self) -> str:
        return f'<{self.type.name}: "{self.full_name}" @ {self.address:#x}>'


class DataVariable:
    def __init__(self, view: "BinaryView", address: int, type: Type, auto_discovered: bool) -> None:
        self.view = view
        self.address = address
        self.type = type
        self.auto_discovered = auto_discovered

    @property
    def symbol(self) -> Optional[Symbol]:
        return self.view.get_symbol_at(self.address)

    @property
    def name(self) -> Optional[str]:
        symbol = self.symbol
        return symbol.name if symbol is not None else None

    def __repr__(self) -> str:
        return f"<var {self.address:#x}: {self.type}>"


class ReferenceSource:
    def __init__(self, function: Optional["Function"], arch: Optional[Architecture], address: int) -> None:
        self.function = function
        self.arch = arch
        self.address = address

    def __repr__(self) -> str:
        return f"<ref: {self.address:#x}>"

    @property
    def mlil(self) -> Optional["MediumLevelILInstruction"]:
        if self.function is None or self.function.mlil is None:
            return None
        return next((instr for instr in self.function.mlil.instructions if instr.address == self.address), None)


class AddressRange:
    def __init__(self, start: int, end: int) -> None:
        self.start = start
        self.end = end


class Segment:
    def __init__(self, start: int, end: int,
                 flags: int = SegmentFlag.SegmentReadable | SegmentFlag.SegmentExecutable) -> None:
        self.start = start
        self.end = end
        self.flags = int(flags)

    @property
    def length(self) -> int:
        return self.end - self.start

    @property
    def readable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentWritable)

    @property
    def executable(self) -> bool:
        return bool(self.flags & SegmentFlag.SegmentExecutable)


class Section:
    def __init__(self, name: str, start: int, length: int,
                 semantics: SectionSemantics = SectionSemantics.DefaultSectionSemantics) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.semantics = semantics

    @property
    def end(self) -> int:
        return self.start + self.length


class FileMetadata:
    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self.raw: Optional["BinaryView"] = None  # the "Raw" view of the file (the file's bytes)


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data


class AnalysisProgress:
    def __init__(self, state: AnalysisState, count: int = 0, total: int = 0) -> None:
        self.state = state
        self.count = count
        self.total = total


# --------------------------------------------------------------------------- variables / values


class Variable:
    _counter = 0

    def __init__(self, func: "Function", name: str,
                 source_type: VariableSourceType = VariableSourceType.RegisterVariableSourceType,
                 index: int = 0, storage: int = 0) -> None:
        if not isinstance(source_type, VariableSourceType):
            raise TypeError("source_type must be a VariableSourceType")
        Variable._counter += 1
        self._function = func
        self._default_name = name
        self.identifier = Variable._counter
        self.source_type = source_type
        self.index = index
        self.storage = storage

    @property
    def function(self) -> "Function":
        return self._function

    @property
    def name(self) -> str:
        user = self._function.user_vars.get(self.identifier)
        return user[1] if user else self._default_name

    @property
    def type(self) -> Optional[Type]:
        user = self._function.user_vars.get(self.identifier)
        return user[0] if user else Type.int(8)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Variable):
            return NotImplemented
        return (self.identifier, self._function.start) == (other.identifier, other._function.start)

    def __hash__(self) -> int:
        return hash((self.identifier, self._function.start))

    def __repr__(self) -> str:
        return f"<var {self.name}>"


class ParameterVariables:
    def __init__(self, var_list: List[Variable], confidence: int = 255, func: Optional["Function"] = None) -> None:
        self._vars = list(var_list)
        self._confidence = confidence
        self._func = func

    def __iter__(self) -> Iterator[Variable]:
        return iter(self._vars)

    def __len__(self) -> int:
        return len(self._vars)

    def __getitem__(self, index: int) -> Variable:
        return self._vars[index]


class RegisterValue:
    def __init__(self, type: RegisterValueType = RegisterValueType.UndeterminedValue, value: int = 0,
                 offset: int = 0, size: int = 0) -> None:
        self.type = type
        self.value = value
        self.offset = offset
        self.size = size


class ConstantData(RegisterValue):
    def __init__(self, value: int, size: int, type: RegisterValueType = RegisterValueType.ConstantDataAggregateValue,
                 data: bytes = b"") -> None:
        super().__init__(type, value, 0, size)
        self._data = bytes(data)

    @property
    def data(self) -> bytes:
        return self._data


# --------------------------------------------------------------------------- MLIL


class MediumLevelILInstruction:
    """Base class of the fake MLIL expressions; ``_operands`` hold the named operands."""

    _operation = MediumLevelILOperation.MLIL_NOP

    def __init__(self, **operands: Any) -> None:
        self._operands = operands
        self.function: Optional["MediumLevelILFunction"] = None
        self.address = 0
        self.instr_index: Optional[int] = None
        self.expr_index = 0
        self._value = operands.pop("value", None)
        self.size = operands.pop("size", 8)

    @property
    def operation(self) -> MediumLevelILOperation:
        return self._operation

    def _get(self, name: str) -> Any:
        return self._operands[name]

    @property
    def operands(self) -> List[Any]:
        return list(self._operands.values())

    def children(self) -> List["MediumLevelILInstruction"]:
        """Test helper: direct sub-expressions."""
        found: List[MediumLevelILInstruction] = []
        for operand in self._operands.values():
            if isinstance(operand, MediumLevelILInstruction):
                found.append(operand)
            elif isinstance(operand, list):
                found.extend(item for item in operand if isinstance(item, MediumLevelILInstruction))
        return found

    def walk(self) -> Iterator["MediumLevelILInstruction"]:
        """Test helper: this expression and all sub-expressions."""
        yield self
        for child in self.children():
            yield from child.walk()

    @property
    def value(self) -> RegisterValue:
        return self._value if self._value is not None else RegisterValue()

    @property
    def possible_values(self) -> RegisterValue:
        return self.value

    def __repr__(self) -> str:
        return f"<{self._operation.name} @ {self.address:#x}>"


def _expr_class(name: str, operation: MediumLevelILOperation, fields: Sequence[str]) -> type:
    namespace: Dict[str, Any] = {"_operation": operation}
    for field_name in fields:
        namespace[field_name] = property(lambda self, _n=field_name: self._get(_n))
    return type(name, (MediumLevelILInstruction,), namespace)


MediumLevelILNop = _expr_class("MediumLevelILNop", MediumLevelILOperation.MLIL_NOP, ())
MediumLevelILUndef = _expr_class("MediumLevelILUndef", MediumLevelILOperation.MLIL_UNDEF, ())
MediumLevelILConst = _expr_class("MediumLevelILConst", MediumLevelILOperation.MLIL_CONST, ("constant",))
MediumLevelILConstPtr = _expr_class("MediumLevelILConstPtr", MediumLevelILOperation.MLIL_CONST_PTR, ("constant",))
MediumLevelILImport = _expr_class("MediumLevelILImport", MediumLevelILOperation.MLIL_IMPORT, ("constant",))
MediumLevelILExternPtr = _expr_class("MediumLevelILExternPtr", MediumLevelILOperation.MLIL_EXTERN_PTR,
                                     ("constant", "offset"))
MediumLevelILConstData = _expr_class("MediumLevelILConstData", MediumLevelILOperation.MLIL_CONST_DATA,
                                     ("constant_data",))
MediumLevelILVar = _expr_class("MediumLevelILVar", MediumLevelILOperation.MLIL_VAR, ("src",))
MediumLevelILVar.var = property(lambda self: self._get("src"))  # type: ignore[attr-defined]
MediumLevelILAddressOf = _expr_class("MediumLevelILAddressOf", MediumLevelILOperation.MLIL_ADDRESS_OF, ("src",))
MediumLevelILAddressOfField = _expr_class("MediumLevelILAddressOfField", MediumLevelILOperation.MLIL_ADDRESS_OF_FIELD,
                                          ("src", "offset"))
MediumLevelILVarField = _expr_class("MediumLevelILVarField", MediumLevelILOperation.MLIL_VAR_FIELD, ("src", "offset"))
MediumLevelILLoadStruct = _expr_class("MediumLevelILLoadStruct", MediumLevelILOperation.MLIL_LOAD_STRUCT,
                                      ("src", "offset"))
MediumLevelILSetVarField = _expr_class("MediumLevelILSetVarField", MediumLevelILOperation.MLIL_SET_VAR_FIELD,
                                       ("dest", "offset", "src"))
MediumLevelILMul = _expr_class("MediumLevelILMul", MediumLevelILOperation.MLIL_MUL, ("left", "right"))
MediumLevelILLsl = _expr_class("MediumLevelILLsl", MediumLevelILOperation.MLIL_LSL, ("left", "right"))
MediumLevelILLoad = _expr_class("MediumLevelILLoad", MediumLevelILOperation.MLIL_LOAD, ("src",))
MediumLevelILStore = _expr_class("MediumLevelILStore", MediumLevelILOperation.MLIL_STORE, ("dest", "src"))
MediumLevelILStoreStruct = _expr_class("MediumLevelILStoreStruct", MediumLevelILOperation.MLIL_STORE_STRUCT,
                                       ("dest", "offset", "src"))
MediumLevelILSetVar = _expr_class("MediumLevelILSetVar", MediumLevelILOperation.MLIL_SET_VAR, ("dest", "src"))
MediumLevelILAdd = _expr_class("MediumLevelILAdd", MediumLevelILOperation.MLIL_ADD, ("left", "right"))
MediumLevelILSub = _expr_class("MediumLevelILSub", MediumLevelILOperation.MLIL_SUB, ("left", "right"))
MediumLevelILZx = _expr_class("MediumLevelILZx", MediumLevelILOperation.MLIL_ZX, ("src",))
MediumLevelILSx = _expr_class("MediumLevelILSx", MediumLevelILOperation.MLIL_SX, ("src",))
MediumLevelILLowPart = _expr_class("MediumLevelILLowPart", MediumLevelILOperation.MLIL_LOW_PART, ("src",))
MediumLevelILCall = _expr_class("MediumLevelILCall", MediumLevelILOperation.MLIL_CALL, ("output", "dest", "params"))
MediumLevelILCallUntyped = _expr_class("MediumLevelILCallUntyped", MediumLevelILOperation.MLIL_CALL_UNTYPED,
                                       ("output", "dest", "params"))
MediumLevelILTailcall = _expr_class("MediumLevelILTailcall", MediumLevelILOperation.MLIL_TAILCALL,
                                    ("output", "dest", "params"))
MediumLevelILRet = _expr_class("MediumLevelILRet", MediumLevelILOperation.MLIL_RET, ("src",))


_VAR_READS = (MediumLevelILOperation.MLIL_VAR, MediumLevelILOperation.MLIL_ADDRESS_OF,
              MediumLevelILOperation.MLIL_ADDRESS_OF_FIELD, MediumLevelILOperation.MLIL_VAR_FIELD)


def _variables_in(expr: MediumLevelILInstruction) -> List[Variable]:
    found = []
    for node in expr.walk():
        if node.operation in _VAR_READS:
            found.append(node._get("src"))
    return found


class BasicBlockEdge:
    def __init__(self, source: "MediumLevelILBasicBlock", target: "MediumLevelILBasicBlock") -> None:
        self.source = source
        self.target = target


class MediumLevelILBasicBlock:
    """Instructions ``start`` (inclusive) to ``end`` (exclusive) of one MLIL function, like the real class."""

    def __init__(self, function: "MediumLevelILFunction", index: int, start: int, end: int) -> None:
        self.il_function = function
        self.index = index
        self.start = start
        self.end = end
        self._successors: List[int] = []

    @property
    def outgoing_edges(self) -> List[BasicBlockEdge]:
        blocks = self.il_function._blocks
        return [BasicBlockEdge(self, blocks[index]) for index in self._successors]

    @property
    def incoming_edges(self) -> List[BasicBlockEdge]:
        return [BasicBlockEdge(block, self) for block in self.il_function._blocks if self.index in block._successors]

    def __iter__(self) -> Iterator[MediumLevelILInstruction]:
        return iter(self.il_function._instructions[self.start:self.end])

    def __repr__(self) -> str:
        return f"<mlil block {self.index}: {self.start}-{self.end}>"


def _constants_in(expr: MediumLevelILInstruction) -> List[int]:
    kinds = (MediumLevelILOperation.MLIL_CONST, MediumLevelILOperation.MLIL_CONST_PTR,
             MediumLevelILOperation.MLIL_IMPORT, MediumLevelILOperation.MLIL_EXTERN_PTR)
    return [node._get("constant") for node in expr.walk() if node.operation in kinds]


class MediumLevelILFunction:
    def __init__(self, source_function: "Function") -> None:
        self._source_function = source_function
        self._instructions: List[MediumLevelILInstruction] = []
        self._blocks: List[MediumLevelILBasicBlock] = []

    @property
    def basic_blocks(self) -> List[MediumLevelILBasicBlock]:
        return list(self._blocks)

    @property
    def source_function(self) -> "Function":
        return self._source_function

    @property
    def view(self) -> "BinaryView":
        return self._source_function.view

    @property
    def arch(self) -> Optional[Architecture]:
        return self._source_function.arch

    @property
    def instructions(self) -> Iterator[MediumLevelILInstruction]:
        for instr in list(self._instructions):
            yield instr

    def __len__(self) -> int:
        return len(self._instructions)

    def __getitem__(self, index: int) -> MediumLevelILInstruction:
        return self._instructions[index]

    def get_instruction_start(self, addr: int, arch: Optional[Architecture] = None) -> Optional[int]:
        return next((instr.instr_index for instr in self._instructions if instr.address == addr), None)

    def get_var_definitions(self, var: Variable) -> List[MediumLevelILInstruction]:
        found = []
        for instr in self._instructions:
            if instr.operation in (MediumLevelILOperation.MLIL_SET_VAR, MediumLevelILOperation.MLIL_SET_VAR_FIELD) \
                    and instr._get("dest") == var:
                found.append(instr)
            elif instr.operation in (MediumLevelILOperation.MLIL_CALL, MediumLevelILOperation.MLIL_CALL_UNTYPED) \
                    and var in instr._get("output"):
                found.append(instr)
        return found

    def get_var_uses(self, var: Variable) -> List[MediumLevelILInstruction]:
        return [instr for instr in self._instructions if any(item == var for item in _variables_in(instr))]

    def set_blocks(self, layout: Sequence[Tuple[int, int, Sequence[int]]]) -> List[MediumLevelILBasicBlock]:
        """Test helper: ``(start, end, successor block numbers)`` per block, in block order."""
        self._blocks = [MediumLevelILBasicBlock(self, index, start, end)
                        for index, (start, end, _succ) in enumerate(layout)]
        for block, (_start, _end, successors) in zip(self._blocks, layout):
            block._successors = list(successors)
        return list(self._blocks)

    def append(self, instr: MediumLevelILInstruction, address: int) -> MediumLevelILInstruction:
        """Test helper: add a top-level instruction."""
        instr.instr_index = len(self._instructions)
        for node in instr.walk():
            node.function = self
            node.address = address
        self._instructions.append(instr)
        return instr


class MLILBuilder:
    """Test helper: build fake MLIL for a function (``func.il``)."""

    def __init__(self, func: "Function") -> None:
        self._func = func

    @property
    def _mlil(self) -> MediumLevelILFunction:
        assert self._func._mlil is not None
        return self._func._mlil

    # expressions
    def const(self, value: int, register_value: Optional[RegisterValue] = None,
              size: int = 8) -> MediumLevelILInstruction:
        return MediumLevelILConst(constant=value, value=register_value, size=size)

    def const_ptr(self, value: int) -> MediumLevelILInstruction:
        return MediumLevelILConstPtr(constant=value,
                                     value=RegisterValue(RegisterValueType.ConstantPointerValue, value))

    def imp(self, value: int) -> MediumLevelILInstruction:
        return MediumLevelILImport(constant=value, value=RegisterValue(RegisterValueType.ImportedAddressValue, value))

    def extern_ptr(self, value: int, offset: int = 0) -> MediumLevelILInstruction:
        return MediumLevelILExternPtr(constant=value, offset=offset)

    def const_data(self, data: bytes) -> MediumLevelILInstruction:
        return MediumLevelILConstData(constant_data=ConstantData(0, len(data), data=data))

    def var(self, name: str, register_value: Optional[RegisterValue] = None) -> MediumLevelILInstruction:
        return MediumLevelILVar(src=self._func.var(name), value=register_value)

    def addr_of(self, name: str) -> MediumLevelILInstruction:
        return MediumLevelILAddressOf(src=self._func.var(name, VariableSourceType.StackVariableSourceType))

    def addr_of_field(self, name: str, offset: int) -> MediumLevelILInstruction:
        return MediumLevelILAddressOfField(src=self._func.var(name, VariableSourceType.StackVariableSourceType),
                                           offset=offset)

    def var_field(self, name: str, offset: int) -> MediumLevelILInstruction:
        return MediumLevelILVarField(src=self._func.var(name), offset=offset)

    def load_struct(self, src: MediumLevelILInstruction, offset: int) -> MediumLevelILInstruction:
        return MediumLevelILLoadStruct(src=src, offset=offset)

    def mul(self, left: MediumLevelILInstruction, right: MediumLevelILInstruction) -> MediumLevelILInstruction:
        return MediumLevelILMul(left=left, right=right)

    def lsl(self, left: MediumLevelILInstruction, right: MediumLevelILInstruction) -> MediumLevelILInstruction:
        return MediumLevelILLsl(left=left, right=right)

    def load(self, src: MediumLevelILInstruction) -> MediumLevelILInstruction:
        return MediumLevelILLoad(src=src)

    def add(self, left: MediumLevelILInstruction, right: MediumLevelILInstruction) -> MediumLevelILInstruction:
        return MediumLevelILAdd(left=left, right=right)

    def sub(self, left: MediumLevelILInstruction, right: MediumLevelILInstruction) -> MediumLevelILInstruction:
        return MediumLevelILSub(left=left, right=right)

    def zx(self, src: MediumLevelILInstruction) -> MediumLevelILInstruction:
        return MediumLevelILZx(src=src)

    def sx(self, src: MediumLevelILInstruction) -> MediumLevelILInstruction:
        return MediumLevelILSx(src=src)

    def low_part(self, src: MediumLevelILInstruction) -> MediumLevelILInstruction:
        return MediumLevelILLowPart(src=src)

    def undef(self) -> MediumLevelILInstruction:
        return MediumLevelILUndef()

    # instructions
    def _outputs(self, output: Union[None, str, Sequence[str]]) -> List[Variable]:
        if output is None:
            return []
        names = [output] if isinstance(output, str) else list(output)
        return [self._func.var(name) for name in names]

    def call(self, address: int, dest: MediumLevelILInstruction, params: Sequence[MediumLevelILInstruction],
             output: Union[None, str, Sequence[str]] = None, *, untyped: bool = False) -> MediumLevelILInstruction:
        cls = MediumLevelILCallUntyped if untyped else MediumLevelILCall
        return self._mlil.append(cls(output=self._outputs(output), dest=dest, params=list(params)), address)

    def tailcall(self, address: int, dest: MediumLevelILInstruction,
                 params: Sequence[MediumLevelILInstruction]) -> MediumLevelILInstruction:
        return self._mlil.append(MediumLevelILTailcall(output=[], dest=dest, params=list(params)), address)

    def store(self, address: int, dest: MediumLevelILInstruction,
              src: MediumLevelILInstruction, size: Optional[int] = None) -> MediumLevelILInstruction:
        return self._mlil.append(MediumLevelILStore(dest=dest, src=src,
                                                    size=size if size is not None else src.size), address)

    def store_struct(self, address: int, dest: MediumLevelILInstruction, offset: int,
                     src: MediumLevelILInstruction) -> MediumLevelILInstruction:
        return self._mlil.append(MediumLevelILStoreStruct(dest=dest, offset=offset, src=src), address)

    def set_var(self, address: int, name: str, src: MediumLevelILInstruction,
                size: Optional[int] = None) -> MediumLevelILInstruction:
        return self._mlil.append(MediumLevelILSetVar(dest=self._func.var(name), src=src,
                                                     size=size if size is not None else src.size), address)

    def set_var_field(self, address: int, name: str, offset: int, src: MediumLevelILInstruction,
                      size: Optional[int] = None) -> MediumLevelILInstruction:
        return self._mlil.append(MediumLevelILSetVarField(dest=self._func.var(name), offset=offset, src=src,
                                                          size=size if size is not None else src.size), address)

    def blocks(self, layout: Sequence[Tuple[int, int, Sequence[int]]]) -> List[MediumLevelILBasicBlock]:
        """Define the basic blocks: ``(first instruction, end instruction, successor block numbers)``."""
        return self._mlil.set_blocks(layout)

    def ret(self, address: int, srcs: Sequence[MediumLevelILInstruction]) -> MediumLevelILInstruction:
        return self._mlil.append(MediumLevelILRet(src=list(srcs)), address)

    def nop(self, address: int) -> MediumLevelILInstruction:
        return self._mlil.append(MediumLevelILNop(), address)


# --------------------------------------------------------------------------- functions


class Function:
    def __init__(self, view: "BinaryView", start: int, name: Optional[str] = None, *, params: Sequence[str] = (),
                 end: Optional[int] = None, arch: Optional[Architecture] = None, user_name: bool = False,
                 has_mlil: bool = True) -> None:
        self._view = view
        self._start = start
        self.address_ranges = [AddressRange(start, end if end is not None else start + 0x100)]
        self._arch = arch
        self.comments: Dict[int, str] = {}
        self._comment = ""
        self._variables: List[Variable] = []
        self.user_vars: Dict[int, Tuple[Type, str]] = {}
        self.user_type: Optional[Type] = None
        self._mlil: Optional[MediumLevelILFunction] = MediumLevelILFunction(self) if has_mlil else None
        self.mlil_error: Optional[Exception] = None
        self._parameters = [self.var(param, VariableSourceType.RegisterVariableSourceType, index)
                            for index, param in enumerate(params)]
        label = name or f"sub_{start:x}"
        self._symbol = Symbol(SymbolType.FunctionSymbol, start, label)
        self._symbol.auto = not user_name
        self.il = MLILBuilder(self)
        self.call_type_adjustments: Dict[int, Optional[Type]] = {}
        self.tags: Dict[int, List[Tag]] = {}
        self.analysis_skipped = False
        self.too_large = False

    def __repr__(self) -> str:
        return f"<func: {self.name}@{self._start:#x}>"

    # identity
    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def arch(self) -> Optional[Architecture]:
        return self._arch or self._view.arch

    @property
    def platform(self) -> Optional[Platform]:
        return self._view.platform

    @property
    def symbol(self) -> Symbol:
        return self._view.user_symbols.get(self._start) or self._symbol

    @property
    def name(self) -> str:
        return self.symbol.name

    @name.setter
    def name(self, value: str) -> None:
        self._view.define_user_symbol(Symbol(SymbolType.FunctionSymbol, self._start, value))

    # IL
    @property
    def mlil(self) -> Optional[MediumLevelILFunction]:
        if self.mlil_error is not None:
            raise self.mlil_error
        return self._mlil

    @property
    def mlil_if_available(self) -> Optional[MediumLevelILFunction]:
        return self._mlil

    @property
    def parameter_vars(self) -> ParameterVariables:
        return ParameterVariables(self._parameters, 255, self)

    @property
    def callees(self) -> List["Function"]:
        """Functions called directly (constant call targets), like the real property."""
        call_ops = (MediumLevelILOperation.MLIL_CALL, MediumLevelILOperation.MLIL_CALL_UNTYPED,
                    MediumLevelILOperation.MLIL_TAILCALL)
        targets = set()
        for instr in (self._mlil._instructions if self._mlil is not None else []):
            if instr.operation in call_ops and instr._get("dest").operation == MediumLevelILOperation.MLIL_CONST_PTR:
                targets.add(instr._get("dest")._get("constant"))
        return [func for func in self._view.functions if func.start in targets]

    # variables
    def var(self, name: str, source_type: VariableSourceType = VariableSourceType.RegisterVariableSourceType,
            index: int = 0, storage: Optional[int] = None) -> Variable:
        """Test helper: the variable currently called ``name`` (created on first use)."""
        for variable in self._variables:
            if variable.name == name:
                return variable
        if storage is None:
            storage = -0x100 - 0x10 * len(self._variables) if source_type == VariableSourceType.StackVariableSourceType \
                else len(self._variables)
        variable = Variable(self, name, source_type, index, storage)
        self._variables.append(variable)
        return variable

    def stack_var(self, name: str, storage: int) -> Variable:
        """Test helper: a stack variable at frame offset ``storage``."""
        return self.var(name, VariableSourceType.StackVariableSourceType, 0, storage)

    @property
    def vars(self) -> List[Variable]:
        return list(self._variables)

    def get_variable_by_name(self, name: str) -> Optional[Variable]:
        return next((variable for variable in self._variables if variable.name == name), None)

    def create_user_var(self, var: Variable, var_type: Union[Type, str], name: str,
                        ignore_disjoint_uses: bool = False) -> None:
        if not isinstance(var, Variable) or var.function is not self:
            raise ValueError("variable does not belong to this function")
        if isinstance(var_type, str):
            var_type = Type(TypeClass.NamedTypeReferenceClass, 0, var_type)
        if not isinstance(var_type, Type) or not isinstance(name, str):
            raise TypeError("create_user_var(var, var_type: Type, name: str)")
        self.user_vars[var.identifier] = (var_type.immutable_copy(), name)
        self._view.mutations.append(("user_var", self._start, name))

    def is_var_user_defined(self, var: Variable) -> bool:
        return var.identifier in self.user_vars

    def delete_user_var(self, var: Variable) -> None:
        self.user_vars.pop(var.identifier, None)
        self._view.mutations.append(("delete_user_var", self._start, var.identifier))

    def set_call_type_adjustment(self, addr: int, adjust_type: Optional[Union[Type, str]] = None,
                                 arch: Optional[Architecture] = None) -> None:
        if adjust_type is not None and not isinstance(adjust_type, (Type, str)):
            raise TypeError("adjust_type must be a Type, a string or None")
        if adjust_type is None:
            self.call_type_adjustments.pop(addr, None)
        else:
            self.call_type_adjustments[addr] = adjust_type if isinstance(adjust_type, Type) else \
                Type(TypeClass.FunctionTypeClass, 0, adjust_type)
        self._view.mutations.append(("call_type", addr))

    def get_call_type_adjustment(self, addr: int, arch: Optional[Architecture] = None) -> Optional[Type]:
        return self.call_type_adjustments.get(addr)

    # tags
    def add_tag(self, tag_type: str, data: str, addr: Optional[int] = None, auto: bool = False,
                arch: Optional[Architecture] = None) -> None:
        found = self._view.get_tag_type(tag_type)
        if found is None:
            return
        self.tags.setdefault(addr if addr is not None else -1, []).append(Tag(found, data))
        self._view.mutations.append(("tag", addr, tag_type))

    def get_tags_at(self, addr: int, arch: Optional[Architecture] = None, auto: Optional[bool] = None) -> List[Tag]:
        return list(self.tags.get(addr, []))

    def remove_user_address_tags_of_type(self, addr: int, tag_type: str, arch: Optional[Architecture] = None) -> None:
        kept = [tag for tag in self.tags.get(addr, []) if tag.type.name != tag_type]
        if kept:
            self.tags[addr] = kept
        else:
            self.tags.pop(addr, None)

    # comments
    @property
    def comment(self) -> str:
        return self._comment

    @comment.setter
    def comment(self, comment: str) -> None:
        self._view.mutations.append(("function_comment", self._start))
        self._comment = comment

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self._view.mutations.append(("comment", addr))
        self.comments[addr] = comment

    # types
    @property
    def has_user_type(self) -> bool:
        return self.user_type is not None

    @property
    def type(self) -> Optional[Type]:
        return self.user_type

    def set_user_type(self, value: Union[Type, str]) -> None:
        self.user_type = value if isinstance(value, Type) else Type(TypeClass.FunctionTypeClass, 0, str(value))
        self._view.mutations.append(("function_type", self._start))

    def contains(self, addr: int) -> bool:
        """Test helper (not the real API's name): is ``addr`` inside the function?"""
        return any(r.start <= addr < r.end for r in self.address_ranges)


# --------------------------------------------------------------------------- binary view


_METADATA_TYPES = (str, int, float, bool, bytes)


def _check_metadata(value: Any) -> None:
    if isinstance(value, _METADATA_TYPES):
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _check_metadata(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("metadata dictionaries need string keys")
            _check_metadata(item)
        return
    raise ValueError(f"{type(value).__name__} cannot be stored as metadata")


class BinaryView:
    """Bytearray-backed view with the subset of BinaryView used by the plugin."""

    def __init__(self, data: bytes = b"", *, start: int = 0, arch: Optional[str] = "x86_64",
                 address_size: Optional[int] = None, endianness: Endianness = Endianness.LittleEndian,
                 platform: Optional[Platform] = None, segments: Optional[Sequence[Segment]] = None,
                 sections: Optional[Dict[str, Section]] = None, filename: str = "sample.exe",
                 type_libraries: Sequence[TypeLibrary] = ()) -> None:
        self._data = bytearray(data)
        self._start = start
        size = address_size or (8 if arch in ("x86_64", "aarch64") else 4)
        self.arch = Architecture(arch, size, endianness) if arch else None
        self._address_size = size
        self._endianness = endianness
        self.platform = platform
        self.file = FileMetadata(filename)
        self.segments = list(segments) if segments is not None else [Segment(start, start + len(data))]
        self.sections = dict(sections or {})
        self.functions: List[Function] = []
        self.auto_symbols: Dict[int, List[Symbol]] = {}
        self.user_symbols: Dict[int, Symbol] = {}
        self.data_vars: Dict[int, DataVariable] = {}
        self.comments: Dict[int, str] = {}
        self.types: Dict[str, Type] = {}
        self.type_libraries = list(type_libraries)
        self.metadata: Dict[str, Any] = {}
        self.extra_code_refs: List[Tuple[Function, int, int]] = []
        self.undo_transactions = 0
        self.reverted_transactions = 0
        self.mutations: List[tuple] = []
        self.imported_objects: List[Tuple[str, Optional[str]]] = []
        self.read_errors: Dict[int, Exception] = {}
        self._lock = threading.RLock()
        self.parent_view: Optional["BinaryView"] = None
        self.tag_types: Dict[str, TagType] = {}
        self.analysis_state = AnalysisState.IdleState
        self.analysis_waits = 0

    # -- geometry / bytes
    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    def __len__(self) -> int:
        return len(self._data)

    @property
    def address_size(self) -> int:
        return self._address_size

    @property
    def endianness(self) -> Endianness:
        return self._endianness

    def read(self, addr: int, length: int) -> bytes:
        if addr < 0 or length < 0:
            raise ValueError("length and address must both be positive")
        if addr in self.read_errors:
            raise self.read_errors[addr]
        low = max(addr, self._start) - self._start
        high = min(addr + length, self.end) - self._start
        return bytes(self._data[low:high]) if high > low and addr < self.end else b""

    def write(self, addr: int, data: bytes, except_on_relocation: bool = True) -> int:
        offset = addr - self._start
        if offset < 0 or offset > len(self._data):
            return 0
        chunk = bytes(data)[:len(self._data) - offset]
        self._data[offset:offset + len(chunk)] = chunk
        return len(chunk)

    def is_valid_offset(self, addr: int) -> bool:
        return self._start <= addr < self.end

    def get_segment_at(self, addr: int) -> Optional[Segment]:
        return next((segment for segment in self.segments if segment.start <= addr < segment.end), None)

    def get_sections_at(self, addr: int) -> List[Section]:
        return [section for section in self.sections.values() if section.start <= addr < section.end]

    @property
    def analysis_progress(self) -> AnalysisProgress:
        return AnalysisProgress(self.analysis_state)

    def update_analysis_and_wait(self) -> None:
        self.analysis_waits += 1
        self.analysis_state = AnalysisState.IdleState

    # -- tags
    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self.tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self.tag_types.get(name)

    def remove_tag_type(self, tag_type: str) -> None:
        self.tag_types.pop(tag_type, None)
        for func in self.functions:
            for addr in list(func.tags):
                func.remove_user_address_tags_of_type(addr, tag_type)

    # -- symbols
    def add_symbol(self, sym_type: SymbolType, addr: int, name: str, full_name: Optional[str] = None) -> Symbol:
        """Test helper: define an auto (analysis) symbol."""
        symbol = Symbol(sym_type, addr, name, full_name)
        symbol.auto = True
        self.auto_symbols.setdefault(addr, []).append(symbol)
        return symbol

    def _effective_symbols(self) -> List[Symbol]:
        symbols: List[Symbol] = []
        addresses = set(self.auto_symbols) | set(self.user_symbols) | {func.start for func in self.functions}
        for address in sorted(addresses):
            if address in self.user_symbols:
                symbols.append(self.user_symbols[address])
                continue
            symbols.extend(self.auto_symbols.get(address, []))
            func = self.get_function_at(address)
            if func is not None and not self.auto_symbols.get(address):
                symbols.append(func._symbol)
        return symbols

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        if addr in self.user_symbols:
            return self.user_symbols[addr]
        if self.auto_symbols.get(addr):
            return self.auto_symbols[addr][0]
        func = self.get_function_at(addr)
        return func._symbol if func is not None else None

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None,
                    namespace: Any = None) -> List[Symbol]:
        symbols = self._effective_symbols()
        if start is None:
            return symbols
        end = start + (length if length is not None else 1)
        return [symbol for symbol in symbols if start <= symbol.address < end]

    def get_symbols_by_name(self, name: str, namespace: Any = None,
                            ordered_filter: Optional[List[SymbolType]] = None) -> List[Symbol]:
        return [symbol for symbol in self._effective_symbols() if symbol.name == name]

    def define_user_symbol(self, sym: Symbol) -> None:
        if not isinstance(sym, Symbol):
            raise TypeError("define_user_symbol needs a Symbol")
        sym.auto = False
        self.user_symbols[sym.address] = sym
        self.mutations.append(("symbol", sym.address, sym.name))

    def undefine_user_symbol(self, sym: Symbol) -> None:
        if self.user_symbols.get(sym.address) is sym:
            del self.user_symbols[sym.address]

    # -- functions
    def add_function(self, start: int, name: Optional[str] = None, **kwargs: Any) -> Function:
        """Test helper: add a function (``func.il`` builds its MLIL)."""
        func = Function(self, start, name, **kwargs)
        self.functions.append(func)
        return func

    def get_function_at(self, addr: int, plat: Optional[Platform] = None) -> Optional[Function]:
        return next((func for func in self.functions if func.start == addr), None)

    def get_functions_by_name(self, name: str, plat: Optional[Platform] = None,
                              ordered_filter: Optional[List[SymbolType]] = None) -> List[Function]:
        return [func for func in self.functions if func.name == name]

    def get_functions_containing(self, addr: int, plat: Optional[Platform] = None) -> List[Function]:
        return [func for func in self.functions if func.contains(addr)]

    # -- references
    def add_code_ref(self, func: Function, from_addr: int, to_addr: int) -> None:
        """Test helper: a reference the fake MLIL does not show."""
        self.extra_code_refs.append((func, from_addr, to_addr))

    def get_code_refs(self, addr: int, length: Optional[int] = None,
                      max_items: Optional[int] = None) -> Iterator[ReferenceSource]:
        end = addr + (length if length is not None else 1)
        count = 0
        for func in self.functions:
            mlil = func._mlil
            if mlil is None:
                continue
            for instr in mlil._instructions:
                if any(addr <= constant < end for constant in _constants_in(instr)):
                    if max_items is not None and count >= max_items:
                        return
                    count += 1
                    yield ReferenceSource(func, func.arch, instr.address)
        for func, from_addr, to_addr in self.extra_code_refs:
            if addr <= to_addr < end:
                if max_items is not None and count >= max_items:
                    return
                count += 1
                yield ReferenceSource(func, func.arch, from_addr)

    def get_callers(self, addr: int) -> Iterator[ReferenceSource]:
        return self.get_code_refs(addr)

    # -- data variables
    def add_data_var(self, addr: int, var_type: Type) -> DataVariable:
        """Test helper: an auto-discovered data variable."""
        variable = DataVariable(self, addr, var_type, True)
        self.data_vars[addr] = variable
        return variable

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self.data_vars.get(addr)

    def undefine_user_data_var(self, addr: int) -> None:
        variable = self.data_vars.get(addr)
        if variable is not None and not variable.auto_discovered:
            del self.data_vars[addr]
            self.mutations.append(("undefine_data_var", addr))

    def define_user_data_var(self, addr: int, var_type: Union[Type, str],
                             name: Optional[Union[str, Symbol]] = None) -> Optional[DataVariable]:
        if isinstance(var_type, str):
            var_type = Type(TypeClass.NamedTypeReferenceClass, self._address_size, var_type)
        if not isinstance(var_type, Type):
            raise TypeError("define_user_data_var needs a Type")
        width = max(1, len(var_type))
        for other in [a for a in self.data_vars if a != addr and addr <= a < addr + width]:
            del self.data_vars[other]
        variable = DataVariable(self, addr, var_type.immutable_copy(), False)
        self.data_vars[addr] = variable
        self.mutations.append(("data_var", addr, str(var_type)))
        if name is not None:
            self.define_user_symbol(name if isinstance(name, Symbol) else Symbol(SymbolType.DataSymbol, addr, name))
        return variable

    # -- comments
    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.mutations.append(("data_comment", addr))
        if comment:
            self.comments[addr] = comment
        else:
            self.comments.pop(addr, None)

    @property
    def address_comments(self) -> Dict[int, str]:
        return dict(self.comments)

    # -- types / type libraries
    def define_user_type(self, name: Any, type_obj: Union[Type, str]) -> None:
        if isinstance(type_obj, str):
            type_obj = Type(TypeClass.NamedTypeReferenceClass, 0, type_obj)
        if not isinstance(type_obj, Type):
            raise TypeError("define_user_type needs a Type")
        self.types[str(name)] = type_obj
        self.mutations.append(("type", str(name)))

    def get_type_by_name(self, name: Any) -> Optional[Type]:
        return self.types.get(str(name))

    def undefine_user_type(self, name: Any) -> None:
        if self.types.pop(str(name), None) is not None:
            self.mutations.append(("undefine_type", str(name)))

    def add_type_library(self, lib: TypeLibrary) -> None:
        if not isinstance(lib, TypeLibrary):
            raise ValueError("add_type_library needs a TypeLibrary")
        if lib not in self.type_libraries:
            self.type_libraries.append(lib)
            self.mutations.append(("type_library", lib.name))

    def get_type_library(self, name: str) -> Optional[TypeLibrary]:
        return next((lib for lib in self.type_libraries if lib.name == name), None)

    def import_library_object(self, name: str, lib: Optional[TypeLibrary] = None) -> Optional[Type]:
        libraries = [lib] if lib is not None else self.type_libraries
        for library in libraries:
            found = library.get_named_object(name)
            if found is not None:
                self.imported_objects.append((name, library.name))
                return found
        return None

    # -- metadata
    def store_metadata(self, key: str, md: Any,
                       flags: Union[MetadataStoreFlag, bool] = MetadataStoreFlag.MetadataStorePersistent
                       | MetadataStoreFlag.MetadataStoreMarksAnalysisChanged,
                       isAuto: Optional[bool] = None) -> None:
        if not isinstance(key, str):
            raise TypeError("metadata keys are strings")
        _check_metadata(md)
        self.metadata[key] = copy.deepcopy(md)

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return copy.deepcopy(self.metadata[key])

    def get_metadata(self, key: str, default: Any = None) -> Any:
        return copy.deepcopy(self.metadata.get(key, default))

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    # -- undo
    @contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        with self._lock:
            self.undo_transactions += 1
            try:
                yield
            except BaseException:
                self.reverted_transactions += 1
                raise

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        return f"undo-{self.undo_transactions}"

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        self.undo_transactions += 1

    # -- reports
    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        REPORTS.append((self, title, contents, plaintext))

    def show_plain_text_report(self, title: str, contents: str) -> None:
        REPORTS.append((self, title, contents, contents))


FakeBinaryView = BinaryView

__all__ = [name for name in dir() if not name.startswith("_") or name == "_reset_all"]
