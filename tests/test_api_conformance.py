"""The fake Binary Ninja API must keep the real API's signatures and enum values.

``REAL_SIGNATURES`` was extracted (with ``ast``) from the Python sources of
Binary Ninja at API revision 775c3b5eed8598217b20e1087afe7aa092a9b4b1; a
parameter followed by ``=`` has a default.  If the plugin calls the fake with
an argument list that the real function would reject, these tests or the
adapter tests fail.

The snapshot itself is compared with the Python sources of a local Binary
Ninja installation when one is found (``BN_PYTHON_DIR`` names its ``python``
directory, otherwise the usual install locations are tried); the real
``binaryninja`` package is parsed with ``ast``, never imported.  Without an
installation (as on CI) that comparison is skipped.
"""

import ast
import inspect
import os

import binaryninja as bn
import pytest

REAL_SIGNATURES = {
    "BinaryView.read": ["self", "addr", "length"],
    "BinaryView.get_symbols": ["self", "start=", "length=", "namespace="],
    "BinaryView.get_symbol_at": ["self", "addr", "namespace="],
    "BinaryView.get_symbols_by_name": ["self", "name", "namespace=", "ordered_filter="],
    "BinaryView.define_user_symbol": ["self", "sym"],
    "BinaryView.get_code_refs": ["self", "addr", "length=", "max_items="],
    "BinaryView.get_function_at": ["self", "addr", "plat="],
    "BinaryView.get_functions_containing": ["self", "addr", "plat="],
    "BinaryView.get_data_var_at": ["self", "addr"],
    "BinaryView.define_user_data_var": ["self", "addr", "var_type", "name="],
    "BinaryView.get_comment_at": ["self", "addr"],
    "BinaryView.set_comment_at": ["self", "addr", "comment"],
    "BinaryView.define_user_type": ["self", "name", "type_obj"],
    "BinaryView.get_type_by_name": ["self", "name"],
    "BinaryView.add_type_library": ["self", "lib"],
    "BinaryView.get_type_library": ["self", "name"],
    "BinaryView.import_library_object": ["self", "name", "lib="],
    "BinaryView.store_metadata": ["self", "key", "md", "flags=", "isAuto="],
    "BinaryView.query_metadata": ["self", "key"],
    "BinaryView.undoable_transaction": ["self"],
    "BinaryView.begin_undo_actions": ["self", "anonymous_allowed="],
    "BinaryView.commit_undo_actions": ["self", "id="],
    "BinaryView.show_markdown_report": ["self", "title", "contents", "plaintext="],
    "Function.create_user_var": ["self", "var", "var_type", "name", "ignore_disjoint_uses="],
    "Function.is_var_user_defined": ["self", "var"],
    "Function.get_variable_by_name": ["self", "name"],
    "Function.get_comment_at": ["self", "addr"],
    "Function.set_comment_at": ["self", "addr", "comment"],
    "MediumLevelILFunction.get_var_definitions": ["self", "var"],
    "MediumLevelILFunction.get_var_uses": ["self", "var"],
    "Type.pointer": ["arch", "type", "const=", "volatile=", "ref_type=", "width="],
    "Type.void": [],
    "Type.structure_type": ["structure"],
    "Type.named_type_from_registered_type": ["view", "name"],
    "StructureBuilder.create": ["cls", "members=", "type=", "packed=", "width=", "platform=", "confidence="],
    "StructureBuilder.add_member_at_offset": ["self", "name", "type", "offset", "overwrite_existing=", "access=",
                                              "scope=", "bit_position=", "bit_width="],
    "Symbol.__init__": ["self", "sym_type", "addr", "short_name", "full_name=", "raw_name=", "binding=",
                        "namespace=", "ordinal="],
    "TypeLibrary.get_named_object": ["self", "name"],
    "TypeLibrary.query_metadata": ["self", "key"],
    "Platform.get_type_libraries_by_name": ["self", "name"],
    "Settings.register_group": ["self", "group", "title"],
    "Settings.register_setting": ["self", "key", "properties"],
    "Settings.contains": ["self", "key"],
    "Settings.get_bool": ["self", "key", "resource="],
    "Settings.get_double": ["self", "key", "resource="],
    "Settings.get_integer": ["self", "key", "resource="],
    "Settings.get_string": ["self", "key", "resource="],
    "Settings.get_string_list": ["self", "key", "resource="],
    "PluginCommand.register": ["cls", "name", "description", "action", "is_valid="],
    "PluginCommand.register_for_address": ["cls", "name", "description", "action", "is_valid="],
    "PluginCommand.register_for_function": ["cls", "name", "description", "action", "is_valid="],
    "BackgroundTaskThread.__init__": ["self", "initial_progress_text=", "can_cancel="],
    "get_text_line_input": ["prompt", "title"],
    "get_choice_input": ["prompt", "title", "choices"],
    "get_open_filename_input": ["prompt", "ext="],
    "get_save_filename_input": ["prompt", "ext=", "default_name="],
    "show_message_box": ["title", "text", "buttons=", "icon="],
    "show_markdown_report": ["title", "contents", "plaintext="],
    "log_debug": ["text", "logger="],
    "log_info": ["text", "logger="],
    "log_warn": ["text", "logger="],
    "log_error": ["text", "logger="],
    # used since the Result column, call typing, tags and the removal command
    "Function.set_call_type_adjustment": ["self", "addr", "adjust_type=", "arch="],
    "Function.get_call_type_adjustment": ["self", "addr", "arch="],
    "Function.delete_user_var": ["self", "var"],
    "Function.add_tag": ["self", "tag_type", "data", "addr=", "auto=", "arch="],
    "Function.remove_user_address_tags_of_type": ["self", "addr", "tag_type", "arch="],
    "Function.set_user_type": ["self", "value"],
    "Function.get_tags_at": ["self", "addr", "arch=", "auto="],
    "BinaryView.create_tag_type": ["self", "name", "icon"],
    "BinaryView.get_tag_type": ["self", "name"],
    "BinaryView.remove_tag_type": ["self", "tag_type"],
    "BinaryView.undefine_user_data_var": ["self", "addr"],
    "BinaryView.undefine_user_type": ["self", "name"],
    "BinaryView.undefine_user_symbol": ["self", "sym"],
    "BinaryView.get_functions_by_name": ["self", "name", "plat=", "ordered_filter="],
    "BinaryView.update_analysis_and_wait": ["self"],
    "BinaryView.get_segment_at": ["self", "addr"],
    "BinaryView.get_sections_at": ["self", "addr"],
    "BinaryView.remove_metadata": ["self", "key"],
    "BinaryView.is_valid_offset": ["self", "addr"],
    "Settings.set_string_list": ["self", "key", "value", "resource=", "scope="],
    "Type.char": ["alternate_name="],
    "Type.wide_char": ["width", "alternate_name="],
    "Type.function": ["ret=", "params=", "calling_convention=", "variable_arguments=", "stack_adjust="],
    # used since the dialogs of the background commands are shown on the main thread
    "execute_on_main_thread_and_wait": ["func"],
}

# Values as in the real enums.py at the same revision (interface facts; Vector35 binaryninja-api, MIT).
REAL_ENUM_VALUES = {
    "SymbolType": {"FunctionSymbol": 0, "ImportAddressSymbol": 1, "ImportedFunctionSymbol": 2, "DataSymbol": 3,
                   "ImportedDataSymbol": 4, "ExternalSymbol": 5, "LibraryFunctionSymbol": 6,
                   "SymbolicFunctionSymbol": 7, "LocalLabelSymbol": 8},
    "HighlightStandardColor": {"NoHighlightColor": 0, "BlueHighlightColor": 1, "GreenHighlightColor": 2,
                               "CyanHighlightColor": 3, "RedHighlightColor": 4, "MagentaHighlightColor": 5,
                               "YellowHighlightColor": 6, "OrangeHighlightColor": 7, "WhiteHighlightColor": 8,
                               "BlackHighlightColor": 9},
    "RegisterValueType": {"UndeterminedValue": 0, "ConstantValue": 2, "ConstantPointerValue": 3,
                          "ImportedAddressValue": 7, "ConstantDataValue": 32768,
                          "ConstantDataAggregateValue": 32771},
    "MediumLevelILOperation": {"MLIL_SET_VAR": 1, "MLIL_SET_VAR_FIELD": 2, "MLIL_LOAD": 6, "MLIL_LOAD_STRUCT": 7,
                               "MLIL_STORE": 8, "MLIL_STORE_STRUCT": 9, "MLIL_VAR": 10, "MLIL_VAR_FIELD": 11,
                               "MLIL_ADDRESS_OF": 13, "MLIL_ADDRESS_OF_FIELD": 14, "MLIL_LSL": 30, "MLIL_MUL": 37,
                               "MLIL_CONST": 17, "MLIL_CONST_DATA": 18,
                               "MLIL_CONST_PTR": 19, "MLIL_EXTERN_PTR": 20, "MLIL_IMPORT": 22, "MLIL_ADD": 23,
                               "MLIL_SUB": 25, "MLIL_SX": 50, "MLIL_ZX": 51, "MLIL_LOW_PART": 52, "MLIL_CALL": 56,
                               "MLIL_CALL_UNTYPED": 57, "MLIL_RET": 64, "MLIL_TAILCALL": 83,
                               "MLIL_TAILCALL_UNTYPED": 84},
    "MessageBoxIcon": {"InformationIcon": 0, "QuestionIcon": 1, "WarningIcon": 2, "ErrorIcon": 3},
    "MessageBoxButtonSet": {"OKButtonSet": 0, "YesNoButtonSet": 1, "YesNoCancelButtonSet": 2},
    "SettingsScope": {"SettingsAutoScope": 1, "SettingsProjectScope": 8, "SettingsResourceScope": 16},
    "MetadataStoreFlag": {"MetadataStoreEphemeral": 0, "MetadataStorePersistent": 1,
                          "MetadataStoreMarksAnalysisChanged": 2},
    "Endianness": {"LittleEndian": 0, "BigEndian": 1},
    "MessageBoxButtonResult": {"NoButton": 0, "YesButton": 1, "OKButton": 2, "CancelButton": 3},
    "AnalysisState": {"InitialState": 0, "HoldState": 1, "IdleState": 2, "AnalyzeState": 5},
    "SectionSemantics": {"DefaultSectionSemantics": 0, "ReadOnlyCodeSectionSemantics": 1,
                         "ReadOnlyDataSectionSemantics": 2},
    "SymbolBinding": {"NoBinding": 0, "LocalBinding": 1, "GlobalBinding": 2, "WeakBinding": 3},
    "VariableSourceType": {"StackVariableSourceType": 0, "RegisterVariableSourceType": 1},
    "SegmentFlag": {"SegmentExecutable": 1, "SegmentWritable": 2, "SegmentReadable": 4},
    "StructureVariant": {"ClassStructureType": 0, "StructStructureType": 1, "UnionStructureType": 2},
}


def _fake(path):
    target = bn
    for part in path.split("."):
        target = getattr(target, part)
    return target


def _describe(func):
    raw = inspect.unwrap(func)
    params = []
    for param in inspect.signature(raw).parameters.values():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        prefix = "*" if param.kind == inspect.Parameter.KEYWORD_ONLY else ""
        params.append(prefix + param.name + ("=" if param.default is not inspect.Parameter.empty else ""))
    return params


@pytest.mark.parametrize("path", sorted(REAL_SIGNATURES))
def test_fake_signatures_match_the_real_api(path):
    owner_path, _dot, attribute = path.rpartition(".")
    owner = _fake(owner_path) if owner_path else bn
    params = _describe(_fake(path))
    if isinstance(inspect.getattr_static(owner, attribute), classmethod):
        params = ["cls"] + params  # bound classmethods hide their first parameter
    assert params == REAL_SIGNATURES[path], path


@pytest.mark.parametrize("enum_name", sorted(REAL_ENUM_VALUES))
def test_fake_enum_values_match_the_real_api(enum_name):
    enum_class = getattr(bn, enum_name)
    for member, value in REAL_ENUM_VALUES[enum_name].items():
        assert int(getattr(enum_class, member)) == value, f"{enum_name}.{member}"


def test_fake_query_metadata_raises_key_error_like_the_real_api():
    with pytest.raises(KeyError):
        bn.BinaryView(b"").query_metadata("missing")
    with pytest.raises(KeyError):
        bn.TypeLibrary("x").query_metadata("missing")


def test_fake_text_input_returns_bytes_like_the_real_api():
    bn.queue_response("get_text_line_input", b"VirtualAlloc")
    assert bn.get_text_line_input("prompt", "title") == b"VirtualAlloc"


def test_fake_pointer_needs_an_architecture_or_width_like_the_real_api():
    with pytest.raises(ValueError):
        bn.Type.pointer(None, bn.Type.void())
    assert len(bn.Type.pointer(None, bn.Type.void(), width=4)) == 4


# --------------------------------------------------------------------------- the snapshot against a local install


def _python_dirs():
    configured = os.environ.get("BN_PYTHON_DIR")
    if configured:  # an explicit setting is the only candidate
        yield configured
        return
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja", "python")
    program_files = os.environ.get("ProgramFiles")
    if program_files:
        yield os.path.join(program_files, "Vector35", "BinaryNinja", "python")
    yield "/Applications/Binary Ninja.app/Contents/Resources/python"
    yield os.path.expanduser("~/binaryninja/python")
    yield "/opt/binaryninja/python"


def _real_package():
    for base in _python_dirs():
        package = os.path.join(base, "binaryninja")
        if os.path.isfile(os.path.join(package, "__init__.py")) and os.path.isfile(os.path.join(package, "enums.py")):
            return package
    return None


def _real_definitions(package):
    """``"name"`` / ``"Class.method"`` -> the function definitions of the real package's top-level modules."""
    found = {}
    for name in sorted(os.listdir(package)):
        if not name.endswith(".py"):
            continue
        with open(os.path.join(package, name), encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), filename=name)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                found.setdefault(node.name, []).append(node)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.FunctionDef):
                        found.setdefault(f"{node.name}.{item.name}", []).append(item)
    return found


def _real_parameters(func):
    """The parameter list in the notation of ``REAL_SIGNATURES`` (``=``: a default, ``*``: keyword-only)."""
    args = func.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    params = [arg.arg + ("=" if default is not None else "") for arg, default in zip(positional, defaults)]
    params += ["*" + arg.arg + ("=" if default is not None else "")
               for arg, default in zip(args.kwonlyargs, args.kw_defaults)]
    return params


def test_real_api_matches_the_snapshot():
    package = _real_package()
    if package is None:
        pytest.skip("no local Binary Ninja (set BN_PYTHON_DIR)")
    definitions = _real_definitions(package)
    for path, expected in sorted(REAL_SIGNATURES.items()):
        found = definitions.get(path)
        assert found, f"{path} does not exist in the Binary Ninja API at {package}"
        for func in found:
            assert _real_parameters(func) == expected, path
    with open(os.path.join(package, "enums.py"), encoding="utf-8") as handle:
        enums = {node.name: node for node in ast.parse(handle.read()).body if isinstance(node, ast.ClassDef)}
    for enum_name, members in sorted(REAL_ENUM_VALUES.items()):
        assert enum_name in enums, enum_name
        values = {item.targets[0].id: item.value.value for item in enums[enum_name].body
                  if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name)
                  and isinstance(item.value, ast.Constant)}
        for member, value in members.items():
            assert values.get(member) == value, f"{enum_name}.{member}"
