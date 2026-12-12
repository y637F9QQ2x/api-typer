"""The key=value resolver grammar, C++ names, hash resolvers and the extended API catalog."""

import pytest

from api_typer.core.errors import ParseError
from api_typer.core.hashes import HashSpec
from api_typer.core.normalizer import is_plausible_symbol_name
from api_typer.core.specs import (
    BUILTIN_SPECS,
    ENC_CFSTRING,
    ENC_UTF16,
    PSEUDO_DL,
    RESULT_SYMBOL,
    ROLE_FORWARD,
    ROLE_LOAD,
    ROLE_RESOLVE,
    ResolverSpec,
    format_extra_resolver,
    lookup_spec,
    parse_extra_resolver,
    parse_extra_resolvers,
)


@pytest.mark.parametrize("name,expected", [
    ("Loader::Resolve", True), ("ns::Api<int>::get", True), ("~Holder", True), ("Holder::~Holder", True),
    ("GetProcAddress", True), ("a:b", False), ("::x", False), ("x::", False), ("a:::b", False),
    ("bad name", False), ("", False), ("a" * 2000, False), ("1abc::x", False), (5, False),
])
def test_symbol_names(name, expected):
    assert is_plausible_symbol_name(name) is expected


def test_keyed_resolver_with_cpp_name_and_module_handle():
    spec = parse_extra_resolver("name=Loader::Resolve, arg=2, module=1")
    assert (spec.name, spec.role, spec.name_index, spec.module_index) == ("Loader::Resolve", ROLE_RESOLVE, 1, 0)
    assert spec.allows_ordinal and spec.module_encoding is None and spec.address is None
    assert lookup_spec("Loader::Resolve", {"Loader::Resolve": spec}) is spec


def test_keyed_loader_out_parameter_ordinal_and_fixed_module():
    loader = parse_extra_resolver("Name=get_module; role=LOAD; arg=1; enc=utf16")
    assert (loader.role, loader.name_index, loader.module_index, loader.encoding) == (ROLE_LOAD, 0, None, ENC_UTF16)
    out = parse_extra_resolver("name=dlsym_like, arg=2, module=1, out=3")
    assert (out.out_index, out.returns_result) == (2, False)
    by_ordinal = parse_extra_resolver("name=by_ordinal, ordinal=2, module=1, arg=-")
    assert (by_ordinal.name_index, by_ordinal.ordinal_index, by_ordinal.module_index) == (None, 1, 0)
    fixed = parse_extra_resolver('name="nt::api", arg=1, module_name=ntdll')
    assert (fixed.name, fixed.module_index, fixed.fixed_module) == ("nt::api", None, "ntdll")
    named_module = parse_extra_resolver("name=find_export, arg=2, module=1, module_enc=ascii")
    assert named_module.module_encoding == "ascii"
    first_arg = parse_extra_resolver("name=resolve_api, arg=1")
    assert first_arg.module_index is None  # the default module (arg1) would collide with the name


def test_keyed_hash_resolver_and_address_binding():
    spec = parse_extra_resolver("name=sub_401000, addr=0x401000, role=hash, hash=2, module_hash=1, algo=crc32, "
                                "case=lower, wide=yes, seed=0x10, xor=0x5a5a5a5a")
    assert spec.address == 0x401000 and spec.role == ROLE_RESOLVE
    assert (spec.hash_index, spec.module_hash_index, spec.name_index, spec.module_index) == (1, 0, None, None)
    assert spec.hashing == HashSpec("crc32", "lower", True, 0x10, 0x5A5A5A5A)
    implicit = parse_extra_resolver("name=api_by_hash, algo=ror13")  # role inferred, hash in arg1
    assert implicit.hash_index == 0 and implicit.hashing == HashSpec("ror13")
    decimal = parse_extra_resolver("name=f, addr=4198400")
    assert decimal.address == 0x401000


@pytest.mark.parametrize("line,message", [
    ("arg=2", "name=... is required"),
    ("name=a b, arg=2", "not a valid function name"),
    ("name=f, bogus=1", "unknown key"),
    ("name=f, arg=2, arg=3", "given twice"),
    ("name=f, arg", "not a key=value pair"),
    ('name="f, arg=2', "unbalanced quotes"),
    ("name=f, role=frobnicate", "role must be"),
    ("name=f, enc=ebcdic", "unknown encoding"),
    ("name=f, module_enc=ebcdic", "unknown module encoding"),
    ("name=f, module_name=a<b", "not a valid module name"),
    ("name=f, addr=zz", "addr must be an address"),
    ("name=f, addr=0x1ffffffffffffffff", "outside the 64-bit"),
    ("name=f, role=hash", "needs algo"),
    ("name=f, role=hash, algo=md5", "unknown hash algorithm"),
    ("name=f, role=hash, algo=ror13, wide=maybe", "wide must be"),
    ("name=f, role=hash, algo=ror13, hash=-", "hash must be an argument"),
    ("name=f, xor=5", "only valid for role=hash"),
    ("name=f, role=load, module=1", "no module argument"),
    ("name=f, role=load, arg=-", "needs arg="),
    ("name=f, arg=-", "needs arg="),
    ("name=f, arg=2, module=2", "distinct"),
    ("name=f, arg=99", "between 1 and"),
])
def test_keyed_errors(line, message):
    with pytest.raises(ParseError, match=message):
        parse_extra_resolver(line)


def test_legacy_form_points_to_the_keyed_form_for_cpp_names():
    with pytest.raises(ParseError, match="key=value form"):
        parse_extra_resolver("Loader::Resolve:2:1")


@pytest.mark.parametrize("line", [
    "name=Loader::Resolve, arg=2, module=1",
    "name=get_module, role=load, arg=1, enc=utf16",
    "name=dlsym_like, arg=2, module=1, out=3",
    "name=by_ordinal, ordinal=2, module=1, arg=-",
    "name=nt, arg=1, module_name=ntdll",
    "name=find_export, arg=2, module=1, module_enc=utf16",
    "name=h, role=hash, hash=2, module_hash=1, algo=crc32, case=lower, wide=yes, seed=0x10, xor=0x5a, arg=3",
    "name=sub_401000, addr=0x401000, arg=1",
    "name=h, role=hash, hash=1, algo=ror13, ordinal=3, module=2, module_enc=ascii",
])
def test_format_round_trip(line):
    spec = parse_extra_resolver(line)
    assert parse_extra_resolver(format_extra_resolver(spec)) == spec


def test_format_keeps_the_ordinal_and_module_encoding_of_hash_resolvers():
    spec = parse_extra_resolver("name=h, role=hash, hash=1, algo=ror13, ordinal=3, module=2, module_enc=ascii")
    assert (spec.ordinal_index, spec.module_index, spec.module_encoding) == (2, 1, "ascii")
    text = format_extra_resolver(spec)
    assert "ordinal=3" in text and "module_enc=ascii" in text
    assert parse_extra_resolver(text) == spec


def test_address_bound_definitions_with_the_same_name_are_all_kept():
    specs, errors = parse_extra_resolvers(["name=resolve, addr=0x1000, arg=1", "name=resolve, addr=0x2000, arg=2"])
    assert not errors and len(specs) == 2
    assert sorted(spec.address for spec in specs.values()) == [0x1000, 0x2000]
    assert lookup_spec("resolve", specs).address == 0x1000  # a lookup by name finds the first one
    # the same address again replaces its own entry
    again, errors = parse_extra_resolvers(["name=resolve, addr=0x1000, arg=1", "name=resolve, addr=0x2000, arg=2",
                                           "name=resolve, addr=0x2000, arg=1"])
    assert len(again) == 2 and [spec.name_index for spec in again.values() if spec.address == 0x2000] == [0]
    # a later definition without an address still replaces an earlier one, and says so
    replaced, errors = parse_extra_resolvers(["name=resolve, addr=0x1000, arg=1", "name=resolve, arg=2"])
    assert len(replaced) == 1 and replaced["resolve"].address is None
    assert errors == ["the later definition of resolve replaces an earlier one"]
    same, errors = parse_extra_resolvers(["my_gpa", "my_gpa"])  # repeating a definition is not an error
    assert len(same) == 1 and not errors


def test_format_round_trip_for_destructor_names():
    spec = ResolverSpec("Holder::~Holder", ROLE_RESOLVE, 1, 0, allows_ordinal=True)
    assert parse_extra_resolver(format_extra_resolver(spec)) == spec


def test_parse_many_keeps_good_entries():
    specs, errors = parse_extra_resolvers(["name=Loader::Resolve, arg=2", "name=f, bogus=1", "plain"])
    assert sorted(specs) == ["Loader::Resolve", "plain"] and len(errors) == 1


def test_spec_validation_for_new_fields():
    hashing = HashSpec("ror13")
    for bad in (dict(module_encoding="x"), dict(hashing="ror13", hash_index=2),
                dict(hashing=hashing), dict(hash_index=2), dict(pseudo_handles="win"), dict(result="x"),
                dict(address=-1), dict(address=True), dict(role=ROLE_FORWARD, name_index=None),
                dict(name_index=None)):
        values = dict(name="Resolve", role=ROLE_RESOLVE, name_index=1)
        values.update(bad)
        with pytest.raises(ValueError):
            ResolverSpec(**values)
    with pytest.raises(ValueError, match="resolve spec with a hash"):
        ResolverSpec("Load", ROLE_LOAD, 0, hashing=hashing, hash_index=1)
    assert ResolverSpec("ByHash", ROLE_RESOLVE, None, hashing=hashing, hash_index=0).name_index is None


@pytest.mark.parametrize("name,role,name_index,module_index,out_index", [
    ("RtlFindExportedRoutineByName", ROLE_RESOLVE, 1, 0, None),
    ("dlmopen", ROLE_LOAD, 1, None, None),
    ("android_dlopen_ext", ROLE_LOAD, 0, None, None),
    ("wglGetProcAddress", ROLE_RESOLVE, 0, None, None),
    ("glXGetProcAddressARB", ROLE_RESOLVE, 0, None, None),
    ("eglGetProcAddress", ROLE_RESOLVE, 0, None, None),
    ("SDL_GL_GetProcAddress", ROLE_RESOLVE, 0, None, None),
    ("vkGetInstanceProcAddr", ROLE_RESOLVE, 1, None, None),
    ("vkGetDeviceProcAddr", ROLE_RESOLVE, 1, None, None),
    ("SDL_LoadObject", ROLE_LOAD, 0, None, None),
    ("SDL_LoadFunction", ROLE_RESOLVE, 1, 0, None),
    ("g_module_open", ROLE_LOAD, 0, None, None),
    ("g_module_symbol", ROLE_RESOLVE, 1, 0, 2),
    ("uv_dlopen", ROLE_LOAD, 0, None, 1),
    ("uv_dlsym", ROLE_RESOLVE, 1, 0, 2),
    ("lt_dlopen", ROLE_LOAD, 0, None, None),
    ("lt_dlopenext", ROLE_LOAD, 0, None, None),
    ("lt_dlsym", ROLE_RESOLVE, 1, 0, None),
    ("NSAddImage", ROLE_LOAD, 0, None, None),
    ("NSLookupSymbolInImage", ROLE_RESOLVE, 1, 0, None),
    ("NSLookupAndBindSymbol", ROLE_RESOLVE, 0, None, None),
    ("NSAddressOfSymbol", ROLE_FORWARD, 0, None, None),
    ("CFBundleGetFunctionPointerForName", ROLE_RESOLVE, 1, 0, None),
    ("CFBundleGetBundleWithIdentifier", ROLE_LOAD, 0, None, None),
])
def test_new_catalog_entries(name, role, name_index, module_index, out_index):
    spec = lookup_spec(name)
    assert spec is not None and (spec.role, spec.name_index, spec.module_index, spec.out_index) == \
        (role, name_index, module_index, out_index)


def test_catalog_flags():
    assert lookup_spec("dlsym").pseudo_handles == PSEUDO_DL and lookup_spec("dlvsym").pseudo_handles == PSEUDO_DL
    assert lookup_spec("GetProcAddress").pseudo_handles == ""
    assert lookup_spec("NSLookupSymbolInImage").result == RESULT_SYMBOL
    assert lookup_spec("CFBundleGetFunctionPointerForName").encoding == ENC_CFSTRING
    assert lookup_spec("vkGetInstanceProcAddr").fixed_module == "vulkan"
    assert len({spec.name for spec in BUILTIN_SPECS}) == len(BUILTIN_SPECS)
