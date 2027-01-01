"""Read-only capability verification for a locally supplied CPA runtime.

The descriptor is an operator supplied declaration, not a publisher signature.
Hashes bind schema extensions and portable copies to the same local artifact.
No binary is executed and no network transport is used here.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import platform
import re
import tempfile
from types import MappingProxyType, SimpleNamespace
from typing import Mapping
from urllib.parse import urlsplit


MAX_DESCRIPTOR_BYTES = 1024 * 1024
SOURCE_REPO = "router-for-me/CLIProxyAPI"
CAPABILITIES = {
    "native-responses": {"section": "codex-api-key", "type": "bool"},
    "native-messages": {"section": "claude-api-key", "type": "bool"},
    "native-gemini": {"section": "gemini-api-key", "type": "bool"},
    "native-openai-chat": {"section": "openai-compatibility", "type": "bool"},
    "native-websockets": {"section": "codex-api-key", "type": "bool"},
    "native-http-route": {"section": "claude-api-key", "type": "*NativeHTTPRouteConfig"},
}
REQUIRED_CAPABILITIES = frozenset({"native-responses"})
CAPABILITY_FIELDS = {
    "native-responses": {"native-header-defaults": "map[string]string"},
    "native-messages": {"native-header-defaults": "map[string]string"},
    "native-gemini": {"native-header-defaults": "map[string]string"},
    "native-openai-chat": {"native-header-defaults": "map[string]string"},
    "native-websockets": {"native-websocket-route": "*NativeWebsocketRouteConfig"},
    "native-http-route": {},
}
CAPABILITY_STRUCTS = {
    "native-http-route": {
        "NativeHTTPRouteConfig": {"id": "string", "grants": "[]NativeHTTPGrant"},
        "NativeHTTPGrant": {"provider": "string", "principal-sha256": "string"},
    },
    "native-websockets": {
        "NativeWebsocketRouteConfig": {"id": "string", "mode": "string", "grants": "[]NativeWebsocketGrant"},
        "NativeWebsocketGrant": {"provider": "string", "principal-sha256": "string", "allow-opaque": "bool"},
    },
}
_PROVIDER_ROOTS = {
    "claude-api-key": ("ClaudeKey", "ClaudeModel", "claude"),
    "codex-api-key": ("CodexKey", "CodexModel", "codex"),
    "gemini-api-key": ("GeminiKey", "GeminiModel", "gemini"),
    "openai-compatibility": ("OpenAICompatibility", "OpenAICompatibilityModel", "openai"),
}
_SCHEMA_REQUIRED = {"config_structs", "section_fields", "section_field_types", "model_entry_fields",
                    "openai_key_entry_fields", "credential_weight_max", "proxy_schemes"}
_SCHEMA_OPTIONAL = {"fingerprint_profiles", "cloak_modes", "rse_actions"}


class RuntimeContractError(ValueError):
    """A credential-safe contract, artifact, or export failure."""


@dataclass(frozen=True)
class VerifiedArtifact:
    path: Path
    sha256: str
    os: str
    arch: str


@dataclass(frozen=True)
class VerifiedRuntimeContract:
    descriptor_path: Path
    source_repo: str
    source_commit: str
    capabilities: Mapping[str, Mapping[str, str]]
    artifacts: tuple[VerifiedArtifact, ...]
    schema_version: int = 1
    server_schema_json: str | None = None


@dataclass(frozen=True)
class PreparedRouteManifest:
    path: Path
    data: bytes
    previous_sha256: str | None
    kind: str = "websocket"


def _supported_capabilities(capabilities) -> bool:
    """The registry recognizes names; only a descriptor can authorize them."""
    if not isinstance(capabilities, Mapping) or not REQUIRED_CAPABILITIES <= set(capabilities):
        return False
    return all(name in CAPABILITIES and declaration == CAPABILITIES[name]
               for name, declaration in capabilities.items())


def _withdraw_private_fields(structs, fields, types) -> None:
    """Public discovery, including nested structs, cannot grant private flags."""
    private = set(CAPABILITIES) | {name for fields in CAPABILITY_FIELDS.values() for name in fields}
    for name, declaration in list(structs.items()):
        structs[name] = {field: kind for field, kind in declaration.items() if field not in private}
    for section, names in list(fields.items()):
        fields[section] = set(names) - private
    for section, declaration in list(types.items()):
        types[section] = {field: kind for field, kind in declaration.items() if field not in private}
    for definitions in CAPABILITY_STRUCTS.values():
        for name in definitions:
            structs.pop(name, None)


def _validate_capability_dependencies(capabilities, schema) -> None:
    """A new transport requires its actual executable's complete route graph."""
    if "native-http-route" in capabilities and "native-messages" not in capabilities:
        raise RuntimeContractError("Native HTTP routes require the verified native Messages capability")
    for name, dependencies in CAPABILITY_STRUCTS.items():
        if name not in capabilities:
            continue
        if schema is None:
            raise RuntimeContractError("Runtime capability requires a version 2 server schema")
        section = CAPABILITIES[name]["section"]
        root = _PROVIDER_ROOTS[section][0]
        structs = schema["config_structs"]
        required = {name: CAPABILITIES[name]["type"], **CAPABILITY_FIELDS[name]}
        if (any(structs.get(root, {}).get(field) != kind for field, kind in required.items())
                or any(structs.get(kind) != fields for kind, fields in dependencies.items())):
            raise RuntimeContractError("Runtime capability has missing or unsupported route dependencies")


def _overlay_capabilities(structs, fields, types, capabilities, server_schema=None) -> None:
    _validate_capability_dependencies(capabilities, server_schema)
    for name, declaration in capabilities.items():
        section = declaration["section"]
        root = _PROVIDER_ROOTS[section][0]
        structs[root] = {**structs.get(root, {}), name: declaration["type"]}
        fields[section] = set(fields.get(section, ())) | {name}
        types[section] = {**types.get(section, {}), name: declaration["type"]}
        for field, kind in CAPABILITY_FIELDS.get(name, {}).items():
            # A bool capability alone cannot grant a later extension field to
            # an older binary; it must occur in that binary's verified schema.
            target = (server_schema or {}).get("config_structs", {}).get(root, {})
            if target.get(field) == kind:
                structs[root][field] = kind
                fields[section].add(field)
                types[section][field] = kind
        for dependency in CAPABILITY_STRUCTS.get(name, {}):
            structs[dependency] = dict(server_schema["config_structs"][dependency])


def validate_server_schema(schema) -> str:
    """Validate and canonically serialize a complete target provider schema.

    Unrelated global structs may name external SDK types. Only the reachable
    provider/model/key graph must be fully described by this snapshot.
    """
    invalid = "Runtime server schema is incomplete, inconsistent, or unsupported"
    try:
        data = json.loads(json.dumps(schema, allow_nan=False))
        if (not isinstance(data, dict) or not _SCHEMA_REQUIRED <= set(data)
                or set(data) - _SCHEMA_REQUIRED - _SCHEMA_OPTIONAL):
            raise ValueError
        structs = data["config_structs"]
        if not isinstance(structs, dict) or not structs:
            raise ValueError
        for name, fields in structs.items():
            if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?", name)
                    or not isinstance(fields, dict)):
                raise ValueError
            for field, kind in fields.items():
                if (not isinstance(field, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]*", field)
                        or not isinstance(kind, str) or not kind.strip() or len(kind) > 256
                        or any(ord(char) < 32 for char in kind)):
                    raise ValueError
                fields[field] = kind.strip().replace("interface {}", "interface{}")

        def names(value):
            if (not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value)
                    or len(value) != len(set(value))):
                raise ValueError
            return set(value)

        sections, types, models = (data[key] for key in ("section_fields", "section_field_types", "model_entry_fields"))
        if (not isinstance(sections, dict) or set(sections) != set(_PROVIDER_ROOTS)
                or not isinstance(types, dict) or set(types) != set(_PROVIDER_ROOTS)
                or not isinstance(models, dict) or set(models) != {root[2] for root in _PROVIDER_ROOTS.values()}):
            raise ValueError
        roots = {"OpenAICompatibilityAPIKey"}
        for section, (provider, model, kind) in _PROVIDER_ROOTS.items():
            roots.update((provider, model))
            if provider not in structs or model not in structs or not isinstance(types[section], dict):
                raise ValueError
            normalized_types = {field: value.strip().replace("interface {}", "interface{}")
                                for field, value in types[section].items() if isinstance(value, str)}
            if names(sections[section]) != set(structs[provider]) or normalized_types != structs[provider] or len(normalized_types) != len(types[section]):
                raise ValueError
            types[section] = normalized_types
            required = "name" if section == "openai-compatibility" else "api-key"
            if (structs[provider].get(required) != "string" or structs[provider].get("base-url") != "string"
                    or structs[provider].get("models") != "[]" + model
                    or structs[model].get("name") != "string" or names(models[kind]) != set(structs[model])):
                raise ValueError
        if ("OpenAICompatibilityAPIKey" not in structs
                or structs["OpenAICompatibilityAPIKey"].get("api-key") != "string"
                or structs["OpenAICompatibility"].get("api-key-entries") != "[]OpenAICompatibilityAPIKey"
                or names(data["openai_key_entry_fields"]) != set(structs["OpenAICompatibilityAPIKey"])):
            raise ValueError
        for declaration in structs.values():
            if any(field in CAPABILITIES and kind != CAPABILITIES[field]["type"]
                   for field, kind in declaration.items()):
                raise ValueError
            if any(field in declaration and declaration[field] != kind
                   for fields in CAPABILITY_FIELDS.values() for field, kind in fields.items()):
                raise ValueError
        visited = set()

        def visit(kind, depth=0):
            if depth > 64:
                raise ValueError
            if kind.startswith("*"):
                return visit(kind[1:], depth + 1)
            if kind.startswith("[]"):
                return visit(kind[2:], depth + 1)
            if kind.startswith("map[string]"):
                return visit(kind[len("map[string]"):], depth + 1)
            if kind in {"bool", "string", "float32", "float64", "byte", "rune", "uintptr", "any", "interface{}"} or re.fullmatch(r"u?int(?:8|16|32|64)?", kind):
                return
            if kind not in structs:
                raise ValueError
            if kind in visited:
                return
            visited.add(kind)
            for child in structs[kind].values():
                visit(child, depth + 1)

        for root in roots:
            visit(root)
        maximum = data["credential_weight_max"]
        if type(maximum) is not int or not 0 < maximum <= (1 << 63) - 1:
            raise ValueError
        schemes = data["proxy_schemes"]
        if not names(schemes) or any(not re.fullmatch(r"[a-z][a-z0-9+.-]*", value) for value in schemes):
            raise ValueError
        for name in _SCHEMA_OPTIONAL & set(data):
            values = data[name]
            if (not isinstance(values, list) or not values or any(not isinstance(value, str) for value in values)
                    or len(values) != len(set(values))):
                raise ValueError
        return json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, KeyError, RecursionError, OverflowError):
        raise RuntimeContractError(invalid) from None


def _verified_server_schema(contract):
    if type(contract.schema_version) is not int or contract.schema_version not in (1, 2):
        raise RuntimeContractError("Runtime contract schema version is invalid")
    if contract.schema_version == 1:
        if contract.server_schema_json is not None:
            raise RuntimeContractError("Legacy runtime contract cannot contain a server schema")
        _validate_capability_dependencies(contract.capabilities, None)
        return None
    if not isinstance(contract.server_schema_json, str):
        raise RuntimeContractError("Runtime contract requires its immutable server schema")
    try:
        data = json.loads(contract.server_schema_json, object_pairs_hook=_unique_mapping)
    except (ValueError, TypeError, RecursionError):
        raise RuntimeContractError("Runtime server schema is invalid") from None
    if validate_server_schema(data) != contract.server_schema_json:
        raise RuntimeContractError("Runtime server schema is not a verified canonical snapshot")
    _validate_capability_dependencies(contract.capabilities, data)
    return data


def _current_platform():
    os_name = {"windows": "windows", "linux": "linux", "darwin": "darwin"}.get(platform.system().lower())
    machine = platform.machine().lower()
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64",
            "x86": "386", "i386": "386", "i686": "386"}.get(machine)
    if not os_name or not arch:
        raise RuntimeContractError("Runtime contract does not support this platform")
    return os_name, arch


def _unique_mapping(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RuntimeContractError("Runtime contract contains duplicate JSON fields")
        result[key] = value
    return result


def _digest(path):
    try:
        if not path.is_file():
            raise RuntimeContractError("Runtime artifact must be an existing file")
        digest = hashlib.sha256()
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()
    except OSError:
        raise RuntimeContractError("Runtime artifact could not be read") from None


def _artifact_path(root, value):
    if (not isinstance(value, str) or not value or "\x00" in value
            or PureWindowsPath(value).drive or PureWindowsPath(value).root
            or Path(value).is_absolute() or ".." in re.split(r"[\\/]", value)):
        raise RuntimeContractError("Runtime artifact path must remain relative to its descriptor")
    path = root.joinpath(*re.split(r"[\\/]", value))
    if path.name.lower() != "cpa-native.exe":
        raise RuntimeContractError("Runtime artifact must name CPA-native.exe")
    try:
        resolved = path.resolve()
    except (OSError, ValueError):
        raise RuntimeContractError("Runtime artifact path could not be resolved") from None
    if not resolved.is_relative_to(root):
        raise RuntimeContractError("Runtime artifact path escapes its descriptor directory")
    return resolved


def load_verified_contract(path) -> VerifiedRuntimeContract:
    """Read a small descriptor and verify its declared current-platform binary."""
    try:
        descriptor = Path(path).resolve()
        with descriptor.open("rb") as source:
            raw = source.read(MAX_DESCRIPTOR_BYTES + 1)
        if len(raw) > MAX_DESCRIPTOR_BYTES:
            raise RuntimeContractError("Runtime contract exceeds the size limit")
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_mapping)
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        if isinstance(exc, RuntimeContractError):
            raise
        raise RuntimeContractError("Runtime contract is missing or is not valid JSON") from None
    if (not isinstance(data, dict) or type(data.get("schema_version")) is not int
            or data["schema_version"] not in (1, 2)):
        raise RuntimeContractError("Runtime contract requires schema_version 1 or 2")
    version = data["schema_version"]
    fields = {"schema_version", "source_repo", "source_commit", "capabilities", "artifacts"}
    if version == 2:
        fields.add("server_schema")
    if set(data) != fields:
        raise RuntimeContractError("Runtime contract fields do not match its schema version")
    server_schema_json = validate_server_schema(data["server_schema"]) if version == 2 else None
    commit = data["source_commit"]
    if (data["source_repo"] != SOURCE_REPO or not isinstance(commit, str)
            or not re.fullmatch(r"[0-9a-fA-F]{40}", commit)):
        raise RuntimeContractError("Runtime contract source identity is invalid")
    if not _supported_capabilities(data["capabilities"]):
        raise RuntimeContractError("Runtime contract declares unsupported capabilities")
    _validate_capability_dependencies(data["capabilities"],
                                      json.loads(server_schema_json) if server_schema_json else None)
    records = data["artifacts"]
    if not isinstance(records, list) or not records or len(records) > 16:
        raise RuntimeContractError("Runtime contract requires artifact records")
    os_name, arch = _current_platform()
    verified = []
    seen = set()
    for record in records:
        if not isinstance(record, dict) or set(record) != {"path", "sha256", "os", "arch"}:
            raise RuntimeContractError("Runtime artifact record has invalid fields")
        digest = record["sha256"]
        if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest)
                or record["os"] not in ("windows", "linux", "darwin")
                or record["arch"] not in ("amd64", "arm64", "386")):
            raise RuntimeContractError("Runtime artifact identity is invalid")
        artifact_path = _artifact_path(descriptor.parent, record["path"])
        identity = (record["os"], record["arch"], artifact_path)
        if identity in seen:
            raise RuntimeContractError("Runtime artifact records are duplicated")
        seen.add(identity)
        if (record["os"], record["arch"]) == (os_name, arch):
            if _digest(artifact_path) != digest.lower():
                raise RuntimeContractError("Runtime artifact SHA-256 verification failed")
            verified.append(VerifiedArtifact(artifact_path, digest.lower(), os_name, arch))
    if not verified:
        raise RuntimeContractError("Runtime contract has no verified artifact for this platform")
    capabilities = MappingProxyType({name: MappingProxyType(dict(value))
                                     for name, value in data["capabilities"].items()})
    return VerifiedRuntimeContract(descriptor, SOURCE_REPO, commit.lower(), capabilities, tuple(verified), version, server_schema_json)


def _reverify(contract):
    if (not isinstance(contract, VerifiedRuntimeContract) or contract.source_repo != SOURCE_REPO
            or not isinstance(contract.source_commit, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", contract.source_commit)
            or not _supported_capabilities(contract.capabilities) or not contract.artifacts):
        raise RuntimeContractError("A verified runtime contract is required")
    _verified_server_schema(contract)
    current = _current_platform()
    for artifact in contract.artifacts:
        try:
            resolved = artifact.path.resolve()
        except (OSError, ValueError):
            raise RuntimeContractError("Runtime artifact changed after contract verification") from None
        if ((artifact.os, artifact.arch) != current
                or resolved != artifact.path
                or not resolved.is_relative_to(contract.descriptor_path.parent)
                or artifact.path.name.lower() != "cpa-native.exe"
                or _digest(artifact.path) != artifact.sha256):
            raise RuntimeContractError("Runtime artifact changed after contract verification")


def validate_output_schema(core, contract: VerifiedRuntimeContract, document) -> None:
    """Reject emitted provider data that the exact verified binary cannot honor."""
    _reverify(contract)
    schema = _verified_server_schema(contract)
    if schema is None:
        raise RuntimeContractError("Generation requires a schema_version 2 runtime contract with server_schema")
    structs = schema["config_structs"]
    fields = {section: set(names) for section, names in schema["section_fields"].items()}
    types = schema["section_field_types"]
    # A source snapshot may contain a private field from a newer patched tree;
    # only the actual declared executable capabilities can authorize its use.
    # These fresh mappings are isolated from public policy and immutable JSON.
    target_schema = json.loads(contract.server_schema_json)
    _withdraw_private_fields(structs, fields, types)
    _overlay_capabilities(structs, fields, types, contract.capabilities, target_schema)
    policy = SimpleNamespace(CONFIG_STRUCTS=structs, SECTION_FIELDS=fields, SECTION_FIELD_TYPES=types,
                             TYPE_TO_SECTION={root[2]: section for section, root in _PROVIDER_ROOTS.items()})
    integrity = core._integrity_module()
    try:
        if not isinstance(document, dict):
            raise ValueError
        for section in _PROVIDER_ROOTS:
            entries = document.get(section)
            if entries is not None and not isinstance(entries, list):
                raise ValueError
            for entry in entries or []:
                if not isinstance(entry, dict) or set(entry) - fields[section]:
                    raise ValueError
        # Unknown top-level provider fields have been rejected above; every
        # remaining field has a target type and recursively checks nested fields.
        integrity.validate_schema(policy, document)

        def constraints(entry):
            weight = entry.get("weight")
            if weight is not None and weight > schema["credential_weight_max"]:
                raise ValueError
            if 'proxy-url' in entry:
                integrity.validate_proxy_url_value(entry['proxy-url'], 'proxy-url', schemes=schema['proxy_schemes'])

        constraints(document)
        for section in _PROVIDER_ROOTS:
            for entry in document.get(section) or []:
                constraints(entry)
                for key in entry.get("api-key-entries") or []:
                    constraints(key)
                for field, option, values in (("fingerprint-profile", "fingerprint_profiles", None),
                                              ("cloak", "cloak_modes", "mode")):
                    value = entry.get(field)
                    if option in schema and value is not None:
                        value = value.get(values, "auto") if values else value
                        if value.strip().lower() not in schema[option]:
                            raise ValueError
                if "rse_actions" in schema:
                    for rule in entry.get("request-scoped-errors") or []:
                        if rule.get("action") not in schema["rse_actions"]:
                            raise ValueError
    except (integrity.ConfigError, TypeError, ValueError, AttributeError, RecursionError):
        raise RuntimeContractError("Output fields, types, or values are unsupported by the verified runtime server schema") from None


def clear_core_schema(core) -> None:
    """Withdraw the reserved capability before every generation or source refresh."""
    previous = getattr(core, "_RUNTIME_SCHEMA_PREVIOUS", None)
    # Accept the previous single-capability in-process state when a caller
    # upgrades this module without reconstructing its policy object.
    if isinstance(previous, tuple):
        previous = {"codex-api-key": previous}
    if previous is not None:
        for section, values in previous.items():
            root = _PROVIDER_ROOTS[section][0]
            for mapping, key, value in ((core.SECTION_FIELDS, section, values[0]),
                                        (core.SECTION_FIELD_TYPES, section, values[1]),
                                        (core.CONFIG_STRUCTS, root, values[2])):
                if value is None:
                    mapping.pop(key, None)
                else:
                    mapping[key] = value
    core._RUNTIME_SCHEMA_PREVIOUS = None
    _withdraw_private_fields(core.CONFIG_STRUCTS, core.SECTION_FIELDS, core.SECTION_FIELD_TYPES)


def apply_core_schema(core, contract: VerifiedRuntimeContract) -> None:
    """Add only actual declared capabilities after their binary has verified."""
    _reverify(contract)
    clear_core_schema(core)
    previous = {}
    for declaration in contract.capabilities.values():
        section = declaration["section"]
        root = _PROVIDER_ROOTS[section][0]
        previous[section] = (
            set(core.SECTION_FIELDS[section]) if section in core.SECTION_FIELDS else None,
            dict(core.SECTION_FIELD_TYPES[section]) if section in core.SECTION_FIELD_TYPES else None,
            dict(core.CONFIG_STRUCTS[root]) if root in core.CONFIG_STRUCTS else None)
    core._RUNTIME_SCHEMA_PREVIOUS = previous
    _overlay_capabilities(core.CONFIG_STRUCTS, core.SECTION_FIELDS, core.SECTION_FIELD_TYPES,
                          contract.capabilities, _verified_server_schema(contract))


def _path_identity(path):
    try:
        return os.path.normcase(os.path.realpath(path))
    except (OSError, ValueError):
        raise RuntimeContractError("Runtime delivery path could not be resolved") from None


def _reject_reserved(target, reserved_paths):
    identity = _path_identity(target)
    for path in reserved_paths:
        same = identity == _path_identity(path)
        try:
            same = same or (os.path.exists(target) and os.path.exists(path) and os.path.samefile(target, path))
        except (OSError, ValueError):
            raise RuntimeContractError("Runtime delivery destination could not be compared with a protected path") from None
        if same:
            raise RuntimeContractError("Runtime delivery destination conflicts with a protected input or output")


def _check_export_target(artifact, target, reserved_paths):
    _reject_reserved(target, reserved_paths)
    if target.is_symlink() or (target.exists() and (not target.is_file() or _digest(target) != artifact.sha256)):
        raise RuntimeContractError("Runtime export destination already has different contents")


def _export_targets(contract, output_dir, reserved_paths=()):
    _reverify(contract)
    output = Path(output_dir)
    protected = [contract.descriptor_path, *(artifact.path for artifact in contract.artifacts), *reserved_paths]
    targets = [(artifact, output / f"CPA-native-{artifact.sha256[:12]}.exe") for artifact in contract.artifacts]
    for artifact, target in targets:
        _check_export_target(artifact, target, protected)
    return targets


def export_runtime(contract: VerifiedRuntimeContract, output_dir, reserved_paths=()) -> list[Path]:
    """Copy verified artifacts beside an output without replacing existing data."""
    output = Path(output_dir)
    reserved_paths = tuple(reserved_paths)
    try:
        targets = _export_targets(contract, output, reserved_paths)
        protected = [contract.descriptor_path, *(artifact.path for artifact in contract.artifacts), *reserved_paths]
        output.mkdir(parents=True, exist_ok=True)
        for artifact, target in targets:
            if target.exists():
                # Another invocation may have created the destination since
                # preflight; only reuse bytes verified at this actual branch.
                _check_export_target(artifact, target, protected)
                continue
            created = False
            try:
                with artifact.path.open("rb") as source, target.open("xb") as destination:
                    created = True
                    digest = hashlib.sha256()
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        destination.write(block)
                        digest.update(block)
                if digest.hexdigest() != artifact.sha256:
                    raise RuntimeContractError("Runtime artifact changed during export")
            except (OSError, RuntimeContractError):
                if created:
                    target.unlink(missing_ok=True)
                raise
    except OSError:
        raise RuntimeContractError("Runtime export could not copy its verified artifact") from None
    return [target for _, target in targets]


def prepare_runtime_export(contract: VerifiedRuntimeContract, output_dir, reserved_paths=()) -> list[Path]:
    """Preflight every runtime output, including for a dry run, without writes."""
    return [target for _, target in _export_targets(contract, output_dir, reserved_paths)]


_ROUTE_MANIFEST_GENERATOR = "cpa-injector-native-websocket-routes/v1"
_ROUTE_MANIFEST_GENERATORS = {"websocket": _ROUTE_MANIFEST_GENERATOR,
                              "http": "cpa-injector-native-http-routes/v1"}
_MAX_ROUTE_MANIFEST_BYTES = 8 * 1024 * 1024


def _manifest_generator(kind):
    if not isinstance(kind, str) or kind not in _ROUTE_MANIFEST_GENERATORS:
        raise RuntimeContractError("Native route inventory kind is unsupported")
    return _ROUTE_MANIFEST_GENERATORS[kind]


def _manifest_payload(manifest, *, kind="websocket"):
    _manifest_generator(kind)
    invalid = "Native WebSocket route inventory has an unsupported complete schema"
    if (not isinstance(manifest, dict) or set(manifest) != {"schema-version", "routes"}
            or type(manifest["schema-version"]) is not int or manifest["schema-version"] != 1
            or not isinstance(manifest["routes"], list)):
        raise RuntimeContractError(invalid)
    seen = set()
    for route in manifest["routes"]:
        expected = ({"id", "base-path", "mode", "prefix", "model-ids"} if kind == "websocket" else
                    {"id", "protocol", "base-path", "api-base-path", "prefix", "model-ids"})
        if (not isinstance(route, dict) or set(route) != expected
                or not isinstance(route["id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{22,128}", route["id"])
                or route["id"] in seen or not isinstance(route["prefix"], str)
                or not isinstance(route["model-ids"], list)
                or any(not isinstance(model, str) or not model for model in route["model-ids"])
                or len(route["model-ids"]) != len(set(route["model-ids"]))):
            raise RuntimeContractError(invalid)
        if kind == "websocket":
            if (route["base-path"] != "/native/" + route["id"] + "/v1"
                    or route["mode"] not in ("auto", "opaque", "framed")):
                raise RuntimeContractError(invalid)
        elif (route["protocol"] != "claude-messages"
                or route["base-path"] != "/native/" + route["id"]
                or route["api-base-path"] != route["base-path"] + "/v1"):
            raise RuntimeContractError(invalid)
        seen.add(route["id"])
        if any(any(ord(char) < 32 or ord(char) == 127 for char in value)
               or any(token in value for token in ("://", "?", "#", "@", "%"))
               for value in [route["prefix"], *route["model-ids"]]):
            raise RuntimeContractError(invalid)
    try:
        return json.dumps(manifest, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise RuntimeContractError(invalid) from None


def _owned_route_manifest_digest(raw, *, kind="websocket"):
    try:
        if not isinstance(raw, bytes) or len(raw) > _MAX_ROUTE_MANIFEST_BYTES:
            raise ValueError
        prior = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_mapping)
        if (not isinstance(prior, dict) or set(prior) != {"schema-version", "routes", "generator", "sha256"}
                or prior["generator"] != _manifest_generator(kind)):
            raise ValueError
        payload = {key: prior[key] for key in ("schema-version", "routes")}
        if prior["sha256"] != hashlib.sha256(_manifest_payload(payload, kind=kind)).hexdigest():
            raise ValueError
        return hashlib.sha256(raw).hexdigest()
    except (TypeError, ValueError, UnicodeError, RecursionError, RuntimeContractError):
        raise RuntimeContractError("Native WebSocket route inventory destination contains unowned or modified data") from None


def _read_owned_route_manifest(path, *, kind="websocket"):
    """A complete content digest distinguishes refreshable output from user data."""
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise RuntimeContractError("Native WebSocket route inventory destination is not a regular file")
    if not path.exists():
        return None
    try:
        with path.open("rb") as source:
            raw = source.read(_MAX_ROUTE_MANIFEST_BYTES + 1)
    except OSError:
        raise RuntimeContractError("Native WebSocket route inventory destination could not be verified") from None
    return _owned_route_manifest_digest(raw, kind=kind)


def prepare_route_manifest(path, manifest, reserved_paths=(), *, kind="websocket") -> PreparedRouteManifest:
    """Validate all inventory bytes and ownership before any deployment write."""
    target = Path(path)
    _reject_reserved(target, reserved_paths)
    payload = _manifest_payload(manifest, kind=kind)
    envelope = {**manifest, "generator": _manifest_generator(kind),
                "sha256": hashlib.sha256(payload).hexdigest()}
    data = (json.dumps(envelope, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(data) > _MAX_ROUTE_MANIFEST_BYTES:
        raise RuntimeContractError("Native WebSocket route inventory exceeds its output size limit")
    return PreparedRouteManifest(target, data, _read_owned_route_manifest(target, kind=kind), kind)


def write_route_manifest(prepared: PreparedRouteManifest, reserved_paths=()) -> Path:
    """Refresh only the exact preflighted inventory; never replace user data."""
    if (not isinstance(prepared, PreparedRouteManifest) or not isinstance(prepared.path, Path)
            or (prepared.previous_sha256 is not None and (not isinstance(prepared.previous_sha256, str)
                or not re.fullmatch(r"[0-9a-f]{64}", prepared.previous_sha256)))):
        raise RuntimeContractError("A prepared native WebSocket route inventory is required")
    _owned_route_manifest_digest(prepared.data, kind=prepared.kind)
    target = prepared.path
    _reject_reserved(target, reserved_paths)
    if _read_owned_route_manifest(target, kind=prepared.kind) != prepared.previous_sha256:
        raise RuntimeContractError("Native WebSocket route inventory destination changed after preflight")
    temporary = None
    try:
        if target.exists() and target.read_bytes() == prepared.data:
            return target
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="wb", dir=target.parent, prefix=".cpa-native-routes-", suffix=".tmp", delete=False) as destination:
            temporary = destination.name
            destination.write(prepared.data)
            destination.flush()
            os.fsync(destination.fileno())
        if _read_owned_route_manifest(target, kind=prepared.kind) != prepared.previous_sha256:
            raise RuntimeContractError("Native WebSocket route inventory destination changed during write")
        os.replace(temporary, target)
        return target
    except OSError:
        raise RuntimeContractError("Native WebSocket route inventory could not be written") from None
    finally:
        if temporary is not None:
            try:
                Path(temporary).unlink(missing_ok=True)
            except OSError:
                pass


def _check_launcher(path, data, reserved_paths=()):
    _reject_reserved(path, reserved_paths)
    try:
        if path.is_symlink() or (path.exists() and (not path.is_file()
                or path.stat().st_size != len(data) or path.read_bytes() != data)):
            raise RuntimeContractError("Runtime launcher destination already has different contents")
    except OSError:
        raise RuntimeContractError("Runtime launcher destination could not be verified") from None


def prepare_launcher(contract: VerifiedRuntimeContract, output_config, reserved_paths=()) -> tuple[Path, bytes]:
    """Validate a portable launcher and all runtime targets without writing files."""
    config = Path(output_config)
    protected = [config, *reserved_paths]
    targets = _export_targets(contract, config.parent, protected)
    protected.extend([contract.descriptor_path, *(artifact.path for artifact in contract.artifacts)])
    artifact, binary = targets[0]
    # Literal percent signs in a batch source must be doubled. Expansion of
    # %~dp0 happens once; its resulting directory is not expanded a second time.
    # Delayed expansion is disabled so exclamation marks also survive unchanged.
    name = config.name
    if not name or any(char in name for char in ('"', "\r", "\n", "\x00")):
        raise RuntimeContractError("Runtime launcher config filename is not safe for Windows CMD")
    escaped_name = name.replace("%", "%%")
    config_hash = hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
    launcher = config.parent / f"start-CPA-{artifact.sha256[:12]}-{config_hash}.cmd"
    text = "\r\n".join((
        "@echo off",
        "setlocal DisableDelayedExpansion",
        "chcp 65001 >nul",
        'pushd "%~dp0"',
        "if errorlevel 1 exit /b 1",
        f'"%~dp0{binary.name}" -config "%~dp0{escaped_name}"',
        'set "CPA_NATIVE_EXIT=%errorlevel%"',
        "popd",
        "endlocal & exit /b %CPA_NATIVE_EXIT%",
        "",
    ))
    data = text.encode("utf-8")
    _check_launcher(launcher, data, [*protected, *(target for _, target in targets)])
    return launcher, data


def write_launcher(path, data: bytes, reserved_paths=()) -> Path:
    """Create a prevalidated launcher exclusively, or reuse identical bytes."""
    path = Path(path)
    reserved_paths = tuple(reserved_paths)
    _check_launcher(path, data, reserved_paths)
    created = False
    try:
        if path.exists():
            _check_launcher(path, data, reserved_paths)
            return path
        with path.open("xb") as destination:
            created = True
            destination.write(data)
            destination.flush()
            os.fsync(destination.fileno())
    except OSError:
        if created:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        raise RuntimeContractError("Runtime launcher could not be written") from None
    return path
