"""Migrate a validated legacy CLIProxyAPI YAML document to the current V8 layout."""
from __future__ import annotations

import copy
import json
import re
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.scalarbool import ScalarBoolean


REPOSITORY = "router-for-me/CLIProxyAPI"
MAX_RELEASE_BYTES = 512 * 1024
MAX_SOURCE_BYTES = 2 * 1024 * 1024


class V8ExportError(ValueError):
    """The current official V8 converter contract could not be applied losslessly."""


def _fetch(url: str, limit: int) -> bytes:
    request = Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "cpa-injector"})
    try:
        with urlopen(request, timeout=25) as response:
            final = urlparse(response.geturl())
            if final.scheme != "https" or final.hostname not in {"api.github.com", "raw.githubusercontent.com"}:
                raise V8ExportError("official source redirected outside GitHub")
            payload = response.read(limit + 1)
    except V8ExportError:
        raise
    except (OSError, URLError, TimeoutError) as exc:
        raise V8ExportError("latest official CLIProxyAPI V8 source is unavailable (%s)" % type(exc).__name__) from None
    if len(payload) > limit:
        raise V8ExportError("latest official CLIProxyAPI V8 source exceeds the size limit")
    return payload


def fetch_latest_v8_source() -> tuple[str, str]:
    """Fetch the latest official release tag and its V8 layout converter source."""
    try:
        release = _fetch("https://api.github.com/repos/%s/releases/latest" % REPOSITORY, MAX_RELEASE_BYTES)
    except V8ExportError:
        request = Request(f"https://github.com/{REPOSITORY}/releases/latest", method="HEAD",
                          headers={"User-Agent": "cpa-injector"})
        try:
            with urlopen(request, timeout=25) as response:
                final = urlparse(response.geturl())
        except (OSError, URLError, TimeoutError) as exc:
            raise V8ExportError(f"official GitHub release redirect is unavailable ({type(exc).__name__})") from None
        prefix = f"/{REPOSITORY}/releases/tag/"
        if (final.scheme != "https" or final.netloc != "github.com" or final.query or final.fragment
                or not final.path.startswith(prefix)):
            raise V8ExportError("official GitHub release redirect does not identify a CLIProxyAPI release")
        tag = final.path[len(prefix):]
    else:
        try:
            tag = json.loads(release.decode("utf-8"))["tag_name"]
        except (UnicodeError, ValueError, KeyError, TypeError):
            raise V8ExportError("official CLIProxyAPI latest release metadata is invalid") from None
    if not isinstance(tag, str) or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise V8ExportError("official CLIProxyAPI latest release tag is unsupported")
    url = "https://raw.githubusercontent.com/%s/%s/internal/config/config_v8.go" % (REPOSITORY, tag)
    try:
        source = _fetch(url, MAX_SOURCE_BYTES).decode("utf-8")
    except UnicodeError:
        raise V8ExportError("official CLIProxyAPI V8 source is not UTF-8") from None
    # Newer CLIProxyAPI releases export these helpers (`GroupLegacyKeys`).
    # Accept both spellings so a source fetch does not fail on a cosmetic
    # exported-name change.
    if ("func buildV8Paths" not in source
            or not any(name in source for name in ("func groupLegacyKeys", "func GroupLegacyKeys"))):
        raise V8ExportError("official CLIProxyAPI V8 converter contract is not recognized")
    return tag, source


def _block(source: str, marker: str) -> str:
    start = source.find(marker)
    if start < 0:
        raise V8ExportError("official V8 source is missing a required mapping block")
    opening = source.find("{", start + len(marker))
    if opening < 0:
        raise V8ExportError("official V8 source has an invalid mapping block")
    depth = 0
    in_string = False
    escaped = False
    for index in range(opening, len(source)):
        char = source[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[opening + 1:index]
    raise V8ExportError("official V8 source has an unterminated mapping block")


def _mapping_pairs(source: str, marker: str) -> list[tuple[str, str]]:
    body = _block(source, marker)
    return [(match.group(1), match.group(2)) for match in re.finditer(
        r'\{\s*"([^"\\]+)"\s*,\s*"([^"\\]+)"\s*\}', body,
    )]


def _allowed_group_fields(source: str, shared_fields: set[str],
                          providers: list[str]) -> dict[str, list[str]]:
    """Parse IsAllowedV8GroupField's provider/field additions.

    The official helper starts with sharedKeyFields and adds a few
    provider-specific inheritable defaults.  Keep the parser deliberately
    narrow: accept only literal provider/field comparisons so a future source
    shape fails closed instead of silently mis-grouping a credential field.
    """
    allowed = {provider: set(shared_fields) for provider in providers}
    markers = ("func IsAllowedV8GroupField", "func isAllowedV8GroupField")
    marker = next((item for item in markers if item in source), None)
    if marker is None:
        return {provider: sorted(fields) for provider, fields in allowed.items()}
    body = _block(source, marker)
    for raw_line in body.splitlines():
        line = raw_line.split("//", 1)[0]
        fields = re.findall(r'field\s*==\s*"([^"\\]+)"', line)
        if not fields:
            continue
        matched_providers = re.findall(r'provider\s*==\s*"([^"\\]+)"', line)
        if not matched_providers:
            continue
        for provider in matched_providers:
            allowed.setdefault(provider, set(shared_fields)).update(fields)
    return {provider: sorted(fields) for provider, fields in allowed.items()}


def _contract(source: str) -> dict:
    families = _mapping_pairs(source, "var v8KeyFamilies")
    if not families:
        raise V8ExportError("official V8 source has no provider family mapping")

    # CredentialConfigPaths() is the authoritative table of legacy spellings
    # (claude, claude-code, codex, xai, ...) and their V8 destinations.  Keep
    # it first so reverse conversion prefers those canonical legacy roots over
    # historical V8-only aliases such as oauth.providers.*.
    credential_mappings = []
    if "func CredentialConfigPaths" in source:
        credential_mappings = _mapping_pairs(source, "func CredentialConfigPaths")
    v8_client_paths = _mapping_pairs(source, "var v8ClientPaths") if "var v8ClientPaths" in source else []
    v8_shared_paths = _mapping_pairs(source, "var v8SharedPaths") if "var v8SharedPaths" in source else []
    v8_shared_structs = (_mapping_pairs(source, "var v8SharedStructPaths")
                         if "var v8SharedStructPaths" in source else [])
    legacy_prefixes = (_mapping_pairs(source, "prefixes := []configPath")
                       if "prefixes := []configPath" in source else [])
    mappings = list(credential_mappings)
    for marker in (
        "var v8ClientPaths",
        "var v8SharedPaths",
        "var v8SharedStructPaths",
        "prefixes := []configPath",
    ):
        if marker in source:
            mappings.extend(_mapping_pairs(source, marker))
    unique_mappings = list(dict.fromkeys(mappings))
    if not unique_mappings:
        raise V8ExportError("official V8 source has no legacy configuration path mappings")

    shared = _block(source, "var sharedKeyFields")
    shared_fields = set(re.findall(r'"([^"\\]+)"\s*:\s*true', shared))
    providers = [provider for _legacy, provider in families]
    allowed_group_fields = _allowed_group_fields(source, shared_fields, providers)
    allowed = _block(source, "func v8AllowedRoots")
    roots = set(re.findall(r'"([^"\\]+)"\s*:\s*true', allowed))
    roots.update(path.split(".", 1)[0] for _old, path in unique_mappings)
    roots.update(("api-keys", "config-version"))
    allow_vertex_signatures = any(
        "allow-vertex-signatures" in allowed_group_fields.get(provider, ())
        for provider in ("gemini", "interactions"))
    return {"families": families, "mappings": unique_mappings, "shared_fields": shared_fields,
            "credential_mappings": credential_mappings,
            "legacy_mappings": list(dict.fromkeys(legacy_prefixes + credential_mappings)),
            "v8_client_paths": v8_client_paths,
            "v8_shared_paths": v8_shared_paths,
            "v8_shared_structs": v8_shared_structs,
            "allowed_roots": roots, "allow_vertex_signatures": allow_vertex_signatures,
            "allowed_group_fields": allowed_group_fields}


def _get_path(root, path: str):
    current = root
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return False, None
        current = current[part]
    return True, current


def _set_path(root, path: str, value) -> None:
    parts = path.split(".")
    current = root
    for part in parts[:-1]:
        if part not in current:
            current[part] = CommentedMap()
        existing = current[part]
        if not isinstance(existing, dict):
            raise V8ExportError("official V8 path conflicts with an existing scalar at " + path)
        current = existing
    current[parts[-1]] = value


def _delete_path(root, path: str) -> None:
    parts = path.split(".")
    current = root
    parents = []
    for part in parts[:-1]:
        if not isinstance(current, dict) or part not in current:
            return
        parents.append((current, part))
        current = current[part]
    if not isinstance(current, dict):
        return
    current.pop(parts[-1], None)
    for parent, key in reversed(parents):
        child = parent.get(key)
        if isinstance(child, dict) and not child:
            parent.pop(key, None)
        else:
            break


def _same_yaml_value(left, right) -> bool:
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_same_yaml_value(v, right[k]) for k, v in left.items())
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_same_yaml_value(a, b) for a, b in zip(left, right))
    if left != right:
        return False
    # Python treats true, 1 and 1.0 as equal, while YAML assigns distinct types.
    for kind in ((bool, ScalarBoolean), int, float):
        if isinstance(left, kind) != isinstance(right, kind):
            return False
    return True


def _merge_mapping(destination, source, path: str) -> None:
    for key, value in source.items():
        child_path = path + "." + str(key)
        if key not in destination:
            destination[key] = copy.deepcopy(value)
        elif isinstance(destination[key], dict) and isinstance(value, dict):
            _merge_mapping(destination[key], value, child_path)
        elif not _same_yaml_value(destination[key], value):
            raise V8ExportError("official V8 path migration conflict at " + child_path)


def _migrate_paths(document, mappings: list[tuple[str, str]]) -> None:
    for old_path, new_path in sorted(mappings, key=lambda pair: len(pair[0].split(".")), reverse=True):
        exists, value = _get_path(document, old_path)
        if not exists or old_path == new_path:
            continue
        destination_exists, destination = _get_path(document, new_path)
        if destination_exists:
            if isinstance(destination, dict) and isinstance(value, dict):
                _merge_mapping(destination, value, new_path)
            elif not _same_yaml_value(destination, value):
                raise V8ExportError("official V8 path migration conflict at " + new_path)
        _delete_path(document, old_path)
        if not destination_exists:
            _set_path(document, new_path, value)


def _provider_groups(document, contract: dict) -> None:
    v8_providers = CommentedMap()
    for legacy_section, provider in contract["families"]:
        if legacy_section not in document:
            continue
        entries = document.pop(legacy_section)
        if not isinstance(entries, list):
            raise V8ExportError("legacy provider section has an invalid list shape: " + legacy_section)
        groups = CommentedSeq()
        if isinstance(entries, CommentedSeq) and entries.ca.comment:
            groups.ca.comment = copy.deepcopy(entries.ca.comment)
        for index, entry in enumerate(entries, start=1):
            if not isinstance(entry, dict):
                raise V8ExportError("legacy provider section has a non-mapping entry: " + legacy_section)
            if provider == "openai-compatibility":
                group = copy.deepcopy(entry)
                api_keys = group.pop("api-key-entries", CommentedSeq())
                if not isinstance(api_keys, list):
                    raise V8ExportError("legacy OpenAI-compatible API key entries are not a list")
                if "keys" in group and not _same_yaml_value(group["keys"], api_keys):
                    raise V8ExportError("official V8 path migration conflict at %s[%d].keys" %
                                        (legacy_section, index - 1))
                group["keys"] = api_keys
            else:
                group = copy.deepcopy(entry)
                key = copy.deepcopy(entry)
                allowed_fields = set(contract.get("allowed_group_fields", {}).get(
                    provider, contract["shared_fields"]))
                for field in entry:
                    is_shared = field in allowed_fields
                    if field == "base-url" or is_shared:
                        key.pop(field, None)
                    else:
                        group.pop(field, None)
                group.insert(0, "name", "%s-%d" % (provider, index))
                group["keys"] = CommentedSeq([key])
            groups.append(group)
            if isinstance(entries, CommentedSeq) and index - 1 in entries.ca.items:
                groups.ca.items[index - 1] = copy.deepcopy(entries.ca.items[index - 1])
        v8_providers[provider] = groups
    if v8_providers:
        if "api-keys" in document:
            raise V8ExportError("input already contains a V8 api-keys section")
        document["api-keys"] = v8_providers


def is_v8_text(text: str) -> bool:
    """Return True for a plausible V8 document without changing it."""
    try:
        document = YAML(typ="safe").load(text)
    except Exception:
        return False
    if not isinstance(document, dict):
        return False
    return document.get("config-version") == 8 or isinstance(document.get("api-keys"), dict)


def _prefer_path(document, alias_path: str, preferred_path: str) -> None:
    """Move a lower-priority spelling only when the preferred path is absent.

    Official V8 aliases use presence, including explicit ``false`` and
    ``null``.  A canonical value therefore wins over every historical alias,
    while absent canonical settings fall back in the source's declared order.
    """
    if alias_path == preferred_path:
        return
    exists, value = _get_path(document, alias_path)
    if not exists:
        return
    preferred_exists, _preferred = _get_path(document, preferred_path)
    if not preferred_exists:
        _set_path(document, preferred_path, value)
    _delete_path(document, alias_path)


def _apply_v8_alias_tables(document, contract: dict) -> None:
    for key in ("v8_client_paths", "v8_shared_paths"):
        for alias_path, canonical_path in contract.get(key, []):
            _prefer_path(document, alias_path, canonical_path)
    # Struct aliases only carry empty/null containers.  Non-empty mappings stay
    # in place for the leaf normalizer below, which keeps unknown children
    # visible instead of dropping them.
    for alias_path, canonical_path in contract.get("v8_shared_structs", []):
        exists, value = _get_path(document, alias_path)
        if not exists:
            continue
        if value is not None and (not isinstance(value, dict) or value):
            continue
        canonical_exists, _current = _get_path(document, canonical_path)
        if not canonical_exists:
            _set_path(document, canonical_path, CommentedMap() if value is None else value)
        _delete_path(document, alias_path)


def _apply_legacy_root_tables(document, contract: dict) -> None:
    """Prefer canonical V8 values over legacy spelling present in a mixed file."""
    for legacy_path, canonical_path in contract.get("legacy_mappings", []):
        if legacy_path == "api-keys":
            # A mapping under this name is the V8 provider container and is
            # converted separately.  Legacy client keys live in access.api-keys.
            continue
        _prefer_path(document, legacy_path, canonical_path)


def _promote_residual_provider_aliases(document, contract: dict) -> None:
    """Resolve older provider subtrees after the official alias tables.

    The non-mutating walk first records leaf paths, then applies them in
    ``oauth.providers`` -> top-level ``providers`` order.  Only aliases with a
    proven official destination are moved; unknown ones remain for the layout
    guard to reject.
    """
    roots = []
    oauth = document.get("oauth")
    providers = oauth.get("providers") if isinstance(oauth, dict) else None
    if isinstance(providers, dict):
        roots.extend(("oauth.providers." + str(family), value)
                     for family, value in list(providers.items()))
    top_providers = document.get("providers")
    if isinstance(top_providers, dict):
        roots.extend(("providers." + str(family), value)
                     for family, value in list(top_providers.items()))
    moves = []
    for prefix, node in roots:
        for path, _value in list(_provider_alias_leaves(node, prefix)):
            alias = _alias_mapping_for(path, contract)
            if alias is None:
                continue
            legacy_prefix, remote_prefix = alias
            current = remote_prefix + path[len(legacy_prefix):]
            if current != path:
                moves.append((path, current))
    for path, current in moves:
        _prefer_path(document, path, current)


def _reverse_paths(document, mappings: list[tuple[str, str]]) -> None:
    """Move canonical V8 paths back to the legacy spellings.

    The provider ``api-keys`` map is handled separately because the same
    legacy-looking name is also the V8 provider container.
    """
    for legacy_path, current_path in sorted(mappings, key=lambda pair: len(pair[1].split(".")), reverse=True):
        if legacy_path == current_path or current_path == "api-keys" or current_path.startswith("api-keys."):
            continue
        exists, value = _get_path(document, current_path)
        if not exists:
            continue
        destination_exists, destination = _get_path(document, legacy_path)
        if destination_exists:
            if isinstance(destination, dict) and isinstance(value, dict):
                _merge_mapping(destination, value, legacy_path)
            elif not _same_yaml_value(destination, value):
                raise V8ExportError("legacy/V8 path conflict at " + legacy_path)
        _delete_path(document, current_path)
        if not destination_exists:
            _set_path(document, legacy_path, value)


def _strip_alias_container(path: str) -> str:
    for prefix in ("oauth.providers.", "providers."):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path


def _alias_hint_positions(paths: list[str]) -> dict[str, int]:
    positions: dict[str, int] = {}
    for path in paths:
        for index, segment in enumerate(_strip_alias_container(path).split(".")):
            positions[segment] = max(positions.get(segment, -1), index)
    return positions


def _prefix_candidates(current: str, pairs: list[tuple[str, str]]) -> list[str]:
    best_depth = -1
    candidates: list[str] = []
    for legacy, remote in pairs:
        if current != remote and not current.startswith(remote + "."):
            continue
        depth = len(remote.split("."))
        candidate = legacy + current[len(remote):]
        if depth > best_depth:
            best_depth = depth
            candidates = [candidate]
        elif depth == best_depth:
            candidates.append(candidate)
    return candidates


def _legacy_target(current: str, alias_hint, contract: dict):
    """Resolve one V8 path to the canonical legacy path from the live contract."""
    credential = contract.get("credential_mappings") or []
    candidates = _prefix_candidates(current, credential)
    if not candidates:
        candidates = _prefix_candidates(
            current, [pair for pair in contract["mappings"] if pair[1] != "api-keys"
                      and not pair[1].startswith("api-keys.")])
    if not candidates:
        return None
    hints = [alias_hint] if alias_hint else []
    hints.extend(legacy for legacy, remote in contract["mappings"] if remote == current)
    positions = _alias_hint_positions(hints)
    excluded_roots = {"oauth", "providers", "client", "upstream", "api-keys"}
    return min(candidates, key=lambda candidate: (
        0 if candidate.split(".", 1)[0] in positions and
        candidate.split(".", 1)[0] not in excluded_roots else 1,
        -positions.get(candidate.split(".", 1)[0], -1)
        if candidate.split(".", 1)[0] in positions else 1,
        len(candidate.split(".")), len(candidate), candidate))


def _alias_mapping_for(path: str, contract: dict):
    best = None
    best_depth = -1
    for legacy, remote in contract["mappings"]:
        if remote == "api-keys" or remote.startswith("api-keys."):
            continue
        if path == legacy or path.startswith(legacy + "."):
            depth = len(legacy.split("."))
            if depth > best_depth and legacy != remote:
                best = (legacy, remote)
                best_depth = depth
    return best


def _provider_alias_leaves(node, prefix: str):
    if isinstance(node, dict):
        for key, value in list(node.items()):
            child = prefix + "." + str(key)
            if isinstance(value, dict) and value:
                yield from _provider_alias_leaves(value, child)
            elif not isinstance(value, dict):
                yield child, value
    elif not isinstance(node, dict):
        yield prefix, node


def _normalize_legacy_provider_aliases(document: dict, contract: dict) -> None:
    """Move residual V8 provider aliases to canonical legacy provider sections.

    ``convert_v8_to_legacy`` is a public input boundary: a V8 file may still
    contain historical spellings (oauth.providers.*, providers.*, upstream.*)
    next to canonical ones.  The legacy writer expects top-level legacy
    sections, so resolve every residual leaf through the live official tables
    instead of leaving a V8-only container for the layout guard to reject.
    """
    roots = []
    oauth = document.get("oauth")
    providers = oauth.get("providers") if isinstance(oauth, dict) else None
    if isinstance(providers, dict):
        roots.extend(("oauth.providers." + str(family), value)
                     for family, value in list(providers.items()))
    upstream = document.get("upstream")
    if isinstance(upstream, dict):
        roots.extend(("upstream." + str(family), value)
                     for family, value in list(upstream.items()))
    top_providers = document.get("providers")
    if isinstance(top_providers, dict):
        roots.extend(("providers." + str(family), value)
                     for family, value in list(top_providers.items()))

    moves = []
    for prefix, node in roots:
        for path, value in _provider_alias_leaves(node, prefix):
            alias = _alias_mapping_for(path, contract)
            if alias is not None:
                legacy_prefix, remote_prefix = alias
                current = remote_prefix + path[len(legacy_prefix):]
                hint = alias[0]
            else:
                # Canonical V8 spellings can also arrive directly (for example
                # upstream.claude.*); use their longest current prefix.
                matches = [(legacy, remote) for legacy, remote in contract["mappings"]
                           if remote != "api-keys" and not remote.startswith("api-keys.")
                           and (path == remote or path.startswith(remote + "."))]
                if not matches:
                    continue
                legacy_prefix, remote_prefix = max(
                    matches, key=lambda pair: len(pair[1].split(".")))
                current = remote_prefix + path[len(remote_prefix):]
                hint = None
            target = _legacy_target(current, hint, contract)
            if target is not None and target != path:
                moves.append((path, target, value))

    for path, target, value in moves:
        exists, existing = _get_path(document, target)
        if exists:
            if isinstance(existing, dict) and isinstance(value, dict):
                _merge_mapping(existing, value, target)
            elif not _same_yaml_value(existing, value):
                raise V8ExportError("legacy/V8 provider alias conflict at " + target)
        else:
            _set_path(document, target, value)
        _delete_path(document, path)

    # Remove only containers that became empty; unknown residual content stays
    # visible for the caller's layout guard instead of being silently dropped.
    for root_name in ("oauth", "upstream", "providers"):
        node = document.get(root_name)
        if isinstance(node, dict):
            if isinstance(node.get("providers"), dict):
                for family in list(node["providers"]):
                    if node["providers"][family] in ({}, []):
                        node["providers"].pop(family, None)
                if not node["providers"]:
                    node.pop("providers", None)
            for family in list(node):
                if node[family] in ({}, []):
                    node.pop(family, None)
            if not node:
                document.pop(root_name, None)


def convert_v8_to_legacy(text: str, *, source_tag: str, config_v8_source: str) -> str:
    """Normalize a V8 document to the legacy provider layout.

    This is intentionally a compatibility adapter, not a lossless editor:
    comments attached to moved V8 nodes may not survive. Unknown provider
    families fail closed rather than being silently dropped.
    """
    if not isinstance(source_tag, str) or not re.fullmatch(r"v\d+\.\d+\.\d+|[0-9a-f]{40}", source_tag):
        raise V8ExportError("official CLIProxyAPI release tag is invalid")
    try:
        contract = _contract(config_v8_source)
        yaml = YAML(typ="rt")
        yaml.preserve_quotes = True
        document = yaml.load(text)
    except V8ExportError:
        raise
    except Exception as exc:
        raise V8ExportError("V8 configuration could not be parsed (%s)" % type(exc).__name__) from None
    if not isinstance(document, dict):
        raise V8ExportError("V8 configuration root must be a mapping")

    explicit_v8 = document.get("config-version") == 8
    providers = document.get("api-keys")
    if not explicit_v8 and not isinstance(providers, dict):
        return text
    if explicit_v8 and providers is None:
        # A providerless explicit V8 document is valid (for example an
        # OAuth-only or server-only config); forward conversion can also emit
        # this shape when the legacy source has no API-key families.
        providers = {}
    if not isinstance(providers, dict):
        raise V8ExportError("V8 api-keys must be a provider mapping")
    families = {provider: legacy for legacy, provider in contract["families"]}
    unknown = sorted(set(providers) - set(families))
    if unknown:
        raise V8ExportError("V8 has unknown provider group(s): " + ", ".join(unknown))

    for provider, groups in providers.items():
        if not isinstance(groups, list):
            raise V8ExportError("V8 api-keys.%s must be a list" % provider)
        legacy_section = families[provider]
        entries = CommentedSeq()
        for index, group in enumerate(groups):
            if not isinstance(group, dict):
                raise V8ExportError("V8 api-keys.%s[%d] must be a mapping" % (provider, index))
            keys = group.get("keys")
            if not isinstance(keys, list):
                raise V8ExportError("V8 api-keys.%s[%d].keys must be a list" % (provider, index))
            if provider == "openai-compatibility":
                entry = copy.deepcopy(group)
                entry.pop("keys", None)
                entry.pop("auth_index", None)
                entry.pop("auth-index", None)
                if "disable-image-generation" in entry:
                    raise V8ExportError(
                        "api-keys.%s: unsupported group field disable-image-generation" % provider)
                clean_keys = []
                for key in keys:
                    if not isinstance(key, dict):
                        raise V8ExportError(
                            "api-keys.%s key must be a mapping" % provider)
                    if "disable-image-generation" in key:
                        raise V8ExportError(
                            "api-keys.%s: unsupported key field disable-image-generation" % provider)
                    clean = copy.deepcopy(key)
                    clean.pop("auth_index", None)
                    clean.pop("auth-index", None)
                    clean_keys.append(clean)
                entry["api-key-entries"] = clean_keys
                entries.append(entry)
                continue
            allowed_fields = set(contract.get("allowed_group_fields", {}).get(
                provider, contract["shared_fields"]))
            for field in group:
                if field not in ("name", "base-url", "keys") and field not in allowed_fields:
                    raise V8ExportError(
                        "api-keys.%s: unsupported group field %s" % (provider, field))
            shared = {key: copy.deepcopy(value) for key, value in group.items()
                      if key not in ("keys", "name")}
            for key_index, key in enumerate(keys):
                if not isinstance(key, dict):
                    raise V8ExportError("V8 api-keys.%s[%d].keys[%d] must be a mapping" %
                                        (provider, index, key_index))
                if "base-url" in key:
                    raise V8ExportError(
                        "api-keys.%s: base-url belongs to the group" % provider)
                entry = copy.deepcopy(shared)
                entry.pop("auth_index", None)
                entry.pop("auth-index", None)
                for field, value in key.items():
                    if field in ("auth_index", "auth-index"):
                        continue
                    if field == "disable-image-generation" and provider != "codex":
                        raise V8ExportError(
                            "api-keys.%s: unsupported key field %s" % (provider, field))
                    if value is None:
                        # A null per-key override inherits the group default.
                        continue
                    if field == "connection-pool":
                        group_pool = group.get("connection-pool")
                        if isinstance(group_pool, dict) and isinstance(value, dict):
                            merged = copy.deepcopy(group_pool)
                            for pool_field, pool_value in value.items():
                                if pool_value is not None:
                                    merged[pool_field] = copy.deepcopy(pool_value)
                            entry[field] = merged
                        else:
                            entry[field] = copy.deepcopy(value)
                        continue
                    entry[field] = copy.deepcopy(value)
                if "api-key" not in entry and "api_key" in entry:
                    entry["api-key"] = entry.pop("api_key")
                if "api-key" not in entry:
                    raise V8ExportError("V8 key has no api-key field: %s[%d].keys[%d]" %
                                        (provider, index, key_index))
                entries.append(entry)
        document[legacy_section] = entries

    document.pop("api-keys", None)
    document.pop("config-version", None)
    # Resolve mixed V8/legacy spellings with the official presence precedence
    # before the lossless reverse mapping starts moving fields.
    _apply_v8_alias_tables(document, contract)
    _apply_legacy_root_tables(document, contract)
    _promote_residual_provider_aliases(document, contract)
    _reverse_paths(document, contract["mappings"])
    _normalize_legacy_provider_aliases(document, contract)
    output = __import__("io").StringIO()
    try:
        yaml.dump(document, output)
    except Exception as exc:
        raise V8ExportError("legacy YAML could not be serialized (%s)" % type(exc).__name__) from None
    converted = output.getvalue()
    try:
        validation = YAML(typ="safe").load(converted)
    except Exception as exc:
        raise V8ExportError("converted legacy YAML failed parse validation (%s)" % type(exc).__name__) from None
    if not isinstance(validation, dict) or "api-keys" in validation and isinstance(validation["api-keys"], dict):
        raise V8ExportError("converted legacy YAML is still V8-shaped")
    return converted


def convert_legacy_yaml(text: str, *, source_tag: str, config_v8_source: str) -> str:
    """Convert a validated legacy config and preserve YAML comments and styles."""
    if not isinstance(source_tag, str) or not re.fullmatch(r"v\d+\.\d+\.\d+|[0-9a-f]{40}", source_tag):
        raise V8ExportError("official CLIProxyAPI release tag is invalid")
    try:
        contract = _contract(config_v8_source)
        yaml = YAML(typ="rt")
        yaml.preserve_quotes = True
        document = yaml.load(text)
    except V8ExportError:
        raise
    except Exception as exc:
        raise V8ExportError("legacy configuration could not be parsed (%s)" % type(exc).__name__) from None
    if not isinstance(document, dict):
        raise V8ExportError("legacy configuration root must be a mapping")
    api_key_root = document.get("api-keys")
    if "config-version" in document or isinstance(api_key_root, dict):
        raise V8ExportError("input already uses V8. Pass a legacy configuration to the V8 exporter.")
    if api_key_root is not None and not isinstance(api_key_root, list):
        raise V8ExportError("legacy api-keys must be a list")

    _migrate_paths(document, contract["mappings"])
    _provider_groups(document, contract)
    unknown = sorted(key for key in document if key not in contract["allowed_roots"])
    if unknown:
        raise V8ExportError("official V8 has no proven destination for top-level field(s): " + ", ".join(unknown))
    document.insert(0, "config-version", 8)

    output = __import__("io").StringIO()
    try:
        yaml.dump(document, output)
    except Exception as exc:
        raise V8ExportError("official V8 YAML could not be serialized (%s)" % type(exc).__name__) from None
    converted = output.getvalue()
    try:
        validation = YAML(typ="safe").load(converted)
    except Exception as exc:
        raise V8ExportError("converted official V8 YAML failed parse validation (%s)" % type(exc).__name__) from None
    if not isinstance(validation, dict) or validation.get("config-version") != 8:
        raise V8ExportError("converted official V8 YAML failed version validation")
    if any(section in validation for section, _provider in contract["families"]):
        raise V8ExportError("converted official V8 output still contains legacy provider sections")
    return converted


def convert_with_latest_release(text: str) -> tuple[str, str]:
    tag, source = fetch_latest_v8_source()
    return convert_legacy_yaml(text, source_tag=tag, config_v8_source=source), tag


def convert_v8_to_legacy_with_latest(text: str) -> tuple[str, str]:
    tag, source = fetch_latest_v8_source()
    return convert_v8_to_legacy(text, source_tag=tag, config_v8_source=source), tag


def fetch_v8_commit_source(commit: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise V8ExportError("invalid official CLIProxyAPI commit")
    url = f"https://raw.githubusercontent.com/{REPOSITORY}/{commit}/internal/config/config_v8.go"
    try:
        source = _fetch(url, MAX_SOURCE_BYTES).decode("utf-8")
    except UnicodeError:
        raise V8ExportError("official CLIProxyAPI V8 source is not UTF-8") from None
    _contract(source)
    return source


def convert_with_current_commit(text: str, commit: str) -> str:
    return convert_legacy_yaml(text, source_tag=commit, config_v8_source=fetch_v8_commit_source(commit))


def verified_v8_sources(tag, release, commit, head):
    """Validate the two converter layouts without making a network request."""
    if (not isinstance(tag, str) or not re.fullmatch(r"v\d+\.\d+\.\d+", tag)
            or not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit)):
        raise V8ExportError("V8 契约的发布标签或提交无效")
    result = {"tag": tag, "commit": commit}
    for key, ref, value in (("release", tag, release), ("head", commit, head)):
        if (not isinstance(value, str) or not value or len(value.encode("utf8")) > MAX_SOURCE_BYTES
                or "func buildV8Paths" not in value):
            raise V8ExportError("V8 转换源码缺失或无效")
        _contract(value)
        result[key] = value
        result[key + "_url"] = f"https://raw.githubusercontent.com/{REPOSITORY}/{ref}/internal/config/config_v8.go"
    return result


def read_v8_snapshot(snapshot):
    data = snapshot.get("v8")
    if not isinstance(data, dict):
        raise V8ExportError("完整快照中缺少 V8 转换源码。请先联网核验 V8 输入或输出。")
    expected = verified_v8_sources(data.get("tag"), data.get("release"),
                                   snapshot["revisions"][REPOSITORY], data.get("head"))
    if data != expected:
        raise V8ExportError("V8 转换源码与快照提交或来源不匹配")
    return expected
