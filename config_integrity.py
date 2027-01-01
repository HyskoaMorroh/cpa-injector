"""Credential-safe YAML validation and final provider invariants.

The merger retains source text. This module edits only owned field spans using
PyYAML source marks, so unrelated settings and comments survive.
"""
from collections import Counter, defaultdict
import base64
import copy
import hashlib
import hmac
import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

import yaml
from yaml.nodes import MappingNode, SequenceNode


class ConfigError(ValueError):
    pass


_NATIVE_WEBSOCKET_ROUTE_ID = re.compile(r'[A-Za-z0-9_-]{22,128}', re.ASCII)
_NATIVE_WEBSOCKET_PRINCIPAL = re.compile(r'[0-9a-f]{64}', re.ASCII)
_GO_SPACE = '\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000'


def _go_trim_space(value):
    # Python str.strip additionally removes U+001C..U+001F; Go TrimSpace does
    # not. Authentication principal bytes must follow the Go implementation.
    return value.strip(_GO_SPACE)


def _empty_model_list_allowed(entry):
    """An explicitly disabled upstream may keep its key with no model list."""
    if not isinstance(entry, dict):
        return False
    if entry.get('disabled') is True:
        return True
    excluded = entry.get('excluded-models') or ()
    return any(isinstance(value, str) and value.strip() == '*' for value in excluded)


def validate_native_websocket_routes(document, *, pending_route_indices=()):
    """Match the Go admission schema without normalizing operator policy."""
    if not isinstance(document, dict):
        raise ConfigError('Native WebSocket configuration must be a mapping')
    entries = document.get('codex-api-key')
    if entries is not None and (not isinstance(entries, list) or any(not isinstance(entry, dict) for entry in entries)):
        raise ConfigError('Native WebSocket accounts must be an array of mappings')
    seen = set()
    for index, entry in enumerate(entries or []):
        where = f'codex-api-key[{index}].native-websocket-route'
        flag = entry.get('native-websockets', False)
        if not isinstance(flag, bool):
            raise ConfigError(f'codex-api-key[{index}].native-websockets must be a boolean')
        if not flag:
            continue
        route = entry.get('native-websocket-route')
        if 'native-websocket-route' not in entry and index in pending_route_indices:
            # Only the caller's explicit in-memory declaration may await route
            # generation. Input and final executable validation never pass this.
            continue
        if not isinstance(route, dict):
            raise ConfigError(where + ' is required for native WebSockets')
        route_id = route.get('id')
        if not isinstance(route_id, str) or _NATIVE_WEBSOCKET_ROUTE_ID.fullmatch(route_id) is None:
            raise ConfigError(where + '.id must contain 22 to 128 URL-safe characters')
        if route_id in seen:
            raise ConfigError(where + '.id duplicates another enabled account route')
        seen.add(route_id)
        if route.get('mode', '') not in ('', 'auto', 'opaque', 'framed'):
            raise ConfigError(where + '.mode must be auto, opaque, or framed')
        grants = route.get('grants', [])
        if not isinstance(grants, list):
            raise ConfigError(where + '.grants must be an array')
        identities = set()
        for grant in grants:
            if not isinstance(grant, dict):
                raise ConfigError(where + '.grants must contain mappings')
            provider = grant.get('provider')
            principal = grant.get('principal-sha256')
            if not isinstance(provider, str) or not _go_trim_space(provider):
                raise ConfigError(where + '.grants require an authentication provider')
            if not isinstance(principal, str) or _NATIVE_WEBSOCKET_PRINCIPAL.fullmatch(principal) is None:
                raise ConfigError(where + '.grants require a lowercase SHA256 principal digest')
            if 'allow-opaque' in grant and not isinstance(grant['allow-opaque'], bool):
                raise ConfigError(where + '.grants.allow-opaque must be a boolean')
            identity = (provider, principal)
            if identity in identities:
                raise ConfigError(where + '.grants duplicate an authenticated identity')
            identities.add(identity)


def native_websocket_route_digest(route):
    """Ownership covers the complete route value, never a guessed default."""
    try:
        encoded = json.dumps(route, sort_keys=True, ensure_ascii=True,
                             separators=(',', ':'), allow_nan=False).encode('utf-8')
    except (TypeError, ValueError, RecursionError):
        raise ConfigError('Native WebSocket route cannot be canonically encoded') from None
    return hashlib.sha256(encoded).hexdigest()


def _native_websocket_local_grants(document):
    # internal/access/config_access/provider.go normalizes inline APIKeys with
    # TrimSpace, returns that exact principal, and identifies as config-inline.
    # These grants only narrow existing access. They do not add API keys or
    # authorize opaque transport, and custom provider policy remains runtime-owned.
    keys = document.get('api-keys', [])
    if keys is None:
        keys = []
    if not isinstance(keys, list) or any(not isinstance(key, str) for key in keys):
        raise ConfigError('Native WebSocket planning requires string local API keys')
    principals = {_go_trim_space(key) for key in keys if _go_trim_space(key)}
    digests = sorted(hashlib.sha256(key.encode('utf-8')).hexdigest() for key in principals)
    return [{'provider': 'config-inline', 'principal-sha256': value} for value in digests]


_NATIVE_WEBSOCKET_ID_DOMAIN = b'cpa-injector/native-websocket-route/v1\x00'


def _native_websocket_identity(entry):
    """Canonical credential identity, independent of environment and local auth."""
    # Input is the post-merger provider URL. Protocol suffixes and declared
    # tenant prefixes remain core.normalize_base_url's responsibility; only
    # equivalent URI spelling is canonicalized here for the frozen ID protocol.
    invalid = 'A native WebSocket route requires a nonempty upstream credential and supported provider URL'
    key, base, prefix = entry.get('api-key'), entry.get('base-url'), entry.get('prefix', '')
    if not all(isinstance(value, str) for value in (key, base, prefix)):
        raise ConfigError(invalid)
    key, base, prefix = _go_trim_space(key), _go_trim_space(base), _go_trim_space(prefix)
    if not key or not base:
        raise ConfigError(invalid)
    try:
        parsed = urlsplit(base)
        scheme = parsed.scheme.lower()
        if (scheme not in ('http', 'https') or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.query or parsed.fragment
                or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in base)):
            raise ValueError
        host = parsed.hostname.rstrip('.').lower()
        if not host:
            raise ValueError
        authority = '[' + host + ']' if ':' in host else host
        port = parsed.port
        if port is not None and (scheme, port) not in (('https', 443), ('http', 80)):
            authority += ':' + str(port)
        canonical_url = urlunsplit((scheme, authority, parsed.path.rstrip('/'), '', ''))
        for value in (key, canonical_url, prefix):
            value.encode('utf-8')
    except (TypeError, ValueError):
        raise ConfigError(invalid) from None
    return key, canonical_url, prefix


def _native_websocket_deterministic_id(identity, ordinal):
    """Versioned HMAC protocol; neither credentials nor URLs appear in the ID."""
    key, base, prefix = identity
    message = json.dumps({'base-url': base, 'prefix': prefix, 'ordinal': ordinal},
                         ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    digest = hmac.digest(key.encode('utf-8'), _NATIVE_WEBSOCKET_ID_DOMAIN + message, 'sha256')
    return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


def plan_native_websocket_routes(document, *, enabled, owned_routes=None,
                                 eligible_indices=None, route_id_factory=None):
    """Plan isolated route values; no input mutation, output writes, or probing."""
    if not enabled:
        return []
    grants = _native_websocket_local_grants(document)
    owned_routes = owned_routes or {}
    entries = document.get('codex-api-key') or []
    identifiers = {entry['native-websocket-route']['id'] for entry in entries
                   if isinstance(entry.get('native-websocket-route'), dict)
                   and isinstance(entry['native-websocket-route'].get('id'), str)}
    occurrences = Counter()
    planned = []
    for index, entry in enumerate(entries):
        identity, ordinal = None, None
        if route_id_factory is None:
            try:
                identity = _native_websocket_identity(entry)
            except ConfigError:
                # Existing manual/disabled policy remains untouched. A missing
                # identity is an error only if a new route needs to be created.
                pass
            if identity is not None:
                ordinal = occurrences[identity]
                # Count every matching entry before eligibility/ownership skips.
                # Unrelated insertions never alter this credential's ordinal.
                occurrences[identity] += 1
        if eligible_indices is not None and index not in eligible_indices:
            continue
        if entry.get('native-websockets') is False:
            continue
        if 'native-websocket-route' in entry:
            route = entry['native-websocket-route']
            if (not isinstance(route, dict) or not owned_routes.get(index)
                    or native_websocket_route_digest(route) != owned_routes[index]):
                continue
            wanted = copy.deepcopy(route)
            wanted['grants'] = copy.deepcopy(grants)
        elif grants:
            if route_id_factory is None:
                if identity is None:
                    raise ConfigError('A new native WebSocket route requires a complete typed upstream identity')
                route_id = _native_websocket_deterministic_id(identity, ordinal)
                if route_id in identifiers:
                    raise ConfigError('A deterministic native WebSocket route ID conflicts with existing source policy')
            else:
                for _ in range(32):
                    route_id = route_id_factory()
                    if (isinstance(route_id, str) and _NATIVE_WEBSOCKET_ROUTE_ID.fullmatch(route_id)
                            and route_id not in identifiers):
                        break
                else:
                    raise ConfigError('A unique native WebSocket route ID could not be generated')
            identifiers.add(route_id)
            wanted = {'id': route_id, 'mode': 'auto', 'grants': copy.deepcopy(grants)}
        else:
            continue
        if entry.get('native-websockets') is True and entry.get('native-websocket-route') == wanted:
            continue
        planned.append({'index': index, 'route': wanted, 'digest': native_websocket_route_digest(wanted)})
    return planned


def _native_websocket_export_secrets(document):
    hidden = set()
    keys = document.get('api-keys', [])
    if keys is None:
        keys = []
    if not isinstance(keys, list) or any(not isinstance(value, str) for value in keys):
        raise ConfigError('Native WebSocket inventory requires string local API keys')
    for value in keys:
        if _go_trim_space(value):
            hidden.add(_go_trim_space(value))
    for section in ('codex-api-key', 'claude-api-key', 'gemini-api-key', 'openai-compatibility'):
        for entry in document.get(section) or []:
            for key in [entry, *(entry.get('api-key-entries') or [])]:
                value = key.get('api-key')
                if isinstance(value, str) and value:
                    hidden.add(value)
                for field in ('headers', 'native-header-defaults'):
                    headers = key.get(field) or {}
                    if not isinstance(headers, dict):
                        raise ConfigError('Native WebSocket inventory requires typed credential headers')
                    for name, value in headers.items():
                        if not isinstance(name, str) or not isinstance(value, str):
                            raise ConfigError('Native WebSocket inventory requires string credential headers')
                        if name.lower() in ('authorization', 'x-api-key', 'x-goog-api-key', 'proxy-authorization'):
                            if value:
                                hidden.add(value)
                                parts = value.split(None, 1)
                                if len(parts) == 2 and parts[1]:
                                    hidden.add(parts[1])
                for field in ('base-url', 'proxy-url'):
                    try:
                        parsed = urlsplit(key.get(field) or '')
                        hidden.update(unquote(value) for value in (parsed.username, parsed.password) if value)
                        hidden.update(value for _, value in parse_qsl(parsed.query) if value)
                    except (TypeError, ValueError):
                        raise ConfigError('Native WebSocket inventory contains an invalid account URL') from None
    return hidden


def native_websocket_route_manifest(document):
    """Publish relative local routes and configured client model IDs only."""
    validate_native_websocket_routes(document)
    if 'force-model-prefix' in document and not isinstance(document['force-model-prefix'], bool):
        raise ConfigError('Native WebSocket inventory requires a boolean model prefix policy')
    hidden = _native_websocket_export_secrets(document)

    def public_identifier(value):
        if (not isinstance(value, str) or any(ord(char) < 32 or ord(char) == 127 for char in value)
                or any(token in value for token in ('://', '?', '#', '@', '%'))
                or any(secret in value for secret in hidden)):
            raise ConfigError('Native WebSocket inventory cannot safely export a model or route identifier')
        return value

    routes = []
    for entry in document.get('codex-api-key') or []:
        if entry.get('native-websockets') is not True:
            continue
        route = entry['native-websocket-route']
        route_id = public_identifier(route['id'])
        prefix_value = entry.get('prefix', '')
        if not isinstance(prefix_value, str):
            raise ConfigError('Native WebSocket inventory requires a string model prefix')
        prefix = public_identifier(_go_trim_space(prefix_value))
        excluded_values = entry.get('excluded-models', [])
        if not isinstance(excluded_values, list) or any(not isinstance(value, str) for value in excluded_values):
            raise ConfigError('Native WebSocket inventory requires string excluded models')
        excluded = [_go_trim_space(value).lower() for value in excluded_values if _go_trim_space(value)]
        model_ids, seen_models, seen_ids = [], set(), set()
        models = entry.get('models', [])
        if not isinstance(models, list):
            raise ConfigError('Native WebSocket inventory requires a model array')
        for model in models:
            if (not isinstance(model, dict) or not isinstance(model.get('name', ''), str)
                    or not isinstance(model.get('alias', ''), str)):
                raise ConfigError('Native WebSocket inventory requires string model names and aliases')
            alias = _go_trim_space(model.get('alias', ''))
            value = public_identifier(alias or _go_trim_space(model.get('name', '')))
            lowered = value.lower()
            if not value or lowered in seen_models:
                continue
            seen_models.add(lowered)
            if any(re.fullmatch('.*'.join(re.escape(part) for part in pattern.split('*')), lowered,
                                flags=re.DOTALL) is not None for pattern in excluded):
                continue
            ids = ([value] if not prefix or not document.get('force-model-prefix') or prefix == value else [])
            if prefix:
                ids.append(prefix + '/' + value)
            for model_id in ids:
                if model_id not in seen_ids:
                    model_ids.append(model_id)
                    seen_ids.add(model_id)
        if (route.get('mode') or 'auto') == 'opaque':
            error_rules = entry.get('request-scoped-errors', [])
            if error_rules is None:
                error_rules = []
            if not isinstance(error_rules, list):
                raise ConfigError('Opaque route inventory requires typed request-scoped error rules')
            if error_rules:
                # The route binds config API-key auth: section/key declarations
                # have already resolved into this final credential entry. Go's
                # global oauth-request-scoped-errors applies only to OAuth auth.
                raise ConfigError('Opaque route inventory cannot bypass request-scoped error rules; use framed mode')
            payload = document.get('payload') or {}
            if not isinstance(payload, dict):
                raise ConfigError('Opaque route inventory requires typed payload policy')
            rules = []
            for field in ('default', 'default-raw', 'override', 'override-raw', 'filter'):
                value = payload.get(field, [])
                if value is None:
                    value = []
                if not isinstance(value, list):
                    raise ConfigError('Opaque route inventory requires typed payload rules')
                rules.extend(value)
            if models or excluded or rules:
                raise ConfigError('Opaque route inventory requires unrestricted model and payload policy; use framed mode for configured restrictions')
            local_grants = {(grant['provider'], grant['principal-sha256'])
                            for grant in _native_websocket_local_grants(document)}
            if not any(grant.get('allow-opaque') is True and (grant['provider'], grant['principal-sha256']) in local_grants
                       for grant in route.get('grants') or []):
                raise ConfigError('Opaque route inventory requires an existing inline local identity with explicit opaque permission')
        if route.get('grants'):
            routes.append({'id': route_id, 'base-path': '/native/' + route_id + '/v1',
                           'mode': route.get('mode') or 'auto', 'prefix': prefix, 'model-ids': model_ids})
    return {'schema-version': 1, 'routes': routes}


_NATIVE_WEBSOCKET_MARKER = re.compile(
    r'^(\s*)# cpa-injector-native-websocket-route v1 sha256=([0-9a-f]{64})[ \t]*$')


def native_websocket_route_owners(core, lines):
    """Only real, same-level comments in the actual account route own values."""
    data = _mapping_document(lines)
    node = yaml.compose('\n'.join(lines) + '\n')
    entries = _fields(node).get('codex-api-key')
    if not isinstance(entries, SequenceNode):
        return {}
    comments = core._yaml_comment_starts(lines)
    owners = {}
    for index, entry in enumerate(entries.value):
        if not isinstance(entry, MappingNode):
            continue
        pair = next(((key, value) for key, value in entry.value if key.value == 'native-websocket-route'), None)
        if pair is None:
            continue
        key, route = pair
        if not isinstance(route, MappingNode) or route.flow_style:
            continue
        candidates = []
        for row in range(key.start_mark.line + 1, min(_end(route, lines), len(lines))):
            match = _NATIVE_WEBSOCKET_MARKER.fullmatch(lines[row])
            if (match and comments.get(row) == route.start_mark.column
                    and len(match.group(1)) == route.start_mark.column):
                candidates.append(match.group(2))
        value = data['codex-api-key'][index].get('native-websocket-route')
        if len(candidates) == 1 and native_websocket_route_digest(value) == candidates[0]:
            owners[index] = candidates[0]
    return owners


def _render_native_websocket_route(route, digest, indent):
    sub = indent + '  '
    out = [indent + 'native-websocket-route:', sub + '# cpa-injector-native-websocket-route v1 sha256=' + digest,
           sub + 'id: ' + json.dumps(route['id']), sub + 'mode: ' + json.dumps(route.get('mode', 'auto'))]
    if not route.get('grants'):
        return out + [sub + 'grants: []']
    out.append(sub + 'grants:')
    for grant in route['grants']:
        out.extend([sub + '  - provider: ' + json.dumps(grant['provider']),
                    sub + '    principal-sha256: ' + json.dumps(grant['principal-sha256'])])
        if 'allow-opaque' in grant:
            out.append(sub + '    allow-opaque: ' + json.dumps(grant['allow-opaque']))
    return out


def apply_native_websocket_routes(core, lines, *, enabled, eligible_indices=None):
    """Edit only planned WS fields and prove every other document value survives."""
    if not enabled:
        return list(lines), 0
    original = _mapping_document(lines)
    owners = native_websocket_route_owners(core, lines)
    planned = plan_native_websocket_routes(original, enabled=True, owned_routes=owners,
                                           eligible_indices=eligible_indices)
    if not planned:
        return list(lines), 0
    root = yaml.compose('\n'.join(lines) + '\n')
    entries = _fields(root).get('codex-api-key')
    edits = []
    expected = copy.deepcopy(original)
    comments = core._yaml_comment_starts(lines)
    for change in planned:
        index = change['index']
        node = entries.value[index]
        if not isinstance(node, MappingNode) or node.flow_style:
            raise ConfigError('Native WebSocket account requires a block mapping for safe text edits')
        indent = ' ' * node.start_mark.column
        fields = _fields(node)
        replacement = _render_native_websocket_route(change['route'], change['digest'], indent)
        if 'native-websocket-route' in fields:
            route = fields['native-websocket-route']
            key = next(key for key, _ in node.value if key.value == 'native-websocket-route')
            start, end = key.start_mark.line, max(key.start_mark.line + 1, _end(route, lines))
            notes = []
            for row in range(start, min(end, len(lines))):
                column = comments.get(row)
                if column is not None and _NATIVE_WEBSOCKET_MARKER.fullmatch(lines[row]) is None:
                    notes.append(lines[row] if not lines[row][:column].strip() else indent + lines[row][column:])
            # Keep the field first if it carries the sequence dash.
            if start == node.start_mark.line:
                replacement[0] = lines[start][:node.start_mark.column] + replacement[0][node.start_mark.column:]
            if original['codex-api-key'][index].get('native-websockets') is not True:
                replacement.append(indent + 'native-websockets: true')
            edits.append((start, end, replacement + notes))
        else:
            # These fields share one insertion to keep ordering deterministic.
            additions = ([] if original['codex-api-key'][index].get('native-websockets') is True
                         else [indent + 'native-websockets: true'])
            edits.append((_end(node, lines), _end(node, lines), additions + replacement))
        expected['codex-api-key'][index]['native-websockets'] = True
        expected['codex-api-key'][index]['native-websocket-route'] = copy.deepcopy(change['route'])
    out = list(lines)
    for start, end, replacement in sorted(edits, key=lambda value: (value[0], value[1]), reverse=True):
        out[start:end] = replacement
    actual = load_document(out, policy=core)
    if actual != expected:
        raise ConfigError('Native WebSocket text edits changed an unrelated configuration value')
    validate_native_websocket_routes(actual)
    return out, len(planned)


# RFC 9110 field-name = token. Authentication and ordinary custom headers are
# allowed; per-request session state and HTTP framing belong to the executor.
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", re.ASCII)
_RUNTIME_HEADERS = frozenset({
    'session_id', 'x-codex-turn-state', 'x-claude-code-session-id',
    'host', 'content-length', 'transfer-encoding', 'connection', 'keep-alive',
    'proxy-connection', 'te', 'trailer', 'upgrade', 'expect',
    'sec-websocket-key', 'sec-websocket-accept', 'sec-websocket-version',
    'sec-websocket-protocol', 'sec-websocket-extensions',
})


def _validate_header_defaults(value, where):
    forbidden = _RUNTIME_HEADERS | {'authorization', 'x-api-key', 'x-goog-api-key',
                                     'cookie', 'set-cookie', 'proxy-authenticate', 'proxy-authorization', 'content-encoding'}
    if any(name.lower() in forbidden for name in value):
        raise ConfigError(where + ' cannot default credentials, session state, or transport framing')


def _legacy_session_value(value):
    """Recognize only canonical UUIDs and the old literal brace placeholders."""
    return isinstance(value, str) and bool(re.fullmatch(
        r'(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
        r'|\{[A-Za-z_][A-Za-z0-9_-]*\})', value))


def validate_headers(value, where, *, _legacy_codex_input=False, _legacy_session_input=False):
    """Validate literal account headers without echoing names or values."""
    if not isinstance(value, dict):
        raise ConfigError(where + ' must be a mapping')
    seen = set()
    for name, child in value.items():
        if not isinstance(name, str) or not isinstance(child, str):
            raise ConfigError(where + ' must contain string pairs')
        if _HEADER_NAME.fullmatch(name) is None:
            raise ConfigError(where + ' contains an invalid HTTP header name')
        lowered = name.lower()
        if lowered in seen:
            raise ConfigError(where + ' contains duplicate HTTP header names')
        seen.add(lowered)
        if any((ord(char) < 32 and char != '\t') or ord(char) == 127 for char in child):
            raise ConfigError(where + ' contains an invalid HTTP header value')
        if (lowered in _RUNTIME_HEADERS
                and not (_legacy_codex_input and lowered == 'connection' and child == 'Keep-Alive')
                and not (_legacy_session_input and lowered == 'x-claude-code-session-id'
                         and _legacy_session_value(child))):
            raise ConfigError(where + ' contains a runtime-managed HTTP header')


class UniqueLoader(yaml.SafeLoader):
    def _validate_explicit_keys(self, node, visited):
        """Reject duplicate authored keys while allowing YAML merge overrides."""
        identity = id(node)
        if identity in visited:
            return
        visited.add(identity)
        explicit_keys = set()
        for key_node, value_node in node.value:
            if key_node.tag == 'tag:yaml.org,2002:merge':
                if isinstance(value_node, MappingNode):
                    self._validate_explicit_keys(value_node, visited)
                elif isinstance(value_node, SequenceNode):
                    for merged_node in value_node.value:
                        if isinstance(merged_node, MappingNode):
                            self._validate_explicit_keys(merged_node, visited)
                continue
            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in explicit_keys
            except TypeError:
                raise ConfigError(
                    f'YAML mapping key must be scalar, line {key_node.start_mark.line + 1}'
                ) from None
            if duplicate:
                raise ConfigError(f'Duplicate YAML field, line {key_node.start_mark.line + 1}')
            explicit_keys.add(key)

    def construct_mapping(self, node, deep=False):
        self._validate_explicit_keys(node, set())
        self.flatten_mapping(node)
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                result[key] = self.construct_object(value_node, deep=deep)
            except TypeError:
                raise ConfigError(f'YAML mapping key must be scalar, line {key_node.start_mark.line + 1}') from None
        return result


def _mapping_document(lines):
    text = '\n'.join(lines) if isinstance(lines, list) else lines
    try:
        data = yaml.load(text, Loader=UniqueLoader)
    except ConfigError:
        raise
    except yaml.YAMLError as exc:
        mark = getattr(exc, 'problem_mark', None)
        where = f', line {mark.line + 1}, column {mark.column + 1}' if mark else ''
        raise ConfigError('Invalid YAML' + where) from None
    if not isinstance(data, dict):
        raise ConfigError('Configuration must be a YAML mapping')
    return data


_GO_PROXY_HOST_ASCII = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~!$&'()*+,;=:[]<>\"")
_GO_PROXY_USERINFO_ASCII = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._:~!$&'()*+,;=%@")


def _validate_go_proxy_authority(parsed, where):
    """Match Go 1.26 net/url's authority checks without rewriting the URL."""
    def invalid():
        raise ConfigError(where + ' contains an invalid URL authority')

    def host_bytes(value, *, zone=False):
        decoded, index = bytearray(), 0
        while index < len(value):
            char = value[index]
            if char == '%':
                token = value[index:index + 3]
                if re.fullmatch(r'%[0-9A-Fa-f]{2}', token) is None:
                    invalid()
                byte = int(token[1:], 16)
                if zone:
                    if token != '%25' and byte != 32 and chr(byte) not in _GO_PROXY_HOST_ASCII:
                        invalid()
                elif byte < 128 and token != '%25':
                    invalid()
                decoded.append(byte)
                index += 3
                continue
            if ord(char) < 128 and char not in _GO_PROXY_HOST_ASCII:
                invalid()
            decoded.extend(char.encode('utf-8'))
            index += 1
        return bytes(decoded)

    authority = parsed.netloc
    if '@' in authority:
        userinfo, authority = authority.rsplit('@', 1)
        if any(char not in _GO_PROXY_USERINFO_ASCII for char in userinfo):
            invalid()
    bracket = authority.rfind('[')
    if bracket > 0:
        invalid()
    if bracket == 0:
        close = authority.rfind(']')
        if close < 0 or re.fullmatch(r'(?::[0-9]*)?', authority[close + 1:], re.ASCII) is None:
            invalid()
        host_bytes(authority[close + 1:])
        hostname = authority[1:close]
        zone = hostname.find('%25')
        decoded = (host_bytes(hostname[:zone]) + host_bytes(hostname[zone:], zone=True)
                   if zone >= 0 else host_bytes(hostname))
        address, separator, zone_name = decoded.partition(b'%')
        if separator and not zone_name:
            invalid()
        try:
            import ipaddress
            ipaddress.IPv6Address(address.decode('ascii'))
        except (ValueError, UnicodeError):
            invalid()
    else:
        colon = authority.find(':') if parsed.scheme in ('http', 'https') else authority.rfind(':')
        if colon >= 0 and re.fullmatch(r':[0-9]*', authority[colon:], re.ASCII) is None:
            invalid()
        host_bytes(authority)


def validate_proxy_url_escapes(parsed, where, *, raw=None):
    """Reject Go-invalid proxy syntax, retaining its unescaped RawQuery."""
    if raw is not None:
        # urlsplit discards tabs/newlines, unlike Go Parse after TrimSpace.
        raw = _go_trim_space(raw)
        if any(ord(char) < 32 or ord(char) == 127 for char in raw.partition('#')[0]):
            raise ConfigError(where + ' contains invalid URL characters')
        try:
            parsed = urlsplit(raw)
        except ValueError:
            raise ConfigError(where + ' contains invalid URL syntax') from None
    if any(re.search(r'%(?![0-9A-Fa-f]{2})', part)
           for part in (parsed.netloc, parsed.path, parsed.fragment)):
        raise ConfigError(where + ' contains invalid URL escaping')
    _validate_go_proxy_authority(parsed, where)


def validate_proxy_url_value(value, where, *, schemes=('http', 'https', 'socks5', 'socks5h'), validate_values=True):
    """Check a declared route value at its exact configuration location."""
    if not isinstance(value, str):
        raise ConfigError(where + ' must be a string')
    if not validate_values:
        return
    proxy = _go_trim_space(value)
    if not proxy or proxy.lower() in ('direct', 'none'):
        return
    try:
        parsed = urlsplit(proxy)
        validate_proxy_url_escapes(parsed, where, raw=value)
        if parsed.scheme.lower() not in schemes or not parsed.hostname:
            raise ConfigError(where + ' uses an unsupported scheme')
        _ = parsed.port
    except ValueError:
        raise ConfigError(where + ' contains invalid URL syntax') from None


def load_document(lines, policy=None, validate_values=True):
    data = _mapping_document(lines)
    schemes = getattr(policy, 'SUPPORTED_PROXY_SCHEMES', ('http', 'https', 'socks5', 'socks5h'))
    if 'proxy-url' in data:
        validate_proxy_url_value(data['proxy-url'], 'proxy-url', schemes=schemes, validate_values=validate_values)
    for section in ('gemini-api-key', 'codex-api-key', 'claude-api-key', 'openai-compatibility'):
        values = data.get(section)
        if values is not None and not isinstance(values, list):
            raise ConfigError(f'{section} must be an array')
        for i, value in enumerate(values or []):
            if not isinstance(value, dict):
                raise ConfigError(f'{section}[{i}] must be a mapping')
            for field in ('priority', 'weight'):
                if field == 'weight' and value.get(field) is None:
                    continue
                if field in value:
                    validate_value(policy, value[field], 'int', f'{section}[{i}].{field}')
            weight_limit = getattr(policy, 'MAX_CREDENTIAL_WEIGHT', 1000000)
            if validate_values and value.get('weight', 1) is not None and value.get('weight', 1) > weight_limit:
                raise ConfigError(f'{section}[{i}].weight exceeds CPA maximum')
            for field in ('base-url', 'api-key', 'prefix', 'proxy-url'):
                if field in value and not isinstance(value[field], str):
                    raise ConfigError(f'{section}[{i}].{field} must be a string')
            for header_field in ('headers', 'native-header-defaults'):
                if header_field in value:
                    validate_headers(value[header_field], f'{section}[{i}].{header_field}')
                    if header_field == 'native-header-defaults':
                        _validate_header_defaults(value[header_field], f'{section}[{i}].{header_field}')
            for field in ('websockets', 'disable-cooling', 'disabled', 'rebuild-mid-system-message',
                          'native-tool-search', 'experimental-cch-signing', 'disable-codex-cloaking',
                          'support-prompt-cache-key', 'alpha-search'):
                if field in ('disable-cooling', 'disable-codex-cloaking') and value.get(field) is None:
                    continue
                if field in value and not isinstance(value[field], bool):
                    raise ConfigError(f'{section}[{i}].{field} must be a boolean')
            cloak = value.get('cloak')
            if cloak is not None:
                if not isinstance(cloak, dict):
                    raise ConfigError(f'{section}[{i}].cloak must be a mapping')
                for field in ('strict-mode', 'cache-user-id', 'sensitive-words-obfuscation'):
                    if field in cloak and not isinstance(cloak[field], bool):
                        raise ConfigError(f'{section}[{i}].cloak.{field} must be a boolean')
                if not isinstance(cloak.get('mode', 'auto'), str):
                    raise ConfigError(f'{section}[{i}].cloak.mode must be a string')
                modes = getattr(policy, 'SUPPORTED_CLOAK_MODES', ('auto', 'always', 'never', 'uncloak'))
                if validate_values and cloak.get('mode', 'auto').strip().lower() not in modes:
                    raise ConfigError(f'{section}[{i}].cloak.mode is unsupported by CPA')
            if not isinstance(value.get('fingerprint-profile', ''), str):
                raise ConfigError(f'{section}[{i}].fingerprint-profile must be a string')
            profiles = getattr(policy, 'SUPPORTED_FINGERPRINT_PROFILES', ('', 'claude-code-cli', 'oauth-cli'))
            if validate_values and value.get('fingerprint-profile', '').strip().lower() not in profiles:
                raise ConfigError(f'{section}[{i}].fingerprint-profile is unsupported by CPA')
            if 'proxy-url' in value:
                validate_proxy_url_value(value['proxy-url'], f'{section}[{i}].proxy-url',
                                         schemes=schemes, validate_values=validate_values)
            for rule in value.get('request-scoped-errors') or []:
                actions = getattr(policy, 'SUPPORTED_RSE_ACTIONS',
                                  ('stop', 'stop-and-cooldown', 'continue', 'continue-and-cooldown'))
                if not isinstance(rule, dict) or (validate_values and rule.get('action') not in actions):
                    raise ConfigError(f'{section}[{i}].request-scoped-errors action is unsupported by CPA')
            for j, model in enumerate(value.get('models') or []):
                if not isinstance(model, dict):
                    raise ConfigError(f'{section}[{i}].models[{j}] must be a mapping')
                for field in ('max-context-length', 'max-completion-tokens'):
                    if field in model:
                        validate_value(policy, model[field], 'int', f'{section}[{i}].models[{j}].{field}')
            for j, key in enumerate(value.get('api-key-entries') or []):
                if not isinstance(key, dict):
                    raise ConfigError(f'{section}[{i}].api-key-entries[{j}] must be a mapping')
                if 'proxy-url' in key:
                    validate_proxy_url_value(key['proxy-url'], f'{section}[{i}].api-key-entries[{j}].proxy-url',
                                             schemes=schemes, validate_values=validate_values)
                if key.get('weight') is not None:
                    validate_value(policy, key['weight'], 'int', f'{section}[{i}].api-key-entries[{j}].weight')
                if validate_values and key.get('weight', 1) is not None and key.get('weight', 1) > weight_limit:
                    raise ConfigError(f'{section}[{i}].api-key-entries[{j}].weight exceeds CPA maximum')
    return data


def migrate_legacy_input_headers(lines):
    """Return a strict working copy and count of removed old generated headers.

    This source-input migration accepts only block Codex Connection headers
    with the exact old value ``Keep-Alive``, and old fixed Claude session UUIDs
    or brace placeholders in Claude/OpenAI-compatible account headers.
    Ordinary loading, declarations and output validation remain strict. Inline
    notes on removed scalar lines become standalone comments in the same block.
    Other YAML forms fail strict validation instead of being rewritten loosely.
    """
    out = list(lines)
    data = _mapping_document(out)
    sections = ('codex-api-key', 'claude-api-key', 'openai-compatibility')
    for section_name in sections:
        values = data.get(section_name) or []
        if not isinstance(values, list):
            load_document(out, validate_values=False)
        for index, entry in enumerate(values):
            if isinstance(entry, dict) and 'headers' in entry:
                validate_headers(entry['headers'], f'{section_name}[{index}].headers',
                                 _legacy_codex_input=section_name == 'codex-api-key',
                                 _legacy_session_input=section_name != 'codex-api-key')

    root = yaml.compose('\n'.join(out), Loader=UniqueLoader)
    roots = _fields(root)
    edits = {}
    migrated = 0
    for section_name in sections:
        section = roots.get(section_name)
        if not isinstance(section, SequenceNode) or section.flow_style:
            continue
        for entry in section.value:
            if not isinstance(entry, MappingNode) or entry.flow_style:
                continue
            for header_key, headers in entry.value:
                if header_key.value != 'headers' or not isinstance(headers, MappingNode) or headers.flow_style:
                    continue
                header_line = header_key.start_mark.line
                parent = re.fullmatch(r'(\s+(?:-\s+)?)headers:\s*(#.*)?', out[header_line])
                if parent is None:
                    continue
                note_indent = ' ' * header_key.start_mark.column
                notes = [note_indent + parent.group(2)] if parent.group(2) else []
                removed_header = False
                for key, value in headers.value:
                    legacy_connection = (section_name == 'codex-api-key'
                                         and key.value.lower() == 'connection' and value.value == 'Keep-Alive')
                    legacy_session = (section_name != 'codex-api-key'
                                      and key.value.lower() == 'x-claude-code-session-id'
                                      and _legacy_session_value(value.value))
                    if not (legacy_connection or legacy_session):
                        continue
                    line = key.start_mark.line
                    if (line != value.start_mark.line or line != value.end_mark.line
                            or out[line][:key.start_mark.column].strip()):
                        continue
                    note = out[line][value.end_mark.column:].strip()
                    if note and not note.startswith('#'):
                        continue
                    edits[line] = []
                    if note:
                        notes.append(note_indent + note)
                    removed_header = True
                    migrated += 1
                if removed_header:
                    # Keep notes before the field, even when removing its last
                    # child; a trailing comment could attach to the next key.
                    empty = ' {}' if len(headers.value) == 1 else ''
                    edits[header_line] = [*notes, parent.group(1) + 'headers:' + empty]
    for line, replacement in sorted(edits.items(), reverse=True):
        out[line:line + 1] = replacement
    # No compatibility allowance reaches the ordinary reader: the working copy
    # must already satisfy the same header rules used for every final output.
    load_document(out, validate_values=False)
    return out, migrated


def migrate_legacy_codex_headers(lines):
    """Backward-compatible name for the controlled source-input migration."""
    return migrate_legacy_input_headers(lines)


def prepare_sections(lines, sections):
    data = load_document(lines, validate_values=False)
    out = list(lines)
    # The text merger expects block sequences. Empty sequences/null have no
    # entries to preserve, so normalize only those section headers.
    for section in dict.fromkeys(sections):
        if section not in data:
            out.extend(['', section + ':'])
        elif not data[section]:
            for i, line in enumerate(out):
                if line.startswith(section + ':'):
                    comment = line.partition('#')[2]
                    out[i] = section + ':' + (' # ' + comment.strip() if comment else '')
                    break
    return out


def _fields(node):
    return {key.value: value for key, value in node.value}


def _end(node, lines):
    line, column = node.end_mark.line, node.end_mark.column
    # Block containers often end at the next sibling's indentation. That
    # sibling has not been consumed; flow/scalar nodes consume real bytes.
    consumed = line < len(lines) and bool(lines[line][:column].strip())
    return line + bool(consumed)


def reconcile(core, original, result, plan):
    """Normalize all four providers by (type, full normalized URL)."""
    old = load_document(original, policy=core)
    data = load_document(result, policy=core)
    root = yaml.compose('\n'.join(result))
    roots = _fields(root)
    scheduled = {}
    removed = []
    changes = []
    originals = defaultdict(list)
    native_owners = core._native_owner_index(original)
    # 文本里的 YAML 锚点（&名字）与引用（*名字）。没有时是空表，下面相关的判断都不执行。
    reference_tokens = core._yaml_reference_tokens(result)
    old_openai = defaultdict(list)
    for value in old.get(core.SECTION_OPENAI) or []:
        if value.get('base-url'):
            old_openai[(value.get('name', ''), core.normalize_base_url(value['base-url'], core.SECTION_OPENAI))].append(value)
    for section in core.TYPE_TO_SECTION.values():
        for value in old.get(section) or []:
            if value.get('base-url'):
                identity = core.normalize_base_url(value['base-url'], section)
                originals[(section, identity)].append(value.get('priority', 0))

    def set_field(node, value, field, wanted):
        token = (id(node), field)
        fields = _fields(node)
        metadata_changed = False
        if field == 'native-header-defaults' and field in fields:
            target = fields[field]
            start = next(key.start_mark.line for key, _ in node.value if key.value == field)
            prior = result[start:max(start + 1, _end(target, result))]
            metadata_changed = core._native_marker_pairs([(field, prior)]) != set(getattr(wanted, 'automatic', {}).items())
        if value.get(field) == wanted and field in value and not metadata_changed:
            scheduled.pop(token, None)
            return
        indent = ' ' * node.start_mark.column
        prior = None
        if field in fields:
            target = fields[field]
            start = next(key.start_mark.line for key, _ in node.value if key.value == field)
            end = max(start + 1, _end(target, result))
            prior = result[start:end]
        if field == 'models':
            rendered = core.render_models(wanted)
            if prior is not None:
                # 旧块里的行尾备注按“项”带到新块上（同一个模型的备注留在那个模型上，
                # 找不到对应模型的写成块里的整行注释）。先在主模块的规范缩进下配对，
                # 下面再整体平移到这个条目实际的缩进。
                rendered = core._carry_inline_notes(prior, rendered)
        elif field in ('headers', 'native-header-defaults'):
            rendered = core._render_prop_lines(field, wanted)
        else:
            # json scalars are valid YAML, and cannot create extra fields.
            rendered = [indent + field + ': ' + json.dumps(wanted, ensure_ascii=False)]
        if field in ('models', 'headers', 'native-header-defaults'):
            # Core renderers use four-space provider fields. Existing legal
            # YAML can use indentless sequences or a deeper sequence indent.
            delta = node.start_mark.column - len(core.IND)
            rendered = [(' ' * delta + line if delta >= 0 else line[-delta:])
                        if not core._NATIVE_DEFAULT_MARKER_RE.fullmatch(line) else line
                        for line in rendered]
        if prior is not None:
            if field in ('headers', 'native-header-defaults'):
                rendered = core._preserve_header_notes(prior, rendered)
            else:
                comments = [line for line in prior if line.lstrip().startswith('#')]
                if field != 'models':
                    # 这些字段被重写成一行，旧块里各行的行尾备注没有对应的行可挂：首行的和
                    # 块内其余行的都改写成字段上方的整行注释，一条不丢。备注的位置由 YAML
                    # 记号判断 —— 值里带 # 的行（关键词、URL 片段）不是备注，不能切出半截值来。
                    try:
                        list(yaml.scan('\n'.join(prior) + '\n'))
                        note_columns = core._yaml_comment_starts(prior)
                    except yaml.YAMLError:
                        note_columns = {0: result[start].index('#')} if '#' in result[start] else {}
                    comments += [indent + '# ' + line[note_columns[row] + 1:].strip()
                                 for row, line in enumerate(prior)
                                 if row in note_columns and not line.lstrip().startswith('#')]
                rendered = comments + rendered
            if start == node.start_mark.line and not node.flow_style:
                # Replacing a first mapping field must retain its sequence '-'.
                rendered[0] = result[start][:node.start_mark.column] + rendered[0][node.start_mark.column:]
            scheduled[token] = (start, end, rendered)
        else:
            at = _end(node, result)
            scheduled[token] = (at, at, rendered)
        changes.append((field, core.host_of(value.get('base-url', ''))))

    for kind, section in core.TYPE_TO_SECTION.items():
        node = roots.get(section)
        if not isinstance(node, SequenceNode):
            continue
        groups = defaultdict(list)
        for i, value in enumerate(data.get(section) or []):
            if not value.get('base-url'):
                continue
            identity = core.normalize_base_url(value['base-url'], section)
            groups[identity].append((node.value[i], value))
        update_hosts = getattr(plan, 'update_hosts', None)
        for identity, members in groups.items():
            host = core.host_of(identity)
            update_models = update_hosts is None or host in update_hosts
            priority = getattr(plan, 'priority_overrides', {}).get(kind)
            if priority is None:
                priority = core.declared_priority(host, section)
            if priority is None:
                candidates = originals.get((section, identity))
                if candidates:
                    priority = max(Counter(candidates).items(), key=lambda pair: (pair[1], pair[0]))[0]
                else:
                    priority = members[0][1].get('priority', 0)
            for entry_node, value in members:
                set_field(entry_node, value, 'priority', priority)
                # 解除压制。站点声明（段级或按键）明确写了 weight 的条目以声明为准：
                # 声明 weight: 0 是「这个站保持停用」的明确指示，不能被这里改回 1。
                declares_weight = (section != core.SECTION_OPENAI and 'weight' in core.credential_props(
                    host, section, str(value.get('api-key') or '')))
                # Reconciliation also covers rows not rebuilt by compute_entry_update.
                # Do not install another credential's representative models over
                # a protected placeholder and then discard its explicit metadata.
                keep_placeholder = (section in core.FLAT_KEY_SECTIONS
                    and (section, identity, value.get('api-key')) not in getattr(plan, 'reactivate_entries', ())
                    and core.protected_placeholder(value, core.credential_props(
                        host, section, str(value.get('api-key') or '')) or {}))
                if (getattr(plan, 'reactivate', True) and not declares_weight and not keep_placeholder
                        and value.get('weight', 1) is not None and value.get('weight', 1) <= 0):
                    set_field(entry_node, value, 'weight', 1)
                referenced = bool(
                    reference_tokens and section != core.SECTION_OPENAI and core._cross_entry_references(
                        reference_tokens, entry_node.start_mark.line, _end(entry_node, result) - 1))
                if referenced:
                    # 条目和别处之间有 YAML 锚点 / 引用关系时，主模块不做按条目的文本改写
                    # （重写字段行会把锚点渲染掉，别处的引用随之悬空），站点声明的属性改在这里
                    # 按解析后的内容落：现值等于声明值就不动，不同才替换那一个字段。
                    # 请求头、冷却规则、模型、档位在下面和上面各有专门的处理，这里不重复。
                    legal = core.SECTION_FIELDS.get(section, set())
                    skipped = {'priority', 'headers', 'request-scoped-errors', 'models', 'native-header-defaults',
                               *getattr(core, 'GENERATOR_PROPS', ())}
                    for field, wanted in core.credential_props(host, section, str(value.get('api-key') or '')).items():
                        if field in legal and field not in skipped:
                            set_field(entry_node, value, field, wanted)
                # --no-update-existing 管的是「往既有条目里灌通用默认值、换模型清单」，不管站点声明：
                # 声明里明确写了的请求头和冷却规则照样要落。普通条目的声明属性已由主模块按条目
                # 文本落好；有跨条目引用的条目主模块不碰，只能在这里落 —— 这里若跟着
                # update_existing 一起跳过，这两类声明就没有任何一处去落，自检随后报
                # 「站点属性未按声明生效」并拒绝写出。
                update_existing = getattr(plan, 'update_existing', True)
                if section != core.SECTION_OPENAI and (update_existing or referenced):
                    declared = core.credential_props(host, section, str(value.get('api-key') or ''))
                    # 原生转发的凭证（该段的 native 开关为 true）沿用调用方自己的请求头与
                    # 错误处理：既有头和既有规则是操作者策略，由生成规则 _generation_props
                    # 决定并已在前面落好。这里若再灌一遍通用默认值，就和自检核对的生成
                    # 规则对不上（「错误处理规则未按生成规则生效」/「headers.user-agent」）。
                    # 官方镜像目标没有 native 开关，下面两处判断恒为假，行为不变。
                    native_flag = getattr(core, '_NATIVE_FLAGS', {}).get(section)
                    native_on = bool(native_flag) and value.get(native_flag) is True
                    # preserve-client-identity: true 时，声明里的 headers 是「局部覆盖」：
                    # 生成规则把它并进既有自定义头，并把身份头改成 $ 透传。这里若再用
                    # 声明原文整体替换，X-Custom 之类的既有头和 $ 透传就全丢了。
                    identity_merged = declared.get('preserve-client-identity') is True
                    if 'headers' in declared and not identity_merged:
                        set_field(entry_node, value, 'headers', dict(declared['headers']))
                    elif update_existing and not native_on and not identity_merged:
                        defaults = dict(core.SECTION_HEADERS[section])
                        managed_names = {name.lower() for name in defaults}
                        headers = {name: child for name, child in (value.get('headers') or {}).items()
                                   if name.lower() not in managed_names}
                        headers.update(defaults)
                        set_field(entry_node, value, 'headers', headers)
                    if (referenced and 'native-header-defaults' in declared and not identity_merged
                            and 'native-header-defaults' in core.SECTION_FIELDS.get(section, set())):
                        # 声明里明确写出的默认头表（含空表）同样只能在这里落到有跨条目引用的条目上。
                        # 明确声明的表不带自动来源标记，旧标记由 set_field 一并撤掉。
                        set_field(entry_node, value, 'native-header-defaults',
                                  dict(declared['native-header-defaults'] or {}))
                    if 'request-scoped-errors' in declared:
                        set_field(entry_node, value, 'request-scoped-errors', declared['request-scoped-errors'])
                    elif update_existing and not native_on:
                        rules = yaml.safe_load('\n'.join(core.render_cooldown_rules()))['request-scoped-errors']
                        rules.extend(rule for rule in value.get('request-scoped-errors') or []
                                     if rule not in rules
                                     and not core._rule_subsumed_by_authoritative(rule))
                        set_field(entry_node, value, 'request-scoped-errors', rules)
                    if referenced and update_existing and section == core.SECTION_CLAUDE:
                        # Claude 段另有两项受管参数：指纹档和 cloak.mode。普通条目由主模块按条目
                        # 重建时落；有跨条目引用的条目主模块不碰，这里不落就没有任何一处去落 ——
                        # 等引用被展开、条目变回普通条目，下一次运行才补上，对自己的产物再跑一遍
                        # 就又改写一次。取值与主模块同一口径：声明里写了的以声明为准（上面已落）；
                        # cloak 只把 mode 换成权威值，操作者写的其它设置原样带上。
                        claude_fields = core.SECTION_FIELDS.get(section, set())
                        if 'fingerprint-profile' in claude_fields and 'fingerprint-profile' not in declared:
                            set_field(entry_node, value, 'fingerprint-profile', core.CLAUDE_FINGERPRINT_PROFILE)
                        if 'cloak' in claude_fields and 'cloak' not in declared:
                            current_cloak = value.get('cloak')
                            kept = ({name: child for name, child in current_cloak.items() if name != 'mode'}
                                    if isinstance(current_cloak, dict) else {})
                            set_field(entry_node, value, 'cloak', {'mode': core.CLAUDE_CLOAK_MODE, **kept})
                    if update_existing and update_models and not keep_placeholder:
                        models = core.model_specs_for(host, section, core.models_for(plan.models, section, host,
                            source_url=value.get('base-url', ''), source_keys=(value['api-key'],)))
                        if not models:
                            if not _empty_model_list_allowed(value):
                                raise ConfigError(f'{section}: selected model list cannot be empty')
                            # Keep the existing model block.  This preserves the
                            # key/entry while the declaration is intentionally
                            # empty; CPA's excluded-models '*' keeps it inert.
                            models = []
                        if models:
                            got = value.get('models') or []
                            models = core.merge_existing_model_specs(section, host, models, got)
                            rendered = yaml.safe_load('\n'.join(core.render_models(models)))['models']
                            if got != rendered:
                                set_field(entry_node, value, 'models', models)
                if section == core.SECTION_OPENAI:
                    prior = old_openai.get((value.get('name', ''), identity), [])
                    previous = prior[0] if len(prior) == 1 else (value if prior else None)
                    owner_key = (section, (previous or {}).get('name') or '', (previous or {}).get('base-url') or '')
                    props = core._openai_generation_props(value, previous,
                        update_existing=getattr(plan, 'update_existing', True), default_owners=native_owners.get(owner_key, {}))
                    if getattr(plan, 'reactivate', True) and value.get('disabled'):
                        set_field(entry_node, value, 'disabled', False)
                    if getattr(plan, 'update_existing', True):
                        defaults = dict(core.SECTION_HEADERS[section])
                        managed_names = {name.lower() for name in defaults}
                        headers = {name: child for name, child in (value.get('headers') or {}).items()
                                   if name.lower() not in managed_names}
                        headers.update(defaults)
                        if props.get('native-openai-chat') is True:
                            headers = props.get('headers', headers)
                        set_field(entry_node, value, 'headers', headers)
                        rules = yaml.safe_load('\n'.join(core.render_cooldown_rules()))['request-scoped-errors']
                        rules.extend(rule for rule in value.get('request-scoped-errors') or []
                                     if rule not in rules
                                     and not core._rule_subsumed_by_authoritative(rule))
                        set_field(entry_node, value, 'request-scoped-errors', rules)
                        if update_models:
                            inventory_module = core._site_inventory_module() if core.SITE_MODEL_INVENTORY else None
                            keys = [k['api-key'] for k in value.get('api-key-entries') or []]
                            # Never inject a saved directory into a newly written group.
                            # Let models_for resolve the current directory or verified batch.
                            original_scopes = core.SOURCE_CREDENTIAL_SCOPES
                            existing_only = original_scopes is None or all(
                                (section, identity, key) in original_scopes for key in keys)
                            evidence = (inventory_module.credential_models(core.SITE_MODEL_INVENTORY, host, identity, keys,
                                                                         section_name=section)
                                        if inventory_module is not None and existing_only
                                        and not core._disabled_openai_placeholder_group(value) else None)
                            names = core.models_for(plan.models, section, host, credential_inventory=evidence,
                                                    source_url=identity, source_keys=tuple(keys))
                            if len(members) > 1 and evidence is None and core.scope_models(section, identity, keys) is None and not any(
                                    r.section == section and r.api_key in keys and r.attempted and r.origin
                                    and core.normalize_base_url(r.origin, section) == identity
                                    and r.http_status == 200 and r.models_source for r in core.PROBE_RESULTS):
                                # One endpoint can serve independent credential groups. Host-wide
                                # evidence cannot transfer a model from one group to another.
                                scope = {core.model_key(item['name']) for item in value.get('models') or []}
                                names = [name for name in names if core.model_key(name) in scope]
                                if not names or all(core.is_disabled_placeholder(name) for name in names):
                                    names = [core.DISABLED_MODEL_NAME]
                                    set_field(entry_node, value, 'disabled', True)
                            models = core.model_specs_for(host, section, names)
                            if not models:
                                if not _empty_model_list_allowed(value):
                                    raise ConfigError(f'{section}: selected model list cannot be empty')
                                models = []
                            if models:
                                got = value.get('models') or []
                                models = core.merge_existing_model_specs(section, host, models, got)
                                rendered = yaml.safe_load('\n'.join(core.render_models(models)))['models']
                                if got != rendered:
                                    set_field(entry_node, value, 'models', models)
                    for field, wanted in props.items():
                        if field != 'priority':
                            if field == 'models' and not update_models:
                                continue
                            # Explicit declarations own the final value, including
                            # false, null, and empty header/rule collections.
                            set_field(entry_node, value, field, wanted)
                    # Key weights have their own nested source spans.
                    key_node = _fields(entry_node).get('api-key-entries')
                    if isinstance(key_node, SequenceNode):
                        spec = core.site_section(host, section)
                        for kn, kv in zip(key_node.value, value.get('api-key-entries') or []):
                            if not isinstance(kv, dict):
                                continue
                            if getattr(plan, 'reactivate', True) and kv.get('weight', 1) is not None and kv.get('weight', 1) <= 0:
                                set_field(kn, kv, 'weight', 1)
                            for field, wanted in (spec.key_props.get(kv.get('api-key')) or {}).items() if spec else ():
                                set_field(kn, kv, field, wanted)
    out = list(result)
    edits = list(scheduled.values())
    removed = []
    for start, end, _replacement in edits:
        prior = result[start:end]
        comments = core._whole_comment_indexes(prior)
        removed.extend(line for index, line in enumerate(prior) if line.strip() and index not in comments)
    if reference_tokens and edits:
        # 被替换的字段里定义了锚点、而没被替换的地方还在引用它：照写会让引用悬空，产物变成
        # 非法 YAML。在这里点名停下，比让后面报一个指向中间结果行号的“Invalid YAML”有用。
        replaced_rows = {row for start, end, _replacement in edits for row in range(start, end)}
        field_of_row = {row: result[start] for start, end, _replacement in edits for row in range(start, end)}
        defined_at = {}
        dangling = {}
        for row, sigil, name in reference_tokens:
            if sigil == '&':
                defined_at[name] = row
            elif name in defined_at and defined_at[name] in replaced_rows and row not in replaced_rows:
                found = re.match(r'\s*(?:-\s+)?([A-Za-z0-9_-]+)\s*:', field_of_row[defined_at[name]])
                dangling['&' + name] = found.group(1) if found else ''
        if dangling:
            shown = '、'.join(name + (f'（定义在 {field} 字段）' if field else '') for name, field in sorted(dangling.items()))
            raise ConfigError(
                '需要校正的字段里定义了 YAML 锚点 ' + shown + '，而配置的其它位置还在引用它。'
                '校正会把锚点连同旧值一起换掉，引用方随之悬空；本工具不替你决定引用方该取什么值。'
                '请先把这些引用（*名字）展开成实际内容，再重新生成。未写出文件。')
    for start, end, replacement in sorted(edits, key=lambda item: (item[0], item[1]), reverse=True):
        out[start:end] = replacement
    # Empty section headers are temporary insertion points. Persist an empty
    # sequence so downstream YAML readers see the same type on every run.
    final_root = yaml.compose('\n'.join(out))
    managed_sections = set(core.TYPE_TO_SECTION.values())
    for key, child in final_root.value:
        if key.value in managed_sections and child.tag == 'tag:yaml.org,2002:null' and child.value == '':
            row = key.start_mark.line
            colon = out[row].index(':', key.end_mark.column)
            removed.append(out[row])
            out[row] = out[row][:colon + 1] + ' []' + out[row][colon + 1:]
    load_document(out, policy=core)
    if getattr(plan, 'update_existing', True):
        final = load_document(out, policy=core)
        for section in core.TYPE_TO_SECTION.values():
            for i, value in enumerate(final.get(section) or []):
                host = core.host_of(value.get('base-url') or '')
                if getattr(plan, 'update_hosts', None) is not None and host not in plan.update_hosts:
                    continue
                if not value.get('models'):
                    raise ConfigError(f'{section}[{i}]: selected model list cannot be empty')
    plan.integrity_removals = removed
    plan.integrity_changes = changes
    return out


def check_priorities(core, document):
    problems = []
    for section in core.TYPE_TO_SECTION.values():
        groups = defaultdict(set)
        for value in document.get(section) or []:
            if value.get('base-url'):
                identity = core.normalize_base_url(value['base-url'], section)
                groups[identity].add(value.get('priority', 0))
        for identity, priorities in groups.items():
            if len(priorities) != 1:
                problems.append(f'{section}: {identity} has conflicting priorities')
    return problems


def validate_value(core, value, kind, where):
    """Validate native YAML values against Go types; errors never include values."""
    kind = kind.strip()
    if kind.startswith('*'):
        if value is not None:
            validate_value(core, value, kind[1:], where)
        return
    if kind.startswith('[]'):
        if not isinstance(value, list):
            raise ConfigError(where + ' must be an array')
        for i, child in enumerate(value):
            validate_value(core, child, kind[2:], f'{where}[{i}]')
        return
    if kind.startswith('map[string]'):
        if kind == 'map[string]string' and where.rsplit('.', 1)[-1] in ('headers', 'native-header-defaults'):
            validate_headers(value, where)
            if where.rsplit('.', 1)[-1] == 'native-header-defaults':
                _validate_header_defaults(value, where)
            return
        if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
            raise ConfigError(where + ' must be a string-keyed mapping')
        for key, child in value.items():
            validate_value(core, child, kind[len('map[string]'):], where + '.' + key)
        return
    if kind in ('any', 'interface{}'):
        return
    if kind == 'bool':
        if not isinstance(value, bool):
            raise ConfigError(where + ' must be a boolean')
        return
    if kind == 'string':
        if not isinstance(value, str):
            raise ConfigError(where + ' must be a string')
        return
    integer_kind = {'byte': 'uint8', 'rune': 'int32', 'uintptr': 'uint64'}.get(kind, kind)
    integer_match = re.fullmatch(r'(u?int)(8|16|32|64)?', integer_kind)
    if integer_match:
        if not isinstance(value, int) or isinstance(value, bool):
            raise ConfigError(where + ' must be an integer')
        # The delivered CPA runtime targets 64-bit Go int/uint/uintptr.
        bits = int(integer_match.group(2) or 64)
        signed = integer_match.group(1) == 'int'
        low = -(1 << (bits - 1)) if signed else 0
        high = (1 << (bits - (1 if signed else 0))) - 1
        if not low <= value <= high:
            raise ConfigError(where + ' is outside the Go ' + kind + ' range')
        return
    if kind in ('float32', 'float64'):
        if not isinstance(value, (float, int)) or isinstance(value, bool):
            raise ConfigError(where + ' must be numeric')
        return
    fallback = {
        'CloakConfig': {'mode': 'string', 'strict-mode': 'bool', 'sensitive-words': '[]string',
                        'cache-user-id': 'bool', 'sensitive-words-obfuscation': 'bool'},
        'ConnectionPoolConfig': {'enabled': 'bool', 'idle-conn-timeout': 'int',
                                 'max-idle-conns-per-host': 'int'},
        'RequestScopedErrorRule': {'status': 'int', 'match': '[]string', 'match-regexr': '[]string', 'action': 'string'},
        'registry.ThinkingSupport': {'min': 'int', 'max': 'int', 'zero-allowed': 'bool',
                                     'dynamic-allowed': 'bool', 'levels': '[]string'},
    }
    fields = getattr(core, 'CONFIG_STRUCTS', {}).get(kind, fallback.get(kind))
    if fields is None:
        raise ConfigError(where + ' has no supported CPA type definition')
    if not isinstance(value, dict):
        raise ConfigError(where + ' must be a mapping')
    for field, child in value.items():
        if field not in fields:
            raise ConfigError(where + '.' + str(field) + ' is unsupported by CPA')
        validate_value(core, child, fields[field], where + '.' + str(field))


def validate_schema(core, document, *, pending_native_websocket_routes=()):
    """Validate types from the fetched Go schema without exposing field values."""

    section_types = getattr(core, 'SECTION_FIELD_TYPES', {})
    for section in core.TYPE_TO_SECTION.values():
        for i, item in enumerate(document.get(section) or []):
            for field, value in item.items():
                kind = section_types.get(section, {}).get(field)
                if kind:
                    validate_value(core, value, kind, f'{section}[{i}].{field}')
    validate_native_websocket_routes(document, pending_route_indices=pending_native_websocket_routes)
    loader = getattr(core, '_native_http_routes_module', None)
    if loader is not None:
        loader().validate_native_http_routes(document)
    else:
        import native_http_routes
        native_http_routes.validate_native_http_routes(document)
