"""Owned Claude account routes; no changes to ordinary account selection."""
from collections import Counter
import base64
import copy
import hashlib
import hmac
import json
import re

import yaml
from yaml.nodes import MappingNode, SequenceNode

import config_integrity as integrity

FIELD = 'native-http-route'
SECTION = 'claude-api-key'
_ID = re.compile(r'[A-Za-z0-9_-]{22,128}', re.ASCII)
_PRINCIPAL = re.compile(r'[0-9a-f]{64}', re.ASCII)
_DOMAIN = b'cpa-injector/native-http-route/claude/v1\x00'
_MARKER = re.compile(r'^(\s*)# cpa-injector-native-http-route v1 sha256=([0-9a-f]{64})[ \t]*$')


def validate_native_http_routes(document):
    if not isinstance(document, dict):
        raise integrity.ConfigError('Native HTTP configuration must be a mapping')
    entries = document.get(SECTION)
    entries = [] if entries is None else entries
    if not isinstance(entries, list) or any(not isinstance(item, dict) for item in entries):
        raise integrity.ConfigError('Native HTTP accounts must be an array of mappings')
    identifiers = set()
    codex = document.get('codex-api-key')
    codex = [] if codex is None else codex
    if not isinstance(codex, list) or any(not isinstance(item, dict) for item in codex):
        raise integrity.ConfigError('Native HTTP route collision checks require typed Codex accounts')
    for entry in codex:
        route = entry.get('native-websocket-route')
        if entry.get('native-websockets') is True and isinstance(route, dict) and isinstance(route.get('id'), str):
            identifiers.add(route['id'])
    for entry in entries:
        route = entry.get(FIELD)
        if route is None:
            continue
        if entry.get('native-messages') is not True:
            raise integrity.ConfigError('A Claude account HTTP route requires native Messages')
        if not isinstance(route, dict) or set(route) - {'id', 'grants'}:
            raise integrity.ConfigError('Native HTTP route has unsupported fields')
        identifier = route.get('id')
        if not isinstance(identifier, str) or _ID.fullmatch(identifier) is None:
            raise integrity.ConfigError('Native HTTP route requires a URL-safe opaque identifier')
        if identifier in identifiers:
            raise integrity.ConfigError('Native HTTP route identifier conflicts with another account route')
        identifiers.add(identifier)
        grants = route.get('grants', [])
        if not isinstance(grants, list):
            raise integrity.ConfigError('Native HTTP grants must be an array')
        identities = set()
        for grant in grants:
            if not isinstance(grant, dict) or set(grant) != {'provider', 'principal-sha256'}:
                raise integrity.ConfigError('Native HTTP grants require provider and principal digest only')
            provider, principal = grant['provider'], grant['principal-sha256']
            if (not isinstance(provider, str) or not integrity._go_trim_space(provider)
                    or not isinstance(principal, str) or _PRINCIPAL.fullmatch(principal) is None):
                raise integrity.ConfigError('Native HTTP grant has an invalid provider or principal digest')
            identity = provider, principal
            if identity in identities:
                raise integrity.ConfigError('Native HTTP grants duplicate an authenticated identity')
            identities.add(identity)


def _identity(entry):
    try:
        return integrity._native_websocket_identity(entry)
    except integrity.ConfigError:
        raise integrity.ConfigError('Native HTTP generation requires a typed upstream credential and URL') from None


def _identifier(identity, ordinal):
    key, base, prefix = identity
    value = json.dumps({'base-url': base, 'prefix': prefix, 'ordinal': ordinal},
                       ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return base64.urlsafe_b64encode(hmac.digest(key.encode('utf-8'), _DOMAIN + value, 'sha256')).rstrip(b'=').decode('ascii')


def plan_native_http_routes(document, *, enabled, owned_routes=None, eligible_indices=None, route_id_factory=None):
    if not enabled:
        return []
    validate_native_http_routes(document)
    grants = integrity._native_websocket_local_grants(document)
    owned_routes = owned_routes or {}
    entries = document.get(SECTION) or []
    identifiers = {item[FIELD]['id'] for item in entries if isinstance(item.get(FIELD), dict)}
    identifiers.update(item['native-websocket-route']['id'] for item in document.get('codex-api-key') or []
                       if isinstance(item.get('native-websocket-route'), dict)
                       and isinstance(item['native-websocket-route'].get('id'), str))
    occurrences, changes = Counter(), []
    for index, entry in enumerate(entries):
        identity = None
        try:
            identity = _identity(entry)
        except integrity.ConfigError:
            pass
        ordinal = occurrences[identity]
        if identity is not None:
            occurrences[identity] += 1
        if (eligible_indices is not None and index not in eligible_indices
                or entry.get('native-messages') is not True or entry.get('disabled') is True
                or entry.get('weight') == 0):
            continue
        if FIELD in entry:
            existing = entry[FIELD]
            if not isinstance(existing, dict) or owned_routes.get(index) != integrity.native_websocket_route_digest(existing):
                continue
            wanted = copy.deepcopy(existing)
            wanted['grants'] = copy.deepcopy(grants)
        elif grants:
            if route_id_factory is None:
                if identity is None:
                    raise integrity.ConfigError('A new native HTTP route requires a complete typed upstream identity')
                identifier = _identifier(identity, ordinal)
                if identifier in identifiers:
                    raise integrity.ConfigError('A generated native HTTP identifier conflicts with source policy')
            else:
                for _ in range(32):
                    identifier = route_id_factory()
                    if isinstance(identifier, str) and _ID.fullmatch(identifier) and identifier not in identifiers:
                        break
                else:
                    raise integrity.ConfigError('A unique native HTTP identifier could not be generated')
            identifiers.add(identifier)
            wanted = {'id': identifier, 'grants': copy.deepcopy(grants)}
        else:
            continue
        if entry.get(FIELD) != wanted:
            changes.append({'index': index, 'route': wanted,
                            'digest': integrity.native_websocket_route_digest(wanted)})
    return changes


def native_http_route_owners(core, lines):
    document = integrity._mapping_document(lines)
    root = yaml.compose('\n'.join(lines) + '\n')
    entries = integrity._fields(root).get(SECTION)
    if not isinstance(entries, SequenceNode):
        return {}
    comments, owners = core._yaml_comment_starts(lines), {}
    for index, node in enumerate(entries.value):
        if not isinstance(node, MappingNode):
            continue
        pair = next(((key, value) for key, value in node.value if key.value == FIELD), None)
        if pair is None:
            continue
        key, route = pair
        if not isinstance(route, MappingNode) or route.flow_style:
            continue
        matches = []
        for row in range(key.start_mark.line + 1, min(integrity._end(route, lines), len(lines))):
            match = _MARKER.fullmatch(lines[row])
            if (match and comments.get(row) == route.start_mark.column
                    and len(match.group(1)) == route.start_mark.column):
                matches.append(match.group(2))
        if len(matches) == 1 and integrity.native_websocket_route_digest(document[SECTION][index][FIELD]) == matches[0]:
            owners[index] = matches[0]
    return owners


def _render(route, digest, indent):
    sub = indent + '  '
    lines = [indent + FIELD + ':', sub + '# cpa-injector-native-http-route v1 sha256=' + digest,
             sub + 'id: ' + json.dumps(route['id'])]
    if not route.get('grants'):
        return lines + [sub + 'grants: []']
    lines.append(sub + 'grants:')
    for grant in route['grants']:
        lines.extend([sub + '  - provider: ' + json.dumps(grant['provider']),
                      sub + '    principal-sha256: ' + json.dumps(grant['principal-sha256'])])
    return lines


def apply_native_http_routes(core, lines, *, enabled, eligible_indices=None):
    if not enabled:
        return list(lines), 0
    original = integrity._mapping_document(lines)
    changes = plan_native_http_routes(original, enabled=True,
        owned_routes=native_http_route_owners(core, lines), eligible_indices=eligible_indices)
    if not changes:
        return list(lines), 0
    root = yaml.compose('\n'.join(lines) + '\n')
    nodes = integrity._fields(root)[SECTION]
    expected, edits = copy.deepcopy(original), []
    comments = core._yaml_comment_starts(lines)
    for change in changes:
        index, route = change['index'], change['route']
        node = nodes.value[index]
        if not isinstance(node, MappingNode) or node.flow_style:
            raise integrity.ConfigError('A native HTTP account requires a block mapping for safe text edits')
        indent, fields = ' ' * node.start_mark.column, integrity._fields(node)
        replacement = _render(route, change['digest'], indent)
        if FIELD in fields:
            old = fields[FIELD]
            key = next(key for key, _ in node.value if key.value == FIELD)
            start, end = key.start_mark.line, max(key.start_mark.line + 1, integrity._end(old, lines))
            notes = []
            for row in range(start, min(end, len(lines))):
                column = comments.get(row)
                if column is not None and _MARKER.fullmatch(lines[row]) is None:
                    notes.append(lines[row] if not lines[row][:column].strip() else indent + lines[row][column:])
            if start == node.start_mark.line:
                replacement[0] = lines[start][:node.start_mark.column] + replacement[0][node.start_mark.column:]
            edits.append((start, end, replacement + notes))
        else:
            end = integrity._end(node, lines)
            edits.append((end, end, replacement))
        expected[SECTION][index][FIELD] = copy.deepcopy(route)
    result = list(lines)
    for start, end, replacement in sorted(edits, key=lambda value: (value[0], value[1]), reverse=True):
        result[start:end] = replacement
    actual = integrity.load_document(result, policy=core)
    if actual != expected:
        raise integrity.ConfigError('Native HTTP text edits changed an unrelated configuration value')
    validate_native_http_routes(actual)
    return result, len(changes)


def native_http_route_manifest(document):
    validate_native_http_routes(document)
    # Reuse the established model/prefix/exclusion and secret-export rules.
    # Keep original credentials in this private projection so every section's
    # authentication material remains covered by the export privacy checks.
    projection = copy.deepcopy(document)
    original = projection.get('codex-api-key') or []
    for item in original:
        item['native-websockets'] = False
    projected = []
    for item in document.get(SECTION) or []:
        if (item.get('native-messages') is not True or not isinstance(item.get(FIELD), dict)
                or item.get('disabled') is True or item.get('weight') == 0):
            continue
        value = copy.deepcopy(item)
        value['native-websockets'] = True
        value['native-websocket-route'] = {**copy.deepcopy(item[FIELD]), 'mode': 'auto'}
        projected.append(value)
    projection['codex-api-key'] = [*original, *projected]
    try:
        manifest = integrity.native_websocket_route_manifest(projection)
    except integrity.ConfigError:
        raise integrity.ConfigError('Native HTTP inventory cannot safely export the configured routes and models') from None
    return {'schema-version': 1, 'routes': [
        {'id': item['id'], 'protocol': 'claude-messages', 'base-path': '/native/' + item['id'],
         'api-base-path': item['base-path'], 'prefix': item['prefix'], 'model-ids': item['model-ids']}
        for item in manifest['routes']]}
