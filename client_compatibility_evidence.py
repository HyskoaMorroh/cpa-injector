"""Read-only reuse of signed, credential-bound reference-client evidence.

The receipt proves the explicitly reported basic-task pair only. Reuse makes
no network request and does not claim current live or full feature parity.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
from pathlib import Path
import re

import client_compatibility as binding
import config_integrity as integrity
import runtime_contracts as runtime

MEASURED_CLIENT_SHA256 = frozenset({
    '6099672ebe5dcb518b67d1d32dde1e3360bc6bee1dae7f8d28a69c49acc7c865',
    'e896a9d8da519353a49bf69ca4a695ba7e09067752687c675b3969041e632d52',
})
MAX_EVIDENCE_BYTES = 1024 * 1024
MAC_FIELDS = (
    'schema_version', 'verification_kind', 'client', 'reference_auth_mode', 'section', 'protocol',
    'model', 'endpoint_sha256', 'credential_hmac_sha256', 'runtime_sha256',
    'client_sha256', 'runtime_source_commit', 'runtime_schema_sha256',
    'core_version', 'upstream_policy_sha256', 'identity_header_defaults', 'category', 'checks',
    'parameter_delta', 'registered_model', 'model_added', 'applied',
    'output_written', 'written_configuration_sha256',
    'transport_boundary', 'native_proxy_budget',
)
_DIGEST = re.compile(r'[0-9a-f]{64}')
_MODEL = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,199}')
_ALLOWED_DELTA = {'fingerprint-profile': 'claude-code-cli', 'request-retry': 0, 'weight': 1}
_LOCAL_GLOBAL_FIELDS = frozenset({
    'host', 'port', 'api-keys', 'auth-dir', 'auth-auto-refresh-workers',
    'debug', 'logging-to-file', 'request-log', 'logs-max-total-size-mb',
    'error-logs-max-files', 'usage-statistics-enabled', 'remote-management',
    'management', 'pprof', 'tls', 'trusted-proxies', 'plugin-dir',
    'discovery', 'redis-usage-queue-retention-seconds', 'save-cooldown-status',
})


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def schema_digest(contract):
    """Hash the exact validated schema retained by a version-2 contract."""
    raw = getattr(contract, 'server_schema_json', None)
    if getattr(contract, 'schema_version', None) != 2 or not isinstance(raw, str):
        raise ValueError('Evidence requires an actual version-2 runtime schema')
    return _digest(raw.encode('utf-8'))


def policy_digest(document, index, model):
    """Bind effective upstream policy while excluding other models/accounts."""
    entry = copy.deepcopy(document[binding.SECTION][index])
    models = [value for value in entry.get('models') or []
              if isinstance(value, dict) and value.get('name') == model]
    if len(models) != 1 or models[0].get('alias') not in (None, '', model):
        raise ValueError('Evidence requires one direct target-model mapping')
    for name in ('api-key', 'base-url', 'models'):
        entry.pop(name, None)
    globals_policy = {
        key: copy.deepcopy(value) for key, value in document.items()
        if key not in _LOCAL_GLOBAL_FIELDS and key not in binding.PROVIDERS
        and not key.endswith('-api-key') and not key.endswith('-compatibility')
        and not key.startswith('oauth-')
    }
    return _digest(_canonical({'entry': entry, 'model': models[0], 'global': globals_policy}))


def sign_result(result, key):
    """Sign only the fixed application contract, excluding incidental fields."""
    if not isinstance(result, dict) or not isinstance(key, str) or not key:
        raise ValueError('Evidence signing requires a result and credential')
    projection = {name: result[name] for name in MAC_FIELDS}
    return hmac.new(key.encode('utf-8'), _canonical(projection), hashlib.sha256).hexdigest()


def _result_valid(result, core, contract, client_hash):
    if (not isinstance(result, dict) or any(name not in result for name in MAC_FIELDS)
            or type(result.get('schema_version')) is not int or result['schema_version'] != 1
            or result.get('verification_kind') != 'reference_client_basic_task_pair'
            or result.get('client') != 'claude-code' or result.get('section') != binding.SECTION
            or result.get('reference_auth_mode') not in ('api-key', 'bearer')
            or result.get('protocol') != 'messages' or result.get('category') != 'equivalent_basic_task'
            or result.get('applied') is not True or result.get('output_written') is not True
            or type(result.get('model_added')) is not bool
            or result.get('core_version') != core.VERSION
            or result.get('client_sha256') != client_hash
            or client_hash not in MEASURED_CLIENT_SHA256
            or result.get('runtime_source_commit') != contract.source_commit
            or result.get('runtime_schema_sha256') != schema_digest(contract)):
        return False
    model = result.get('model')
    if (not isinstance(model, str) or _MODEL.fullmatch(model) is None
            or result.get('registered_model') != model):
        return False
    checks = result.get('checks')
    if (not isinstance(checks, dict) or set(checks) != set(binding.REQUIRED_CHECKS)
            or any(checks[name] is not True for name in binding.REQUIRED_CHECKS)):
        return False
    for name in ('endpoint_sha256', 'credential_hmac_sha256', 'runtime_sha256',
                 'client_sha256', 'runtime_schema_sha256', 'upstream_policy_sha256',
                 'written_configuration_sha256', 'evidence_hmac_sha256'):
        value = result.get(name)
        if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
            return False
    if not binding._transport_boundary_valid(result['transport_boundary'], result['native_proxy_budget'],
                                             result['runtime_sha256']):
        return False
    header_hashes = result.get('identity_header_defaults')
    if (not isinstance(header_hashes, dict)
            or any(not isinstance(name, str) or not isinstance(value, str)
                   or name not in binding.IDENTITY_HEADERS
                   or _DIGEST.fullmatch(value) is None for name, value in header_hashes.items())):
        return False
    delta = result.get('parameter_delta')
    if not isinstance(delta, dict) or any(name not in _ALLOWED_DELTA for name in delta):
        return False
    for name, value in delta.items():
        expected = _ALLOWED_DELTA[name]
        if type(value) is not type(expected) or value != expected:
            return False
    return True


def _read_result(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_EVIDENCE_BYTES:
        raise ValueError('Evidence file must be a bounded regular owned report')
    before = binding._existing_report(path)
    raw = path.read_bytes()
    if before is None or _digest(raw) != before:
        raise ValueError('Evidence changed while being read')
    return json.loads(raw)['result'], before


def apply_evidence(core, lines, accounts, contract, evidence_path, client_binary):
    """Apply a qualified prior delta without touching the report or network."""
    unchanged = list(lines)
    summary = {'schema_version': 1, 'category': 'ignored', 'applied': False,
        'reused_basic_task_evidence': False, 'current_live_verification': False,
        'complete_feature_equivalence_proven': False, 'network_requests': 0,
        'raw_private_data_persisted': False, 'reason': 'evidence_not_qualified'}
    try:
        # 生成器这次没能读出自定义禁探名单（声明文件损坏、被占用、路径写错）。
        # 复用证据虽然不发请求，但名单不确定时无法确认这份证据是不是来自一个已被禁掉的站，
        # 与配对验证一样先停下，不把名单当作空的继续。放在最前面：此时证据和二进制都不必读。
        if getattr(core, 'PROBE_DENY_PROBLEM', ''):
            summary['reason'] = 'deny_policy_unavailable'
            return unchanged, summary
        if contract is None or 'native-messages' not in contract.capabilities:
            return unchanged, summary
        runtime._reverify(contract)
        result, evidence_hash = _read_result(evidence_path)
        client_hash = runtime._digest(Path(client_binary))
        if not _result_valid(result, core, contract, client_hash):
            return unchanged, summary
        artifacts = [artifact for artifact in contract.artifacts if artifact.sha256 == result['runtime_sha256']]
        if len(artifacts) != 1 or runtime._digest(artifacts[0].path) != result['runtime_sha256']:
            return unchanged, summary
        candidates = []
        for account in accounts:
            if 'claude' not in account.types:
                continue
            endpoint = core.normalize_base_url(account.raw_base_url, binding.SECTION)
            if _digest(endpoint.encode()) != result['endpoint_sha256']:
                continue
            identity = hmac.new(account.api_key.encode(),
                (binding.SECTION + '\0' + endpoint).encode(), hashlib.sha256).hexdigest()
            if hmac.compare_digest(identity, result['credential_hmac_sha256']):
                candidates.append(account)
        if len(candidates) != 1:
            return unchanged, summary
        account = candidates[0]
        if (binding._blocked(core.host_of(account.raw_base_url), getattr(core, 'PROBE_DENY_EXTRA', ()))
                or not hmac.compare_digest(sign_result(result, account.api_key), result['evidence_hmac_sha256'])):
            return unchanged, summary
        document = integrity.load_document(lines, validate_values=False)
        if binding._active_plugins(document):
            return unchanged, summary
        request = binding.VerificationRequest('claude-code', account.lineno, result['model'], Path(client_binary))
        selected = binding._account_index(core, document, accounts, request)
        if selected is None:
            return unchanged, summary
        _, _, index = selected
        entry = document[binding.SECTION][index]
        # Reuse may restore only the originally signed delta. The planner's
        # live candidate defaults cannot manufacture a new unverified setting.
        planned_delta = binding._plan_delta(entry, result['model'])
        if planned_delta is None:
            return unchanged, summary
        for name, value in result['parameter_delta'].items():
            if name in entry and entry[name] != value:
                return unchanged, summary
        for name in planned_delta:
            if name != 'models' and (name not in result['parameter_delta']
                    or planned_delta[name] != result['parameter_delta'][name]):
                return unchanged, summary
        delta = {'models': planned_delta['models']} if 'models' in planned_delta else {}
        delta.update({name: value for name, value in result['parameter_delta'].items() if name not in entry})
        transition = {}
        if result['identity_header_defaults']:
            proposed, header_hashes = binding.identity_defaults_delta(core, entry, account)
            if header_hashes == result['identity_header_defaults']:
                transition = proposed
                delta.update(transition)
            # A previously applied transition has no old source headers left.
            # In that case only the final exact policy digest below can admit
            # idempotent reuse; mismatched source values are never rewritten.
        planned = binding._text_edit(core, lines, index, delta, identity_transition=transition)
        final = integrity.load_document(planned, validate_values=False)
        if not binding._transport_boundary_valid(result['transport_boundary'], result['native_proxy_budget'],
                result['runtime_sha256'], proxy_mode=binding._effective_proxy_mode(final, index)):
            return unchanged, summary
        if policy_digest(final, index, result['model']) != result['upstream_policy_sha256']:
            return unchanged, summary
        runtime.validate_output_schema(core, contract, final)
        runtime._reverify(contract)
        if (runtime._digest(Path(client_binary)) != client_hash
                or binding._existing_report(Path(evidence_path)) != evidence_hash):
            return unchanged, summary
        summary.update(category='reused_basic_task_evidence', applied=True,
            reused_basic_task_evidence=True, reason='signed_exact_binding_and_policy_match',
            model=result['model'], endpoint_sha256=result['endpoint_sha256'],
            credential_hmac_sha256=result['credential_hmac_sha256'],
            runtime_sha256=result['runtime_sha256'], client_sha256=client_hash,
            evidence_sha256=evidence_hash)
        return planned, summary
    except Exception:
        # Avoid echoing paths, malformed report contents, credentials, or any
        # exception supplied by third-party validation code.
        return unchanged, summary
