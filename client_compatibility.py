"""Finite, credential-scoped reference-client verification and output edits.

Public source facts cannot prove site acceptance. Only an explicit invocation
and a successful bounded pair may apply a proposed delta. No audit imports.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import re
import sys

import yaml
from yaml.nodes import MappingNode, SequenceNode

import config_integrity as integrity
import runtime_contracts as runtime

SECTION = 'claude-api-key'
PROVIDERS = ('claude-api-key', 'codex-api-key', 'gemini-api-key', 'openai-compatibility',
             'vertex-api-key', 'ampcode', 'oauth-api-key')
DENIED_HOSTS = ('jianzhile.vip', 'facai.cloudns.org', 'motomoto.lol')
CATEGORIES = frozenset({'equivalent_basic_task', 'direct_capacity_failure', 'direct_authentication_failure',
    'direct_model_rejection', 'direct_client_restriction', 'direct_transport_or_api_failure',
    'cpa_mismatch', 'unsupported', 'skipped'})
REQUIRED_CHECKS = ('direct_task', 'cpa_task', 'bounded_transport', 'cleanup')
IDENTITY_HEADERS = frozenset({'accept', 'accept-encoding', 'anthropic-beta', 'anthropic-version',
    'anthropic-dangerous-direct-browser-access', 'user-agent', 'x-app', 'x-stainless-arch',
    'x-stainless-lang', 'x-stainless-os', 'x-stainless-package-version', 'x-stainless-retry-count',
    'x-stainless-runtime', 'x-stainless-runtime-version', 'x-stainless-timeout'})


@dataclass(frozen=True)
class VerificationRequest:
    client: str
    account_row: int
    model: str
    client_binary: Path
    enabled: bool = True
    offline: bool = False
    dry_run: bool = False
    auth_mode: str = 'api-key'


class CompatibilityError(ValueError):
    """Fixed-label preflight/report error; never includes private contents."""


REPORT_GENERATOR = 'cpa-injector-client-compatibility-v1'


@dataclass(frozen=True)
class PreparedVerification:
    request: VerificationRequest
    path: Path
    previous_sha256: str | None
    reserved_paths: tuple


def add_arguments(parser):
    parser.add_argument('--verify-client', choices=('claude-code',),
        help='显式执行一个凭证的参考客户端配对验证；默认关闭，不拉取上游模型列表')
    parser.add_argument('--verify-account-row', type=int,
        help='仅验证 accounts.txt 的这个物理行号；不轮换其他账号')
    parser.add_argument('--verify-model', help='仅验证这个明确模型；成功后只注册到同一凭证')
    parser.add_argument('--reference-cli', help='参考客户端实际可执行文件路径；未知二进制不发上游请求')
    parser.add_argument('--reference-auth-mode', choices=('api-key', 'bearer'),
        help='参考 CLI 的鉴权方式：ANTHROPIC_API_KEY 或 ANTHROPIC_AUTH_TOKEN；默认 api-key，两端一致')
    parser.add_argument('--compatibility-report',
        help='不含密钥的配对验证报告路径；默认输出目录 client-compatibility-report.json')
    parser.add_argument('--client-evidence',
        help='离线复用已签名的同凭证/运行时/客户端参数证据；不重新调用上游')


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _transport_module():
    try:
        import client_compatibility_transport
        return client_compatibility_transport
    except ImportError:
        path = Path(__file__).with_name('client_compatibility_transport.py')
        spec = importlib.util.spec_from_file_location('client_compatibility_transport', path)
        if spec is None or spec.loader is None:
            raise CompatibilityError('Reference transport is unavailable')
        module = importlib.util.module_from_spec(spec)
        sys.modules['client_compatibility_transport'] = module
        try:
            spec.loader.exec_module(module)
        except OSError:
            raise CompatibilityError('Reference transport is unavailable') from None
        return module


def _evidence_module():
    try:
        import client_compatibility_evidence
        return client_compatibility_evidence
    except ImportError:
        path = Path(__file__).with_name('client_compatibility_evidence.py')
        spec = importlib.util.spec_from_file_location('client_compatibility_evidence', path)
        if spec is None or spec.loader is None:
            raise CompatibilityError('Reference evidence support is unavailable')
        module = importlib.util.module_from_spec(spec)
        sys.modules['client_compatibility_evidence'] = module
        spec.loader.exec_module(module)
        return module


def _probe_module():
    try:
        import probe
        return probe
    except ImportError:
        module = sys.modules.get('cpa_probe')
        if module is not None:
            return module
        path = Path(__file__).with_name('probe.py')
        spec = importlib.util.spec_from_file_location('probe', path)
        if spec is None or spec.loader is None:
            raise CompatibilityError('Probe deny policy is unavailable')
        module = importlib.util.module_from_spec(spec)
        sys.modules['probe'] = module
        try:
            spec.loader.exec_module(module)
        except OSError:
            sys.modules.pop('probe', None)
            raise CompatibilityError('Probe deny policy is unavailable') from None
        return module


def _report_bytes(report):
    payload = {'generator': REPORT_GENERATOR, 'schema_version': 1, 'result': report}
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode()
    return (json.dumps({**payload, 'sha256': _digest(canonical)}, ensure_ascii=True,
                       sort_keys=True, indent=2) + '\n').encode()


def _existing_report(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise CompatibilityError('Compatibility report requires a regular owned file')
    if not path.exists():
        return None
    raw = path.read_bytes()
    try:
        value = json.loads(raw)
        if (not isinstance(value, dict) or set(value) != {'generator', 'schema_version', 'result', 'sha256'}
                or value['generator'] != REPORT_GENERATOR or value['schema_version'] != 1
                or _report_bytes(value['result']) != raw):
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise CompatibilityError('Existing compatibility report is not an intact owned report') from None
    return _digest(raw)


def prepare_invocation(args, output_config, reserved_paths=()):
    if getattr(args,'reference_auth_mode',None) is not None and getattr(args,'verify_client',None) is None:
        raise CompatibilityError('Reference auth mode requires a new explicit client verification; saved evidence retains its signed mode')
    values = [getattr(args, name, None) for name in ('verify_client', 'verify_account_row',
               'verify_model', 'reference_cli', 'compatibility_report')]
    if (getattr(args, 'client_evidence', None) and values[0] is None
            and values[1] is None and values[2] is None and values[4] is None):
        if values[3] is None:
            raise CompatibilityError('Evidence reuse requires the current reference CLI path')
        return None
    if not any(value is not None for value in values):
        return None
    if any(value is None for value in values[:4]):
        raise CompatibilityError('Reference verification requires client, physical account row, model and CLI path')
    if (getattr(args, 'probe', False) or getattr(args, 'probe_all', False)
            or getattr(args, 'probe_site', None) or getattr(args, 'probe_identity', False)):
        raise CompatibilityError('Finite client verification cannot be combined with upstream model or identity probes')
    if (values[0] != 'claude-code' or type(values[1]) is not int or values[1] < 1
            or not isinstance(values[2], str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,199}', values[2])):
        raise CompatibilityError('Reference verification request is invalid')
    output = Path(output_config).absolute()
    target = Path(values[4]).absolute() if values[4] else output.parent / 'client-compatibility-report.json'
    reserved = tuple(Path(path).absolute() for path in (*reserved_paths, output, values[3]))
    try:
        runtime._reject_reserved(target, reserved)
        previous = _existing_report(target)
    except (OSError, runtime.RuntimeContractError) as exc:
        raise CompatibilityError('Compatibility report path conflicts with a protected input or output') from None
    request = VerificationRequest(values[0], values[1], values[2], Path(values[3]).absolute(),
        enabled=True, offline=getattr(args, 'offline', False), dry_run=getattr(args, 'dry_run', False),
        auth_mode=getattr(args, 'reference_auth_mode', None) or 'api-key')
    return PreparedVerification(request, target, previous, reserved)


def write_report(prepared, report):
    """Write only a preflighted report, refusing changed ownership and inputs."""
    if prepared.request.dry_run:
        raise CompatibilityError('Preview cannot write a compatibility report')
    temporary = None
    try:
        runtime._reject_reserved(prepared.path, prepared.reserved_paths)
        if _existing_report(prepared.path) != prepared.previous_sha256:
            raise CompatibilityError('Compatibility report changed after preflight')
        data = _report_bytes(report)
        prepared.path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='wb', dir=prepared.path.parent,
                prefix='.cpa-compatibility-', suffix='.tmp', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        runtime._reject_reserved(prepared.path, prepared.reserved_paths)
        if _existing_report(prepared.path) != prepared.previous_sha256:
            raise CompatibilityError('Compatibility report changed during write')
        os.replace(temporary, prepared.path)
        temporary = None
        return prepared.path
    except (OSError, runtime.RuntimeContractError):
        raise CompatibilityError('Compatibility report could not be written safely') from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _blocked(host, extra=()):
    # 与线上检测共用 probe.probe_allowed：名单项和账号地址走同一套主机归一。
    # 这里曾经自己做小写和去尾点的比较，名单写中文域名、账号地址写同一域名的
    # punycode 形式时对不上，检测路径拦得住的站在配对验证里反而放行。
    # 认不出来的主机或名单项一律按禁止处理。
    return not _probe_module().probe_allowed(host, (*DENIED_HOSTS, *extra))[0]


def _receipt(request):
    return {'schema_version': 1, 'verification_kind': 'reference_client_basic_task_pair',
        'client': 'claude-code' if request.client == 'claude-code' else 'unsupported',
        'reference_auth_mode': request.auth_mode if request.auth_mode in ('api-key', 'bearer') else 'unsupported',
        'account_row': request.account_row if type(request.account_row) is int else None,
        'section': SECTION, 'protocol': 'messages',
        'category': 'unsupported', 'applied': False, 'checks': {}, 'parameter_delta': {},
        'transport_boundary': 'strict_connect_pair', 'native_proxy_budget': None,
        'raw_requests_byte_identical_proven': False, 'whole_process_network_observed': False,
        'raw_private_data_persisted': False, 'real_pair_required_per_explicit_invocation': True}


def _account_index(core, document, accounts, request):
    selected = [a for a in accounts if a.lineno == request.account_row]
    if len(selected) != 1 or 'claude' not in selected[0].types:
        return None
    account = selected[0]
    endpoint = core.normalize_base_url(account.raw_base_url, SECTION)
    matches = [i for i, entry in enumerate(document.get(SECTION) or [])
               if entry.get('api-key') == account.api_key
               and core.normalize_base_url(entry.get('base-url') or '', SECTION) == endpoint]
    return (account, endpoint, matches[0]) if len(matches) == 1 else None


def _effective_proxy_mode(document, index):
    proxies = _transport_module()._sibling_module('proxy_transport')
    entry = document[SECTION][index]
    return proxies.parse_proxy_url(proxies.effective_proxy_url(
        entry.get('proxy-url'), document.get('proxy-url'))).mode


def _transport_boundary_valid(boundary, budget, runtime_sha, *, proxy_mode=None):
    """Bind fixed transport proof to its measured runtime and effective route."""
    if boundary == 'strict_connect_pair':
        return budget is None and proxy_mode in (None, 'direct')
    if boundary != 'reference_guard_native_cpa':
        return False
    transport = _transport_module()
    return (transport._native_proxy_budget_ok(budget, runtime_sha)
            and (proxy_mode is None or budget['proxy_mode'] == proxy_mode))


def _plan_delta(entry, model):
    if (entry.get('native-messages') is not True or entry.get('prefix')
            or entry.get('disabled') is True
            or any(_excluded(model, pattern) for pattern in entry.get('excluded-models') or [])
            or not _same_credential_headers(entry)):
        return None
    if 'request-retry' in entry and entry['request-retry'] != 0:
        return None
    for spec in entry.get('models') or []:
        if spec.get('alias') == model and spec.get('name') != model:
            return None
        if spec.get('name') == model and spec.get('alias') not in (None, '', model):
            return None
    delta = {}
    if entry.get('weight', 1) is not None and entry.get('weight', 1) <= 0:
        delta['weight'] = 1
    if entry.get('native-messages') is not True:
        delta['native-messages'] = True
    if 'fingerprint-profile' not in entry:
        delta['fingerprint-profile'] = 'claude-code-cli'
    if 'request-retry' not in entry:
        delta['request-retry'] = 0
    if not any(spec.get('name') == model for spec in entry.get('models') or []):
        delta['models'] = [*(copy.deepcopy(entry.get('models') or [])), {'name': model}]
    return delta


def _excluded(model, pattern):
    # CPA applyExcludedModels lowercases/trim-spaces and supports '*' only;
    # Python fnmatch's '?' and character classes have different semantics.
    pattern = str(pattern).strip().lower()
    return bool(pattern) and re.fullmatch('.*'.join(re.escape(part) for part in pattern.split('*')),
                                         model.strip().lower(), re.DOTALL) is not None


def _same_credential_headers(entry):
    key = entry.get('api-key')
    for field in ('headers', 'native-header-defaults'):
        for name, value in (entry.get(field) or {}).items():
            name = name.lower()
            if name in ('cookie', 'proxy-authorization'):
                return False
            if name in ('x-api-key', 'api-key', 'api_key') and value != key:
                return False
            if name == 'authorization' and value != 'Bearer ' + str(key):
                return False
    return True


def _active_plugins(document):
    plugins=document.get('plugins') or {}
    if not isinstance(plugins,dict):
        return True
    if plugins.get('enabled') is not True:
        return False
    configurations=plugins.get('configs') or {}
    return (not isinstance(configurations,dict) or any(
        not isinstance(value,dict) or value.get('enabled') is True for value in configurations.values()))


def identity_defaults_delta(core, entry, account):
    """Explicit reference-client verification may unpin old CLI identity.

    Only a successful pair can apply this transition. User declarations and
    custom/auth headers stay authoritative; no raw header value enters evidence.
    """
    headers = copy.deepcopy(entry.get('headers') or {})
    ua = next((value for name, value in headers.items() if name.lower() == 'user-agent'), '')
    if not isinstance(ua, str) or re.match(r'^claude-cli/[0-9]+\.[0-9]+\.[0-9]+(?:\s|$)', ua) is None:
        return {}, {}
    declared = core.credential_props(core.host_of(account.raw_base_url), SECTION, account.api_key)
    if any(field in declared and declared[field] == {} for field in ('headers', 'native-header-defaults')):
        return {}, {}
    protected = {name.lower() for field in ('headers', 'native-header-defaults')
                 for name in (declared.get(field) or {})}
    defaults = copy.deepcopy(entry.get('native-header-defaults') or {})
    already = {name.lower() for name in defaults}
    moved = {name: value for name, value in headers.items()
             if name.lower() in IDENTITY_HEADERS and name.lower() not in protected
             and name.lower() not in already}
    if not moved:
        return {}, {}
    for name in moved:
        headers.pop(name)
    defaults.update(moved)
    hashes = {name.lower(): _digest(value.encode('utf-8')) for name, value in moved.items()}
    return {'headers': headers, 'native-header-defaults': defaults}, hashes


def _text_edit(core, lines, index, delta, *, identity_transition=None):
    """Insert new scalar fields/models; no existing user value is rewritten."""
    original = integrity.load_document(lines, validate_values=False)
    root = yaml.compose('\n'.join(lines) + '\n')
    providers = integrity._fields(root).get(SECTION)
    node = providers.value[index]
    if not isinstance(node, MappingNode) or node.flow_style:
        raise integrity.ConfigError('Compatibility account requires a block mapping')
    fields = integrity._fields(node)
    indent = ' ' * node.start_mark.column
    out = list(lines)
    edits = []
    additions = []
    for key, value in delta.items():
        if key == 'models':
            continue
        if key in ('headers', 'native-header-defaults'):
            if not identity_transition or identity_transition.get(key) != value:
                raise integrity.ConfigError('Unverified identity-header replacement')
            replacement = core._render_yaml_field(key, value, indent)
            if key in fields:
                value_node = fields[key]
                key_node = next(name for name, _value in node.value if name.value == key)
                start, stop = key_node.start_mark.line, integrity._end(value_node, lines)
                if start == node.start_mark.line:
                    raise integrity.ConfigError('Identity header requires a separate field')
                while stop > start + 1 and (not lines[stop - 1].strip()
                        or lines[stop - 1].lstrip().startswith('#')):
                    stop -= 1
                comments = core._yaml_comment_starts(lines)
                replacement += [indent + lines[row][comments[row]:] for row in range(start, stop)
                                if row in comments]
                edits.append((start, stop, replacement))
            else:
                additions.extend(replacement)
            continue
        if key in fields:
            if key != 'weight' or original[SECTION][index].get('weight', 1) > 0:
                raise integrity.ConfigError('Compatibility edit would replace explicit policy')
            scalar = fields[key]
            if scalar.start_mark.line != scalar.end_mark.line:
                raise integrity.ConfigError('Compatibility weight requires a scalar')
            row = scalar.start_mark.line
            edits.append((row, row + 1, [lines[row][:scalar.start_mark.column] + str(value)
                                       + lines[row][scalar.end_mark.column:]]))
            continue
        scalar = 'true' if value is True else ('false' if value is False else json.dumps(value))
        additions.append(indent + key + ': ' + scalar)
    end = integrity._end(node, lines)
    while end > node.start_mark.line and (not lines[end - 1].strip() or lines[end - 1].lstrip().startswith('#')):
        end -= 1
    if additions:
        edits.append((end, end, additions))
    if 'models' in delta:
        model = delta['models'][-1]['name']
        if 'models' not in fields:
            additions = [indent + 'models:', indent + '  - name: ' + json.dumps(model)]
            edits.append((end, end, additions))
        else:
            sequence = fields['models']
            if not isinstance(sequence, SequenceNode):
                raise integrity.ConfigError('Compatibility models require a sequence')
            if sequence.flow_style:
                if sequence.start_mark.line != sequence.end_mark.line:
                    raise integrity.ConfigError('Multiline flow model lists require a block declaration')
                row, column = sequence.end_mark.line, sequence.end_mark.column - 1
                suffix = (', ' if sequence.value else '') + '{name: ' + json.dumps(model) + '}'
                edits.append((row, row + 1, [lines[row][:column] + suffix + lines[row][column:]]))
            else:
                model_end = integrity._end(sequence, lines)
                while model_end > sequence.start_mark.line and (not lines[model_end - 1].strip()
                        or lines[model_end - 1].lstrip().startswith('#')):
                    model_end -= 1
                edits.append((model_end, model_end, [indent + '  - name: ' + json.dumps(model)]))
    # At equal positions scalar additions and a new models field are combined
    # in a stable order, so comments remain exactly where their text was kept.
    combined = {}
    for start, stop, replacement in edits:
        # A final model item belongs before new sibling scalar fields when
        # both insertions share the old mapping's end position.
        combined.setdefault((start, stop), [])[0:0] = replacement
    for (start, stop), replacement in sorted(combined.items(), reverse=True):
        out[start:stop] = replacement
    expected = copy.deepcopy(original)
    expected[SECTION][index].update(copy.deepcopy(delta))
    actual = integrity.load_document(out, validate_values=False)
    if actual != expected:
        raise integrity.ConfigError('Compatibility edit changed an unrelated configuration value')
    before_comments = [lines[i][column:] for i, column in core._yaml_comment_starts(lines).items()]
    after_comments = [out[i][column:] for i, column in core._yaml_comment_starts(out).items()]
    if before_comments != after_comments:
        raise integrity.ConfigError('Compatibility edit changed original comments')
    return out


def verify_and_apply(core, lines, accounts, contract, request, *, driver=None):
    """Return unchanged lines on any unsupported, failed, or unqualified pair."""
    report = _receipt(request)
    unchanged = list(lines)
    if not request.enabled or request.offline or request.dry_run:
        report.update(category='skipped', reason='default_off_offline_or_preview')
        return unchanged, report
    try:
        if (request.client != 'claude-code' or request.auth_mode not in ('api-key', 'bearer')
                or type(request.account_row) is not int or request.account_row < 1
                or not isinstance(request.model, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,199}', request.model)):
            report['reason'] = 'unsupported_reference_request'
            return unchanged, report
        matches = [a for a in accounts if a.lineno == request.account_row]
        if len(matches) != 1:
            report['reason'] = 'account_row_not_unique'
            return unchanged, report
        host = core.host_of(matches[0].raw_base_url)
        # 生成器这次没能读出自定义禁探名单（声明文件损坏、被占用、路径写错）。
        # 名单不确定时不向任何上游发配对请求，而不是当作名单为空继续。
        if getattr(core, 'PROBE_DENY_PROBLEM', ''):
            report['reason'] = 'deny_policy_unavailable'
            return unchanged, report
        if _blocked(host, getattr(core, 'PROBE_DENY_EXTRA', ())):
            report['reason'] = 'permanently_denied_host'
            return unchanged, report
        if contract is None or 'native-messages' not in contract.capabilities:
            report['reason'] = 'verified_native_messages_runtime_required'
            return unchanged, report
        runtime._reverify(contract)
        document = integrity.load_document(lines, validate_values=False)
        if _active_plugins(document):
            report['reason']='active_plugins_not_verified_by_private_pair'
            return unchanged, report
        selected = _account_index(core, document, accounts, request)
        if selected is None:
            report['reason'] = 'exact_credential_endpoint_type_not_unique'
            return unchanged, report
        account, endpoint, index = selected
        entry = document[SECTION][index]
        delta = _plan_delta(entry, request.model)
        if delta is None:
            report['reason'] = 'explicit_policy_or_model_constraint'
            return unchanged, report
        transition, identity_hashes = identity_defaults_delta(core, entry, account)
        delta.update(transition)
        planned = _text_edit(core, lines, index, delta, identity_transition=transition)
        final = integrity.load_document(planned, validate_values=False)
        runtime.validate_output_schema(core, contract, final)
        artifact = contract.artifacts[0]
        runtime_hash = _digest(Path(artifact.path).read_bytes())
        client_hash = _digest(Path(request.client_binary).read_bytes())
        if runtime_hash != artifact.sha256:
            report['reason'] = 'runtime_binary_mismatch'
            return unchanged, report
        report.update(model=request.model, endpoint_sha256=_digest(endpoint.encode()),
            credential_hmac_sha256=hmac.new(account.api_key.encode(),
                (SECTION + '\0' + endpoint).encode(), hashlib.sha256).hexdigest(),
            runtime_sha256=runtime_hash, client_sha256=client_hash, runtime_source_commit=contract.source_commit,
            input_configuration_sha256=_digest('\n'.join(lines).encode()))
        private = copy.deepcopy(final)
        for section in list(private):
            if (section in PROVIDERS or section == 'plugins'
                    or section.endswith('-api-key') or section.endswith('-compatibility')):
                private.pop(section, None)
        private[SECTION] = [copy.deepcopy(final[SECTION][index])]
        # Per-credential retry=0 is part of the applied delta. Private global
        # retry=0 also prevents any fallback if an incompatible runtime ignores it.
        private['request-retry'] = 0
        proxy_mode = _effective_proxy_mode(private, 0)
        if driver is None:
            driver = _transport_module().verify_claude_pair
        outcome = driver(endpoint=endpoint, key=account.api_key, model=request.model,
              candidate_document=private, runtime_binary=Path(artifact.path), runtime_sha256=runtime_hash,
              client_binary=Path(request.client_binary), enabled=True,
              auth_mode=request.auth_mode,
              denied_hosts=tuple(getattr(core, 'PROBE_DENY_EXTRA', ())), offline=False, dry_run=False)
        category = outcome.get('category')
        report['category'] = category if category in CATEGORIES else 'unsupported'
        boundary = outcome.get('transport_boundary', 'strict_connect_pair')
        native_budget = outcome.get('native_proxy_budget')
        if boundary in ('strict_connect_pair', 'reference_guard_native_cpa'):
            report['transport_boundary'] = boundary
        # Invalid or extra fields never enter a public report, even on failure.
        if _transport_module()._native_proxy_budget_ok(native_budget, runtime_hash):
            fields = _transport_module().NATIVE_PROXY_BUDGET_FIELDS
            report['native_proxy_budget'] = {name: copy.deepcopy(native_budget[name]) for name in fields}
        if outcome.get('reason') in {
                'offline', 'dry_run', 'disabled', 'denied_host', 'unsupported_endpoint', 'unsupported_endpoint_path',
                'invalid_candidate', 'invalid_model', 'unsupported_global_integration',
                'candidate_requires_single_claude_credential', 'candidate_credential_mismatch',
                'candidate_endpoint_mismatch', 'candidate_native_messages_required', 'unsupported_retry_policy',
                'unsupported_explicit_proxy', 'unsupported_model_prefix', 'unsupported_model_mapping',
                'unsupported_model_exclusions', 'model_explicitly_excluded', 'alternate_auth_header',
                'unsupported_auth_headers', 'unsupported_auth_mode', 'unmeasured_client_binary', 'runtime_hash_mismatch', 'preflight_failed',
                'transport_failed', 'direct_not_qualified', 'cpa_not_qualified', 'basic_task_predicates_matched',
                'unsupported_active_plugins'}:
            report['transport_reason'] = outcome['reason']
        checks = outcome.get('checks') or {}
        report['checks'] = {name: checks.get(name) is True for name in REQUIRED_CHECKS}
        attempts = outcome.get('attempts') or {}
        report['attempts'] = {name: attempts.get(name) if type(attempts.get(name)) is int
                              and attempts[name] in (0, 1) else None for name in ('direct', 'cpa')}
        cleanup = outcome.get('cleanup') or {}
        report['cleanup'] = {name: cleanup.get(name) is True
                            for name in ('private_temp_removed', 'processes_stopped')}
        # Reconstruct diagnostics from fixed enums and bounded status numbers;
        # copying a transport dictionary would permit raw remote data to leak.
        for leg in ('direct', 'cpa'):
            detail = outcome.get(leg) or {}
            report[leg + '_client'] = {
                name: value for name, value in detail.items()
                if (name in ('timed_out', 'process_stopped', 'output_readers_stopped', 'semantic_success') and type(value) is bool)
                or (name in ('exit_code', 'num_turns', 'stdout_bytes', 'stderr_bytes')
                    and type(value) is int and -1000 <= value <= 8 * 1024 * 1024)}
            tunnel = outcome.get(leg + '_tunnel') or {}
            report[leg + '_tunnel'] = {name: value for name, value in tunnel.items()
                if (name in ('allowed_tunnels', 'upstream_connect_attempts', 'rejected_requests', 'active_handlers',
                             'client_to_upstream_bytes', 'upstream_to_client_bytes')
                    and type(value) is int and 0 <= value <= 8 * 1024 * 1024)
                or (name in ('byte_budget_exceeded', 'tunnel_timeout') and type(value) is bool)}
            diagnostics = detail.get('failure_diagnostics') or {}
            report[leg + '_diagnostics'] = {
                'reported_http_codes': [value for value in diagnostics.get('reported_http_codes', [])
                                        if type(value) is int and 100 <= value <= 599][:8],
                'http_status_observed_on_wire': False,
                'error_types': [value for value in diagnostics.get('error_types', []) if value in {
                    'authentication_error', 'permission_error', 'rate_limit_error', 'overloaded_error',
                    'api_error', 'server_error', 'insufficient_quota', 'quota_exceeded', 'invalid_request_error'}][:8],
                'error_codes': [value for value in diagnostics.get('error_codes', []) if value in {
                    'model_not_found', 'invalid_model', 'unsupported_model', 'invalid_api_key',
                    'insufficient_quota', 'quota_exceeded', 'rate_limit_exceeded', 'too_many_requests',
                    'unsupported_client', 'client_not_supported', 'permission_denied', 'forbidden'}][:8]}
        # This is the generator's only per-model inference observation.  Record
        # a TTL only when the direct bounded task produced both an HTTP 404 and
        # the model_not_found code for this exact credential/model.  A generic
        # CLI failure or an invalid_model/unsupported_model code is not enough.
        direct_diagnostics = report.get('direct_diagnostics') or {}
        if (category == 'direct_model_rejection'
                and 'model_not_found' in (direct_diagnostics.get('error_codes') or ())
                and 404 in (direct_diagnostics.get('reported_http_codes') or ())
                and getattr(core, 'MODEL_GENERATION_STARTED_AT', None) is not None):
            try:
                core.record_model_404(host, SECTION, account.api_key, request.model)
            except (OSError, TypeError, ValueError):
                # A receipt-write failure must not turn a failed client test
                # into a successful verification or expose the credential.
                pass
        for name in ('direct_dispatched', 'cpa_dispatched', 'private_temp_removed', 'cpa_process_stopped'):
            if type(outcome.get(name)) is bool:
                report[name] = outcome[name]
        if (category != 'equivalent_basic_task' or outcome.get('complete') is not True
                or not all(report['checks'].values())):
            return unchanged, report
        if not _transport_boundary_valid(boundary, native_budget, runtime_hash, proxy_mode=proxy_mode):
            report.update(category='unsupported', reason='transport_boundary_or_proxy_budget_invalid')
            return unchanged, report
        runtime._reverify(contract)
        if (_digest(Path(artifact.path).read_bytes()) != runtime_hash
                or _digest(Path(request.client_binary).read_bytes()) != client_hash):
            report.update(category='unsupported', reason='runtime_or_client_changed_during_pair')
            return unchanged, report
        runtime.validate_output_schema(core, contract, final)
        evidence = _evidence_module()
        report.update(applied=True, parameter_delta={key: value for key, value in delta.items()
                                                   if key not in ('models', 'headers', 'native-header-defaults')},
                      identity_header_defaults=identity_hashes,
                      registered_model=request.model, model_added='models' in delta,
                      core_version=core.VERSION, runtime_schema_sha256=evidence.schema_digest(contract),
                      upstream_policy_sha256=evidence.policy_digest(final, index, request.model),
                      output_configuration_sha256=_digest('\n'.join(planned).encode()))
        return planned, report
    except Exception:
        # Never echo exception strings: third party errors may contain keys,
        # private endpoints, request/response bodies or arbitrary CLI output.
        report.update(category='unsupported', reason='verification_or_output_validation_failed', applied=False)
        return unchanged, report
