"""Private, single-request image codec for the local Responses filter.

Only the rejection message, the parent-selected verified rejection-code policy
and inline image data cross the local pipe. No prompt, route, file path,
account, headers or runtime manifest path are passed to the worker.
"""
import base64
import io
import json
import re
import sys
from decimal import Decimal, InvalidOperation

_IMAGE_LIMIT_NUMBER = r"(?<![\d,.])(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?![\d,.])"
_IMAGE_LIMIT_UNIT = r"(?:bytes?|[KMGT]i?B)"
_IMAGE_LIMIT_CUE = (
    r"(?:maximum(?:\s+(?:allowed\s+)?(?:size|limit))?(?:\s+of)?|"
    r"max(?:imum)?(?:\s+(?:size|limit))?(?:\s+of)?|"
    r"limit(?:ed)?(?:\s+(?:to|is|of))?|"
    r"larger\s+than|greater\s+than|is\s+(?:limited\s+to|larger\s+than|greater\s+than)|"
    r"exceeds?|cannot\s+exceed|must\s+not\s+exceed|"
    r"must\s+be\s+(?:under|below|(?:smaller|less)\s+than|at\s+most|no\s+more\s+than))"
)
_IMAGE_LIMIT_SCOPE = r"(?:per[\s_/-]*image|each[\s_-]+image|images?)(?:[\s_-]+(?:file|payload|data|upload))?(?:[\s_-]+size)?"
_IMAGE_LIMIT_VALUE = rf"(?P<number>{_IMAGE_LIMIT_NUMBER})\s*(?P<unit>{_IMAGE_LIMIT_UNIT}|字节)(?![a-zA-Z])"
# Bind the cap directly to its subject. Do not bridge fields or read a later
# actual byte count from a dimension, total payload or other unrelated error.
_IMAGE_LIMIT_LINK = r"(?:\s+(?:is|of|to|the|allowed|max(?:imum)?|permitted|size|limit|for|file)){0,5}\s*[:=]?\s*"
_IMAGE_LIMIT_PATTERNS = tuple(re.compile(pattern, re.I) for pattern in (
    rf"\b{_IMAGE_LIMIT_SCOPE}\b(?:\s+is)?\s+{_IMAGE_LIMIT_CUE}\b{_IMAGE_LIMIT_LINK}{_IMAGE_LIMIT_VALUE}",
    rf"\b{_IMAGE_LIMIT_CUE}\b{_IMAGE_LIMIT_LINK}{_IMAGE_LIMIT_SCOPE}\b{_IMAGE_LIMIT_LINK}{_IMAGE_LIMIT_VALUE}",
    rf"\b{_IMAGE_LIMIT_CUE}\b{_IMAGE_LIMIT_LINK}{_IMAGE_LIMIT_VALUE}\s+(?:for\s+)?(?:per[\s_/-]*image|each[\s_-]+image)\b",
    rf"\b{_IMAGE_LIMIT_SCOPE}\b\s+must\s+be\s*(?:<=|≤|<)\s*{_IMAGE_LIMIT_VALUE}",
    rf"(?:每张|单张|每个|单个)?(?:图片|图像)(?:文件)?(?:大小|尺寸大小)?(?:最大(?:允许)?(?:限制|大小)?|上限|不能超过|不得超过|不超过|不能大于|不得大于|超过|大于|限制为|必须小于)(?:为|是|不超过)?[：:\s]*{_IMAGE_LIMIT_VALUE}",
))
_IMAGE_LIMIT_FACTORS = {
    "字节": 1, "byte": 1, "bytes": 1, "b": 1,
    "kb": 1000, "kib": 1024,
    "mb": 1000**2, "mib": 1024**2,
    "gb": 1000**3, "gib": 1024**3,
    "tb": 1000**4, "tib": 1024**4,
}


_COMPETING_REJECTION = re.compile(
    r'\bpayment[ _-]+(?:required|failed)\b|\binsufficient[ _-]+funds\b|(?:需要|要求|请先)(?:付款|付费|支付|充值)|'
    r'too[ _-]many[ _-]requests|content[ _-](?:filter|policy|moderation)|safety[ _-](?:policy|filter|violation)|'
    r'(?:auth[ _-])?token[ _-](?:expired|invalid|revoked)|(?:expired|invalid|revoked)[ _-](?:access[ _-])?token|'
    r'unsupported[ _-](?:images?(?![ _-]size(?![a-z_]))|media[ _-]type)|(?:unsupported|invalid)[ _-](?:(?:mime|file)[ _-](?:type|format)|base64|image[ _-]data)|images?[ _-](?:(?:parse|decod(?:e|ing))[ _-](?:error|failed)|cannot[ _-]be[ _-]decoded)|corrupt(?:ed)?[ _-]image(?![a-z])|images?[ _-](?:(?:is|are)[ _-])?(?:corrupt(?:ed)?|damaged|malformed)(?![a-z])|(?:图片|图像)(?:文件)?(?:已|已经)?(?:损坏|破损|无效)|token[ _-]limit[ _-]exceeded|images?[ _-]too[ _-]small|(?:图片|图像)(?:尺寸|大小)?过小|invalid[ _-]image[ _-]format|image[ _-]moderation|'
    r'images?[ _-](?:not[ _-]supported|unsupported)|does[ _-]not[ _-]support[ _-]images?|'
    r'不支持(?:上传)?(?:图片|图像)|内容(?:安全|审核|违规)|访问令牌(?:过期|失效)|请求过于频繁|'
    r'auth_unavailable|no auth available|invalid[ _-]api[ _-]key|authentication|unauthorized|forbidden|'
    r'permission[ _-]denied|quota|billing|insufficient[ _-]balance|rate[ _-]limit|usage[ _-]limit|'
    r'(?:session[ _-]turn|context[ _-]length|input[ _-]item)[ _-]limit|context_length_exceeded|'
    r'model_cooldown|max_output_tokens|source_model_unavailable|额度不足|配额|鉴权失败|次数(?:已)?超限|'
    r'model[ _-]not[ _-]found|\bmodel\s+[^\n]{1,128}\s+does not exist\b|unsupported_input_modality|'
    r'(?:仅支持|只收|只支持)(?:纯)?文本|only (?:accepts?|supports?) (?:plain )?text|text[- ]only (?:model|input|endpoint)|'
    r'upstream_stream_duration_exceeded|upstream response exceeded the maximum stream duration|'
    r'upstream (?:http/2|http2) stream failed|upstream_(?:idle_timeout|aborted)|stream disconnected', re.I)
_IMAGE_AMBIGUOUS = re.compile(
    r'请求体|整包|请求总大小|'
    r'payment[ _-]+required|payment[ _-]+failed|insufficient[ _-]+funds|(?:需要|要求|请先)(?:付款|付费|支付|充值)|(?:余额|费用)不足|'
    r'(?:全部|所有|多个|多张|本批|本次)(?:的)?(?:附件|文件|图片|图像|上传内容)|(?:加起来|相加|合起来|累加|汇总|合算|总和|总量)|'
    r'(?:现已|已经|已|现|本次)(?:放开|解除|不再执行|停用|撤销)(?:限制)?|仅(?:为|供)(?:举例|示意|演示)|(?:例子|举例|示例|范例|示意值)|'
    r'(?:\b(?:per|for|each|every|within|over)[\s_-]+|/\s*)(?:(?:the|this|that|all|a|an|both|each|entire|whole|single|api|file|last|next|rolling)[\s_-]+){0,4}(?:[0-9][0-9,.]{0,16}[\s_-]*(?:api[\s_-]+)?|(?:two|three|four|five|six|seven|eight|nine|ten)[\s_-]+)?'
    r'(?:users?|organi[sz]ations?|orgs?|projects?|keys?|tenants?|workspaces?|teams?|devices?|ips?|groups?|messages?|requests?|batches|batch|accounts?|sessions?|conversations?|clients?|calls?|uploads?|payloads?|seconds?|minutes?|hours?|days?|weeks?|months?|years?|ms|s|secs?|mins?|hrs?|h)(?![a-z])|(?:\b(?:per|for|each|every|within|over)[\s_-]+|/\s*)(?:(?:the|this|that|a|an|each|entire|whole|single|api|file|last|next|rolling)[\s_-]+){0,4}(?:[0-9][0-9,.]{0,16}|two|three|four|five|six|seven|eight|nine|ten|multiple|several|all|both)[\s_-]*(?:images|files|pictures|attachments)(?![a-z])|'
    r'\b(?:ignored|exempt(?:ed|ion)?|informational(?:[ _-]only)?|non[ _-]?binding|(?:enforcement|(?:this[ _-]+)?limit)[ _-]+(?:is[ _-]+)?off)\b|'
    r'(?:/\s*|每(?:隔)?\s*)(?![1一]\s*张)[0-9一二三四五六七八九十百千万两,.]{1,16}\s*(?:毫秒|秒|分(?:钟)?|小时|天|日|周|月|年|张|个请求|条消息|次|个用户)|'
    r'(?:没有|无|不设|不受)(?:单张)?(?:图片|图像)?(?:文件)?(?:大小|容量|字节数)?(?:上限|限制)|不设限|豁免|仅作说明|仅供告知|(?:限制|上限)(?:已被|被|已)?忽略|'
    r'(?:\b(?:per|for|each|every)[\s_-]+|/\s*)(?:(?:the|all|each|entire|whole|single|api|file)[\s_-]+){0,3}'
    r'(?:users?|organi[sz]ations?|orgs?|projects?|keys?|tenants?|workspaces?|teams?|devices?|ips?|groups?|'
    r'messages?|requests?|batches|batch|accounts?|sessions?|conversations?|clients?|calls?|uploads?|seconds?|minutes?|hours?|days?|weeks?|months?|years?)(?![a-z])|'
    r'\b(?:old|previous(?:ly)?|former(?:ly)?|revoked|abolished|obsolete|expired|historical|deprecated|suggest(?:ed|ion)?|across|including\s+(?:all|both|the\s+entire)|per\s+(?:[0-9,]+\s+)?tokens?)\b|\b(?:inactive|example|illustrative|together|(?:all|both)\s+(?:the\s+)?(?:images|files|attachments|pictures))\b|(?:/\s*|\bper\s+)(?:ms|s|secs?|mins?|hrs?|min|h)(?![a-z])|(?:/\s*|每)(?:毫秒|秒|分钟?|小时|天|日|周|月)|(?:已)?过期|没有(?:大小|容量)?上限|[示范]例|举例|废弃|已废|旧版|原先|从前|未生效|无上限|仅供参考|按量计费|合并计算|总共|所有图像|全部图像|\b(?:soft[ _-]+(?:limit|cap)|(?:can|may)\s+be\s+exceeded|(?:permitted|allowed)\s+to\s+exceed|lifted|waived|across\s+(?:the\s+|a\s+)?(?:batch|request|message|images|files|all))\b|不生效|不限(?:制|大小)|整批|软限制|允许超出|'
    r'已(?:被)?(?:移除|去除|撤销|废止|失效|取消|关闭|放宽|废除)|不再(?:生效|限制|适用)|历史值|'
    r'每(?:个|位|一)?(?:用户|组织|项目|账号|账户|密钥|团队|租户|工作区|客户端|设备|请求)|'
    r'\b(?:no|without|not|unlimited|unrestricted|unenforced|ineffective|combined|aggregate|total|overall|'
    r'resolution|pixels?|dimensions?|megapixels?|request\s+(?:body|size|payload)|per\s+(?:api\s+)?request|'
    r'across\s+all|all\s+(?:images|attachments)|recommend(?:ed|ation)?|suggest(?:ed|ion)?|optional|'
    r'(?:is|are|but|still)\s+(?:allowed|supported|accepted|permitted)|format\s+only|advisory|disabled|waived|withdrawn|removed|deactivated|'
    r'(?:per|for|each|every)\s+(?:(?:the|all|each|entire|whole|single|api)\s+){0,3}'
    r'(?:messages?|requests?|batches|batch|accounts?|seconds?|minutes?|hours?|days?|sessions?|conversations?|calls?|uploads?))\b|'
    r'(?:总大小|总计|所有图片|全部图片|所有图像|全部图像|合计|合并计算|累计|总共|每次请求|不限制|没有限制|无限制|不限(?:制|大小|字节)?|未(?:强制|执行|生效)|'
    r'不是单张|并非单张|并非限制|不设上限|仅供参考|建议|推荐|分辨率|像素|取消|停用|已解除|未启用|(?:支持|允许)(?:上传)?(?:单张)?(?:图片|图像)(?:大小)?(?:超过|大于)|(?:可以|仍可|允许)上传|'
    r'每(?:条消息|条信息|批|账户|用户|次调用|个会话|秒|分钟|小时|天|日|周|月))', re.I)


_DISCLAIMED_IMAGE_LIMIT = re.compile(
    r'(?:\b(?:no|without)\s+(?:[a-z_-]+[ -]){0,5}(?:caps?|limits?|ceilings?|upper bounds?|maximums?)\b|\b(?:caps?|limits?|ceilings?|upper bounds?|maximums?)\s+(?:(?:is|are|was|were|has|have|been|now|no longer)\s+){0,4}(?:disabled|revoked|rescinded|lifted|removed|withdrawn|inactive|not applicable|not in effect)\b|\bno longer (?:limited|restricted|capped|enforced)\b|\b(?:per|each|every)\s+(?:account|user|api[ -]?key|tenant|client)s?\b|(?:未设(?:定|置)?|不存在|无|没有|不设|已解除|已取消)(?:单图|单张|图片|图像|大小|容量|字节数?|上游|硬性|强制|会话|轮数|轮次|次数|输入项|上下文|的){0,6}(?:上限|限制|封顶)|不再限(?:定|制)|不限(?:轮数|轮次|次数|大小|制)|(?:轮次|轮数|次数|大小|容量|字节数?)不限|不封顶|不受(?:此|该|本)?限制|(?:限制|上限)(?:已(?:经)?(?:被)?(?:解除|取消|移除|废止)|不适用|无效)|仅用于(?:说明|示例)|(?:可以|允许|可)(?:超过|大于)|\b(?:more|greater|larger) than\s+[\d.,]+\s*(?:bytes?|[KMGT]i?B)\s+(?:is|are)\s+(?:acceptable|allowed|permitted)\b)'
    r'|(?:\b(?:maximum|max)\s+(?:context\s+(?:length|size|window)|of\s+[\d,]+\s+items\s+allowed\s+in\s+input)\b|\breached\s+[\d,]+\s+model turns?\b|上下文(?:长度|窗口)?(?:的)?(?:限制|上限|最大长度)|已(?:回复|达)\s*\d+\s*轮)', re.I)


def _ambiguous_image_scope(text):
    if _DISCLAIMED_IMAGE_LIMIT.search(text):
        return True
    return _IMAGE_AMBIGUOUS.search(re.sub(r'\b(?:must\s+not\s+exceed|no\s+more\s+than)\b', '', text, flags=re.I))


def _replay_json(raw):
    """A duplicate key can hide an action, a competing limit or a refusal."""
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError('ambiguous JSON members')
        return result

    def reject_constant(_):
        raise ValueError('invalid JSON constant')

    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)


def _ops_rejection_codes(policy):
    # The parent passes the verified policy from the build it actually selected
    # (active or previous). This worker never reads a second, potentially
    # different manifest from disk. Missing or malformed policy fails closed.
    if policy is None:
        return frozenset()
    if not isinstance(policy, dict) or not all(isinstance(policy.get(k), list) and 0 < len(policy[k]) <= 256 for k in ('auth', 'business')):
        return None
    codes = policy['auth'] + policy['business']
    if any(not isinstance(code, str) or not re.fullmatch('[a-z0-9_]{1,80}', code) for code in codes) or len(set(codes)) != len(codes):
        return None
    return frozenset(codes)


def _provider_rejection(item, rejection_codes):
    if item.get('is_business_limited') is True:
        return True
    for key in ('upstream_status_code', 'upstream_error_code', 'code', 'type', 'status', 'http_status', 'status_code', 'http_status_code', 'reason', 'codex_error_info'):
        code = item.get(key)
        if not isinstance(code, (int, str)):
            continue
        code = str(code).lower().strip()
        if (code in rejection_codes or code in ('401', '402', '403', '429')
                or re.fullmatch(r'payment[ _-](?:required|failed)|insufficient[ _-]funds|subscription_error|permission_error', code)
                or _COMPETING_REJECTION.search(code)):
            return True
    return False


def _replay_conflict(value, *, image=False, rejection_codes=frozenset()):
    """Check the entire error envelope before extracting just one message."""
    if not isinstance(value, dict):
        return True
    # Follow diagnostic containers only. Do not inspect prompts, history or echoed requests.
    pending = [value]
    diagnostics = set()
    for index, item in enumerate(pending):
        if index >= 64:
            return True
        if isinstance(item, list):
            if len(item) > 64:
                return True
            pending.extend(item)
            continue
        if isinstance(item, str):
            if item.lstrip().startswith(('{', '[')):
                try:
                    pending.append(_replay_json(item))
                except (ValueError, RecursionError):
                    return True
                continue
            if _COMPETING_REJECTION.search(item) or (image and _ambiguous_image_scope(item)):
                return True
            if image:
                diagnostics.add(item)
            continue
        if not isinstance(item, dict):
            continue
        pending.extend(item[key] for key in ('response', 'error', 'errors', 'cause', 'detail', 'details', 'inner_error', 'incomplete_details',
                                              'upstream_error_message', 'error_message', 'codex_error_info',
                                              'reason', 'upstream_message', 'upstream_error_detail')
                       if isinstance(item.get(key), (list, dict, str)))
        if _provider_rejection(item, rejection_codes):
            return True
        if any(str(item.get(key)) in ('401', '402', '403', '429') for key in ('status', 'status_code', 'http_status', 'code')):
            return True
        event_type = item.get('type')
        if (item.get('required_action') is not None or item.get('incomplete_details') is not None
                or item.get('status') == 'requires_action' or item.get('retryable') is False
                or item.get('retry_after_ms') not in (None, 0, '0')
                or (isinstance(event_type, str) and event_type.endswith(('_call', '_call_output', '_tool_result')))
                or (image and any(item.get(key) is not None for key in ('turn_limit', 'max_turns', 'maximum_turns')))):
            return True
        if isinstance(event_type, str) and event_type.startswith('response.') and event_type not in (
                'response.created', 'response.in_progress', 'response.failed'):
            return True
        usage = item.get('usage')
        if (any(item.get(key) for key in ('output', 'output_text', 'choices', 'delta', 'tool_calls', 'item', 'refusal', 'text', 'tool_call', 'function_call', 'part', 'result', 'content'))
                or item.get('status') in ('completed', 'incomplete', 'cancelled', 'canceled', 'done', 401, 402, 403, 429)
                or item.get('type') in ('response.completed', 'response.incomplete', 'response.done',
                                        'response.cancelled', 'response.canceled')
                or (isinstance(usage, dict) and any(usage.get(key) not in (None, 0, '0')
                                                    for key in ('output_tokens', 'completion_tokens')))):
            return True
        for field in ('code', 'type', 'message', 'detail', 'reason', 'error', 'upstream_error_message', 'error_message', 'codex_error_info'):
            text = item.get(field)
            if isinstance(text, str) and (_COMPETING_REJECTION.search(text) or (image and _ambiguous_image_scope(text))):
                return True
            if image and isinstance(text, str):
                diagnostics.add(text)
    figures = set()
    for text in diagnostics:
        if re.search(r'[\ud800-\udfff]', text):
            return True
        figures.update(_image_size_evidence(text)[1])
        if len(figures) > 1:
            return True
    return False


def _error_message_text(value, *, strict=False, image=True, rejection_codes=frozenset()):
    """Only error envelopes can trigger a retry of an HTTP 200 response."""
    if _replay_conflict(value, image=image, rejection_codes=rejection_codes):
        return ''
    nested = value.get('response')
    if isinstance(nested, dict) and (nested.get('error') or value.get('type') in ('response.failed', 'error')):
        value = nested
    error = value.get('error')
    if error is None and (not strict or value.get('type') in ('error', 'response.failed') or value.get('status') == 'failed'):
        error = value
    if isinstance(error, str):
        return error
    if isinstance(error, dict):
        for key in ('message', 'detail', 'error'):
            if isinstance(error.get(key), str):
                return error[key]
    return ''


def _scaled_image_bytes(number, unit):
    # Decimal's default precision may round a tiny fractional byte to equality.
    from decimal import localcontext
    with localcontext() as ctx:
        ctx.prec = len(number.as_tuple().digits) + 16
        return number * _IMAGE_LIMIT_FACTORS[unit]


def _image_size_evidence(text):
    # Distinguish a reported file size from a separately identified actual cap.
    explicit = re.fullmatch(
        rf"(?:此|该)?(?:图片|图像)(?:大小)?(?:超过|大于|为)\s*{_IMAGE_LIMIT_NUMBER}\s*(?:{_IMAGE_LIMIT_UNIT}|字节)"
        rf"\s*[,，。]\s*(?:实际|单张)(?:限制|上限)(?:为|是)\s*(?P<cap>{_IMAGE_LIMIT_VALUE})[。.]?", text, re.I)
    if not explicit:
        explicit = re.fullmatch(
            rf"(?:the )?image(?: (?:file|size))? (?:is (?:larger|greater) than|exceeds|is)\s*{_IMAGE_LIMIT_NUMBER}\s*{_IMAGE_LIMIT_UNIT}"
            rf"\s*[,;.]\s*(?:the )?actual (?:per[- ]image )?(?:limit|maximum)(?: is|:)\s*(?P<cap>{_IMAGE_LIMIT_VALUE})[.]?", text, re.I)
    if explicit:
        text = '单张图片限制为 ' + explicit.group('cap')
    # Extra sizes must be explicitly identified as observations. Refuse to
    # guess which number is the actual threshold in an ambiguous rejection.
    stripped = re.sub(
        rf"(?:\b(?:received|got|actual (?:file )?size(?: is)?)|当前图片(?:大小)?为|实际大小(?:为|是)?)\s*[:：]?\s*{_IMAGE_LIMIT_VALUE}",
        '', text, flags=re.I)
    figures = {_scaled_image_bytes(Decimal(match['number'].replace(',', '')), match['unit'].lower())
               for match in re.finditer(_IMAGE_LIMIT_VALUE, stripped, re.I)}
    return text, figures


def _image_limit_from_error(body: bytes, *, for_retry=False, ops_rejections=None) -> int | None:
    """Read only an explicitly rejected per-image byte cap, never an observed size."""
    rejection_codes = frozenset() if ops_rejections is None else _ops_rejection_codes(ops_rejections)
    if rejection_codes is None:
        return None
    if not isinstance(body, bytes) or len(body) > _ERROR_PREFIX_BYTES:
        return None
    text = body.decode('utf-8-sig', 'replace').strip()
    if text.startswith('<'):
        return None
    if text.startswith(('{', '[')):
        try:
            text = _error_message_text(_replay_json(text), rejection_codes=rejection_codes)
        except (ValueError, RecursionError):
            return None
    # A qualification in a following sentence still applies to this rejection.
    if not text or _COMPETING_REJECTION.search(text) or _ambiguous_image_scope(text):
        return None
    text, figures = _image_size_evidence(text)
    if len(figures) != 1:
        return None
    limits = set()
    for sentence in re.split(r"(?<!\d)\.|\.(?!\d)|[!?;\n。；]", text):
        for pattern in _IMAGE_LIMIT_PATTERNS:
            for match in pattern.finditer(sentence):
                try:
                    number = Decimal(match.group('number').replace(',', ''))
                    unit = match.group('unit').lower()
                    size = _scaled_image_bytes(number, unit)
                    limit = int(size)
                    # Keep the advertised size for observation. The retry image
                    # must also fit strict inequalities at an exact byte boundary.
                    if for_retry and size == limit and re.search(
                            r"\bmust\s+be\s*(?:under\b|below\b|(?:less|smaller)\s+than\b|<(?![=]))|必须小于",
                            match.group(0), re.I):
                        limit -= 1
                except (InvalidOperation, KeyError, ValueError, OverflowError):
                    continue
                if 0 < limit <= 2**63 - 1:
                    limits.add(limit)
    return next(iter(limits)) if len(limits) == 1 else None


_ERROR_PREFIX_BYTES = 64 * 1024


def _encode(image, fmt: str, **kwargs) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, format=fmt, **kwargs)
    return buffer.getvalue()


def _shrink(data: bytes, max_bytes: int) -> tuple[bytes, str] | None:
    try:
        from PIL import Image
    except ImportError:
        return None
    try:
        source = Image.open(io.BytesIO(data))
        if getattr(source, 'is_animated', False) or getattr(source, 'n_frames', 1) > 1:
            return None
        source.load()
    except Exception:
        return None
    if len(data) <= max_bytes:
        return data, (source.format or "PNG").upper()
    has_alpha = source.mode in ("RGBA", "LA") or "transparency" in source.info
    from PIL import ImageOps
    image = ImageOps.exif_transpose(source).convert("RGBA" if has_alpha else "RGB")
    width, height = image.size
    # Prefer JPEG for opaque photos; keep PNG when transparency matters.
    fmt = "PNG" if has_alpha else "JPEG"
    for scale in (1.0, 0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.25):
        resized = image.resize((max(1, int(width * scale)), max(1, int(height * scale))), Image.Resampling.LANCZOS)
        if fmt == "JPEG":
            for quality in (88, 80, 72, 64, 56, 48):
                encoded = _encode(resized, "JPEG", quality=quality, optimize=True, progressive=True)
                if len(encoded) <= max_bytes:
                    return encoded, "JPEG"
        else:
            encoded = _encode(resized, "PNG", optimize=True)
            if len(encoded) <= max_bytes:
                return encoded, "PNG"
    return None


_MIME = {"JPEG": "image/jpeg", "PNG": "image/png"}


def _shrink_b64(value: str, max_bytes: int) -> tuple[str, str] | None:
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    if len(raw) <= max_bytes:
        return None
    shrunk = _shrink(raw, max_bytes)
    if shrunk is None:
        return None
    encoded, fmt = shrunk
    return base64.b64encode(encoded).decode("ascii"), _MIME.get(fmt, "image/png")


def main():
    data = json.load(sys.stdin)
    policy = data.get('opsRejections')
    if not isinstance(policy, dict) or _ops_rejection_codes(policy) is None:
        raise ValueError('missing or invalid verified rejection policy')
    limit = _image_limit_from_error(data['message'].encode('utf-8'), for_retry=True,
                                    ops_rejections=policy)
    if not limit:
        return
    changed = []
    for n, value in enumerate(data['images']):
        item = _shrink_b64(value, limit)
        if item:
            changed.append([n, *item])
        elif len(base64.b64decode(value, validate=True)) > limit:
            # A partial rewrite would still be rejected. Keep the original.
            return
    if changed:
        json.dump(dict(changed=changed, limit=limit), sys.stdout, separators=(',', ':'))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        sys.exit(1)
