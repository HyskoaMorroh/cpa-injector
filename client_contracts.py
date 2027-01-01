"""Public source facts used by the existing parameter/model import workflow.

This module never reads local client checkouts, credentials, or upstream APIs.
It downloads allowlisted GitHub source through contracts._get and parses data;
it does not execute downloaded code or claim to reproduce a client runtime.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import sys
import tempfile
import time
import urllib.parse
from typing import Any

import contracts


CACHE_FILENAME = "client-contracts-cache.json"
MAX_SOURCE_BYTES = 8 * 1024 * 1024

# Paths identify source evidence, not executable adapters or upstream endpoints.
SOURCE_REGISTRY = {
    "cpa": {"repo": "router-for-me/CLIProxyAPI", "ref": "main", "files": {
        "cpa_schema": "internal/config/config_types.go",
        "cpa_claude_request": "internal/runtime/executor/claude_executor_request.go",
        "cpa_codex_request": "internal/runtime/executor/codex_executor_request.go",
        "cpa_proxy": "sdk/proxyutil/proxy.go",
    }},
    "cpamp": {"repo": "cpamp-hq/cpamp", "ref": "latest", "files": {
        "cpamp_provider": "apps/web/src/types/provider.ts",
        "cpamp_serializer": "apps/web/src/services/api/providers.ts",
        "cpamp_version": "apps/web/package.json",
    }},
    "cc_switch": {"repo": "farion1231/cc-switch", "ref": "main", "files": {
        "cc_switch_claude": "src-tauri/src/proxy/providers/claude.rs",
        "cc_switch_codex": "src-tauri/src/proxy/providers/codex.rs",
        "cc_switch_version": "src-tauri/Cargo.toml",
    }},
    "claude": {"repo": "anthropics/claude-code", "ref": "main", "files": {
        "claude_helper": "plugins/security-guidance/hooks/llm.py",
        "claude_changelog": "CHANGELOG.md",
    }},
    "codex": {"repo": "openai/codex", "ref": "main", "files": {
        "codex_provider": "codex-rs/model-provider-info/src/lib.rs",
        "codex_request": "codex-rs/core/src/client.rs",
        "codex_identity": "codex-rs/login/src/auth/default_client.rs",
        "codex_proxy": "codex-rs/http-client/src/outbound_proxy.rs",
        "codex_ca": "codex-rs/http-client/src/custom_ca.rs",
        "codex_models": "codex-rs/models-manager/models.json",
        "codex_version": "codex-rs/Cargo.toml",
    }},
    "vscode": {"repo": "microsoft/vscode", "ref": "main", "files": {
        "vscode_custom_endpoint": "extensions/copilot/src/extension/byok/vscode-node/customEndpointProvider.ts",
        "vscode_openai_endpoint": "extensions/copilot/src/extension/byok/node/openAIEndpoint.ts",
        "vscode_anthropic": "extensions/copilot/src/extension/byok/vscode-node/anthropicProvider.ts",
        "vscode_converter": "extensions/copilot/src/extension/byok/common/anthropicMessageConverter.ts",
        "vscode_version": "package.json",
    }},
    "sub2api": {"repo": "Wei-Shaw/sub2api", "ref": "main", "files": {
        "sub2api_identity": "backend/internal/service/identity_service.go",
        "sub2api_tls": "backend/internal/pkg/tlsfingerprint/dialer.go",
    }},
}


def _merge(target: dict, source: dict) -> None:
    for key, value in source.items():
        if isinstance(value, dict):
            existing = target.setdefault(key, {})
            if isinstance(existing, dict):
                _merge(existing, value)
        elif isinstance(value, list):
            existing = target.setdefault(key, [])
            if isinstance(existing, list):
                for item in value:
                    if item not in existing:
                        existing.append(copy.deepcopy(item))
        else:
            target[key] = copy.deepcopy(value)


def _block(text: str, declaration: str) -> str:
    """Read one named declaration; no evaluation of source syntax is performed."""
    match = re.search(declaration + r"\s*\{", text)
    if not match:
        return ""
    start = match.end()
    masked = re.sub(r'"(?:\\.|[^"\\])*"', lambda m: " " * len(m.group()), text)
    depth = 1
    for pos in range(start, len(masked)):
        depth += (masked[pos] == "{") - (masked[pos] == "}")
        if depth == 0:
            return text[start:pos]
    return ""


def _extract_file(alias: str, text: str) -> dict[str, Any]:
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_SOURCE_BYTES:
        return {}
    if alias.endswith("_version"):
        # Version files are registered evidence, not parameter declarations.
        return {}
    if alias == "codex_provider":
        provider = _block(text, r"pub\s+struct\s+ModelProviderInfo")
        wire = _block(text, r"pub\s+enum\s+WireApi")
        parameters = sorted(set(re.findall(r"\bpub\s+(\w+)\s*:", provider)))
        apis = [name.lower() for name in re.findall(r"(?:^|[,}\]])\s*(?:#\[[^]]+\]\s*)*([A-Z]\w*)\s*(?=,|$)", wire)]
        return {"codex": {"provider_parameters": parameters, "wire_apis": sorted(set(apis))}}
    if alias == "codex_models":
        models = contracts.parse_codex_models(text)
        return {"codex": {"models": models}}
    if alias == "codex_request":
        names = ("model", "instructions", "input", "tools", "tool_choice", "parallel_tool_calls",
                 "reasoning", "text", "include", "store", "stream", "previous_response_id")
        bodies = "\n".join(_block(text[m.start():], r"ResponsesApiRequest")
                           for m in re.finditer(r"\bResponsesApiRequest\s*\{", text))
        fields = [n for n in names if re.search(r"\b" + n + r"\s*[:,]", bodies)]
        dynamic = [n for n in ("x-codex-turn-state", "x-client-request-id", "session_id", "thread_id")
                   if '"' + n + '"' in text]
        return {"codex": {"request_parameters": fields, "dynamic_header_names": dynamic}}
    if alias in ("codex_proxy", "codex_ca", "codex_identity"):
        names = re.findall(r'"((?:HTTPS?|ALL|NO)_PROXY|CODEX_CA_CERTIFICATE|SSL_CERT_FILE|SSL_CERT_DIR|CODEX_INTERNAL_ORIGINATOR_OVERRIDE)"', text)
        return {"codex": {"environment_parameters": sorted(set(names))}}
    if alias == "vscode_custom_endpoint":
        union = re.search(r"type\s+CustomEndpointApiType\s*=\s*([^;]+);", text)
        apis = re.findall(r"['\"]([a-z-]+)['\"]", union.group(1)) if union else []
        model = _block(text, r"interface\s+_CustomEndpointModelConfig")
        config = _block(text, r"interface\s+CustomEndpointModelProviderConfig[^\{]*")
        fields = re.findall(r"^\s*(\w+)\??\s*:", model + "\n" + config, re.M)
        paths = re.findall(r"['\"](/(?:responses|messages|chat/completions))['\"]", text)
        return {"vscode": {"api_types": sorted(set(apis)), "configuration_parameters": sorted(set(fields)),
                           "explicit_endpoint_paths": sorted(set(paths))}}
    if alias == "vscode_openai_endpoint":
        names = re.findall(r"headers\[['\"]([^'\"]+)['\"]\]\s*=", text)
        return {"vscode": {"credential_header_names": sorted(set(names)),
                           "owns_authorization": bool(re.search(r"ownsAuthorization\s*=\s*true", text))}}
    if alias == "vscode_anthropic":
        fields = [n for n in ("model", "messages", "system", "max_tokens", "tools", "thinking", "context_management")
                  if re.search(r"\b" + n + r"\s*:", text)]
        return {"vscode": {"anthropic_request_parameters": fields}}
    if alias == "vscode_converter":
        blocks = re.findall(r"type:\s*['\"](tool_use|tool_result|thinking|redacted_thinking)['\"]", text)
        return {"vscode": {"anthropic_content_blocks": sorted(set(blocks))}}
    if alias == "claude_helper":
        env = re.findall(r"(?:os\.environ\.get|os\.getenv)\(['\"]([A-Z][A-Z0-9_]+)['\"]", text)
        header = re.findall(r"headers\[['\"]([^'\"]+)['\"]\]\s*=", text)
        return {"claude": {"helper_environment_parameters": sorted(set(env)),
                           "helper_auth_header_names": sorted(set(header)),
                           "evidence_scope": "public security-guidance helper; not the complete Claude Code runtime"}}
    if alias == "claude_changelog":
        # Changelog mentions remain evidence; they never become routable models here.
        return {"claude": {"changelog_mentions": contracts.parse_claude_changelog(text)}}
    if alias.startswith("cpa_"):
        mapping = {"cpa_schema": "config_types", "cpa_claude_request": "claude_request",
                   "cpa_codex_request": "codex_request", "cpa_proxy": "proxyutil"}
        if alias in mapping:
            parsed = contracts.parse_contracts({mapping[alias]: text})
            allowed = ("section_fields", "section_field_types", "proxy_schemes", "claude_betas")
            facts = {k: parsed[k] for k in allowed if k in parsed}
            return {"cpa": facts} if facts else {}
    if alias.startswith("cpamp_"):
        fields = re.findall(r"^\s*(\w+)\??\s*:\s*[^\n;]+[;,]?", text, re.M)
        return {"cpamp": {"declared_parameter_names": sorted(set(fields))}}
    if alias.startswith("cc_switch_"):
        paths = re.findall(r'"(/v1/(?:messages|responses|chat/completions))"', text)
        facts: dict[str, Any] = {"endpoint_paths": sorted(set(paths))}
        # 较新的 cc-switch 不再在 Claude 供应商文件里写端点路径，而是声明它支持的接口格式
        # （get_claude_api_format 的各个返回值）。两种写法都认，取值都来自源码本身。
        body = _block(text, r"\bfn\s+get_claude_api_format\s*\([^)]*\)\s*->\s*[^{;]+")
        formats = (re.findall(r'(?:=>|\breturn)\s*"([a-z][a-z0-9_]*)"', body)
                   + re.findall(r'^\s*"([a-z][a-z0-9_]*)"\s*$', body, re.M))
        if formats:
            facts["api_formats"] = sorted(set(formats))
        return {"cc_switch": facts}
    if alias.startswith("sub2api_"):
        names = re.findall(r'"(User-Agent|user-agent|x-stainless-[a-z-]+|x-app|anthropic-beta)"', text)
        libraries = re.findall(r'"(github.com/[^"\n]*(?:utls|tlsfingerprint)[^"\n]*)"', text)
        return {"sub2api": {"referenced_identity_header_names": sorted(set(names)),
                            "tls_library_imports": sorted(set(libraries))}}
    return {}


def extract_client_facts(files: dict[str, str]) -> dict[str, Any]:
    """Extract allowlisted field/protocol facts from {registered_alias: source_text}.

    Facts are evidence for the existing import chain. Dynamic session headers,
    tool conversion, authentication refresh and TLS remain runtime behavior.
    """
    facts: dict[str, Any] = {}
    for alias, text in files.items():
        _merge(facts, _extract_file(alias, text))
    return facts


def supplement_model_catalog(catalog: dict[str, list[dict]], manifest: dict) -> dict[str, list[dict]]:
    """Copy the existing catalog and add explicit public Codex catalog IDs only.

    Existing IDs/metadata and all selection rules remain the caller's authority.
    Changelog text, source-code keywords and transport preferences add no models.
    """
    result = copy.deepcopy(catalog)
    present = {m.get("id") for values in result.values() if isinstance(values, list)
               for m in values if isinstance(m, dict)}
    facts = manifest.get("facts")
    codex = facts.get("codex") if isinstance(facts, dict) else None
    models = codex.get("models") if isinstance(codex, dict) else None
    if not isinstance(models, dict):
        return result
    for name, info in models.items():
        if (not isinstance(name, str) or not name or not isinstance(info, dict)
                or info.get("visibility") != "list" or info.get("supported_in_api") is False or name in present):
            continue
        item: dict[str, Any] = {"id": name, "owned_by": "openai"}
        context = info.get("max_context_window") or info.get("context_window")
        if isinstance(context, int) and not isinstance(context, bool) and context > 0:
            item["context_length"] = context
        if not isinstance(result.get("codex-pro"), list):
            result["codex-pro"] = []
        result["codex-pro"].append(item)
        present.add(name)
    return result


def _version(alias: str, text: str) -> str | None:
    if alias == "claude_changelog":
        match = re.search(r"^##\s+\[?(\d+\.\d+\.\d+[-.\w]*)", text, re.M)
        return match.group(1) if match else None
    if not alias.endswith("_version"):
        return None
    try:
        parsed = json.loads(text)
        value = parsed.get("version") if isinstance(parsed, dict) else None
        if isinstance(value, str) and re.fullmatch(r"\d+\.\d+\.\d+[-.\w]*", value):
            return value
    except ValueError:
        pass
    match = re.search(r'^\[(?:workspace\.package|package)\]\s*\n((?:(?!^\[).|\n)*?)^version\s*=\s*"([\w.+-]+)"', text, re.M)
    return match.group(2) if match else None


def _extraction_error(alias: str, text: str, facts: dict) -> str | None:
    """Recognize each registered source's minimum supported semantic shape.

    An HTTP body is not proof that an extractor still understands its format.
    Version files, a versioned changelog without model mentions, and the CPA
    Codex request file deliberately need not supply generation facts.
    """
    registered = {name for spec in SOURCE_REGISTRY.values() for name in spec["files"]}
    if alias not in registered:
        return "no semantic extraction rule registered for " + alias
    # The registered Markdown changelog documents HTML examples such as
    # `<head>`. Its explicit title and a version heading distinguish that
    # source shape from an HTML response/error page; other sources stay strict.
    versioned_markdown_changelog = (
        alias == "claude_changelog"
        and re.match(r"\A\ufeff?\s*#[ \t]+Changelog[ \t]*(?:\r?\n|\Z)", text, re.I)
        and _version(alias, text) is not None
    )
    if not versioned_markdown_changelog and re.search(r"<(?:!doctype\s+html|html|head|body)\b", text, re.I):
        return "HTML response is not a supported source file"
    if alias.endswith("_version") or alias == "claude_changelog":
        return None if _version(alias, text) else "expected version declaration not found"
    if alias == "codex_models":
        try:
            data = json.loads(text)
        except ValueError:
            return "invalid model catalog JSON"
        models = data.get("models") if isinstance(data, dict) else data
        if not isinstance(models, list) or any(not isinstance(model, dict)
                or not isinstance(model.get("slug"), str) or not model["slug"].strip()
                for model in models):
            return "expected model list with nonblank slug in every entry"
        return None
    if alias == "cpa_codex_request":
        understood = (re.search(r"^package\s+executor\b", text, re.M)
                      and re.search(r"\bcodex(?:UserAgent|Originator)\b|func\s+(?:\([^)]*\*CodexExecutor\)\s*)?\w*[Cc]odex\w*\s*\(", text))
        return None if understood else "expected CPA Codex request declarations not found"
    required = {
        "codex_provider": ("codex", ("provider_parameters", "wire_apis")),
        "codex_request": ("codex", ("request_parameters",)),
        "codex_proxy": ("codex", ("environment_parameters",)),
        "codex_ca": ("codex", ("environment_parameters",)),
        "codex_identity": ("codex", ("environment_parameters",)),
        "vscode_custom_endpoint": ("vscode", ("api_types", "configuration_parameters")),
        "vscode_anthropic": ("vscode", ("anthropic_request_parameters",)),
        "vscode_converter": ("vscode", ("anthropic_content_blocks",)),
        "cpa_schema": ("cpa", ("section_fields",)),
        "cpa_claude_request": ("cpa", ("claude_betas",)),
        "cpa_proxy": ("cpa", ("proxy_schemes",)),
        "cpamp_provider": ("cpamp", ("declared_parameter_names",)),
        "cpamp_serializer": ("cpamp", ("declared_parameter_names",)),
        "cc_switch_claude": ("cc_switch", ("endpoint_paths",)),
        "cc_switch_codex": ("cc_switch", ("endpoint_paths",)),
        "sub2api_identity": ("sub2api", ("referenced_identity_header_names",)),
        "sub2api_tls": ("sub2api", ("tls_library_imports",)),
    }
    if alias == "vscode_openai_endpoint":
        values = facts.get("vscode", {})
        understood = values.get("credential_header_names") or re.search(r"\bownsAuthorization\s*=\s*(?:true|false)\b", text)
    elif alias == "claude_helper":
        values = facts.get("claude", {})
        understood = values.get("helper_environment_parameters") or values.get("helper_auth_header_names")
    elif alias == "cc_switch_claude":
        # 端点路径（旧写法）或接口格式声明（新写法），认得其中一种就算读懂了。
        values = facts.get("cc_switch", {})
        understood = values.get("endpoint_paths") or values.get("api_formats")
    elif alias in required:
        project, fields = required[alias]
        understood = all(facts.get(project, {}).get(field) for field in fields)
    else:
        return "no semantic extraction rule registered for " + alias
    return None if understood else "expected source declarations or extracted facts not found"


def _digest(facts: dict) -> str:
    return hashlib.sha256(json.dumps(facts, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def _load(path: str) -> dict:
    try:
        if os.path.getsize(path) > MAX_SOURCE_BYTES:
            return {}
        with open(path, encoding="utf-8-sig") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) and data.get("schema_version") == 1 else {}
    except (OSError, ValueError, TypeError):
        return {}


def _registry(overrides: dict | None) -> dict:
    sources = copy.deepcopy(SOURCE_REGISTRY if overrides is None else overrides)
    for key, spec in sources.items():
        if key not in SOURCE_REGISTRY or not isinstance(spec, dict):
            raise ValueError("Unknown public reference project")
        if spec.get("repo") != SOURCE_REGISTRY[key]["repo"]:
            raise ValueError("Public reference repository does not match the registered project")
        spec.setdefault("ref", "main")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", str(spec["ref"])):
            raise ValueError("Invalid public reference revision")
        if not isinstance(spec.get("files"), dict):
            raise ValueError("Public reference files must be a mapping")
        for alias, path in spec["files"].items():
            if (alias not in SOURCE_REGISTRY[key]["files"] or not isinstance(path, str)
                    or not path or path.startswith("/") or ".." in path.split("/")
                    or re.search(r"[\\?#:@]", path)):
                raise ValueError("Invalid public reference source path")
    return sources


def _cached_file(caches: list[tuple[dict, str]], key: str, spec: dict, alias: str, path: str) -> tuple[dict, str]:
    for cache, origin in caches:
        projects = cache.get("projects")
        project = projects.get(key) if isinstance(projects, dict) else None
        if not isinstance(project, dict) or (project.get("repo"), project.get("ref")) != (spec["repo"], spec["ref"]):
            continue
        files = project.get("files")
        record = files.get(alias) if isinstance(files, dict) else None
        if (isinstance(record, dict) and record.get("path") == path and isinstance(record.get("facts"), dict)
                and record.get("facts_sha256") == _digest(record["facts"])
                and re.fullmatch(r"[0-9a-f]{64}", str(record.get("sha256", "")))):
            return copy.deepcopy(record), origin
    return {}, ""


def _cached_release_ref(caches: list[tuple[dict, str]], key: str, spec: dict) -> str | None:
    """Find the ref recorded by a usable cached file for an offline ``latest`` source."""
    for cache, origin in caches:
        projects = cache.get("projects")
        project = projects.get(key) if isinstance(projects, dict) else None
        if not isinstance(project, dict) or project.get("repo") != spec.get("repo"):
            continue
        candidate = project.get("ref")
        if not isinstance(candidate, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", candidate):
            continue
        cached_spec = {**spec, "ref": candidate}
        if any(_cached_file([(cache, origin)], key, cached_spec, alias, path)[0]
               for alias, path in spec.get("files", {}).items()):
            return candidate
    return None


def _finite_timestamp(value: Any) -> float:
    try:
        number = float(value)
        return number if math.isfinite(number) and number >= 0 else 0
    except (TypeError, ValueError, OverflowError):
        return 0


# 这些参考文件不只是留作证据，还直接进入产物：codex_models 用来给模型清单补充型号
# （见 supplement_model_catalog）。它们缺失时要按警告报告，不能只写进普通日志。
_PRODUCT_INPUT_ALIASES = frozenset({"codex_models"})


def describe_refresh(manifest: dict) -> tuple[list[str], list[str]]:
    """把一次参考源码刷新的结果写成给人看的话：(普通日志行, 需要留意的警告行)。

    三种情况分开说，因为处理办法不同：
      · 上游把文件移除或改名了 —— 重试没有用，要更新的是本工具登记的路径；
      · 文件还在，但写法变了、本工具读不懂 —— 沿用上次读懂的快照；
      · 本次没连上 —— 下次联网就会恢复。
    没有快照可用、因而什么都没用到的被移除文件只写进普通日志：它不影响产物，
    每次运行都报警告只会让真正的警告被忽略。例外是直接进入产物的文件（模型清单的补充
    来源）：没有它产物会少型号，按警告报告。

    这里只负责把结果写成话。清单来自缓存文件，里面的时间和形状都可能不合法；遇到这种
    情况写成“日期未知”或跳过那一项，不抛异常 —— 一条说明文字不该让整次运行中断。
    """
    def name(repo: Any, path: Any) -> str:
        return f"{repo} 的 {path}"

    def day(stamp: Any) -> str:
        value = _finite_timestamp(stamp)
        # 明显在将来的时间（毫秒当成秒写入、手工改动、文件损坏）不可信；超出平台范围的值
        # 还会让 time.localtime 抛 OSError / OverflowError。
        if value <= 0 or value > time.time() + 86400:
            return "日期未知"
        try:
            return time.strftime("%Y-%m-%d", time.localtime(value))
        except (OSError, OverflowError, ValueError):
            return "日期未知"

    info: list[str] = []
    warnings: list[str] = []
    if not isinstance(manifest, dict):
        return info, warnings
    listed = manifest.get("removed_upstream")
    removed = [item for item in (listed if isinstance(listed, list) else []) if isinstance(item, dict)]
    missing_inputs = [name(item.get("repo"), item.get("path")) for item in removed
                      if not item.get("snapshot_in_use") and item.get("alias") in _PRODUCT_INPUT_ALIASES]
    gone = [name(item.get("repo"), item.get("path")) for item in removed
            if not item.get("snapshot_in_use") and item.get("alias") not in _PRODUCT_INPUT_ALIASES]
    frozen = [name(item.get("repo"), item.get("path")) + f"（快照取自 {day(item.get('snapshot_fetched_at'))}）"
              for item in removed if item.get("snapshot_in_use")]
    if gone:
        info.append("上游仓库里已经没有这些参考文件（被移除或改名），本次没有用到它们："
                    + "；".join(gone))
    if missing_inputs:
        warnings.append("上游仓库里已经没有这些参考文件（被移除或改名），本机也没有可用的快照，"
                        "本次不会用它们给模型清单补充型号，需要更新本工具登记的路径：" + "；".join(missing_inputs))
    if frozen:
        warnings.append("上游仓库里已经没有这些参考文件（被移除或改名），正在沿用此前取到的快照，"
                        "内容不会再随上游更新，需要更新本工具登记的路径：" + "；".join(frozen))
    unreadable: list[str] = []
    unreachable: list[str] = []
    projects = manifest.get("projects") if isinstance(manifest.get("projects"), dict) else {}
    for project in projects.values():
        files = project.get("files") if isinstance(project, dict) else None
        for record in (files if isinstance(files, dict) else {}).values():
            if not isinstance(record, dict):
                continue
            label = name(project.get("repo"), record.get("path"))
            snapshot = (f"（沿用 {day(record.get('fetched_at'))} 的快照）" if isinstance(record.get("facts"), dict)
                        else "（没有快照，本次不使用）")
            if record.get("parse_status") == "parse-failed":
                unreadable.append(label + snapshot)
            elif record.get("download_status") == "unavailable":
                unreachable.append(label + snapshot)
    if unreadable:
        warnings.append("这些参考文件在上游改了写法，本工具还读不懂，没有采用新内容：" + "；".join(unreadable))
    if unreachable:
        warnings.append("这些参考文件本次没能取到（网络不通或被限流），下次联网会重试：" + "；".join(unreachable))
    if manifest.get("errors") and not (unreadable or unreachable):
        # 其余情形（离线且没有快照、缓存写不进去等）沿用原来的总括说法。
        warnings.append("部分参考源码本次未能在线核验，保留有来源记录的公开快照；"
                        "不把未验证事实当作新参数写入。")
    return info, warnings


def validate_generation_projects(projects, revisions):
    """Validate cached facts at the exact revisions selected for generation."""
    if not isinstance(projects, dict) or set(projects) != {"cpa", "cpamp", "sub2api"}:
        raise contracts.ContractError("离线快照缺少三项目参考契约")
    for key, project in projects.items():
        spec = SOURCE_REGISTRY[key]
        repo = spec["repo"]
        ref = revisions[repo]
        if (not isinstance(project, dict) or project.get("repo") != repo or project.get("ref") != ref
                or not isinstance(project.get("files"), dict) or set(project["files"]) != set(spec["files"])):
            raise contracts.ContractError(f"{repo} 的离线契约与提交或文件清单不符")
        for alias, path in spec["files"].items():
            row = project["files"][alias]
            expected = f"https://raw.githubusercontent.com/{repo}/{ref}/{urllib.parse.quote(path, safe='/')}"
            if (not isinstance(row, dict) or row.get("status") != "online" or row.get("path") != path
                    or row.get("verification_status") != "verified-online" or row.get("parse_status") != "parsed"
                    or row.get("source_url") != expected or not isinstance(row.get("facts"), dict)
                    or not re.fullmatch(r"[0-9a-f]{64}", str(row.get("sha256", "")))
                    or row.get("facts_sha256") != _digest(row["facts"])
                    or not 0 < _finite_timestamp(row.get("online_verified_at")) <= time.time() + 300):
                raise contracts.ContractError(f"{repo} 的离线参考文件未通过来源、解析或摘要核验：{alias}")


def refresh_client_contracts(cache_path, offline: bool = False, source_overrides: dict | None = None,
                             *, revisions: dict[str, str] | None = None, verified_projects=None) -> dict:
    """Return facts plus per-file provenance for seven public reference projects.

    Source overrides replace the registry for focused tests/refreshes and must
    retain registered repository identities. Offline mode reads only the public
    facts cache and optional sys._MEIPASS/client-contracts-cache.json snapshot.
    Failure preserves marked stale facts and never probes an upstream account.
    """
    registry = _registry(source_overrides)
    if verified_projects is not None:
        if not offline or revisions is None:
            raise contracts.ContractError("离线快照须与指定提交一并使用")
        validate_generation_projects(verified_projects, revisions)
        for key, project in verified_projects.items():
            registry[key]["ref"] = project["ref"]
        revisions = None
    if revisions is not None:
        if offline:
            raise contracts.ContractError("指定提交的离线生成须提供三项目核验快照")
        else:
            for key in ("cpa", "cpamp", "sub2api"):
                repo = registry[key]["repo"]
                commit = revisions.get(repo, "")
                if not re.fullmatch(r"[0-9a-f]{40}", commit):
                    raise contracts.ContractError(f"{repo} 缺少有效提交")
                registry[key]["ref"] = commit
    now = time.time()
    result: dict[str, Any] = {"schema_version": 1, "generated_at": now, "offline": offline,
                             "projects": {}, "facts": {}, "errors": [], "removed_upstream": []}
    caches = [(_load(os.fspath(cache_path)), "cache")] if cache_path else []
    if getattr(sys, "_MEIPASS", None):
        caches.append((_load(os.path.join(sys._MEIPASS, CACHE_FILENAME)), "bundled-cache"))
    if not offline and callable(getattr(contracts, "begin_source_refresh", None)):
        contracts.begin_source_refresh()
    for key, original_spec in registry.items():
        spec = copy.deepcopy(original_spec)
        if spec.get("ref") == "latest" and offline:
            # Offline mode cannot resolve a moving GitHub release. Reuse the ref
            # attached to a verified cached file so the existing snapshot remains
            # addressable without any network request.
            spec["ref"] = _cached_release_ref(caches, key, spec) or "latest"
        elif spec.get("ref") == "latest":
            # Resolve the release tag before building raw.githubusercontent.com
            # URLs; "latest" is not a Git ref on GitHub.
            spec["ref"] = (contracts._latest_release_tag(spec["repo"]) or "main")
        project: dict[str, Any] = {"repo": spec["repo"], "ref": spec["ref"], "version": None,
                                   "version_source": None, "files": {}}
        result["projects"][key] = project
        for alias, path in spec["files"].items():
            pinned = revisions is not None and spec["repo"] in revisions
            if verified_projects is not None and key in verified_projects:
                record, origin = copy.deepcopy(verified_projects[key]["files"][alias]), "cache"
            else:
                record, origin = ({}, "") if pinned else _cached_file(caches, key, spec, alias, path)
            if record:
                # 快照里可能带着上一轮留下的失败说明；它描述的是那一轮，不是这一轮。
                record.pop("error", None)
                record.update(status=origin, verification_status="not-verified-this-run",
                              download_status="not-requested", parse_status="not-parsed-this-run",
                              facts_usable=bool(record.get("facts")))
            if not offline:
                url = "https://raw.githubusercontent.com/" + spec["repo"] + "/" + spec["ref"] + "/" + urllib.parse.quote(path, safe="/")
                try:
                    text = contracts._get(url)
                except (OSError, ValueError, TypeError):
                    text = None
                if isinstance(text, str) and text.strip() and len(text.encode("utf-8")) <= MAX_SOURCE_BYTES:
                    facts = _extract_file(alias, text)
                    parse_error = _extraction_error(alias, text, facts)
                    if parse_error:
                        if pinned:
                            raise contracts.ContractError(f"{spec['repo']}@{spec['ref'][:12]} {path}: {parse_error}")
                        error = key + "/" + alias + ": public source parse failed; " + parse_error
                        result["errors"].append(error)
                        if not record:
                            record = {"path": path, "status": "parse-failed",
                                      "verification_status": "not-verified-this-run", "facts_usable": False}
                        else:
                            record["status"] = "stale-cache"
                        record.update(download_status="downloaded", parse_status="parse-failed", error=error)
                        project["files"][alias] = record
                        if isinstance(record.get("facts"), dict):
                            _merge(result["facts"], record["facts"])
                        if record.get("version"):
                            project["version"], project["version_source"] = record["version"], alias
                        continue
                    data = text.encode("utf-8")
                    provenance = getattr(contracts, "_LAST_FETCH_PROVENANCE", {}).get(url) or {}
                    evidence = [{"line": n, "text": line.strip()[:220]} for n, line in enumerate(text.splitlines(), 1)
                                if re.search(r"base_url|wire_api|supports_websockets|ANTHROPIC_|CustomEndpointApiType|requestHeaders|statefulResponses|x-codex-turn-state|failure_threshold|success_threshold|timeout_seconds|tlsfingerprint|\bversion\b", line)][:8]
                    record = {"path": path, "source_url": provenance.get("source_url") or url,
                              "sha256": hashlib.sha256(data).hexdigest(),
                              "git_blob_sha": provenance.get("sha") or hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest(),
                              "git_blob_sha_kind": "github-api" if provenance.get("sha") else "computed-git-blob",
                              "fetched_at": _finite_timestamp(provenance.get("fetched_at")) or now,
                              "online_verified_at": _finite_timestamp(provenance.get("online_verified_at")),
                              "verification_status": provenance.get("verification_status") or "downloaded-public-source",
                              "status": "online", "facts": facts, "facts_sha256": _digest(facts),
                              "download_status": "downloaded", "parse_status": "parsed", "facts_usable": bool(facts),
                              "evidence": evidence, "version": _version(alias, text)}
                else:
                    # 「主机是通的，只是这个路径上没有文件」与「连不上」分开记：前者说明上游把它
                    # 移除或改名了，重试没有用，要更新的是本工具登记的路径。它记在
                    # removed_upstream 里，不混进 errors（errors 表示“本次没能核验，下次可能就好了”）。
                    missing = bool(getattr(contracts, "source_not_found", lambda _url: False)(url))
                    if missing:
                        error = (key + "/" + alias
                                 + ": public source no longer exists at the registered path; removed or renamed upstream")
                        # 版本文件没有可提取的事实，但项目版本号仍取自它的旧快照：同样算“还在用”。
                        result["removed_upstream"].append({
                            "project": key, "alias": alias, "repo": spec["repo"], "path": path,
                            "snapshot_in_use": bool(record and (record.get("facts") or record.get("version"))),
                            "snapshot_fetched_at": _finite_timestamp(record.get("fetched_at")) if record else 0})
                    else:
                        error = key + "/" + alias + ": public source unavailable; current revision not verified"
                        result["errors"].append(error)
                    if record:
                        record.update(status="stale-cache", download_status="not-found" if missing else "unavailable",
                                      error=error)
                    elif missing:
                        record = {"path": path, "status": "removed-upstream",
                                  "verification_status": "not-verified-this-run", "download_status": "not-found",
                                  "parse_status": "not-parsed-this-run", "facts_usable": False, "error": error}
                    else:
                        # 取不到、也没有快照：上面已经为这个文件记过一条，不再重复记第二条。
                        record = {"path": path, "status": "unavailable",
                                  "verification_status": "not-verified-this-run", "download_status": "unavailable",
                                  "parse_status": "not-parsed-this-run", "facts_usable": False,
                                  "error": error + "; no public source snapshot available"}
            if not record:
                error = key + "/" + alias + ": no public source snapshot available"
                result["errors"].append(error)
                record = {"path": path, "status": "unavailable", "verification_status": "not-verified-this-run",
                          "download_status": "not-requested" if offline else "unavailable",
                          "parse_status": "not-parsed-this-run", "facts_usable": False, "error": error}
            if pinned and record.get("status") != "online":
                # Do not abort a full generation for one transient source
                # outage.  Keep the last verified facts and report the partial
                # verification; the generator still runs its normal checks.
                result.setdefault("warnings", []).append(
                    f"{spec['repo']}@{spec['ref'][:12]} {path} 本次未在线刷新，沿用已核验快照")
            project["files"][alias] = record
            if isinstance(record.get("facts"), dict):
                _merge(result["facts"], record["facts"])
            if record.get("version"):
                project["version"], project["version_source"] = record["version"], alias
    result["github_api_blocked_until"] = _finite_timestamp(getattr(contracts, "_SOURCE_API_BLOCKED_UNTIL", 0))
    if cache_path and not offline:
        temporary = None
        try:
            destination = os.path.abspath(os.fspath(cache_path))
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=os.path.dirname(destination), delete=False) as handle:
                temporary = handle.name
                json.dump(result, handle, ensure_ascii=False, indent=2)
            os.replace(temporary, destination)
            temporary = None
        except OSError:
            result["errors"].append("public reference cache could not be saved")
        finally:
            if temporary and os.path.isfile(temporary):
                os.unlink(temporary)
    return result
