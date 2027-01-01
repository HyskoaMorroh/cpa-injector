"""Preview and remove upstream accounts absent from an independent source config."""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

import cli_proxy_v8


class CleanupError(ValueError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Management:
    def __init__(self, address, secret):
        url = urlsplit(address.strip())
        local = url.hostname == "localhost"
        try:
            local |= ipaddress.ip_address(url.hostname or "").is_loopback
        except ValueError:
            pass
        if (not url.hostname or url.username is not None or url.query or url.fragment
                or url.scheme not in ({"https", "http"} if local else {"https"})):
            raise CleanupError("请输入 CPA 管理端的 HTTPS 地址；本机回环也支持 HTTP。")
        if not secret or any(ch in secret for ch in "\r\n"):
            raise CleanupError("管理密钥为空或无效。")
        self.base = address.strip().rstrip("/")
        if not self.base.endswith("/v8/management"):
            self.base += "/v8/management"
        self.local = local
        self.official_families = None
        self.headers = {"Authorization": "Bearer " + secret}
        self.opener = build_opener(_NoRedirect())

    def request(self, method, route, *, value=None, etag=None):
        headers = self.headers.copy()
        body = None
        if value is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        if etag:
            headers["If-Match"] = etag
        req = Request(self.base + route, data=body, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=30) as response:
                return response.read(), response.headers.get("ETag")
        except HTTPError as exc:
            exc.close()
            raise CleanupError(f"CPA {method} {route.split('?')[0]} 返回 HTTP {exc.code}。请重新预演。") from None
        except (URLError, OSError, ValueError):
            raise CleanupError("CPA 管理请求失败。请检查站点及网络，再重新预演。") from None


def _document(text):
    try:
        document = next(YAML(typ="safe").load_all(text), None)
    except (ValueError, YAMLError):
        raise CleanupError("配置 YAML 无法解析或包含重复字段。") from None
    if not isinstance(document, dict):
        raise CleanupError("配置缺少 YAML 映射。")
    return document


def _source_text(path):
    try:
        return Path(path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        raise CleanupError("无法读取选定的源配置。") from None


def read_source(path, raw=None):
    if raw is None:
        raw = _source_text(path)
    doc = _document(raw)
    if doc.get("config-version") != 8:
        try:
            raw, _tag = cli_proxy_v8.convert_with_latest_release(raw)
        except cli_proxy_v8.V8ExportError:
            raise CleanupError("源配置未通过最新官方 V8 转换验证。") from None
        doc = _document(raw)
    if "api-keys" not in doc:
        raise CleanupError("源配置缺少上游段。清空全部上游时请显式声明 V8 api-keys: {}。")
    if any(isinstance(k, str) and (k.endswith("-api-key") or k == "openai-compatibility") for k in doc):
        raise CleanupError("源配置混用了旧版与 V8 上游段，请先完成官方格式转换。")
    return doc


def _names_in_config(value):
    """Keep directly referenced JSON credential files even in YAML-only mode."""
    if isinstance(value, dict):
        for child in value.values():
            yield from _names_in_config(child)
    elif isinstance(value, list):
        for child in value:
            yield from _names_in_config(child)
    elif isinstance(value, str) and value.lower().endswith(".json"):
        yield PurePosixPath(value.replace("\\", "/")).name


def _declared_names(doc, config_path, auth_dir, yaml_only, local_target_files=()):
    names = set(_names_in_config(doc))
    if yaml_only:
        return names
    declared = auth_dir or (doc.get("oauth") or {}).get("auth-dir")
    if not declared:
        raise CleanupError("请选择独立的源 OAuth 目录，或明确使用仅 YAML 模式。")
    directory = Path(declared).expanduser()
    if not directory.is_absolute():
        directory = Path(config_path).resolve().parent / directory
    try:
        for identity in local_target_files:
            target_dir = Path(identity[0]).parent
            if target_dir.is_absolute() and target_dir.is_dir() and directory.samefile(target_dir):
                raise CleanupError("所选目录就是运行中 CPA 的目标 OAuth 目录，请选择独立源目录。")
        names.update(p.name for p in directory.iterdir() if p.name.lower().endswith(".json") and p.is_file())
    except OSError:
        raise CleanupError("无法枚举源 OAuth 目录。可指定本机源目录，或明确使用仅 YAML 模式。") from None
    return names


def _entries(providers):
    if not isinstance(providers, dict):
        raise CleanupError("V8 api-keys 必须为映射。")
    for family, groups in providers.items():
        if not isinstance(groups, list):
            raise CleanupError("V8 上游分组结构异常。")
        for i, group in enumerate(groups):
            if not isinstance(group, dict) or not isinstance(group.get("keys"), list):
                raise CleanupError("V8 上游 keys 结构异常。")
            route = group.get("base-url", "")
            name = group.get("name", "") if family == "openai-compatibility" else ""
            if not isinstance(route, str) or not isinstance(name, str):
                raise CleanupError("V8 上游地址或分组名称格式异常。")
            keys = group.get("keys", [])
            if not keys and family == "openai-compatibility":
                yield (family, i, None), (family, route, name, None)
            for j, key in enumerate(keys):
                if not isinstance(key, dict) or not isinstance(key.get("api-key"), str):
                    raise CleanupError("V8 上游密钥结构异常。")
                yield (family, i, j), (family, route, name, key["api-key"])


def prune_providers(source, target):
    declared = Counter(identity for _, identity in _entries(source))
    target_rows = list(_entries(target))
    target_counts = Counter(identity for _, identity in target_rows)
    # Do not drop one of several routes sharing an identity if their policies differ.
    if any(0 < declared[k] < n for k, n in target_counts.items()):
        raise CleanupError("目标有多条同协议、同地址、同密钥的重复账号，源配置仅保留部分。请核实其路由分组。")
    remove = {position for position, identity in target_rows if identity not in declared}
    if not remove:
        return target, 0
    result = {}
    for family, groups in target.items():
        kept = []
        for i, group in enumerate(groups):
            if (family, i, None) in remove:
                continue
            keys = group.get("keys", [])
            retained = [key for j, key in enumerate(keys) if (family, i, j) not in remove]
            if len(retained) == len(keys):
                kept.append(group)
            elif retained:
                kept.append({**group, "keys": retained})
        if kept or not groups:
            result[family] = kept
    return result, len(remove)


def credential_files(client):
    rows = []
    seen_ids = set()
    expected_total = None
    for page in range(1, 101):
        body, _ = client.request("GET", f"/credentials?page={page}&page_size=500")
        try:
            response = json.loads(body)
            batch = response["files"]
            total = response["total"]
            reported_page = response["page"]
            page_size = response["page_size"]
            has_more = response["has_more"]
        except (ValueError, TypeError, KeyError):
            raise CleanupError("CPA 凭据分页列表格式异常。") from None
        if (not isinstance(batch, list) or not isinstance(total, int) or total < 0
                or reported_page != page or page_size != 500 or not isinstance(has_more, bool)):
            raise CleanupError("CPA 凭据分页信息缺失或发生变化。")
        if expected_total is None:
            expected_total = total
        if total != expected_total or len(batch) > 500 or has_more != (len(rows) + len(batch) < total):
            raise CleanupError("CPA 凭据列表在分页期间发生变化，请重新预演。")
        for row in batch:
            if not isinstance(row, dict) or not isinstance(row.get("id"), str) or row["id"] in seen_ids:
                raise CleanupError("CPA 凭据分页出现无效或重复账号。")
            seen_ids.add(row["id"])
        rows.extend(batch)
        if not has_more:
            break
    else:
        raise CleanupError("CPA 凭据数量超过了分页校验上限。")
    if len(rows) != expected_total:
        raise CleanupError("CPA 凭据分页未完整返回。")
    files = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("source") not in {"file", "memory"}:
            raise CleanupError("无法识别 CPA 凭据来源。")
        if row["source"] == "memory":
            continue
        if row.get("runtime_only"):
            raise CleanupError("凭据列表包含运行时文件账号，无法安全按磁盘源文件自动清理。")
        path = row.get("path")
        if not isinstance(path, str) or not path.strip():
            raise CleanupError("CPA 文件型凭据缺少源路径。")
        path = path.replace("\\", "/")
        name = PurePosixPath(path).name
        if not name.lower().endswith(".json") or name in {".", ".."}:
            raise CleanupError("CPA 文件型凭据的文件名异常。")
        identity = (path, row.get("size"), row.get("modtime"))
        if name in files and files[name] != identity:
            raise CleanupError("CPA 有同名但路径不同的凭据，无法按名称安全删除。")
        files[name] = identity
    # The server resolves an ID or a display name before falling back to a filename.
    for row in rows:
        for label in (row.get("id"), row.get("name")):
            if label in files and str(row.get("path", "")).replace("\\", "/") != files[label][0]:
                raise CleanupError("CPA 文件名与另一条凭据标识冲突。")
    return files


@dataclass(repr=False)
class Plan:
    revision: str
    providers: dict
    api_count: int
    files: dict
    source_hash: bytes = field(repr=False)
    declared: set = field(repr=False)

    def summary(self):
        return f"多余的配置型上游账号 {self.api_count} 个，OAuth 上游文件 {len(self.files)} 个。"


def preview(client, source_path, auth_dir=None, yaml_only=False):
    raw = _source_text(source_path)
    source = read_source(source_path, raw)
    body, etag = client.request("GET", "/config.yaml")
    if not etag or etag.startswith("W/"):
        raise CleanupError("目标 CPA 缺少可用于并发校验的 V8 配置 ETag。")
    target = _document(body)
    if target.get("config-version") != 8:
        raise CleanupError("目标 CPA 未返回 V8 管理配置。")
    source_providers = source["api-keys"]
    target_providers = target.get("api-keys", {})
    if isinstance(source_providers, dict) and isinstance(target_providers, dict):
        unrecognized = source_providers.keys() - target_providers.keys()
        if unrecognized:
            if client.official_families is None:
                try:
                    _, contract_source = cli_proxy_v8.fetch_latest_v8_source()
                    contract = cli_proxy_v8._contract(contract_source)
                    client.official_families = {family for _, family in contract["families"]}
                except cli_proxy_v8.V8ExportError:
                    raise CleanupError("无法向官方 V8 发布版校验源配置中目标没有的协议段。") from None
            if unrecognized - client.official_families:
                raise CleanupError("源配置含有官方 V8 未识别的上游协议段。")
    providers, count = prune_providers(source_providers, target_providers)
    files = credential_files(client)
    declared = _declared_names(source, source_path, auth_dir, yaml_only,
                               files.values() if client.local else ()) if files else set()
    return Plan(etag, providers, count, {k: v for k, v in files.items() if k not in declared},
                hashlib.sha256(raw.encode()).digest(), declared)


def apply(client, source_path, plan, auth_dir=None, yaml_only=False):
    fresh = preview(client, source_path, auth_dir, yaml_only)
    if fresh != plan:
        raise CleanupError("源配置或目标账号已变化，请重新预演。")
    expected_revision = plan.revision
    if plan.api_count:
        _, expected_revision = client.request("PUT", "/config/api-keys", value=plan.providers, etag=plan.revision)
    for name, expected in sorted(plan.files.items()):
        _, revision = client.request("GET", "/config.yaml")
        if not revision or revision != expected_revision:
            raise CleanupError("目标配置已变化，请重新预演剩余账号。")
        current = credential_files(client)
        if current.get(name) != expected:
            raise CleanupError("OAuth 文件清单已变化，请重新预演剩余账号。")
        client.request("DELETE", "/credentials?" + urlencode({"name": name}))
    verified = preview(client, source_path, auth_dir, yaml_only)
    if verified.api_count or verified.files or verified.providers != plan.providers:
        raise CleanupError("执行后回读不一致，请重新预演剩余账号。")


def main(argv=None):
    parser = argparse.ArgumentParser(description="按权威配置清理运行中 CPA 的多余上游账号。默认只预演。")
    parser.add_argument("--config", required=True)
    parser.add_argument("--url", required=True, help="CPA 管理站点根地址")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--auth-dir", help="独立源 OAuth 文件目录")
    mode.add_argument("--yaml-only", action="store_true", help="仅以源 YAML 及其中的文件引用为准")
    parser.add_argument("--apply", action="store_true", help="执行清理并回读校验")
    args = parser.parse_args(argv)
    try:
        secret = os.environ.get("CPA_MANAGEMENT_KEY") or getpass.getpass("CPA 管理密钥: ")
        client = Management(args.url, secret)
        plan = preview(client, args.config, args.auth_dir, args.yaml_only)
        print(plan.summary())
        if args.apply:
            apply(client, args.config, plan, args.auth_dir, args.yaml_only)
            print("已回读验证，多余上游为 0。")
        return 0
    except CleanupError as exc:
        print(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
