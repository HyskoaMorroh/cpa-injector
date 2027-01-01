#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""站点分类文档：每次把配置写进项目目录后，由生成器调用 update_all 重建。

产出（都在项目的 docs 目录里）：
  · 站点分类与模型来源.md / .docx —— 整份由本模块生成，手工修改会被覆盖；
  · docs 下已经含有「当前站点分类（自动生成）」这一章的 Word 报告 —— 只替换这一章，
    报告里的其它内容（包括这一章后面的内容）一个字节都不动。想让某份报告带上这一章，
    在报告里放一个文字正好是这个标题的段落即可；不想要了，把这一章删掉。

只用标准库：不依赖 python-docx，打包成 exe 后同样可用。
站点的分类、手工查看网址和说明取自 site_model_inventory.json 里各站的 site 一项，
本模块里没有任何站点名。内容没有变化时不改任何文件（生成时间不算变化）。
"""

from __future__ import annotations

import os
import re
import tempfile
import zipfile
import zlib
from datetime import datetime
from typing import Any, Callable
from xml.sax.saxutils import escape

SECTIONS = ("claude-api-key", "codex-api-key", "gemini-api-key", "openai-compatibility", "xai-api-key")
SHORT = {"claude-api-key": "claude", "codex-api-key": "codex", "gemini-api-key": "gemini",
         "openai-compatibility": "openai", "xai-api-key": "xai"}
MD_NAME = "站点分类与模型来源.md"
DOCX_NAME = "站点分类与模型来源.docx"
CHAPTER_HEADING = "当前站点分类（自动生成）"
# 早先由别的实现写进报告的同一章，标题里带了日期；遇到就整章换成现在的写法。
LEGACY_HEADING = re.compile(r"^\d{4}-\d{2}-\d{2} 当前站点分类（自动生成）$")
BOOKMARK = "cpa_site_classification"
BOOKMARK_ID = "990001"
STAMP_LINE = re.compile(r"(自动生成时间|生成时间)：\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
W_NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
CATEGORY_TEXT = {
    "A": "公开网页可以直接看到模型范围",
    "B": "网页上没有完整的型号表，靠 /v1/models 检测",
    "C": "要登录后才看得到",
    "D": "暂时无法核对（WAF 拦截、分组失效等）",
}
EVIDENCE_HEADERS = ["核验登录目录", "登录采集时间", "公开目录", "公开采集时间"]
HEADERS = ["站点", "类型", "手工查看网址", "各类型条目 / 模型", "声明模型数", "网站核对清单", "本次模型", "说明",
           *EVIDENCE_HEADERS]
WIDTHS = [1760, 720, 1860, 1770, 770, 1810, 815, 2000, 960, 1480, 900, 1480]  # 按所在文档的版心缩放
LANDSCAPE_A4 = (16838, 11906, 700)                            # 整份文档用：页宽、页高、左右边距（twip）
FALLBACK_WIDTH = 8300                                         # 读不出报告的页面设置时用：纵向 A4 常见版心


def collect_rows(document: dict[str, Any], inventory: dict[str, Any], *, declared: dict[str, int],
                 used: dict[str, str], scope: dict[str, Any], inventory_module: Any,
                 host_of: Callable[[str], str]) -> list[dict[str, str]]:
    """按输出配置里实际出现的站点，一站一行。"""
    sites: dict[str, dict[str, Any]] = {}
    for section in SECTIONS:
        for entry in document.get(section) or []:
            if not isinstance(entry, dict) or not entry.get("base-url"):
                continue
            base_url = str(entry["base-url"])
            host = host_of(base_url)
            # 站点说明是验收输出，不能因为调用方的主机解析器暂时失效
            # 就静默丢掉整站。用同一库存模块的规范化解析作安全回退。
            if not host and inventory_module is not None:
                try:
                    host = inventory_module.normalize_host(inventory_module.site_origin(base_url))
                except (AttributeError, TypeError, ValueError):
                    host = ""
            if not host:
                continue
            item = sites.setdefault(host, {})
            count, names, _closed = item.setdefault(section, [0, set(), 0])
            item[section][0] = count + 1
            excluded = entry.get("excluded-models")
            if entry.get("disabled") is True or (isinstance(excluded, list) and "*" in excluded):
                item[section][2] += 1
            for model in entry.get("models") or []:
                name = model if isinstance(model, str) else (model or {}).get("name")
                if name:
                    names.add(str(name))
    updated = set(scope.get("updated_sites") or ())
    frozen = set(scope.get("frozen_sites") or ())
    rows: list[dict[str, str]] = []
    for host in sorted(sites):
        info = (inventory_module.site_info(inventory, host) if inventory_module is not None
                else {"category": "", "page": "", "note": ""})
        listed: list[str] = []
        publication = info.get("public_listing")
        if publication:
            day = inventory_module.checked_on(publication)
            listed.append(f"站方公布 {len(publication['models'])} 个（{day}，未按协议分配）")
        authenticated = info.get("authenticated_listing")
        if authenticated:
            stamp = authenticated["fetched_at"]
            listed.append(f"核验登录目录 {len(authenticated['models'])} 个（{stamp}）")
        # Keep the original combined field for existing callers. The report itself has separate source columns.
        source_entries = len(listed)
        donehub_catalog = info.get("donehub_catalog")
        if donehub_catalog:
            day = inventory_module.checked_on(donehub_catalog)
            listed.append(f"DoneHub 匿名网站目录 {len(donehub_catalog['models'])} 个（{day}）")
        catalog_attempt = info.get("donehub_catalog_attempt")
        if catalog_attempt and catalog_attempt.get("complete") is not True:
            day = inventory_module.checked_on(catalog_attempt)
            http_status = catalog_attempt.get("http_status")
            detail = f"HTTP {http_status}" if http_status else catalog_attempt.get("reason", "读取失败")
            listed.append(f"DoneHub 目录最新尝试未完成（{detail}，{day}）")
        body = inventory.get(host) if isinstance(inventory, dict) else None
        for section in SECTIONS:
            item = body.get(section) if isinstance(body, dict) else None
            if not isinstance(item, dict) or not isinstance(item.get("models"), list):
                continue
            day = inventory_module.checked_on(item) if inventory_module is not None else ""
            state = (f"{day} 核对" if day else "已核对") if item.get("complete") is True else "未标 complete，不生效"
            mark = "，本次采用" if f"{host}/{section}" in used else ""
            listed.append(f"{SHORT[section]} {len(item['models'])} 个（{state}{mark}）")
        rows.append({
            "host": host,
            "category": info["category"] or "未登记",
            "page": info["page"] or "未登记",
            "sections": "；".join(
                f"{SHORT[section]} {sites[host][section][0]} 条 / {len(sites[host][section][1])} 个"
                + (f"（{'全部' if sites[host][section][2] == sites[host][section][0] else str(sites[host][section][2]) + ' 条'}停用）"
                   if sites[host][section][2] else "")
                for section in SECTIONS if section in sites[host]),
            "declared": str(declared.get(host, 0)),
            "inventory": "；".join(listed) or "无",
            "section_inventory": "；".join(listed[source_entries:]) or "无",
            "login_count": str(len(authenticated["models"])) if authenticated else "—",
            "login_time": authenticated["fetched_at"] if authenticated else "—",
            "public_count": str(len(publication["models"])) if publication else "—",
            "public_time": publication["fetched_at"] if publication else "—",
            "scope": "已重算" if host in updated else ("保持原样" if host in frozen else "本次新增"),
            "note": info["note"],
        })
    return rows


def _evidence_cells(row: dict[str, str]) -> list[str]:
    return [row.get(key, "—") for key in ("login_count", "login_time", "public_count", "public_time")]


def _cells(row: dict[str, str]) -> list[str]:
    return [row["host"], row["category"], row["page"], row["sections"], row["declared"],
            row.get("section_inventory", row["inventory"]), row["scope"], row["note"], *_evidence_cells(row)]


# 窄版心将站点信息及统计各并成一列，两个来源的数量与时间仍可逐列核对。
COMPACT_BELOW = 11000
COMPACT_HEADERS = ["站点 / 类型 / 本次模型 / 网址", "各类型条目 / 模型 / 核对清单 / 说明", *EVIDENCE_HEADERS]
COMPACT_WIDTHS = [1580, 1720, 1220, 1270, 1220, 1270]


def _compact_cells(row: dict[str, str]) -> list[str]:
    category = row["category"] + (" 类" if row["category"] in CATEGORY_TEXT else "")
    label = f"{row['host']}\n{category} · {row['scope']}\n{row['page']}"
    details = "\n".join(part for part in (row["sections"], f"声明 {row['declared']} 个",
                                        row.get("section_inventory", row["inventory"]), row["note"]) if part)
    return [label, details, *_evidence_cells(row)]


def _intro(rows: list[dict[str, str]], scope: dict[str, Any]) -> list[str]:
    mode = ("全部站点的模型都按最新规则重算" if scope.get("mode") == "update-all"
            else "保护模式：只重算被选中站点的模型，其余站点的模型清单保持原样")
    off = ("本次运行加了 --no-site-inventory，没有按网站核对清单定模型；下表“网站核对清单”一列只是清单文件里登记的内容。"
           if scope.get("inventory_off") else "")
    return [
        f"本章由 cpa-injector 在把配置写进项目目录后自动重写，手工修改会被覆盖。共 {len(rows)} 个站点；{mode}。",
        "应用规则前，按站点列出网页模型清单、在线检测模型清单和两者按原名去重的并集，再分请求类型核对。网页须完整可见，登录后采集还须核验身份。在线检测只统计成功读取的完整目录。"
        "公开接口单独返回、历史记录、人工比对材料和截图不计入本批在线并集。生成时另按站点矩阵、端点、凭据范围和版本规则选型。"
        "本凭据本批完整目录优先。没有可用的本人回执时，先核对同站、同端点、同协议、同权限范围的本批完整代表目录，多份取代表目录的交集。"
        "503 或不完整回执不算成功。没有适用的新证据时，仅回退本凭据的合规历史或原有启用型号，不跨凭据借用历史。"
        "明确拒绝、停用、零权重或全量排除不据此重开，无法确认的新条目用停用占位，不回落全量目录。" + off,
        "登录和公开目录分别显示型号数及原始采集时间。登录列仅收录完整且身份核验通过的目录。公开目录未按协议分配。"
        "横线表示缺少合格记录，0 表示有完整记录且目录为空。采集时间与本表生成时间分别记录，历史数据不代表本轮登录成功。",
        "缺失类型恢复：完整网页或成功目录提供候选，按同一站点、地址、协议和权限范围核对，缺少端点标记不推定协议。"
        "原始响应包含其他家族名称不表示对应类型可调用。"
        "复用源配置或账号文件中的启用凭据，同址权限组和停用规则继续生效；网页展示不代表已验证每把 Key 的调用权限。",
        "类型：" + "；".join(f"{key} = {text}" for key, text in CATEGORY_TEXT.items())
        + "；未登记 = 清单里没有给这个站写分类。分类、网址和说明都取自 site_model_inventory.json 各站的 site 一项。",
    ]


def render_markdown(rows: list[dict[str, str]], scope: dict[str, Any], stamp: str) -> str:
    lines = ["# 站点分类与模型来源", "", f"自动生成时间：{stamp}", ""]
    for text in _intro(rows, scope):
        lines += [text.replace("本章", "本文件"), ""]
    lines += ["| " + " | ".join(HEADERS) + " |", "|" + "---|" * len(HEADERS)]
    for row in rows:
        lines.append("| " + " | ".join(cell.replace("|", "\\|") or "—" for cell in _cells(row)) + " |")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# WordprocessingML 片段
# ---------------------------------------------------------------------------
def _run(text: str, *, bold: bool = False, size: int = 21) -> str:
    return ('<w:r><w:rPr><w:rFonts w:ascii="Microsoft YaHei" w:hAnsi="Microsoft YaHei" '
            'w:eastAsia="Microsoft YaHei"/>' + ("<w:b/>" if bold else "")
            + f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/></w:rPr>'
            f'<w:t xml:space="preserve">{escape(text)}</w:t></w:r>')


def _paragraph(text: str, *, bold: bool = False, size: int = 21, style: str = "", inner: str = "") -> str:
    props = f'<w:pPr><w:pStyle w:val="{escape(style)}"/></w:pPr>' if style else ""
    return f"<w:p>{props}{inner}{_run(text, bold=bold, size=size) if text else ''}</w:p>"


def _table(rows: list[dict[str, str]], total: int | None = None) -> str:
    """total 是表格的总宽度（twip）：给多少就按比例分给各列，不超出所在文档的版心。窄版心用五列的排法。"""
    total = max(int(total or sum(WIDTHS)), 4000)
    compact = total < COMPACT_BELOW
    headers, relative, cells_of = ((COMPACT_HEADERS, COMPACT_WIDTHS, _compact_cells) if compact
                                  else (HEADERS, WIDTHS, _cells))
    widths = [width * total // sum(relative) for width in relative]
    border = "".join(f'<w:{side} w:val="single" w:sz="4" w:space="0" w:color="808080"/>'
                     for side in ("top", "left", "bottom", "right", "insideH", "insideV"))
    grid = "".join(f'<w:gridCol w:w="{width}"/>' for width in widths)

    def line(cells: list[str], head: bool) -> str:
        out = []
        for cell, width in zip(cells, widths):
            shade = '<w:shd w:val="clear" w:color="auto" w:fill="D9EAF7"/>' if head else ""
            out.append(f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{shade}</w:tcPr>'
                       + "".join(_paragraph(part or "—", bold=head, size=16) for part in (cell or "—").split("\n"))
                       + "</w:tc>")
        properties = '<w:trPr><w:cantSplit/>' + ('<w:tblHeader/>' if head else '') + '</w:trPr>'
        return "<w:tr>" + properties + "".join(out) + "</w:tr>"

    return (f'<w:tbl><w:tblPr><w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblBorders>{border}</w:tblBorders>'
            f'<w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>{grid}</w:tblGrid>'
            + line(headers, True) + "".join(line(cells_of(row), False) for row in rows) + "</w:tbl>")


def text_width(xml: str) -> int:
    """报告正文的版心宽度（twip）：取文档最后一处页面设置的页宽减左右边距；读不出来用常见值。"""
    last = xml.rfind("<w:sectPr")
    block = xml[last:] if last >= 0 else ""
    size = re.search(r'<w:pgSz\b[^>]*\bw:w="(\d+)"', block)
    left = re.search(r'<w:pgMar\b[^>]*\bw:left="(\d+)"', block)
    right = re.search(r'<w:pgMar\b[^>]*\bw:right="(\d+)"', block)
    if not (size and left and right):
        return FALLBACK_WIDTH
    width = int(size.group(1)) - int(left.group(1)) - int(right.group(1))
    return width if 4000 <= width <= 30000 else FALLBACK_WIDTH


def chapter_xml(rows: list[dict[str, str]], scope: dict[str, Any], stamp: str, heading_style: str = "",
                width: int | None = None) -> str:
    """报告里的自动章节。起止各有一个不可见的书签，下次据此整章替换。width 是表格的总宽度。"""
    start = f'<w:bookmarkStart w:id="{BOOKMARK_ID}" w:name="{BOOKMARK}"/>'
    end = f'<w:bookmarkEnd w:id="{BOOKMARK_ID}"/>'
    heading = (_paragraph(CHAPTER_HEADING, style=heading_style, inner=start) if heading_style
               else _paragraph(CHAPTER_HEADING, bold=True, size=32, inner=start))
    body = [_paragraph(f"生成时间：{stamp}", size=18)] + [_paragraph(text) for text in _intro(rows, scope)]
    return heading + "".join(body) + _table(rows, width) + _paragraph("", inner=end)


def write_docx(path: str, rows: list[dict[str, str]], scope: dict[str, Any], stamp: str) -> None:
    """整份的站点分类 Word 文档（横向 A4）。"""
    body = (_paragraph("站点分类与模型来源", bold=True, size=36) + _paragraph(f"自动生成时间：{stamp}", size=18)
            + "".join(_paragraph(text.replace("本章", "本文件")) for text in _intro(rows, scope))
            + _table(rows, LANDSCAPE_A4[0] - 2 * LANDSCAPE_A4[2])
            + _paragraph("")
            + f'<w:sectPr><w:pgSz w:w="{LANDSCAPE_A4[0]}" w:h="{LANDSCAPE_A4[1]}" w:orient="landscape"/>'
              f'<w:pgMar w:top="1000" w:right="{LANDSCAPE_A4[2]}" w:bottom="1000" w:left="{LANDSCAPE_A4[2]}" '
              'w:header="500" w:footer="500" w:gutter="0"/></w:sectPr>')
    parts = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.'
            'wordprocessingml.document.main+xml"/></Types>'),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
            'officeDocument" Target="word/document.xml"/></Relationships>'),
        "word/document.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f"<w:document {W_NS}><w:body>{body}</w:body></w:document>"),
    }
    _replace_file(path, lambda handle: _write_zip(handle, parts))


def _write_zip(handle: Any, parts: dict[str, str]) -> None:
    with zipfile.ZipFile(handle, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts.items():
            archive.writestr(name, text.encode("utf-8"))


def _replace_file(path: str, write: Callable[[Any], None]) -> None:
    """先写同目录的临时文件再替换；写到一半出错不会留下半个文件。"""
    handle = tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(path)), prefix=".site-docs-",
                                         suffix=".tmp", delete=False)
    try:
        with handle:
            write(handle)
        os.replace(handle.name, path)
    except BaseException:
        try:
            os.remove(handle.name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# 报告里的自动章节：只替换这一章
# ---------------------------------------------------------------------------
_PARA_START = re.compile(r"<w:p[ >]")
_TAGS = re.compile(r"<[^>]+>")


def _plain(xml: str) -> str:
    return _TAGS.sub("", xml).replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")


def _paragraph_around(xml: str, index: int) -> tuple[int, int] | None:
    """index 所在的段落 [起, 止)；index 不在某个段落里面时返回 None。"""
    starts = [match.start() for match in _PARA_START.finditer(xml, 0, index + 1)]
    if not starts:
        return None
    start = starts[-1]
    if "</w:p>" in xml[start:index]:
        return None
    end = xml.find("</w:p>", index)
    return (start, end + len("</w:p>")) if end >= 0 else None


def _balanced(xml: str) -> bool:
    for tag in ("tbl", "tr", "tc"):
        if len(re.findall(rf"<w:{tag}[ >]", xml)) != xml.count(f"</w:{tag}>"):
            return False
    return len(_PARA_START.findall(xml)) == xml.count("</w:p>") + len(re.findall(r"<w:p/>", xml))


def find_chapter(xml: str) -> tuple[int, int, str, bool] | str | None:
    """报告正文里自动章节的范围：(起, 止, 标题段落用的样式, 要不要无条件重写)。

    没有这一章返回 None；有标题但范围切不完整返回 "broken"（调用方据此不动文件并说明）。
    三种写法：
      · 现在的写法 —— 靠起止书签定位；
      · 只有一个文字正好是章节标题的段落 —— 使用者放的占位，整章写在它的位置上；
      · 旧写法（标题带日期、没有书签）—— 从标题段落到它后面第一张表为止。
    切出来的片段必须是完整的若干段落和表格，否则宁可不动。
    """
    found = re.search(rf'<w:bookmarkStart\b[^>]*w:name="{BOOKMARK}"[^>]*/>', xml)
    if found:
        ident = re.search(r'w:id="([^"]+)"', found.group(0))
        closing = re.search(rf'<w:bookmarkEnd\b[^>]*w:id="{re.escape(ident.group(1))}"[^>]*/>', xml[found.end():]) \
            if ident else None
        if not closing:
            return "broken"
        first = _paragraph_around(xml, found.start())
        last_index = found.end() + closing.start()
        last = _paragraph_around(xml, last_index)
        start = first[0] if first else found.start()
        end = last[1] if last else last_index + len(closing.group(0))
        if not _balanced(xml[start:end]):
            table_end = xml.find("</w:tbl>", end)
            end = table_end + len("</w:tbl>") if table_end >= 0 else end
            if not _balanced(xml[start:end]):
                return "broken"
        style = re.search(r'<w:pStyle w:val="([^"]+)"/>', xml[start:first[1]] if first else "")
        return start, end, style.group(1) if style else "", False
    broken = False
    for match in re.finditer(r"当前站点分类（自动生成）</w:t>", xml):
        around = _paragraph_around(xml, match.start())
        if not around:
            continue
        title = _plain(xml[around[0]:around[1]]).strip()
        style = re.search(r'<w:pStyle w:val="([^"]+)"/>', xml[around[0]:around[1]])
        if title == CHAPTER_HEADING:
            return around[0], around[1], style.group(1) if style else "", True
        if not LEGACY_HEADING.match(title):
            continue
        table_end = xml.find("</w:tbl>", around[1])
        end = table_end + len("</w:tbl>") if table_end >= 0 else -1
        between = xml[around[1]:end] if end >= 0 else ""
        if (end < 0 or "<w:sectPr" in between or len(re.findall(r"<w:tbl[ >]", between)) != 1
                or not _balanced(xml[around[0]:end])):
            broken = True
            continue
        return around[0], end, style.group(1) if style else "", True
    return "broken" if broken else None


def update_report(path: str, rows: list[dict[str, str]], scope: dict[str, Any], stamp: str) -> str:
    """替换一份报告里的自动章节。返回 "updated" / "unchanged" / "absent" / 说明不能更新的原因。"""
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            blobs = {info.filename: archive.read(info.filename) for info in infos}
    except (OSError, zipfile.BadZipFile, zlib.error):
        return "读不了这个文件"
    raw = blobs.get("word/document.xml")
    if raw is None:
        return "absent"
    try:
        xml = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "absent"
    if "当前站点分类（自动生成）" not in xml and BOOKMARK not in xml:
        return "absent"
    if W_NS not in xml[:4000]:
        return "文档的命名空间写法与预期不同，没有改动"
    chapter = find_chapter(xml)
    if chapter is None:
        return "absent"
    if chapter == "broken":
        return "找到了章节标题，但章节的范围不完整，没有改动"
    start, end, style, rewrite = chapter
    fresh = chapter_xml(rows, scope, stamp, style, text_width(xml))
    if not rewrite and STAMP_LINE.sub("", _plain(xml[start:end])) == STAMP_LINE.sub("", _plain(fresh)):
        return "unchanged"
    blobs["word/document.xml"] = (xml[:start] + fresh + xml[end:]).encode("utf-8")

    def write(handle: Any) -> None:
        with zipfile.ZipFile(handle, "w") as archive:
            for info in infos:
                archive.writestr(info, blobs[info.filename], compress_type=info.compress_type)

    try:
        _replace_file(path, write)
    except PermissionError:
        return "文件正被别的程序占用（多半是在 Word 里开着），这次没有更新"
    except zlib.error:
        return "文件里的 ZIP 压缩流损坏，这次没有改动"
    except (OSError, zipfile.BadZipFile) as exc:
        return f"写不进去（{getattr(exc, 'strerror', None) or type(exc).__name__}）"
    return "updated"


def _reports(docs_dir: str) -> list[str]:
    found: list[str] = []
    for folder, _dirs, names in os.walk(docs_dir):
        if os.path.relpath(folder, docs_dir).count(os.sep) >= 2:
            continue
        for name in sorted(names):
            if (name.lower().endswith(".docx") and not name.startswith("~$") and ".bak" not in name.lower()
                    and name != DOCX_NAME):
                found.append(os.path.join(folder, name))
    return found


def update_all(docs_dir: str, document: dict[str, Any], inventory: dict[str, Any], *,
               declared: dict[str, int], used: dict[str, str], scope: dict[str, Any],
               inventory_module: Any, host_of: Callable[[str], str],
               now: Callable[[], datetime] | None = None) -> list[str]:
    """重建站点分类文档并更新报告里的自动章节。返回给日志用的说明（没有变化时为空）。"""
    rows = collect_rows(document, inventory, declared=declared, used=used, scope=scope,
                        inventory_module=inventory_module, host_of=host_of)
    stamp = (now or datetime.now)().strftime("%Y-%m-%d %H:%M:%S")
    notes: list[str] = []
    markdown = render_markdown(rows, scope, stamp)
    md_path = os.path.join(docs_dir, MD_NAME)
    docx_path = os.path.join(docs_dir, DOCX_NAME)
    previous = ""
    if os.path.isfile(md_path):
        with open(md_path, "r", encoding="utf-8", errors="replace") as handle:
            previous = handle.read()
    changed = STAMP_LINE.sub("", previous) != STAMP_LINE.sub("", markdown)
    if changed or not os.path.isfile(docx_path):
        try:
            _replace_file(md_path, lambda handle: handle.write(markdown.encode("utf-8")))
            write_docx(docx_path, rows, scope, stamp)
            notes.append(f"{MD_NAME} 和 {DOCX_NAME} 已更新（{len(rows)} 个站点）")
        except PermissionError:
            notes.append(f"{MD_NAME} / {DOCX_NAME} 正被别的程序占用，这次没有更新")
        except zlib.error:
            notes.append(f"{MD_NAME} / {DOCX_NAME} 的 ZIP 压缩流损坏，这次没有更新")
        except (OSError, zipfile.BadZipFile) as exc:
            notes.append(f"{MD_NAME} / {DOCX_NAME} 写不进去（{getattr(exc, 'strerror', None) or type(exc).__name__}）")
    for path in _reports(docs_dir):
        result = update_report(path, rows, scope, stamp)
        if result == "updated":
            notes.append(f"{os.path.basename(path)} 里的「{CHAPTER_HEADING}」一章已更新")
        elif result not in ("unchanged", "absent"):
            notes.append(f"{os.path.basename(path)} 里的「{CHAPTER_HEADING}」一章没有更新：{result}")
    return notes
