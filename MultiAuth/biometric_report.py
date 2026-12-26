"""Export the benchmark's CSV records to Excel using only the standard library."""
import argparse
import csv
import json
import io
import math
from pathlib import Path
from xml.sax.saxutils import escape
from zipfile import ZipFile, ZIP_DEFLATED

GROUP = {
    "n": "节点数", "t": "门限", "active": "参与数量", "mode": "参与模式",
    "case": "样本类型", "network": "网络配置",
}
MAIN = {
    **GROUP, "registration_cold_ms": "冷注册(ms)", "offline_ms": "完整离线(ms)",
    "server_online_ms": "服务器在线(ms)", "user_wait_ms": "已准备用户等待(ms)",
    "peer_MiB": "服务器通信(MiB)", "prepare_compute_ms": "Prepare计算(ms)",
    "distribution_ms": "编码分发及回执(ms)", "distance_ms": "平方距离(ms)",
    "comparison_ms": "算术比较(ms)", "authopen_ms": "AuthOpen累计(ms)",
    "session_ms": "会话确认(ms)", "registration_warm_ms": "热注册(ms)",
    "unprepared_ms": "未准备用户等待(ms)", "auth_cold_ms": "冷认证(ms)",
    "peer_MB": "服务器通信(MB)", "runs": "独立运行次数", "samples": "正式认证次数",
}
EACH = {
    **GROUP, "run": "独立运行", "index": "轮次", "warmup": "预热", "accepted": "通过",
    "prepare_compute_ms": "Prepare计算(ms)", "distribution_ms": "编码分发及回执(ms)",
    "offline_ms": "完整离线(ms)", "distance_ms": "平方距离(ms)",
    "comparison_ms": "算术比较(ms)", "server_online_ms": "服务器在线(ms)",
    "authopen_ms": "AuthOpen累计(ms)", "user_wait_ms": "已准备用户等待(ms)",
    "unprepared_ms": "未准备用户等待(ms)", "peer_bytes": "服务器通信(B)",
    "client_offline_bytes": "客户端离线(B)", "client_online_bytes": "客户端在线(B)",
    "gates": "秘密乘法门", "layers": "乘法层", "open_batches": "打开批次", "peer_rounds": "服务器通信轮数",
}
SETUP = {
    **GROUP, "run": "独立运行", "input_ms": "两份输入加载与编码(ms)",
    "registration_compute_ms": "注册计算(ms)", "registration_connect_ms": "注册建连(ms)",
    "registration_cold_ms": "冷注册(ms)", "registration_warm_ms": "热注册(ms)",
    "auth_connect_ms": "认证客户端建连(ms)", "auth_setup_ms": "认证就绪(ms)",
    "auth_cold_ms": "冷认证(ms)", "registration_bytes": "注册通信(B)",
}
SS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
STYLES = f"""<styleSheet xmlns="{SS}">
<numFmts count="1"><numFmt numFmtId="164" formatCode="0.000000"/></numFmts>
<fonts count="2"><font><sz val="11"/></font><font><b/><color rgb="FFFFFFFF"/></font></fonts>
<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF12506A"/></patternFill></fill></fills>
<borders count="1"><border/></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="3"><xf xfId="0"/><xf xfId="0" fontId="1" fillId="2" applyFont="1" applyFill="1"/>
<xf xfId="0" numFmtId="164" applyNumberFormat="1"/></cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>"""


def relationships(items):
    body = "".join(f'<Relationship Id="rId{i}" Type="{REL}/{kind}" Target="{path}"/>'
                   for i, (kind, path) in enumerate(items, 1))
    return f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{body}</Relationships>'


def column(index):
    name = ""
    while index:
        index, remainder = divmod(index-1, 26)
        name = chr(65+remainder) + name
    return name


def sheet_xml(rows):
    xml = io.StringIO()
    xml.write(f'<worksheet xmlns="{SS}"><sheetViews><sheetView workbookViewId="0">'
              '<pane xSplit="3" ySplit="1" topLeftCell="D2" activePane="bottomRight" state="frozen"/>'
              '</sheetView></sheetViews><cols>')
    for i, name in enumerate(rows[0], 1):
        width = max(10 if i <= 3 else 16, 4 + sum(1 if c.isascii() else 2 for c in name))
        xml.write(f'<col min="{i}" max="{i}" width="{width}" customWidth="1"/>')
    xml.write('</cols><sheetData>')
    for j, row in enumerate(rows, 1):
        xml.write(f'<row r="{j}">')
        for i, value in enumerate(row, 1):
            if value == "":
                continue
            cell = column(i) + str(j)
            try:
                number = float(value)
            except ValueError:
                xml.write(f'<c r="{cell}" s="{int(j==1)}" t="inlineStr"><is><t>{escape(value)}</t></is></c>')
            else:
                if not math.isfinite(number):
                    raise ValueError("non-finite benchmark metric")
                style = 2 if "." in value else 0
                xml.write(f'<c r="{cell}" s="{style}"><v>{value}</v></c>')
        xml.write('</row>')
    end = column(len(rows[0])) + str(len(rows))
    xml.write(f'</sheetData><autoFilter ref="A1:{end}"/></worksheet>')
    return xml.getvalue()


def workbook(path, sheets):
    with ZipFile(path, "x", ZIP_DEFLATED) as book:
        write = book.writestr
        write("_rels/.rels", relationships([("officeDocument", "xl/workbook.xml")]))
        parts = [("workbook", "sheet.main"), ("styles", "styles")]
        titles = []
        links = []
        for i, (name, rows) in enumerate(sheets.items(), 1):
            part = f"worksheets/sheet{i}"
            parts.append((part, "worksheet"))
            titles.append(f'<sheet name="{name}" sheetId="{i}" r:id="rId{i}"/>')
            links.append(("worksheet", part+".xml"))
            write("xl/"+part+".xml", sheet_xml(rows))
        write("xl/_rels/workbook.xml.rels", relationships(links+[("styles", "styles.xml")]))
        write("xl/styles.xml", STYLES)
        write("xl/workbook.xml", f'<workbook xmlns="{SS}" xmlns:r="{REL}"><sheets>'
              + "".join(titles) + '</sheets></workbook>')
        types = "".join(f'<Override PartName="/xl/{part}.xml" ContentType="application/'
                        f'vnd.openxmlformats-officedocument.spreadsheetml.{kind}+xml"/>' for part, kind in parts)
        write("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
              '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
              + types + '</Types>')


def detail_sheets(folder):
    def read(name, fields, statistic=None):
        with (folder/name).open(encoding="utf-8-sig", newline="") as stream:
            return [list(fields.values())] + [[r[k] for k in fields] for r in csv.DictReader(stream)
                                            if not statistic or r["statistic"] == statistic]

    sheets = {label: read("summary.csv", MAIN, key) for label, key in
              [("中位数", "median"), ("平均值", "mean"), ("去极值平均值", "trimmed_mean")]}
    sheets["逐轮认证"] = read("samples.csv", EACH)
    sheets["注册与冷启动"] = read("runs.csv", SETUP)
    return sheets


def export(folder):
    sheets = detail_sheets(folder)
    workbook(folder/"MultiAuth-Biometric.xlsx", sheets)
    with (folder/"medians.csv").open("x", encoding="utf-8-sig", newline="") as stream:
        csv.writer(stream).writerows(sheets["中位数"])


def comparison(full, threshold, output):
    def inputs(folder, mode):
        config = json.loads((folder/"config.json").read_text())
        if config["mode"] != [mode]:
            raise ValueError(f"expected only {mode} in {folder}")
        for field in ("mode", "dataset", "output", "csv_only", "timeout"):
            config.pop(field, None)
        with (folder/"runs.csv").open() as stream:
            samples = {(r["n"], r["t"], r["case"], r["run"]):
                       (r["enrolled_sha256"], r["probe_sha256"]) for r in csv.DictReader(stream)}
        with (folder/"summary.csv").open() as stream:
            medians = {(int(r["n"]), int(r["t"]), r["case"]): r
                       for r in csv.DictReader(stream) if r["statistic"] == "median"}
        return config, samples, medians

    config, samples, a = inputs(full, "all")
    other, probes, b = inputs(threshold, "threshold")
    if config != other or samples != probes or a.keys() != b.keys():
        raise ValueError("incompatible benchmark configuration, binaries or sample digests")
    fields = ["user_wait_ms", "peer_MiB", "server_online_ms", "offline_ms"]
    overview = [["节点数", "门限", "样本"] + [mode+MAIN[key] for key in fields for mode in ("全员", "门限")]]
    for key in sorted(a):
        overview.append([str(x) for x in key] + [group[key][field] for field in fields for group in (a, b)])
    sheets = {"中位数对比": overview}
    for prefix, folder in [("全员", full), ("门限", threshold)]:
        for title, rows in detail_sheets(folder).items():
            sheets[prefix+title] = rows
    workbook(output, sheets)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--compare", type=Path, help="second folder with threshold-only measurements")
    parser.add_argument("--output", type=Path, help="new comparison workbook")
    args = parser.parse_args()
    if args.compare:
        comparison(args.folder, args.compare, args.output or args.folder.parent/"MultiAuth-Biometric-Comparison.xlsx")
    elif args.output:
        parser.error("--output requires --compare")
    else:
        export(args.folder)
