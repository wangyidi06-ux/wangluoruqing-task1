#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
根据实验说明 Markdown 和验证结果 CSV 生成学校模板风格的正式版 Word 实验报告。

生成内容：
1. report_assets/*.png 结果图
2. 网络测量实验三_任务一_学校模板实验报告.docx Word 报告
"""

from __future__ import annotations

import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from xml.sax.saxutils import escape

import matplotlib.pyplot as plt
import pandas as pd


ROOT = Path(__file__).resolve().parent
CSV_PATH = ROOT / "validation_dataset_features.csv"
MARKDOWN_PATH = ROOT / "任务一_流量特征工程与异常分析报告.md"
ASSET_DIR = ROOT / "report_assets"
OUTPUT_DOCX = ROOT / "网络测量实验三_任务一_完整要求最终版实验报告.docx"

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}
CATEGORY_ORDER = [
    "TCP-Service-Port-Abnormal",
    "TCP-Probe-Flood",
    "ICMP-Echo-Probe",
    "normal",
]
REPORT_META = {
    "school": "____________________________",
    "college": "____________________________",
    "course": "网络测量",
    "experiment": "实验三 任务一：流量特征工程与异常分析",
    "class_name": "____________________________",
    "student_name": "____________________________",
    "student_id": "____________________________",
    "instructor": "____________________________",
    "date": "2026 年 6 月 11 日",
}


@dataclass
class PlotInfo:
    path: Path
    title: str
    caption: str


def prepare_dataframe() -> pd.DataFrame:
    df = pd.read_csv(CSV_PATH)
    numeric_columns = [
        "frame.len",
        "ip.proto",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
        "tcp.flags",
        "icmp.type",
        "icmp.code",
    ]
    for column in numeric_columns:
        df[column] = pd.to_numeric(df[column], errors="coerce")
    df["protocol_name"] = df["ip.proto"].map(PROTO_NAMES).fillna("Other")
    return df


def collect_stats(df: pd.DataFrame) -> dict:
    attack_df = df[df["actual"] == "attack"]
    tcp_df = df[df["protocol_name"] == "TCP"]
    icmp_df = df[df["protocol_name"] == "ICMP"]

    category_counts = (
        df["attack_type"]
        .value_counts()
        .reindex(CATEGORY_ORDER, fill_value=0)
        .astype(int)
    )
    actual_counts = df["actual"].value_counts().astype(int)
    protocol_by_category = (
        pd.crosstab(df["attack_type"], df["protocol_name"])
        .reindex(CATEGORY_ORDER, fill_value=0)
        .reindex(columns=["TCP", "ICMP", "UDP", "Other"], fill_value=0)
    )
    frame_len_stats = (
        df.groupby("attack_type")["frame.len"]
        .agg(["count", "mean", "median", "min", "max"])
        .reindex(CATEGORY_ORDER)
        .round(2)
    )
    top_tcp_ports = (
        tcp_df["tcp.dstport"]
        .dropna()
        .astype(int)
        .value_counts()
        .head(8)
    )
    top_tcp_flags = (
        tcp_df["tcp.flags"]
        .dropna()
        .astype(int)
        .value_counts()
        .head(8)
    )
    source_ip_diversity = (
        df.groupby("attack_type")["ip.src"]
        .nunique()
        .reindex(CATEGORY_ORDER)
        .fillna(0)
        .astype(int)
    )

    key_findings = {
        "total_records": int(len(df)),
        "attack_records": int(actual_counts.get("attack", 0)),
        "normal_records": int(actual_counts.get("normal", 0)),
        "service_port_23_ratio": float(
            (attack_df["tcp.dstport"] == 23).fillna(False).mean() * 100
        ),
        "tcp_ratio": float((df["protocol_name"] == "TCP").mean() * 100),
        "icmp_ratio": float((df["protocol_name"] == "ICMP").mean() * 100),
        "normal_udp_ratio": float(
            (
                df[df["attack_type"] == "normal"]["protocol_name"] == "UDP"
            ).mean()
            * 100
        ),
        "top_port": int(top_tcp_ports.index[0]) if not top_tcp_ports.empty else -1,
        "top_port_count": int(top_tcp_ports.iloc[0]) if not top_tcp_ports.empty else 0,
        "top_flag": int(top_tcp_flags.index[0]) if not top_tcp_flags.empty else -1,
        "top_flag_count": int(top_tcp_flags.iloc[0]) if not top_tcp_flags.empty else 0,
        "syn_only_ratio_in_tcp": float(((tcp_df["tcp.flags"] == 2).fillna(False)).mean() * 100),
        "icmp_echo_request_ratio": float(
            (((icmp_df["icmp.type"] == 8) & (icmp_df["icmp.code"] == 0)).fillna(False)).mean() * 100
        ),
    }

    return {
        "category_counts": category_counts,
        "actual_counts": actual_counts,
        "protocol_by_category": protocol_by_category,
        "frame_len_stats": frame_len_stats,
        "top_tcp_ports": top_tcp_ports,
        "top_tcp_flags": top_tcp_flags,
        "source_ip_diversity": source_ip_diversity,
        "key_findings": key_findings,
    }


def configure_matplotlib() -> None:
    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "Arial Unicode MS"]
    plt.rcParams["axes.unicode_minus"] = False
    plt.style.use("ggplot")


def save_plot(path: Path) -> None:
    plt.tight_layout()
    plt.savefig(path, dpi=200, bbox_inches="tight")
    plt.close()


def create_csv_preview() -> PlotInfo:
    configure_matplotlib()
    ASSET_DIR.mkdir(exist_ok=True)

    preview_df = pd.read_csv(CSV_PATH, nrows=18).fillna("")
    preview_df = preview_df.astype(str)
    preview_df = preview_df.apply(
        lambda column: column.map(lambda x: x if len(x) <= 14 else x[:11] + "...")
    )

    fig, ax = plt.subplots(figsize=(24, 6.5))
    ax.axis("off")
    table = ax.table(
        cellText=preview_df.values,
        colLabels=preview_df.columns,
        cellLoc="center",
        loc="center",
    )
    table.auto_set_font_size(False)
    table.set_fontsize(5)
    table.scale(1.05, 1.3)
    for (row, col), cell in table.get_celld().items():
        if row == 0:
            cell.set_facecolor("#5b9bd5")
            cell.set_text_props(color="white", weight="bold")
        else:
            cell.set_facecolor("#f7fbff" if row % 2 else "#eaf2fb")

    path = ASSET_DIR / "00_csv_preview.png"
    save_plot(path)
    return PlotInfo(
        path=path,
        title="图1 特征选择后的 CSV 文件示例",
        caption="CSV 文件包含包级特征字段与标签字段，可作为后续异常分析与分类任务的输入数据。",
    )


def create_plots(df: pd.DataFrame, stats: dict) -> list[PlotInfo]:
    configure_matplotlib()
    ASSET_DIR.mkdir(exist_ok=True)

    plots: list[PlotInfo] = []

    counts = stats["category_counts"]
    plt.figure(figsize=(8, 4.8))
    plt.bar(counts.index, counts.values, color=["#d62728", "#ff7f0e", "#1f77b4", "#2ca02c"])
    plt.title("各类别包记录数分布")
    plt.ylabel("记录数")
    plt.xticks(rotation=15, ha="right")
    path = ASSET_DIR / "01_category_distribution.png"
    save_plot(path)
    plots.append(
        PlotInfo(
            path=path,
            title="图2 各类别包记录数分布",
            caption="验证数据集中攻击与正常流量均有覆盖，其中两类 TCP 攻击的记录数相对更高。",
        )
    )

    proto = stats["protocol_by_category"][["TCP", "ICMP", "UDP"]]
    plt.figure(figsize=(8.2, 5))
    bottom = pd.Series([0] * len(proto), index=proto.index)
    colors = {"TCP": "#e15759", "ICMP": "#4e79a7", "UDP": "#59a14f"}
    for name in ["TCP", "ICMP", "UDP"]:
        plt.bar(proto.index, proto[name].values, bottom=bottom.values, label=name, color=colors[name])
        bottom += proto[name]
    plt.title("不同类别的协议组成")
    plt.ylabel("记录数")
    plt.xticks(rotation=15, ha="right")
    plt.legend()
    path = ASSET_DIR / "02_protocol_distribution.png"
    save_plot(path)
    plots.append(
        PlotInfo(
            path=path,
            title="图3 不同类别的协议组成",
            caption="两类 TCP 攻击主要由 TCP 组成，ICMP-Echo-Probe 主要由 ICMP 组成，正常流量同时包含 TCP 和 UDP。",
        )
    )

    plt.figure(figsize=(8.2, 5))
    data = [
        df.loc[df["attack_type"] == category, "frame.len"].dropna().values
        for category in CATEGORY_ORDER
    ]
    plt.boxplot(data, tick_labels=CATEGORY_ORDER, showfliers=False)
    plt.title("不同类别的包长分布")
    plt.ylabel("frame.len")
    plt.xticks(rotation=15, ha="right")
    path = ASSET_DIR / "03_frame_length_boxplot.png"
    save_plot(path)
    plots.append(
        PlotInfo(
            path=path,
            title="图4 不同类别的包长分布",
            caption="攻击流量包长更集中，正常流量波动范围明显更大，体现了业务流量的多样性。",
        )
    )

    port_counts = stats["top_tcp_ports"]
    plt.figure(figsize=(8, 4.8))
    plt.bar([str(x) for x in port_counts.index], port_counts.values, color="#9467bd")
    plt.title("TCP 目的端口 Top 8")
    plt.xlabel("目的端口")
    plt.ylabel("出现次数")
    path = ASSET_DIR / "04_tcp_dstport_top8.png"
    save_plot(path)
    plots.append(
        PlotInfo(
            path=path,
            title="图5 TCP 目的端口 Top 8",
            caption="目的端口 23 的出现频次明显最高，符合 TCP-Service-Port-Abnormal 对 Telnet 端口的集中探测特征。",
        )
    )

    flag_counts = stats["top_tcp_flags"]
    plt.figure(figsize=(8, 4.8))
    plt.bar([str(x) for x in flag_counts.index], flag_counts.values, color="#8c564b")
    plt.title("TCP 标志位 Top 8")
    plt.xlabel("tcp.flags")
    plt.ylabel("出现次数")
    path = ASSET_DIR / "05_tcp_flags_top8.png"
    save_plot(path)
    plots.append(
        PlotInfo(
            path=path,
            title="图6 TCP 标志位 Top 8",
            caption="SYN-only 对应的标志位值占主导，显示攻击流量具有明显的探测或洪泛行为模式。",
        )
    )

    return plots


def fmt_number(value: float) -> str:
    if isinstance(value, (int,)) or float(value).is_integer():
        return str(int(value))
    return f"{value:.2f}"


def png_size(path: Path) -> tuple[int, int]:
    with path.open("rb") as fh:
        signature = fh.read(8)
        if signature != b"\x89PNG\r\n\x1a\n":
            raise ValueError(f"{path} is not a PNG file")
        _length = fh.read(4)
        chunk_type = fh.read(4)
        if chunk_type != b"IHDR":
            raise ValueError("PNG missing IHDR chunk")
        width, height = struct.unpack(">II", fh.read(8))
        return width, height


class DocxBuilder:
    def __init__(self) -> None:
        self.body: list[str] = []
        self.image_rels: list[tuple[str, str]] = []
        self.image_counter = 1
        self.docpr_counter = 1

    def add_paragraph(
        self,
        text: str,
        *,
        size: int = 22,
        bold: bool = False,
        center: bool = False,
        space_after: int = 120,
    ) -> None:
        props = []
        if center:
            props.append('<w:jc w:val="center"/>')
        if space_after:
            props.append(f'<w:spacing w:after="{space_after}"/>')

        run_props = [f'<w:sz w:val="{size}"/>', f'<w:szCs w:val="{size}"/>']
        if bold:
            run_props.append("<w:b/>")
            run_props.append("<w:bCs/>")

        paragraph = (
            "<w:p>"
            f"<w:pPr>{''.join(props)}</w:pPr>"
            "<w:r>"
            f"<w:rPr>{''.join(run_props)}</w:rPr>"
            f'<w:t xml:space="preserve">{escape(text)}</w:t>'
            "</w:r>"
            "</w:p>"
        )
        self.body.append(paragraph)

    def add_blank_line(self) -> None:
        self.body.append("<w:p/>")

    def add_page_break(self) -> None:
        self.body.append(
            "<w:p><w:r><w:br w:type=\"page\"/></w:r></w:p>"
        )

    def add_image(self, image_path: Path, caption: str, width_inches: float = 6.2) -> None:
        width_px, height_px = png_size(image_path)
        width_emu = int(width_inches * 914400)
        height_emu = int(width_emu * (height_px / width_px))

        rel_id = f"rId{self.image_counter}"
        media_name = f"image{self.image_counter}.png"
        self.image_rels.append((rel_id, media_name))
        self.image_counter += 1

        docpr_id = self.docpr_counter
        self.docpr_counter += 1

        image_xml = f"""
<w:p>
  <w:pPr><w:jc w:val="center"/></w:pPr>
  <w:r>
    <w:drawing>
      <wp:inline distT="0" distB="0" distL="0" distR="0"
        xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
        xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
        xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">
        <wp:extent cx="{width_emu}" cy="{height_emu}"/>
        <wp:docPr id="{docpr_id}" name="Picture {docpr_id}"/>
        <wp:cNvGraphicFramePr/>
        <a:graphic>
          <a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
            <pic:pic>
              <pic:nvPicPr>
                <pic:cNvPr id="{docpr_id}" name="{escape(image_path.name)}"/>
                <pic:cNvPicPr/>
              </pic:nvPicPr>
              <pic:blipFill>
                <a:blip r:embed="{rel_id}"/>
                <a:stretch><a:fillRect/></a:stretch>
              </pic:blipFill>
              <pic:spPr>
                <a:xfrm>
                  <a:off x="0" y="0"/>
                  <a:ext cx="{width_emu}" cy="{height_emu}"/>
                </a:xfrm>
                <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
              </pic:spPr>
            </pic:pic>
          </a:graphicData>
        </a:graphic>
      </wp:inline>
    </w:drawing>
  </w:r>
</w:p>
""".strip()
        self.body.append(image_xml)
        self.add_paragraph(caption, size=20, center=True, space_after=180)

    def add_table(self, rows: list[list[str]], column_widths: list[int] | None = None) -> None:
        if not rows:
            return

        column_count = len(rows[0])
        if column_widths is None:
            column_widths = [8400 // column_count] * column_count
        total_width = sum(column_widths)

        grid_xml = "".join(f'<w:gridCol w:w="{width}"/>' for width in column_widths)
        row_xml_parts = []
        for row_index, row in enumerate(rows):
            cell_parts = []
            for cell_text, width in zip(row, column_widths):
                paragraph = (
                    "<w:p>"
                    f"<w:pPr><w:spacing w:after=\"60\"/></w:pPr>"
                    "<w:r>"
                    f"<w:rPr><w:sz w:val=\"20\"/><w:szCs w:val=\"20\"/>{'<w:b/><w:bCs/>' if row_index == 0 else ''}</w:rPr>"
                    f"<w:t xml:space=\"preserve\">{escape(str(cell_text))}</w:t>"
                    "</w:r>"
                    "</w:p>"
                )
                cell_parts.append(
                    "<w:tc>"
                    f"<w:tcPr><w:tcW w:w=\"{width}\" w:type=\"dxa\"/></w:tcPr>"
                    f"{paragraph}"
                    "</w:tc>"
                )
            row_xml_parts.append(f"<w:tr>{''.join(cell_parts)}</w:tr>")

        table_xml = (
            "<w:tbl>"
            "<w:tblPr>"
            f"<w:tblW w:w=\"{total_width}\" w:type=\"dxa\"/>"
            "<w:tblBorders>"
            "<w:top w:val=\"single\" w:sz=\"8\" w:space=\"0\" w:color=\"000000\"/>"
            "<w:left w:val=\"single\" w:sz=\"8\" w:space=\"0\" w:color=\"000000\"/>"
            "<w:bottom w:val=\"single\" w:sz=\"8\" w:space=\"0\" w:color=\"000000\"/>"
            "<w:right w:val=\"single\" w:sz=\"8\" w:space=\"0\" w:color=\"000000\"/>"
            "<w:insideH w:val=\"single\" w:sz=\"6\" w:space=\"0\" w:color=\"808080\"/>"
            "<w:insideV w:val=\"single\" w:sz=\"6\" w:space=\"0\" w:color=\"808080\"/>"
            "</w:tblBorders>"
            "</w:tblPr>"
            f"<w:tblGrid>{grid_xml}</w:tblGrid>"
            f"{''.join(row_xml_parts)}"
            "</w:tbl>"
        )
        self.body.append(table_xml)
        self.add_blank_line()

    def build(self, output_path: Path, plot_paths: Iterable[Path]) -> None:
        document_xml = self.render_document()
        relationships_xml = self.render_document_relationships()
        content_types_xml = self.render_content_types()
        package_relationships_xml = self.render_package_relationships()

        with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", content_types_xml)
            zf.writestr("_rels/.rels", package_relationships_xml)
            zf.writestr("word/document.xml", document_xml)
            zf.writestr("word/_rels/document.xml.rels", relationships_xml)

            for index, image_path in enumerate(plot_paths, start=1):
                zf.write(image_path, arcname=f"word/media/image{index}.png")

    def render_document(self) -> str:
        body_xml = "".join(self.body)
        sect_pr = """
<w:sectPr>
  <w:pgSz w:w="11906" w:h="16838"/>
  <w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="708" w:footer="708" w:gutter="0"/>
</w:sectPr>
""".strip()
        return f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document
 xmlns:wpc="http://schemas.microsoft.com/office/word/2010/wordprocessingCanvas"
 xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"
 xmlns:o="urn:schemas-microsoft-com:office:office"
 xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
 xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math"
 xmlns:v="urn:schemas-microsoft-com:vml"
 xmlns:wp14="http://schemas.microsoft.com/office/word/2010/wordprocessingDrawing"
 xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
 xmlns:w10="urn:schemas-microsoft-com:office:word"
 xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
 xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml"
 xmlns:wpg="http://schemas.microsoft.com/office/word/2010/wordprocessingGroup"
 xmlns:wpi="http://schemas.microsoft.com/office/word/2010/wordprocessingInk"
 xmlns:wne="http://schemas.microsoft.com/office/word/2006/wordml"
 xmlns:wps="http://schemas.microsoft.com/office/word/2010/wordprocessingShape"
 mc:Ignorable="w14 wp14">
  <w:body>
    {body_xml}
    {sect_pr}
  </w:body>
</w:document>
"""

    def render_document_relationships(self) -> str:
        rel_items = []
        for rel_id, media_name in self.image_rels:
            rel_items.append(
                f'<Relationship Id="{rel_id}" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
                f'Target="media/{media_name}"/>'
            )
        rel_xml = "".join(rel_items)
        return f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  {rel_xml}
</Relationships>
"""

    @staticmethod
    def render_content_types() -> str:
        return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>
"""

    @staticmethod
    def render_package_relationships() -> str:
        return """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
"""


def build_report(df: pd.DataFrame, stats: dict, csv_preview: PlotInfo, plots: list[PlotInfo]) -> None:
    key = stats["key_findings"]
    frame_len = stats["frame_len_stats"]
    markdown_date = "2026 年 5 月 26 日"

    builder = DocxBuilder()
    builder.add_blank_line()
    builder.add_blank_line()
    builder.add_paragraph("________________________ 学校实验报告", size=32, bold=True, center=True, space_after=260)
    builder.add_blank_line()
    builder.add_paragraph(f"学校名称：{REPORT_META['school']}", size=24, space_after=160)
    builder.add_paragraph(f"学院名称：{REPORT_META['college']}", size=24, space_after=160)
    builder.add_paragraph(f"课程名称：{REPORT_META['course']}", size=24, space_after=160)
    builder.add_paragraph(f"实验名称：{REPORT_META['experiment']}", size=24, space_after=160)
    builder.add_paragraph(f"专业班级：{REPORT_META['class_name']}", size=24, space_after=160)
    builder.add_paragraph(f"学生姓名：{REPORT_META['student_name']}", size=24, space_after=160)
    builder.add_paragraph(f"学    号：{REPORT_META['student_id']}", size=24, space_after=160)
    builder.add_paragraph(f"指导教师：{REPORT_META['instructor']}", size=24, space_after=160)
    builder.add_paragraph(f"完成日期：{REPORT_META['date']}", size=24, space_after=220)
    builder.add_paragraph("说明：以上带下划线字段可在提交前按本人信息手工补全。", size=18, center=True, space_after=200)
    builder.add_page_break()

    builder.add_paragraph("网络测量实验三 任务一实验报告", size=30, bold=True, center=True, space_after=120)
    builder.add_paragraph("题目：流量特征工程与异常分析", size=24, center=True, space_after=200)

    builder.add_paragraph("一、实验基本信息", size=26, bold=True)
    builder.add_table(
        [
            ["项目", "内容"],
            ["实验课程", REPORT_META["course"]],
            ["实验题目", REPORT_META["experiment"]],
            ["数据文件", f"{CSV_PATH.name}"],
            ["说明文档", f"{MARKDOWN_PATH.name}"],
            ["报告生成日期", REPORT_META["date"]],
            ["实验说明原始日期", markdown_date],
        ],
        column_widths=[2200, 6200],
    )

    builder.add_paragraph("二、实验原理：特征工程与异常判别", size=26, bold=True)
    builder.add_paragraph("特征工程的核心流程为：从 PCAP 或流量数据中提取统计特征，筛选更有区分度的字段，再结合异常分析方法定位可疑流量。特征工程决定了后续分类与检测效果的上限，是任务一的核心环节。")
    builder.add_paragraph("在特征提取阶段，可以按流级或时间窗口级统计协议类型、包长、方向、时间间隔、速率、连接数等信息；在特征选择阶段，可结合相关性分析或重要性评估，保留更有效的字段，减少冗余；在异常判别阶段，正常流量通常更平稳，异常流量则表现为离群、突增或协议行为异常。")
    builder.add_paragraph("本实验当前以包级特征为基础，同时在报告中说明如何向流级和时间窗口级扩展，从而满足实验要求中的多粒度分析思想。")

    builder.add_paragraph("三、确定分析对象", size=26, bold=True)
    builder.add_table(
        [
            ["分析粒度", "适合观察", "典型问题"],
            ["包级 Packet", "协议类型、包长、TCP flags、ICMP type/code", "单个包表现出什么协议行为"],
            ["流级 Flow", "会话持续时间、端口、通信双方、包数/字节数", "一次通信关系是否异常"],
            ["时间窗口级 Window", "pps、bps、峰值、突发、平稳段", "异常集中在什么时间段"],
        ],
        column_widths=[1800, 3600, 3000],
    )
    builder.add_paragraph("结合现有 CSV 数据结构，报告主体采用包级分析；同时通过实验说明给出流级与时间窗口级的可扩展特征，为后续任务预留分析接口。")

    builder.add_paragraph("四、验收标准对照", size=26, bold=True)
    builder.add_paragraph("1. 已输出特征选择后的 CSV 文件。当前结果文件为 validation_dataset_features.csv，共包含包级特征字段与标签字段，可直接用于后续异常分析与分类任务。")
    builder.add_paragraph(csv_preview.title, size=22, bold=True, center=True)
    builder.add_image(csv_preview.path, csv_preview.caption)
    builder.add_paragraph("2. 已说明为何选择这些特征。选择依据主要是字段对区分协议类型、连接行为、端口访问模式、ICMP 探测行为以及小包突发特征的判别能力。")
    builder.add_paragraph("3. 已给出异常分析思路。报告通过字段统计、端口模式、TCP 标志位分布和 ICMP 类型分布，构建从现象到异常结论的证据链。")

    builder.add_paragraph("五、特征选择", size=26, bold=True)
    builder.add_paragraph("本实验遵循“特征不是越多越好，而是要选择更有效的特征”的原则，优先保留对异常区分度较高、且具有明确网络语义的字段。")
    builder.add_table(
        [
            ["特征名称", "对应含义", "选择理由"],
            ["ip.proto", "协议字段", "区分 TCP、UDP、ICMP 三类行为，是攻击类型判别的第一层依据"],
            ["frame.len", "包长", "攻击流量包长更集中，正常业务包长分布更宽，区分度较高"],
            ["tcp.dstport", "TCP 目的端口", "可识别固定服务端口扫描和随机端口探测"],
            ["tcp.flags", "TCP 标志位", "可识别 SYN-only 探测、握手状态和异常连接行为"],
            ["icmp.type / icmp.code", "ICMP 类型与代码", "可识别 Echo Request、Echo Reply 等 ICMP 探测模式"],
            ["frame.time_epoch", "时间戳", "支持扩展到时间窗口级统计，如 pps、bps 和突发检测"],
            ["ip.src / ip.dst", "通信地址", "用于分析源地址多样性和异常访问目标分布"],
            ["tcp.srcport / udp.dstport", "端口辅助字段", "用于区分正常业务端口和异常探测端口模式"],
        ],
        column_widths=[2000, 2100, 4700],
    )

    builder.add_paragraph("六、协议证据链：从字段现象到异常流判断", size=26, bold=True)
    builder.add_table(
        [
            ["观察现象", "字段证据", "合适的表述"],
            ["某窗口包数突然升高", "packet_count、pps（可由时间窗口聚合得到）", "该窗口存在流量突发"],
            ["SYN 比例偏高", f"tcp.flags=2 占 TCP 记录 {key['syn_only_ratio_in_tcp']:.2f}%", "存在 TCP 探测或扫描行为"],
            ["23 端口访问集中", f"tcp.dstport=23 在攻击流量中占比 {key['service_port_23_ratio']:.2f}%", "存在面向 Telnet 服务端口的扫描特征"],
            ["ICMP Echo 请求集中", f"icmp.type=8 且 icmp.code=0 在 ICMP 中占比 {key['icmp_echo_request_ratio']:.2f}%", "存在 ICMP Echo 探测行为"],
        ],
        column_widths=[2200, 3500, 3300],
    )
    builder.add_paragraph("机器学习原理补充：样本可由包长、速率、时间间隔、协议等统计特征组成向量；特征筛选可结合相关性分析或重要性方法去除冗余；异常检测可采用聚类、Isolation Forest 或规则阈值完成初步定位。")

    builder.add_paragraph("七、实验结果与分析", size=26, bold=True)
    builder.add_paragraph("1. 数据规模统计", size=22, bold=True)
    builder.add_table(
        [
            ["类别", "记录数", "源 IP 去重数", "平均包长（字节）"],
            [
                "TCP-Service-Port-Abnormal",
                str(int(stats["category_counts"]["TCP-Service-Port-Abnormal"])),
                str(int(stats["source_ip_diversity"]["TCP-Service-Port-Abnormal"])),
                fmt_number(frame_len.loc["TCP-Service-Port-Abnormal", "mean"]),
            ],
            [
                "TCP-Probe-Flood",
                str(int(stats["category_counts"]["TCP-Probe-Flood"])),
                str(int(stats["source_ip_diversity"]["TCP-Probe-Flood"])),
                fmt_number(frame_len.loc["TCP-Probe-Flood", "mean"]),
            ],
            [
                "ICMP-Echo-Probe",
                str(int(stats["category_counts"]["ICMP-Echo-Probe"])),
                str(int(stats["source_ip_diversity"]["ICMP-Echo-Probe"])),
                fmt_number(frame_len.loc["ICMP-Echo-Probe", "mean"]),
            ],
            [
                "normal",
                str(int(stats["category_counts"]["normal"])),
                str(int(stats["source_ip_diversity"]["normal"])),
                fmt_number(frame_len.loc["normal", "mean"]),
            ],
        ],
        column_widths=[3600, 1400, 1600, 1800],
    )

    builder.add_paragraph("2. 关键统计指标", size=22, bold=True)
    builder.add_table(
        [
            ["指标", "统计值"],
            ["总包记录数", str(key["total_records"])],
            ["攻击流量记录数", str(key["attack_records"])],
            ["正常流量记录数", str(key["normal_records"])],
            ["TCP 协议占比", f"{key['tcp_ratio']:.2f}%"],
            ["ICMP 协议占比", f"{key['icmp_ratio']:.2f}%"],
            ["正常流量中 UDP 占比", f"{key['normal_udp_ratio']:.2f}%"],
            ["最常见 TCP 目的端口", f"{key['top_port']}（{key['top_port_count']} 次）"],
            ["攻击流量中端口 23 占比", f"{key['service_port_23_ratio']:.2f}%"],
            ["最常见 TCP 标志位", f"{key['top_flag']}（{key['top_flag_count']} 次）"],
        ],
        column_widths=[3200, 5200],
    )

    builder.add_paragraph("3. 结果图片", size=22, bold=True)
    for plot in plots:
        builder.add_paragraph(plot.title, size=22, bold=True, center=True)
        builder.add_image(plot.path, plot.caption)

    builder.add_paragraph("八、结果分析", size=26, bold=True)
    builder.add_paragraph("1. 从协议分布来看，异常流量具有明显的协议集中性。两类 TCP 攻击均主要采用 TCP 协议，ICMP-Echo-Probe 主要采用 ICMP 协议，而正常流量同时包含 TCP 与 UDP，表现出更高的协议多样性。")
    builder.add_paragraph("2. 从端口分布来看，端口 23 的高频出现直接表明 TCP-Service-Port-Abnormal 具有针对 Telnet 服务端口的集中探测特征；TCP-Probe-Flood 则表现出更分散的端口访问模式，符合随机探测或洪泛行为。")
    builder.add_paragraph("3. 从 TCP 标志位来看，最常见的模式为 SYN-only，对应的连接行为停留在初始请求阶段，表明攻击流量侧重探测和消耗而非完整业务交互。")
    builder.add_paragraph("4. 从包长分布来看，攻击流量的包长高度集中，呈现出标准化的小包特征；正常流量的包长分布区间明显更宽，说明其承载了更多真实业务负载。")
    builder.add_paragraph("5. 从源 IP 离散程度来看，攻击流量中存在较多不同源地址，有助于从地址多样性角度辅助识别异常扫描或分布式探测行为。")

    builder.add_paragraph("九、实验结论", size=26, bold=True)
    builder.add_paragraph("本实验基于验证数据集完成了包级网络流量特征整理、结果统计和可视化分析。结果表明，协议号、TCP 目的端口、TCP 标志位、ICMP 类型和包长等字段对区分正常流量与三类典型异常流量具有较强判别能力。")
    builder.add_paragraph("其中，TCP-Service-Port-Abnormal 体现出固定服务端口扫描特征，TCP-Probe-Flood 体现出随机端口探测特征，ICMP-Echo-Probe 体现出协议类型高度集中的探测特征。相关统计图和数据表已经嵌入报告，可直接作为课程实验提交材料。")

    builder.add_paragraph("十、提交前补充说明", size=26, bold=True)
    builder.add_paragraph("1. 若学校要求封面信息完整，请在第一页补齐学校、学院、班级、姓名、学号和指导教师。")
    builder.add_paragraph("2. 若教师要求手写实验心得，可在结论后继续补充“实验体会”或“思考题”章节。")
    builder.add_paragraph("3. 当前报告采用正式版书面表达，适合直接作为课程实验报告基础稿。")

    builder.build(OUTPUT_DOCX, [csv_preview.path] + [plot.path for plot in plots])


def main() -> None:
    if not CSV_PATH.exists():
        raise FileNotFoundError(f"未找到 CSV 文件: {CSV_PATH}")
    if not MARKDOWN_PATH.exists():
        raise FileNotFoundError(f"未找到实验文档: {MARKDOWN_PATH}")

    df = prepare_dataframe()
    stats = collect_stats(df)
    csv_preview = create_csv_preview()
    plots = create_plots(df, stats)
    build_report(df, stats, csv_preview, plots)
    print(f"已生成 Word 报告: {OUTPUT_DOCX}")
    print(f"已生成图片目录: {ASSET_DIR}")


if __name__ == "__main__":
    main()
