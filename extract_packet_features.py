#!/usr/bin/env python3
"""
从当前目录下的batch目录（如batch_00000）中的pcap文件提取每包级别的特征，
生成包含以下字段的CSV文件:
  frame.time_epoch, frame.len, ip.src, ip.dst, ip.proto,
  tcp.srcport, tcp.dstport, udp.srcport, udp.dstport,
  tcp.flags, icmp.type, icmp.code,
  split, binary_label, attack_type, source_file

用法:
  python extract_packet_features.py
  python extract_packet_features.py --batch batch_00000
  python extract_packet_features.py --batch batch_00000 --output my_features.csv
  python extract_packet_features.py --max-pcap 500
"""

import os
import csv
import sys
import argparse
from scapy.all import rdpcap, IP, TCP, UDP, ICMP

# 默认参数
DEFAULT_BATCH_DIR = "batch_00000"
DEFAULT_OUTPUT_CSV = "packet_level_features_batch.csv"

# CSV列名
FIELD_NAMES = [
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags",
    "icmp.type",
    "icmp.code",
    "split",
    "binary_label",
    "attack_type",
    "source_file"
]

# 每个batch目录最多处理的pcap文件数
MAX_PCAP_PER_BATCH = 200


def extract_packet_features(pcap_path, source_file):
    """
    从单个pcap文件提取所有包的特征
    返回: 特征行列表 (每行是一个字典)
    """
    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        print(f"  读取失败 ({pcap_path}): {e}", file=sys.stderr)
        return []

    if len(packets) == 0:
        return []

    rows = []
    for pkt in packets:
        row = {}
        row["source_file"] = source_file
        row["split"] = "unknown"
        row["binary_label"] = 0
        row["attack_type"] = "normal"

        # 时间戳
        try:
            row["frame.time_epoch"] = float(pkt.time)
        except (AttributeError, TypeError, ValueError):
            row["frame.time_epoch"] = ""

        # 包长度
        try:
            row["frame.len"] = len(pkt)
        except (AttributeError, TypeError):
            row["frame.len"] = ""

        # IP层
        if IP in pkt:
            ip_layer = pkt[IP]
            row["ip.src"] = ip_layer.src
            row["ip.dst"] = ip_layer.dst
            row["ip.proto"] = int(ip_layer.proto)
        else:
            row["ip.src"] = ""
            row["ip.dst"] = ""
            row["ip.proto"] = ""

        # TCP层
        if TCP in pkt:
            tcp_layer = pkt[TCP]
            row["tcp.srcport"] = int(tcp_layer.sport)
            row["tcp.dstport"] = int(tcp_layer.dport)
            row["tcp.flags"] = int(tcp_layer.flags)
        else:
            row["tcp.srcport"] = ""
            row["tcp.dstport"] = ""
            row["tcp.flags"] = ""

        # UDP层
        if UDP in pkt:
            udp_layer = pkt[UDP]
            row["udp.srcport"] = int(udp_layer.sport)
            row["udp.dstport"] = int(udp_layer.dport)
        else:
            row["udp.srcport"] = ""
            row["udp.dstport"] = ""

        # ICMP层
        if ICMP in pkt:
            icmp_layer = pkt[ICMP]
            row["icmp.type"] = int(icmp_layer.type)
            row["icmp.code"] = int(icmp_layer.code)
        else:
            row["icmp.type"] = ""
            row["icmp.code"] = ""

        rows.append(row)

    return rows


def parse_args():
    parser = argparse.ArgumentParser(
        description="从batch目录中的pcap文件提取每包级别特征并生成CSV"
    )
    parser.add_argument(
        "--batch",
        type=str,
        default=DEFAULT_BATCH_DIR,
        help=f"batch目录名 (默认: {DEFAULT_BATCH_DIR})"
    )
    parser.add_argument(
        "--output",
        type=str,
        default=DEFAULT_OUTPUT_CSV,
        help=f"输出CSV文件名 (默认: {DEFAULT_OUTPUT_CSV})"
    )
    parser.add_argument(
        "--max-pcap",
        type=int,
        default=MAX_PCAP_PER_BATCH,
        help=f"最多处理的pcap文件数 (默认: {MAX_PCAP_PER_BATCH})"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    batch_dir = args.batch
    output_csv = args.output
    max_pcap = args.max_pcap

    # 检查batch目录是否存在
    if not os.path.isdir(batch_dir):
        print(f"错误: batch目录 '{batch_dir}' 不存在!", file=sys.stderr)
        print(f"当前工作目录: {os.getcwd()}", file=sys.stderr)
        sys.exit(1)

    print("=" * 70)
    print("从batch目录提取每包级别特征")
    print(f"batch目录: {batch_dir}")
    print(f"输出CSV文件: {output_csv}")
    print(f"最多处理: {max_pcap} 个pcap文件")
    print("=" * 70)

    # 获取所有pcap文件
    pcap_files = sorted([
        f for f in os.listdir(batch_dir)
        if f.endswith(".pcap") and os.path.isfile(os.path.join(batch_dir, f))
    ])

    if not pcap_files:
        print(f"在 '{batch_dir}' 中未找到任何pcap文件!")
        sys.exit(0)

    total_pcap = len(pcap_files)
    pcap_to_process = pcap_files[:max_pcap]

    print(f"共发现 {total_pcap} 个pcap文件, 将处理前 {len(pcap_to_process)} 个")
    print()

    total_packets = 0
    processed_pcaps = 0

    with open(output_csv, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELD_NAMES)
        writer.writeheader()

        for pcap_file in pcap_to_process:
            pcap_path = os.path.join(batch_dir, pcap_file)
            processed_pcaps += 1

            # 打印进度
            if processed_pcaps % 20 == 0 or processed_pcaps == len(pcap_to_process):
                print(f"  进度: {processed_pcaps}/{len(pcap_to_process)} 个pcap, "
                      f"已提取 {total_packets} 个包", end="\r")

            # 提取特征
            rows = extract_packet_features(pcap_path, pcap_file)
            if not rows:
                continue

            # 写入CSV
            for row in rows:
                writer.writerow(row)

            total_packets += len(rows)

    print("\n" + "=" * 70)
    print("特征提取完成!")
    print(f"处理的pcap文件数: {processed_pcaps}")
    print(f"总包数: {total_packets}")
    print(f"输出文件: {output_csv}")
    print("=" * 70)


if __name__ == "__main__":
    main()
