#!/usr/bin/env python3
"""
从指定的4个目录中各读取前1000个pcap文件，转换为CSV格式的包级别特征。

指定的4个目录:
  1. attack/TCP-Service-Port-Abnormal/batch_00000
  2. attack/TCP-Probe_Flood-Candidate/batch_00000
  3. attack/ICMP-Echo-Probe_Flood-Candidate/batch_00001
  4. normal/Normal-Business/batch_00000

输出字段：
  frame.time_epoch, frame.len, ip.src, ip.dst, ip.proto,
  tcp.srcport, tcp.dstport, udp.srcport, udp.dstport,
  tcp.flags, icmp.type, icmp.code,
  split, binary_label, attack_type, actual, source_file
"""

import os
import csv
import sys
from scapy.all import rdpcap, IP, TCP, UDP, ICMP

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
    "binary_label",   # 0=normal, 1=attack
    "attack_type",    # normal 或具体攻击类型
    "actual",         # 根据路径标注的标签: "attack" 或 "normal"
    "source_file"
]

# 指定的4个目录（各取前1000个pcap）
BATCH_DIRS = [
    {
        "path": r"C:\Users\wangxiaoyi\Downloads\实验三验证数据集\实验三验证数据集\validation\attack\TCP-Service-Port-Abnormal\batch_00000",
        "binary_label": 1,
        "attack_type": "TCP-Service-Port-Abnormal",
        "actual": "attack",
        "max_pcap": 1000,
    },
    {
        "path": r"C:\Users\wangxiaoyi\Downloads\实验三验证数据集\实验三验证数据集\validation\attack\TCP-Probe_Flood-Candidate\batch_00000",
        "binary_label": 1,
        "attack_type": "TCP-Probe-Flood",
        "actual": "attack",
        "max_pcap": 1000,
    },
    {
        "path": r"C:\Users\wangxiaoyi\Downloads\实验三验证数据集\实验三验证数据集\validation\attack\ICMP-Echo-Probe_Flood-Candidate\batch_00001",
        "binary_label": 1,
        "attack_type": "ICMP-Echo-Probe",
        "actual": "attack",
        "max_pcap": 1000,
    },
    {
        "path": r"C:\Users\wangxiaoyi\Downloads\实验三验证数据集\实验三验证数据集\validation\normal\Normal-Business\batch_00000",
        "binary_label": 0,
        "attack_type": "normal",
        "actual": "normal",
        "max_pcap": 1000,
    },
]

OUTPUT_CSV = "validation_dataset_features.csv"


def extract_packet_features(pcap_path, source_file, binary_label, attack_type, actual, split):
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
        row["split"] = split
        row["binary_label"] = binary_label
        row["attack_type"] = attack_type
        row["actual"] = actual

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


def collect_pcaps_from_batch_dir(batch_dir, binary_label, attack_type, actual, max_pcap):
    """
    从单个batch目录收集pcap文件信息
    返回: [(pcap_path, binary_label, attack_type, actual, source_file), ...]
    """
    pcap_list = []

    if not os.path.isdir(batch_dir):
        print(f"  警告: 目录不存在: {batch_dir}", file=sys.stderr)
        return pcap_list

    # 列出目录下所有.pcap文件
    pcap_files = [f for f in os.listdir(batch_dir) if f.endswith(".pcap")]
    pcap_files.sort()  # 排序以保持一致性

    # 取前 max_pcap 个
    pcap_files = pcap_files[:max_pcap]

    for f in pcap_files:
        pcap_path = os.path.join(batch_dir, f)
        pcap_list.append((pcap_path, binary_label, attack_type, actual, f))

    return pcap_list


def main():
    output_csv = OUTPUT_CSV

    print("=" * 70)
    print("验证数据集 → CSV 格式转换（指定4个目录，各取前1000个pcap）")
    print(f"输出CSV文件: {output_csv}")
    print("=" * 70)

    # 从4个目录收集pcap文件
    all_pcaps = []
    for entry in BATCH_DIRS:
        batch_path = entry["path"]
        binary_label = entry["binary_label"]
        attack_type = entry["attack_type"]
        actual = entry["actual"]
        max_pcap = entry["max_pcap"]

        print(f"\n目录: {batch_path}")
        print(f"  标签: {actual}, 攻击类型: {attack_type}, 最多取: {max_pcap} 个")

        pcaps = collect_pcaps_from_batch_dir(
            batch_path, binary_label, attack_type, actual, max_pcap
        )
        print(f"  找到 {len(pcaps)} 个pcap文件")
        all_pcaps.extend(pcaps)

    if not all_pcaps:
        print("\n未找到任何pcap文件，退出！")
        sys.exit(0)

    total_pcap = len(all_pcaps)
    print(f"\n共 {total_pcap} 个pcap文件，开始处理...")
    print()

    total_packets = 0
    processed_pcaps = 0

    with open(output_csv, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELD_NAMES)
        writer.writeheader()

        for pcap_path, binary_label, attack_type, actual, source_file in all_pcaps:
            processed_pcaps += 1

            # 打印进度
            if processed_pcaps % 20 == 0 or processed_pcaps == total_pcap:
                print(f"  进度: {processed_pcaps}/{total_pcap} 个pcap, "
                      f"已提取 {total_packets} 个包", end="\r")

            # 提取特征
            rows = extract_packet_features(
                pcap_path, source_file, binary_label, attack_type, actual, split="validation"
            )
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

    # 统计各类别
    print()
    print("各类别统计:")
    print("-" * 40)
    category_stats = {}
    for pcap_path, binary_label, attack_type, actual, source_file in all_pcaps:
        if binary_label == 1:
            key = f"attack/{attack_type}"
        else:
            key = "normal"
        category_stats[key] = category_stats.get(key, 0) + 1
    for cat, count in sorted(category_stats.items()):
        print(f"  {cat}: {count} 个pcap文件")
    print("-" * 40)
    print("=" * 70)


if __name__ == "__main__":
    main()
