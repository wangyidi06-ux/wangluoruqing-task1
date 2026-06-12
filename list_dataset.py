import os

DATASET_ROOT = r"C:\Users\wangxiaoyi\Desktop\网络测量\网络测量实验3\data\raw_datasets\实验三基础任务数据集"

print("数据集目录结构:")
for root, dirs, files in os.walk(DATASET_ROOT):
    level = root.replace(DATASET_ROOT, '').count(os.sep)
    indent = '  ' * level
    print(f"{indent}{os.path.basename(root)}/")
    subindent = '  ' * (level + 1)
    pcap_count = len([f for f in files if f.endswith('.pcap')])
    print(f"{subindent}包含 {pcap_count} 个pcap文件")
    if pcap_count > 0:
        for f in sorted([f for f in files if f.endswith('.pcap')])[:3]:
            print(f"{subindent}  - {f}")
        if pcap_count > 3:
            print(f"{subindent}  ... 还有 {pcap_count-3} 个")

print("\n\n按路径分组统计:")
from collections import defaultdict
grouped = defaultdict(list)
for root, dirs, files in os.walk(DATASET_ROOT):
    for f in files:
        if f.endswith('.pcap'):
            rel_path = os.path.relpath(os.path.join(root, f), DATASET_ROOT)
            # Get the directory path without the filename
            dir_path = os.path.dirname(rel_path)
            grouped[dir_path].append(f)

for dir_path, files in sorted(grouped.items()):
    print(f"\n{dir_path}: {len(files)} 个pcap文件")
    for f in sorted(files)[:5]:
        print(f"  - {f}")
    if len(files) > 5:
        print(f"  ... 还有 {len(files)-5} 个")
