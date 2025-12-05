import networkx as nx
import json
import os

# ================= 配置区域 =================
# 1. 输入：全量图谱 (由 elg_builder.py 生成)
# 必须使用 elg_full，因为 elg_core 删减了路径，会导致切片中断
FULL_GRAPH_FILE = "elg_full.gexf"

# 2. 输入：语义标签 (由 elg_semantic_analyzer.py + DeepSeek 生成)
LLM_LABELS_FILE = "elg_semantic_labels.json"

# 3. 输出：切片报告 (潜在攻击路径)
SLICE_REPORT_FILE = "attack_paths.txt"


# ===========================================

def run_slicer():
    print(f"[*] 正在初始化切片器 (ELG Slicer)...")

    # --- 1. 加载全量图 (地图) ---
    if not os.path.exists(FULL_GRAPH_FILE):
        print(f"[!] 错误: 找不到全量图 {FULL_GRAPH_FILE}。请先运行 elg_builder.py")
        return

    try:
        graph = nx.read_gexf(FULL_GRAPH_FILE)
        print(f"    [+] 成功加载图谱: {graph.number_of_nodes()} 节点, {graph.number_of_edges()} 边")
    except Exception as e:
        print(f"[!] GEXF 读取失败: {e}")
        return

    # --- 2. 加载语义标签 (导航指令) ---
    if not os.path.exists(LLM_LABELS_FILE):
        print(f"[!] 错误: 找不到语义标签 {LLM_LABELS_FILE}。请先运行 elg_semantic_analyzer.py")
        return

    with open(LLM_LABELS_FILE, 'r', encoding='utf-8') as f:
        llm_data = json.load(f)

    # --- 3. 映射 Source 和 Sink ---
    sources = []  # 经济污点源 (Value Inflows / External Data)
    sinks = []  # 经济污点汇 (State Updates / Value Outflows)

    print(f"[*] 正在映射 LLM 语义标签到图节点...")

    for contract_name, data in llm_data.items():
        if "functions" not in data: continue

        for func in data["functions"]:
            # 构造节点 ID (格式必须与 builder 一致: ContractName.FunctionName)
            func_name = func['name']
            node_id = f"{contract_name}.{func_name}"
            role = func.get("type")  # Source / Sink

            # 只有当节点在图中真实存在时才添加 (防止 LLM 幻觉生成不存在的函数)
            if graph.has_node(node_id):
                if role == "Source":
                    sources.append(node_id)
                    # 在图中标记属性 (可选，用于后续可视化)
                    graph.nodes[node_id]['is_source'] = True
                elif role == "Sink":
                    sinks.append(node_id)
                    graph.nodes[node_id]['is_sink'] = True

    print(f"    - 识别到入口 (Source): {len(sources)} 个")
    print(f"    - 识别到出口 (Sink):   {len(sinks)} 个")

    if len(sources) == 0 or len(sinks) == 0:
        print("[!] 警告: Source 或 Sink 数量为 0，无法进行切片。请检查 LLM 分析结果。")
        return

    # --- 4. 执行切片 (Path Finding) ---
    # 核心算法: 寻找是否存在一条依赖路径 (SDG/Call Graph)，使得 Source 能影响 Sink
    print(f"\n[*] 开始执行经济切片 (寻找攻击路径)...")

    valid_slices = []

    for source in sources:
        for sink in sinks:
            if source == sink: continue  # 忽略自环

            try:
                # 检查连通性: 从 Source 是否能到达 Sink?
                # 这代表了: 攻击者的输入 (Source) 是否会顺着状态依赖流向关键状态 (Sink)
                if nx.has_path(graph, source, sink):
                    # 找到最短的攻击/影响路径
                    path = nx.shortest_path(graph, source, sink)

                    # 简单的过滤: 太短的路径可能是误报 (视情况而定)
                    if len(path) > 1:
                        valid_slices.append({
                            "source": source,
                            "sink": sink,
                            "path": path
                        })
                        print(f"  [!!!] 发现高危路径: {source} --> {sink}")
            except Exception:
                pass  # 忽略路径搜索错误

    # --- 5. 输出报告 ---
    if not valid_slices:
        print("\n[-] 未发现从 Source 到 Sink 的直接依赖路径。")
        print("    分析结论: 当前定义的 Source 似乎无法从逻辑上影响 Sink (或者路径被截断)。")
    else:
        print(f"\n[+] 成功提取 {len(valid_slices)} 条经济切片！正在写入报告...")

        with open(SLICE_REPORT_FILE, "w", encoding="utf-8") as f:
            f.write(f"=== ELG 经济漏洞切片报告 ===\n")
            f.write(f"检测项目: {FULL_GRAPH_FILE}\n")
            f.write(f"Source节点数: {len(sources)} | Sink节点数: {len(sinks)}\n")
            f.write(f"发现潜在攻击路径: {len(valid_slices)}\n")
            f.write("=" * 50 + "\n\n")

            for idx, slice_data in enumerate(valid_slices):
                f.write(f"Slice #{idx + 1}:\n")
                f.write(f"  [入口] Source: {slice_data['source']}\n")
                f.write(f"  [出口] Sink:   {slice_data['sink']}\n")
                f.write(f"  [路径推演]:\n")

                # 打印路径上的每一步
                path = slice_data['path']
                for i in range(len(path) - 1):
                    u, v = path[i], path[i + 1]
                    # 获取边上的关系类型 (写入? 读取? 调用?)
                    edge_data = graph.get_edge_data(u, v)
                    # 处理多重边的情况，取第一个
                    rel = "关联"
                    if edge_data:
                        first_edge = list(edge_data.values())[0]
                        rel = first_edge.get('relation', first_edge.get('type', '-->'))

                    f.write(f"      {u} --[{rel}]--> {v}\n")

                f.write("-" * 40 + "\n")

        print(f"[+] 详细报告已保存至: {SLICE_REPORT_FILE}")
        print("    (请打开此文件查看具体的漏洞利用逻辑链)")


if __name__ == "__main__":
    run_slicer()