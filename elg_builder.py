import networkx as nx
import json
import os
from slither.slither import Slither
from slither.core.declarations import Function, SolidityVariableComposed

# ==========================================
# [配置区域] CONFIGURATION
# ==========================================
# 获取当前脚本所在目录
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))

# 1. 项目根文件夹名称
# 如果你正在分析 damn-vulnerable-defi，保持这个名字
PROJECT_ROOT = "damn-vulnerable-defi"

# 2. 目标路径
# 指向项目根目录，让 Slither 自动识别 foundry.toml 或 hardhat.config.js
TARGET_PATH = os.path.join(CURRENT_DIR, PROJECT_ROOT)


# ==========================================

class ELGBuilder:
    def __init__(self, target_path):
        """
        初始化 ELG 构建器
        :param target_path: Solidity 项目根目录或文件路径
        """
        self.target_path = target_path
        self.graph = nx.MultiDiGraph()
        self.slither = None

    def run(self):
        """
        执行完整构建流程
        """
        # 1. 初始化 Slither (依赖 forge/solc)
        print(f"[*] 正在初始化 Slither 分析: {self.target_path} ...")
        try:
            self.slither = Slither(self.target_path)
        except Exception as e:
            print(f"[!] Slither 初始化失败: {e}")
            print("提示: 请确认已安装 Foundry (forge) 并补全了项目依赖 (git submodule update)。")
            return

        print(f"[*] 开始构建 ELG 全量图 (Stage 1 & 2)...")

        # 2. 遍历合约构建基础图
        for contract in self.slither.contracts:
            # 基础节点提取 (Stage 1)
            self._extract_state_variables(contract)

            for function in contract.functions:
                self._extract_functions(function)
                self._analyze_slithir(function)

                # 状态依赖构建 (Stage 2)
                self._build_state_dependencies(function)

        self._print_statistics("全量图 (Full Graph)")

        # [新增] 2.5: 导出全量图 (用于 elg_slicer.py 切片分析)
        # 这个图包含了所有细节，路径是连通的
        print(f"[*] 正在导出全量图 (用于切片分析)...")
        nx.write_gexf(self.graph, "elg_full.gexf")

        # 3. 导出核心经济骨架 (用于 Gephi 可视化 - 仅供人看)
        self.export_core_logic(output_file="elg_core.gexf")

        # 4. 生成 LLM 富上下文数据 (用于 elg_semantic_analyzer.py)
        self.prepare_llm_context(output_file="llm_context.json")

    def _extract_state_variables(self, contract):
        """提取 V_state 节点"""
        for state_var in contract.state_variables:
            node_id = f"{contract.name}.{state_var.name}"
            # 标记是否可能是金融变量 (仅用于 Gephi 可视化辅助)
            is_financial = self._is_potential_financial(state_var)

            self.graph.add_node(
                node_id,
                type="V_state",
                label=state_var.name,
                is_financial=is_financial,
                contract=contract.name
            )

    def _extract_functions(self, function: Function):
        """提取 V_func 节点"""
        node_id = f"{function.contract_declarer.name}.{function.name}"
        self.graph.add_node(
            node_id,
            type="V_func",
            visibility=function.visibility,
            contract=function.contract_declarer.name
        )

    def _analyze_slithir(self, function: Function):
        """Stage 1: 分析 SlithIR 提取 V_actor 和交互"""
        func_node_id = f"{function.contract_declarer.name}.{function.name}"

        for node in function.nodes:
            if not hasattr(node, 'irs'): continue  # 兼容性检查
            for ir in node.irs:
                for read_var in ir.read:
                    # 捕捉 msg.sender / tx.origin
                    if isinstance(read_var, SolidityVariableComposed):
                        if read_var.name in ["msg.sender", "tx.origin"]:
                            actor_id = read_var.name
                            if not self.graph.has_node(actor_id):
                                self.graph.add_node(actor_id, type="V_actor")

                            self.graph.add_edge(actor_id, func_node_id, type="call_interaction")

    def _build_state_dependencies(self, function: Function):
        """Stage 2: 构建状态依赖边 (E_sdg)"""
        func_node_id = f"{function.contract_declarer.name}.{function.name}"

        # Write 依赖: Function -> State
        for state_var in function.state_variables_written:
            var_node_id = f"{function.contract_declarer.name}.{state_var.name}"
            if self.graph.has_node(var_node_id):
                self.graph.add_edge(func_node_id, var_node_id, type="E_sdg", relation="write")

        # Read 依赖: State -> Function
        for state_var in function.state_variables_read:
            var_node_id = f"{function.contract_declarer.name}.{state_var.name}"
            if self.graph.has_node(var_node_id):
                self.graph.add_edge(var_node_id, func_node_id, type="E_sdg", relation="read")

    def export_core_logic(self, output_file="elg_core.gexf"):
        """
        [Stage 3] 高精度过滤：只保留核心经济骨架 (可视化专用)
        去除 Test, Script, Lib, 以及未发生状态改变的死逻辑
        """
        print(f"\n[*] 正在执行高精度过滤 (提取可视化骨架)...")
        core_nodes = set()

        # 定义噪音路径 (包含这些字符的文件会被忽略)
        NOISE_PATHS = ["/test/", "/script/", "/lib/", "node_modules", ".t.sol", "Mock", "Test"]

        for contract in self.slither.contracts:
            # 1. 过滤掉测试合约和库文件
            path_str = str(contract.source_mapping.filename.absolute) if contract.source_mapping.filename else ""
            if contract.is_library or any(p in path_str for p in NOISE_PATHS) or "Test" in contract.name:
                continue

            # 2. 只保留被写入过的关键状态变量 (辅助人类理解)
            written_vars = set()
            for func in contract.functions:
                written_vars.update(func.state_variables_written)

            for sv in contract.state_variables:
                # 这里的过滤仅为了 Gephi 图好看，不影响 LLM 分析
                is_target_type = str(sv.type).startswith("uint") or str(sv.type).startswith("address") or str(
                    sv.type).startswith("mapping")
                if sv in written_vars and is_target_type:
                    node_id = f"{contract.name}.{sv.name}"
                    core_nodes.add(node_id)

            # 3. 只保留执行写入操作的函数 (State Writers)
            for func in contract.functions:
                if func.is_constructor or func.is_fallback: continue
                # 如果没有写操作且没有外部调用，视为只读/辅助函数，忽略
                if len(func.state_variables_written) == 0 and not func.high_level_calls:
                    continue

                func_node_id = f"{contract.name}.{func.name}"
                core_nodes.add(func_node_id)

        # 提取子图
        subgraph = self.graph.subgraph(list(core_nodes))

        # 移除完全孤立的节点
        connected_nodes = [n for n, d in subgraph.degree() if d > 0]
        clean_subgraph = subgraph.subgraph(connected_nodes)

        print(f"    - 过滤结果: 节点数从 {self.graph.number_of_nodes()} 降至 {clean_subgraph.number_of_nodes()}")

        try:
            nx.write_gexf(clean_subgraph, output_file)
            print(f"[+] 可视化骨架已导出至: {output_file} (可用 Gephi 打开)")
        except:
            pass

    def prepare_llm_context(self, output_file="llm_context.json"):
        """
        [Stage 4] 语义富化准备：构建“富上下文” (Rich Context)
        不再进行简单的类型过滤，而是注入数据流(DFG)和状态依赖(SDG)摘要，
        让 LLM 拥有上帝视角来判断经济含义。
        """
        print(f"\n[*] 正在生成 LLM 富上下文数据 (包含数据流与依赖摘要)...")
        llm_payload = []

        # 依然需要过滤掉测试文件，否则 Token 消耗太大且无意义
        NOISE_PATHS = ["/test/", "/script/", "/lib/", "node_modules", ".t.sol"]

        for contract in self.slither.contracts:
            # 1. 路径过滤
            path_str = str(contract.source_mapping.filename.absolute) if contract.source_mapping.filename else ""
            if contract.is_library or any(p in path_str for p in NOISE_PATHS):
                continue

            contract_data = {
                "contract_name": contract.name,
                # === 改变 1: 移除过滤，提取全量状态变量 ===
                # 让 LLM 判断 bool isPaused 等控制变量的重要性
                "state_variables": [],
                "functions": []
            }

            # 提取所有变量详细信息
            for sv in contract.state_variables:
                contract_data["state_variables"].append({
                    "name": sv.name,
                    "type": str(sv.type),
                    "visibility": sv.visibility,
                    "is_constant": sv.is_constant
                })

            for func in contract.functions:
                if func.is_constructor or func.is_fallback: continue

                # 获取源码
                try:
                    src = func.source_mapping.content
                    start = func.source_mapping.start
                    end = start + func.source_mapping.length
                    func_text = src[start:end]
                except:
                    func_text = "[No Source]"

                # === 改变 2: 注入“流”摘要 (Flow Summaries) ===
                # A. 状态依赖 (SDG Info)
                reads = [v.name for v in func.state_variables_read]
                writes = [v.name for v in func.state_variables_written]

                # B. 外部调用 (Call Graph Info)
                # 了解函数调用了哪些外部合约，对于判断“价值流出”至关重要
                external_calls = []
                for call in func.high_level_calls:
                    # 尝试获取被调用合约/函数的名称
                    call_target = call[0].name if hasattr(call[0], 'name') else str(call[0])
                    call_func = call[1].name if hasattr(call[1], 'name') else str(call[1])
                    external_calls.append(f"{call_target}.{call_func}")

                # C. 权限控制 (Authority Info)
                modifiers = [m.name for m in func.modifiers]

                contract_data["functions"].append({
                    "name": func.name,
                    "visibility": func.visibility,
                    "modifiers": modifiers,  # 权限流信息
                    "state_reads": reads,  # 读依赖
                    "state_writes": writes,  # 写依赖
                    "external_calls": external_calls,  # 控制流/价值流出线索
                    "source_code": func_text  # 原始代码
                })

            if contract_data["functions"]:
                llm_payload.append(contract_data)

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(llm_payload, f, indent=2, ensure_ascii=False)

        print(f"[+] LLM 富上下文已生成: {output_file}")
        print(f"    - 包含详细流信息 (读写依赖、外部调用、修饰符)")

    def _is_potential_financial(self, state_var):
        """
        启发式规则：仅用于辅助 Gephi 可视化打标签
        """
        t_str = str(state_var.type)
        return 'uint' in t_str or 'balance' in state_var.name.lower() or 'address' in t_str

    def _print_statistics(self, title):
        print(f"-" * 30)
        print(f"统计: {title}")
        print(f"节点总数: {self.graph.number_of_nodes()}")
        print(f"边总数:   {self.graph.number_of_edges()}")


# --- 主程序入口 ---
if __name__ == "__main__":
    if not os.path.exists(TARGET_PATH):
        print(f"[!] 错误: 找不到目标路径 {TARGET_PATH}")
        print("请确认 'PROJECT_ROOT' 配置正确，且文件夹存在。")
    else:
        builder = ELGBuilder(TARGET_PATH)
        builder.run()