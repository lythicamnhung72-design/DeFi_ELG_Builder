import json
import os
from openai import OpenAI

# =================配置区域=================
# 1. 填入你的 DeepSeek API Key (必须修改!)
API_KEY = "sk-fbf0f0648f8e4fd49fb7ed7378e3095e"

# 2. DeepSeek 的官方 API 地址
BASE_URL = "https://api.deepseek.com"

# 3. 指定模型 (推荐 deepseek-chat 或 deepseek-coder)
MODEL_NAME = "deepseek-chat"

# 4. 输入输出文件
INPUT_FILE = "llm_context.json"  # 由 builder 生成的源码包
OUTPUT_FILE = "elg_semantic_labels.json"  # 将要生成的语义标签


# =========================================

def analyze_contract_with_deepseek(client, contract_data):
    """
    发送合约代码给 DeepSeek，请求经济语义分析
    """
    contract_name = contract_data['contract_name']

    # 拼接函数源码供 LLM 阅读 (为了演示只取一部分，实际可分块处理)
    full_code = ""
    for func in contract_data['functions']:
        # 注入我们在 builder 里生成的“流摘要”信息
        full_code += f"Function: {func['name']}\n"
        full_code += f"Modifiers: {func.get('modifiers', [])}\n"
        full_code += f"State Writes: {func.get('state_writes', [])}\n"
        full_code += f"External Calls: {func.get('external_calls', [])}\n"
        full_code += f"Source Code:\n{func['source_code']}\n"
        full_code += "-" * 20 + "\n"

    # --- 核心 Prompt (基于你的研究计划设计) ---
    # 目标: 识别 V_sem (语义节点), Source (入口), Sink (出口) [cite: 81, 98]
    prompt = f"""
    你是一个 DeFi 安全专家。请分析名为 '{contract_name}' 的智能合约代码片段。

    【任务目标】
    请根据代码逻辑，识别以下经济要素：

    1. **语义概念 (Semantic Concepts)**: 识别高层金融机制，例如 "FlashLoan"(闪电贷), "Oracle"(预言机), "LiquidityPool"(流动性池), "Governance"(治理)。
    2. **经济污点源 (Source)**: 识别引入外部资产、不可信数据或特权操作的函数。
       - 特征: msg.value, transferFrom, oracle.latestRoundData, flashLoan callback.
    3. **经济污点汇 (Sink)**: 识别流出资产或修改关键金融状态(如 reserves, balances)的函数。
       - 特征: transfer, withdraw, sstore (修改关键状态变量).

    【输出格式】
    请仅返回合法的 JSON 格式，不要包含 Markdown 代码块标记（如 ```json），结构如下：
    {{
        "semantic_tags": ["Tag1", "Tag2"],
        "functions": [
            {{
                "name": "函数名",
                "type": "Source" 或 "Sink" 或 "Normal",
                "reason": "简短理由"
            }}
        ]
    }}

    【待分析代码】
    {full_code[:6000]} 
    """
    # 注意：截取前6000字符防止超出 DeepSeek 上下文限制，实际工程中需分片

    try:
        response = client.chat.completions.create(
            model=MODEL_NAME,
            messages=[
                {"role": "system", "content": "You are a specialized smart contract auditor. Output JSON only."},
                {"role": "user", "content": prompt}
            ],
            response_format={"type": "json_object"},  # DeepSeek 支持强制 JSON 输出
            temperature=0.0  # 设置为 0 以获得最确定的结果
        )
        return json.loads(response.choices[0].message.content)
    except Exception as e:
        print(f"    [!] API 请求失败 ({contract_name}): {e}")
        return None


def main():
    # 1. 初始化 DeepSeek 客户端
    print(f"[*] 正在连接 DeepSeek API ({BASE_URL})...")
    client = OpenAI(api_key=API_KEY, base_url=BASE_URL)

    # 2. 读取上下文文件
    if not os.path.exists(INPUT_FILE):
        print(f"[!] 错误: 找不到 {INPUT_FILE}。请先运行 elg_builder.py")
        return

    with open(INPUT_FILE, 'r', encoding='utf-8') as f:
        contracts = json.load(f)

    print(f"[*] 加载了 {len(contracts)} 个合约上下文。开始分析...")

    results = {}

    # 3. 遍历合约 (这里为了测试，建议先分析前 5 个，全量跑可能需要几分钟)
    # 如果要跑全量，请把 [:5] 去掉，改为 contracts
    for i, contract in enumerate(contracts[:5]):
        name = contract['contract_name']
        print(f"\n[{i + 1}] 正在分析合约: {name} ...")

        analysis = analyze_contract_with_deepseek(client, contract)

        if analysis:
            results[name] = analysis
            tags = analysis.get('semantic_tags', [])
            sources = [f['name'] for f in analysis.get('functions', []) if f['type'] == 'Source']
            sinks = [f['name'] for f in analysis.get('functions', []) if f['type'] == 'Sink']

            print(f"    -> 语义标签: {tags}")
            print(f"    -> 发现入口 (Source): {sources}")
            print(f"    -> 发现出口 (Sink):   {sinks}")

    # 4. 保存结果
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    print(f"\n[+] 分析完成！结果已保存至: {OUTPUT_FILE}")
    print("    下一步: 运行 elg_slicer.py 利用这些标签进行切片。")


if __name__ == "__main__":
    main()