#!/usr/bin/env python3
import angr
import claripy
import os
import subprocess
import json
from langchain_openai import ChatOpenAI
from langchain_core.messages import SystemMessage, HumanMessage, AIMessage, ToolMessage

# ========== 配置 ==========
BINARY_PATH = "./crackme_linux"
SUCCESS_ADDR = 0x40125e      # 你的实际地址
AVOID_ADDR = 0x4011b6        # 你的实际地址
MAX_STEPS = 10

# DeepSeek API 配置
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY")
if not DEEPSEEK_API_KEY:
    raise ValueError("请设置环境变量 DEEPSEEK_API_KEY")

llm = ChatOpenAI(
    model="deepseek-chat",
    openai_api_key=DEEPSEEK_API_KEY,
    base_url="https://api.deepseek.com/v1",
    temperature=0
)

# 定义工具（Function Calling）
tools = [
    {
        "type": "function",
        "function": {
            "name": "explore",
            "description": "执行符号执行探索，寻找成功路径（打印 Success! 的路径）并避免死循环。",
            "parameters": {
                "type": "object",
                "properties": {},
                "required": []
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "solve",
            "description": "从当前找到的成功状态中求解具体的输入字符串。必须先调用 explore 成功后才能调用 solve。",
            "parameters": {
                "type": "object",
                "properties": {},
                "required": []
            }
        }
    }
]

llm_with_tools = llm.bind_tools(tools)

# ========== Angr 工具封装 ==========
class AngrExplorer:
    def __init__(self, binary, success_addr, avoid_addr):
        self.binary = binary
        self.success_addr = success_addr
        self.avoid_addr = avoid_addr
        self.project = None
        self.simgr = None
        self.sym_stdin = None
        self.current_state = None
        self._init_project()

    def _init_project(self):
        self.project = angr.Project(self.binary, auto_load_libs=False)
        self.sym_stdin = claripy.BVS("password", 8*10)
        state = self.project.factory.entry_state(stdin=self.sym_stdin)
        self.simgr = self.project.factory.simulation_manager(state)

    def explore(self):
        if self.simgr is None:
            self._init_project()
        self.simgr.explore(find=self.success_addr, avoid=self.avoid_addr, num_find=1)
        if self.simgr.found:
            self.current_state = self.simgr.found[0]
            return {"status": "found", "message": f"Reached success address {hex(self.success_addr)}"}
        elif self.simgr.avoid:
            return {"status": "avoid", "message": f"Entered avoid address {hex(self.avoid_addr)} (dead loop)"}
        else:
            return {"status": "exhausted", "message": "Exploration exhausted, no path found."}

    def solve_input(self):
        if not self.current_state:
            return None
        try:
            solution = self.current_state.solver.eval(self.sym_stdin, cast_to=bytes)
            password = solution.split(b'\x00')[0].decode()
            return password
        except Exception as e:
            return f"Solve error: {e}"

# ========== ReAct 主循环 ==========
def main():
    explorer = AngrExplorer(BINARY_PATH, SUCCESS_ADDR, AVOID_ADDR)

    system_prompt = """
你是一个二进制逆向分析专家，使用 angr 符号执行工具分析 crackme 程序。
目标：找到能够使程序输出 "Success! Flag is found." 的输入字符串。

你可以使用两个工具：
- explore：执行符号探索，寻找成功路径。
- solve：从成功状态求解输入。

流程：
1. 先调用 explore。
2. 如果 explore 返回成功，再调用 solve 获取密码。
"""

    messages = [SystemMessage(content=system_prompt)]
    step = 0
    print("[*] ReAct 循环开始... (使用 DeepSeek Function Calling)")

    while step < MAX_STEPS:
        step += 1
        print(f"\n--- Step {step} ---")
        response = llm_with_tools.invoke(messages)
        messages.append(response)

        if response.tool_calls:
            for tool_call in response.tool_calls:
                tool_name = tool_call["name"]
                print(f"工具调用: {tool_name}")
                if tool_name == "explore":
                    obs = explorer.explore()
                    observation = f"状态: {obs['status']}, 消息: {obs['message']}"
                    if obs['status'] == 'found':
                        observation += " 现在可以调用 solve 获取输入。"
                    elif obs['status'] == 'avoid':
                        observation += " 这条路径进入了死循环，应避免。"
                    print(f"观察结果: {observation}")
                    messages.append(ToolMessage(content=observation, tool_call_id=tool_call["id"]))
                elif tool_name == "solve":
                    if explorer.current_state:
                        solution = explorer.solve_input()
                        if solution:
                            observation = f"求解得到输入 = '{solution}'"
                            print(f"观察结果: {observation}")
                            print(f"\n[!!!] 最终答案: {solution}")
                            # 验证
                            proc = subprocess.run(["./crackme_linux"], input=solution.encode(), capture_output=True)
                            print(proc.stdout.decode())
                            return
                        else:
                            observation = "求解失败：没有有效的符号状态"
                    else:
                        observation = "还没有成功状态，请先调用 explore"
                    print(f"观察结果: {observation}")
                    messages.append(ToolMessage(content=observation, tool_call_id=tool_call["id"]))
        else:
            # 没有工具调用，提示模型使用工具
            print("模型没有调用工具，提醒它使用 explore 或 solve。")
            messages.append(HumanMessage(content="请使用工具 explore 或 solve 来完成任务。"))

    print("[-] 达到最大步数，未找到答案。")

if __name__ == "__main__":
    main()
