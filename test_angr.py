import angr
import claripy

def main():
    proj = angr.Project("./crackme_linux", auto_load_libs=False)
    
    # 创建一个 10 字节的符号化输入（对应 scanf("%9s")）
    sym_stdin = claripy.BVS("password", 8*10)
    # 入口状态，指定 stdin 为该符号变量
    state = proj.factory.entry_state(stdin=sym_stdin)
    
    simgr = proj.factory.simulation_manager(state)
    # 使用您之前确定的地址
    SUCCESS_ADDR = 0x40125e
    AVOID_ADDR = 0x4011b6
    
    simgr.explore(find=SUCCESS_ADDR, avoid=AVOID_ADDR)
    
    if simgr.found:
        found_state = simgr.found[0]
        # 求解符号化输入的具体值
        solution = found_state.solver.eval(sym_stdin, cast_to=bytes)
        # 去除尾部空字符
        password = solution.split(b'\x00')[0].decode()
        print(f"Solution: {password}")
    else:
        print("No path found")

if __name__ == "__main__":
    main()
