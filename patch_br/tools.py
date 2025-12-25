"""
工具函数集合
提供反汇编、字节转换等辅助功能
"""
from capstone import *

# 初始化 Capstone 反汇编器（ARM64架构）
cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def disasm(state, pc):
    """
    反汇编指定地址的指令
    
    Args:
        state: angr 状态对象
        pc: 程序计数器地址
    
    Returns:
        Capstone 指令对象，如果失败返回 None
    """
    code = state.memory.load(pc, 4)
    code_bytes = state.solver.eval(code, cast_to=bytes)
    for item in cs.disasm(code_bytes, pc):
        return item
    return None

def chunks_to_bytes(chunks: list[bytes]) -> bytes:
    """
    将字节块列表合并为字节序列
    
    Args:
        chunks: 字节块列表
    
    Returns:
        合并后的字节序列
    """
    return b''.join(chunks)

def bytes_to_chunks(data: bytes) -> list[bytes]:
    """
    将字节序列分割为4字节的块（ARM64指令长度）
    
    Args:
        data: 字节序列
    
    Returns:
        4字节块的列表
    """
    return [data[i:i + 4] for i in range(0, len(data), 4)]


def move_none_to_end(arr: list) -> list:
    """
    将列表中的 None 元素移动到末尾
    用于在代码块中重新排列指令，将需要 NOP 的位置移到末尾
    
    Args:
        arr: 包含可能为 None 的元素的列表
    
    Returns:
        重新排列后的列表，None 元素在末尾
    """
    result = arr.copy()
    non_none_pos = 0
    for i in range(len(result)):
        if result[i] is not None:
            result[non_none_pos], result[i] = result[i], result[non_none_pos]
            non_none_pos += 1
    return result

