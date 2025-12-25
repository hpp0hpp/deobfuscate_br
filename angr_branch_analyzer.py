"""
ARM64 二进制文件分支指令分析器
使用 angr 进行符号执行，分析并修复 OLLVM 混淆的分支指令（br/blr）
生成补丁信息供 IDA Pro 使用
"""
import json
import logging
import os
import angr
import capstone.arm64
import claripy
from angr.block import CapstoneInsn, DisassemblerInsn
from capstone import *
from capstone.arm64_const import *
from keystone import *
import pyvex
import archinfo
 
# from patch_br.br_info import BrIfInfo, br_list_to_json, load_br_list, serialize_instruction_list
from patch_br.mico import find_reg_dep_inst
# from patch_br.patch_so import PatchSo
from patch_br.tools import bytes_to_chunks, move_none_to_end, chunks_to_bytes, disasm

# 初始化 Capstone 反汇编器和 Keystone 汇编器（ARM64架构）
cs = capstone.Cs(CS_ARCH_ARM64, CS_MODE_ARM)
ks = keystone.Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
nop = ks.asm("nop", 0, True)[0]

# 禁用 angr 相关库的日志输出
logging.getLogger('angr').setLevel(logging.ERROR)
logging.getLogger('claripy').setLevel(logging.ERROR)
logging.getLogger('pyvex').setLevel(logging.ERROR)
logging.getLogger('cle').setLevel(logging.ERROR)

# 目标 .so 文件路径
so_path = r'D:\Downloads\libcore.so'

# 加载二进制文件到 angr 项目
project = angr.Project(so_path, auto_load_libs=False,
                       load_options={'main_opts': {'base_addr': 0}})
# 获取 .text 段的地址范围
text_section = project.loader.main_object.sections_map['.text']
text_start = text_section.vaddr
text_end = text_section.vaddr + text_section.filesize
print("text_start", text_start)
print("text_end", text_end)

# 创建入口状态
state = project.factory.entry_state()

# 存储外部符号映射（地址 -> 符号名）
symbols = {}

for item in project.loader.extern_object.symbols:
    symbols[item.rebased_addr] = item.name


def angr_get_reg_idx_by_name(name):
    """根据寄存器名称获取寄存器索引"""
    return state.arch.registers[name][0]


def safe_get_reg_value(state, reg_name):
    """
    安全地获取寄存器值
    如果寄存器是 xzr（零寄存器），返回0的 BitVector
    
    Args:
        state: angr 状态对象
        reg_name: 寄存器名称（如 "x0", "xzr"）
    
    Returns:
        寄存器的 BitVector 值
    """
    # xzr 是零寄存器，总是返回0
    if reg_name == "xzr" or reg_name == "wzr":
        return claripy.BVV(0, 64 if reg_name == "xzr" else 32)
    
    try:
        return state.regs.get(reg_name)
    except AttributeError:
        # 如果寄存器不存在，尝试使用 archinfo 获取寄存器偏移
        try:
            reg_offset = state.arch.get_register_offset(reg_name)
            return state.registers.load(reg_offset)
        except:
            # 如果仍然失败，返回0（可能是零寄存器）
            return claripy.BVV(0, 64)


# 14F394
def guess_func_start(start):
    """
    从给定地址开始猜测函数起始地址
    通过查找典型的函数序言模式：sub sp, sp 和 stp x29, x30
    """
    def guess(block):
        """检查基本块是否包含函数序言特征"""
        has_SUB_SP_SP = False
        has_STP_X29_X30 = False

        for inst in block.capstone.insns:
            if inst and hasattr(inst, "mnemonic"):
                # 检查 sub sp, sp 指令（栈指针调整）
                if inst.mnemonic == "sub" and \
                        inst.operands[0].value.reg == ARM64_REG_SP and \
                        inst.operands[1].value.reg == ARM64_REG_SP:
                    has_SUB_SP_SP = True
                # 检查 stp x29, x30 指令（保存帧指针和返回地址）
                if inst.mnemonic == "stp" and \
                        ((inst.operands[0].value.reg == ARM64_REG_X29 and
                          inst.operands[1].value.reg == ARM64_REG_X30) or
                         (inst.operands[0].value.reg == ARM64_REG_X30 and
                          inst.operands[1].value.reg == ARM64_REG_X29)):
                    has_STP_X29_X30 = True
                if has_SUB_SP_SP and has_STP_X29_X30:
                    return True
        return False

    while start <= text_end:
        block = project.factory.block(start)

        if guess(block):
            return start

        if block.size == 0:
            start += 4
        else:
            start += block.size

    return None


def guess_func_end(start):
    """
    从给定地址开始猜测函数结束地址
    通过查找典型的函数尾声模式：add sp, sp、ldp x29, x30 和 ret
    """
    def guess(block):
        """检查基本块是否包含函数尾声特征"""
        has_ADD_SP_SP = False
        has_LDP_X29_X30 = False
        has_RET = False

        for inst in block.capstone.insns:
            if inst and hasattr(inst, "mnemonic"):
                if inst.mnemonic == "ret":
                    has_RET = True
                # 检查 add sp, sp 指令（恢复栈指针）
                if inst.mnemonic == "add" and \
                        inst.operands[0].value.reg == ARM64_REG_SP and \
                        inst.operands[1].value.reg == ARM64_REG_SP:
                    has_ADD_SP_SP = True
                # 检查 ldp x29, x30 指令（恢复帧指针和返回地址）
                if inst.mnemonic == "ldp" and \
                        ((inst.operands[0].value.reg == ARM64_REG_X29 and
                          inst.operands[1].value.reg == ARM64_REG_X30) or
                         (inst.operands[0].value.reg == ARM64_REG_X30 and
                          inst.operands[1].value.reg == ARM64_REG_X29)):
                    has_LDP_X29_X30 = True
                if has_ADD_SP_SP and has_LDP_X29_X30 and has_RET:
                    return True
        return False

    while start <= text_end:
        block = project.factory.block(start)

        if guess(block):
            return start + block.size - 4

        if block.size == 0:
            start += 4
        else:
            start += block.size

    return None


def guess_func_range(start):
    """
    猜测函数的地址范围
    返回 [函数起始地址, 函数结束地址, 下一个函数起始地址]
    """
    func_start = guess_func_start(start)
    if func_start == None:
        return None
    func_end = guess_func_end(func_start + 4)
    if func_end == None:
        return None
    func2_start = guess_func_start(func_end + 4)
    return [func_start, func_end, func2_start]


def get_all_block(start, end):
    """
    获取指定地址范围内的所有基本块
    返回字典：{地址: {"block": angr.Block}}
    """
    blocks = {}
    while start <= end:
        block = project.factory.block(start)
        blocks[start] = {
            "block": block,
        }
        if block.size == 0:
            start += 4
        else:
            start += block.size
    return blocks


def find_br_dep_inst(block: angr.Block):
    """
    查找分支指令依赖的指令
    分析分支指令的目标寄存器，找出影响该寄存器的所有指令
    """
    depend = []
    lastInst = block.capstone.insns[len(block.capstone.insns) - 1]
    code_bytes = project.loader.memory.load(block.addr, block.size)
    irsb = pyvex.lift(code_bytes, block.addr, archinfo.ArchAArch64(), opt_level=0)
    dep_inst_addr = find_reg_dep_inst(irsb, cs.reg_name(lastInst.operands[0].value.reg))
    for inst in block.capstone.insns:
        if inst.address in dep_inst_addr:
            depend.append(inst)
    depend.append(lastInst)
    return depend


def run_block(block: angr.Block, state, start_addr=None, stop_addr=None):
    """
    符号执行运行一个基本块
    返回执行后的状态
    """
    sim = project.factory.simgr(state)
    if start_addr:
        pc = start_addr
    else:
        pc = block.addr
    sim.active[0].regs.pc = pc
    while pc < block.addr + block.size - 4:
        # print(disasm(state, pc).mnemonic)
        if stop_addr is not None and pc == stop_addr:
            break
        sim.step(num_inst=1)
        pc += 4
        for active_state in sim.active[:]:
            active_state.regs.pc = pc
    if len(sim.active) != 1:
        print("sim.active ", len(sim.active))
    return sim.active[0]


def solve_symbolic(block: angr.Block, state):
    """
    解决符号分支，获取所有可能的后继地址
    当遇到符号分支时，尝试求解所有可能的路径
    """
    successors = project.factory.successors(state, opt_level=1)  # 计算后继
    next_list = []
    for succ in successors.flat_successors + successors.unsat_successors:
        if succ.solver.satisfiable():
            addr = succ.addr
            if hasattr(addr, "symbolic"):
                try:
                    possible_addrs = succ.solver.any_n(addr, 10)
                    for p in possible_addrs:
                        constrained_state = succ.copy()
                        constrained_state.add_constraints(addr == p)
                        next_list.append((p, constrained_state))
                except claripy.errors.ClaripySolverError:
                    continue  # 无法解决，跳过
            else:
                next_list.append((succ.addr, succ))
    return next_list


def count_inst(name, depend):
    """统计依赖指令列表中特定指令的数量"""
    count = 0
    for inst in depend:
        if inst.mnemonic == name:
            count += 1
    return count


def is_complex(block):
    """
    判断基本块是否包含复杂的分支指令
    复杂分支通常包含条件选择指令（csel, cset等）
    """
    depend = find_br_dep_inst(block)
    if (count_inst("csel", depend) > 0 or
            count_inst("cset", depend) > 0 or
            count_inst("csetm", depend) > 0 or
            count_inst("cinc", depend) > 0 or
            count_inst("cinv", depend) > 0 or
            count_inst("cneg", depend) > 0):
        return True, depend
    return False, depend


def visit_block(block, state, on_fix_br, on_complex_br):
    """
    访问一个基本块，分析其分支指令
    根据不同的分支指令类型，调用相应的处理函数
    返回所有可能的后继地址和状态
    """
    if block.capstone.insns[0].address == 0x1501ac:
        print("")
    new_state = run_block(block, state.copy())

    inst = block.capstone.insns[len(block.capstone.insns) - 1]
    if inst.mnemonic == "b":
        # 无条件跳转
        return [(inst.operands[0].value.imm, new_state)]

    elif inst.mnemonic == "bl":
        # 函数调用，继续执行下一条指令
        return [(block.addr + block.size, new_state)]

    elif inst.mnemonic == "blr":
        # 间接函数调用（寄存器跳转）
        if inst.operands[0].type == CS_OP_REG:
            value = new_state.regs.get(cs.reg_name(inst.operands[0].value.reg))
            if not value.symbolic:
                # 使用 solver.eval() 获取 BitVector 的具体值
                concrete_value = new_state.solver.eval(value)
                on_fix_br(inst, concrete_value)
            return [(block.addr + block.size, new_state)]
        print("wtf3")

    elif inst.mnemonic == "br":
        # 间接跳转（寄存器跳转）
        if inst.operands[0].type == CS_OP_REG:
            cmp, depend = is_complex(block)
            if cmp:
                # 复杂分支，需要特殊处理
                result_next = on_complex_br(state, new_state, block, depend)
                if result_next:
                    return result_next
                return solve_symbolic(block, new_state)
            else:
                # 简单分支，直接获取目标地址
                value = new_state.regs.get(cs.reg_name(inst.operands[0].value.reg))
                # 使用 solver.eval() 获取 BitVector 的具体值
                concrete_value = new_state.solver.eval(value)
                on_fix_br(inst, concrete_value)
                return [(concrete_value, new_state)]
        print("wtf1")

    elif inst.mnemonic == "ret":
        # 函数返回
        return []

    elif inst.mnemonic == "cbz":
        # 比较并跳转（如果为零）
        return [(block.addr + block.size, new_state),
                (inst.operands[1].value.imm, new_state)]

    elif inst.mnemonic == "tbnz":
        # 测试位并跳转（如果非零）
        return [(block.addr + block.size, new_state),
                (inst.operands[2].value.imm, new_state)]

    elif (inst.mnemonic == "b.eq" or
          inst.mnemonic == "b.ne" or
          inst.mnemonic == "b.cs" or
          inst.mnemonic == "b.hs" or
          inst.mnemonic == "b.cc" or
          inst.mnemonic == "b.lo" or
          inst.mnemonic == "b.mi" or
          inst.mnemonic == "b.pl" or
          inst.mnemonic == "b.vs" or
          inst.mnemonic == "b.vc" or
          inst.mnemonic == "b.hi" or
          inst.mnemonic == "b.ls" or
          inst.mnemonic == "b.ge" or
          inst.mnemonic == "b.lt" or
          inst.mnemonic == "b.gt" or
          inst.mnemonic == "b.le" or
          inst.mnemonic == "b.al"):
        # 条件跳转指令
        return [(block.addr + block.size, new_state),
                (inst.operands[0].value.imm, new_state)]
    elif inst.mnemonic == "tbz":
        # 测试位并跳转（如果为零）
        return [(block.addr + block.size, new_state),
                (inst.operands[2].value.imm, new_state)]

    print("wtf2", hex(inst.address), inst.mnemonic)


def fix_complex_csel_br(start_state, end_state, block: angr.Block, depend):
    """
    修复包含 csel 指令的复杂分支
    csel 是条件选择指令，根据条件选择两个值之一
    将其转换为条件跳转指令
    """
    def find_inst(name):
        """在依赖指令中查找指定名称的指令"""
        for inst in depend:
            if inst.mnemonic == name:
                return inst
        return None

    br = block.capstone.insns[len(block.capstone.insns) - 1]
    csel = find_inst("csel")
    pre_state = run_block(block, start_state.copy(), stop_addr=csel.address)
    rd = csel.operands[0].value.reg
    rn = csel.operands[1].value.reg
    rm = csel.operands[2].value.reg
    cond = csel.op_str.split(", ")[3]

    start = csel.address + 4

    # 分别计算两个分支的目标地址
    # 使用安全函数获取寄存器值，处理 xzr 零寄存器的情况
    rn_reg_name = cs.reg_name(rn)
    rm_reg_name = cs.reg_name(rm)
    rn_cond_value = safe_get_reg_value(pre_state, rn_reg_name)
    rm_cond_value = safe_get_reg_value(pre_state, rm_reg_name)

    pre_state.registers.store(cs.reg_name(rd), rn_cond_value)
    rn_state = run_block(block, pre_state.copy(), start_addr=start)
    # 使用安全函数获取寄存器值
    br_reg_name = cs.reg_name(br.operands[0].value.reg)
    rn_value = safe_get_reg_value(rn_state, br_reg_name)
    if rn_value.symbolic:
        return None, None

    pre_state.registers.store(cs.reg_name(rd), rm_cond_value)
    rm_state = run_block(block, pre_state.copy(), start_addr=start)
    # 使用安全函数获取寄存器值
    rm_value = safe_get_reg_value(rm_state, br_reg_name)
    if rm_value.symbolic:
        return None, None

    # 使用 solver.eval() 获取 BitVector 的具体值
    rn_concrete = rn_state.solver.eval(rn_value)
    rm_concrete = rm_state.solver.eval(rm_value)
    
    # 生成新的指令：条件跳转 + 无条件跳转
    new_inst = [
        {
            "inst": "b." + cond,
            "real_addr": rn_concrete,
        }, {
            "inst": "b",
            "real_addr": rm_concrete,
        }
    ]
    # 需要 NOP 掉的指令地址
    nop_idx = [
        csel.address,
        br.address
    ]
    print("new_inst ", new_inst)
    print("nop_idx ", nop_idx)
    return new_inst, nop_idx, [
        rn_concrete, rm_concrete
    ]


def fix_complex_br(start_state, end_state, block: angr.Block, depend):
    """
    修复复杂分支指令
    将间接分支转换为直接分支
    """
    # 检查是否包含比较指令
    if not (count_inst("cmp", depend) >= 0 or
            count_inst("tst", depend) >= 0 or
            count_inst("fcmp", depend) >= 0 or
            count_inst("cmn", depend) >= 0):
        print("no one cmp")
        return None, None
    new_13 = None
    nop_addr = None
    next_block = None
    if count_inst("csel", depend) == 1:
        # 处理单个 csel 指令的情况
        new_13, nop_addr, next_block = fix_complex_csel_br(start_state, end_state, block, depend)
    elif count_inst("csel", depend) > 1:
        print("more than one csel")
        return None, None

    if len(new_13) > len(nop_addr):
        print("new_13 > nop_addr")
        return None, None

    br = block.capstone.insns[len(block.capstone.insns) - 1]
    start_addr = block.capstone.insns[0].address
    size = br.address - start_addr + 4
    code = state.memory.load(start_addr, size)
    code_bytes = state.solver.eval(code, cast_to=bytes)
    codes = bytes_to_chunks(code_bytes)

    def addr2idx(addr):
        """将地址转换为代码块索引"""
        return int((addr - start_addr) / 4)

    # 将需要 NOP 的指令位置标记为 None
    for item in nop_addr:
        codes[addr2idx(item)] = None
    codes = move_none_to_end(codes)

    def get_nop_addr():
        """获取下一个可用的 NOP 位置"""
        index = 0
        for idx in range(0, len(codes)):
            if codes[idx] == None:
                index = idx
                break

        return index, start_addr + index * 4

    # 在 NOP 位置插入新的跳转指令
    for item in new_13:
        idx, addr = get_nop_addr()
        codes[idx] = ks.asm(item["inst"] + " " + hex(item["real_addr"]), addr, True)[0]

    next_result = []
    for item in next_block:
        next_result.append((item, end_state))
    return {
        "addr": start_addr,
        "code": chunks_to_bytes(codes).hex()
    }, next_result


def process_func(addr):
    """
    处理指定地址的函数
    分析函数中的所有分支指令，生成补丁信息
    """
    func_start, func_end, func2_start = guess_func_range(addr)
    print(hex(func_start), hex(func_end), hex(func2_start))
    blocks = get_all_block(func_start, func_end)
    print("blocks size ", len(blocks))

    # 创建初始状态
    state = project.factory.blank_state(addr=func_start)
    state.options.add(angr.options.CALLLESS)
    state.options.add(angr.options.SYMBOLIC_INITIAL_VALUES)
    stack = [(func_start, state)]
    visited = set()
    patch_info = []

    def on_fix_br(inst, real_target):
        """
        处理简单分支指令的修复
        将 br/blr 转换为 b/bl
        """
        print("fix ", inst, hex(real_target))
        fix_inst = ""
        if inst.mnemonic == "blr":
            fix_inst = "bl "
        elif inst.mnemonic == "br":
            fix_inst = "b "
        else:
            print("wtf4")
        # 如果目标是已知符号，使用符号名；否则使用地址
        if symbols.get(real_target):
            info = {
                "addr": inst.address,
                "inst": fix_inst,
                "sym": symbols.get(real_target)
            }
        else:
            info = {
                "addr": inst.address,
                "code": ks.asm(fix_inst + hex(real_target), inst.address, True)[0].hex()
            }
        patch_info.append(info)

    def on_complex_br(start_state, end_state, block, depend):
        """
        处理复杂分支指令的修复
        """
        result, next_block = fix_complex_br(start_state, end_state, block, depend)
        if result is None:
            return None
        patch_info.append(result)
        return next_block

    # 使用深度优先搜索遍历所有基本块
    while stack:
        current_addr, current_state = stack.pop()
        if current_addr in visited:
            continue
        visited.add(current_addr)

        if current_addr not in blocks:
            print("new block", hex(current_addr))
            blocks[current_addr] = {
                "block": project.factory.block(current_addr)
            }
        block = blocks[current_addr]["block"]

        log_next_addr = ""
        next_states = visit_block(block, current_state, on_fix_br, on_complex_br)
        for next_addr, next_state in next_states:
            # if func_start <= next_addr < func_end and next_addr not in visited:  # 限制在函数内
            stack.append((next_addr, next_state))
            log_next_addr += hex(next_addr) + ", "

        print("visit", hex(current_addr), "next", log_next_addr)

    visited_sorted = ', '.join(map(hex, sorted(visited)))
    print("visited", visited_sorted)

    blocks_keys_sorted = ', '.join(map(hex, sorted(blocks.keys())))
    print("all", blocks_keys_sorted)

    print("patch_info", json.dumps(patch_info))
    with open("patch_info.json", "w") as f:
        json.dump(patch_info, f)


# 处理指定地址的函数
process_func(0x307A38)

# print(serialize_instruction_list()

# find_br_dep_inst(project.factory.block(0x150138))

