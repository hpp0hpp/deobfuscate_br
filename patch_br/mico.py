"""
寄存器依赖关系分析器
使用 PyVEX IR 分析指令之间的寄存器依赖关系
用于识别影响分支目标寄存器的所有指令
"""
import archinfo
import pyvex


def find_reg_dep_inst(irsb, target_reg):
    """
    查找影响目标寄存器的所有指令地址
    
    Args:
        irsb: PyVEX IR 基本块
        target_reg: 目标寄存器名称（如 "x0", "x1"）
    
    Returns:
        影响目标寄存器的指令地址列表（已排序）
    """
    def get_add_mapping(statements):
        """
        获取 IR 语句到地址的映射
        因为 IR 语句可能没有直接地址，需要通过 IMark 语句获取
        """
        result = {}
        last_addr = None
        for idx in range(len(statements)):
            stmt = statements[idx]
            if isinstance(stmt, pyvex.IRStmt.IMark):
                last_addr = stmt.addr
            else:
                result[idx] = last_addr
        return result

    def get_tmp_offset_key(offset):
        """生成临时变量的键名"""
        return f"tmp_{offset}"

    def get_reg_offset_key(offset):
        """生成寄存器的键名"""
        return f"reg_{offset}"

    def make_interested_value(datas):
        """
        递归分析表达式，提取所有感兴趣的寄存器或临时变量
        返回字典：{键名: {类型, 值}}
        """
        result = {}
        if not isinstance(datas, list) and not isinstance(datas, tuple):
            datas = [datas]
        for data in datas:
            if isinstance(data, pyvex.expr.RdTmp):
                # 读取临时变量
                result[get_tmp_offset_key(data.tmp)] = {
                    "type": "tmp",
                    "value": data.tmp,
                }
            elif isinstance(data, pyvex.expr.Unop):
                # 一元操作，递归分析操作数
                result.update(make_interested_value(data.args))
            elif isinstance(data, pyvex.expr.Load):
                # 内存读取，分析地址表达式
                # print("waring read mem")
                result.update(make_interested_value(data.addr))
            elif isinstance(data, pyvex.expr.Binop):
                # 二元操作，递归分析操作数
                result.update(make_interested_value(data.args))
            elif isinstance(data, pyvex.expr.CCall):
                # 函数调用，分析参数
                result.update(make_interested_value(data.args))
            elif isinstance(data, pyvex.expr.ITE):
                # 条件表达式，分析所有分支
                result.update(make_interested_value(data.child_expressions))
                result.update(make_interested_value(data.cond))
            elif isinstance(data, pyvex.expr.Get):
                # 读取寄存器
                result[get_reg_offset_key(data.offset)] = {
                    "type": "reg",
                    "value": data.offset,
                }
            elif isinstance(data, pyvex.expr.Const):
                # 常量，不需要跟踪
                pass
            else:
                print("unknow put.data op", data)
        return result

    # 获取目标寄存器的偏移量
    target_reg_offset = archinfo.ArchAArch64().get_register_offset(target_reg)
    # 反向遍历 IR 语句（从后往前）
    statements = list(reversed(irsb.statements))
    dependencies_idx = []
    # 初始化感兴趣的值集合（从目标寄存器开始）
    interested_value = {}
    interested_value[get_reg_offset_key(target_reg_offset)] = {
        "type": "reg",
        "value": target_reg_offset,
    }

    # 反向遍历，查找所有影响目标寄存器的语句
    for idx in range(len(statements)):
        stmt = statements[idx]

        find_key = None
        find_value = None

        if isinstance(stmt, pyvex.IRStmt.IMark):
            # IMark 是地址标记，跳过
            continue
        elif isinstance(stmt, pyvex.IRStmt.Put):
            # Put 语句写入寄存器
            if get_reg_offset_key(stmt.offset) in interested_value.keys():
                find_key = get_reg_offset_key(stmt.offset)
                find_value = make_interested_value(stmt.data)
        elif isinstance(stmt, pyvex.IRStmt.WrTmp):
            # WrTmp 语句写入临时变量
            if get_tmp_offset_key(stmt.tmp) in interested_value.keys():
                find_key = get_tmp_offset_key(stmt.tmp)
                find_value = make_interested_value(stmt.data)
        elif isinstance(stmt, pyvex.IRStmt.Store):
            # Store 语句写入内存（如果数据来自感兴趣的临时变量）
            if hasattr(stmt.data, "tmp") and get_tmp_offset_key(stmt.data.tmp) in interested_value.keys():
                find_key = get_tmp_offset_key(stmt.data.tmp)
                find_value = make_interested_value(stmt.data)
        else:
            print("unknow vex op ", stmt)

        if find_key:
            # 找到依赖关系，更新感兴趣的值集合
            interested_value.update(find_value)
            del interested_value[find_key]
            dependencies_idx.append(idx)

    # 将依赖的语句索引转换为地址
    count = len(irsb.statements)
    addr_mapping = get_add_mapping(irsb.statements)
    dependencies_addr = set()
    for item in dependencies_idx:
        dependencies_addr.add(addr_mapping[count - item - 1])

    dependencies_addr = list(dependencies_addr)
    dependencies_addr.sort()
    return dependencies_addr

