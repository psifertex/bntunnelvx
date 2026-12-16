"""
Binary Ninja Architecture / CallingConvention / Platform for the TunnelVX bytecode VM.

Virtual address layout (shared with the BinaryView, see tvx_layout.py):
  instruction i of function f  ->  CODE_BASE + f * FUNC_STRIDE + i * SLOT
Every instruction gets a fixed SLOT so that the instruction-index based jump targets of
the VM can be turned into addresses without any lookup tables.

Lifting model
-------------
  * 256 per-frame 64-bit registers r0..r255.  Each VM subroutine has its own register
    file, so from a caller's perspective a call never clobbers r*.
  * The VM lets the caller pass arguments in *any* registers.  CALL_* is lifted as
        a0 = r<arg0>; a1 = r<arg1>; ... ; call target ; r<ret> = rv
    and the "tvx" calling convention uses a0..a31 as argument registers and rv as the
    return register.  At the start of a VM subroutine the VM copies the arguments into
    r0..rN; the lifter emits that as a prologue (r0 = a0, ...).
  * local slots (LOAD_SLOT / STORE_SLOT) are lifted as stack accesses at sp - 8*(slot+1).
  * ALLOC / UPLOAD_* / REGISTER_CALLBACK / oversized READ_MEM/WRITE_MEM are intrinsics.
"""

import struct

from binaryninja import (
    Architecture, RegisterInfo, InstructionInfo, InstructionTextToken, CallingConvention,
    Platform, IntrinsicInfo, IntrinsicInput, Type, LowLevelILLabel, log_warn,
)
from binaryninja.enums import BranchType, InstructionTextTokenType as TT, Endianness

from .tvx_module import (
    Instruction, ModuleError, INSTR_FIXED, MNEMONICS, BINOPS,
    OP_LOAD_DATA, OP_MOVE, OP_ALLOC, OP_CALL_API, OP_CALL_VM, OP_LOAD_SLOT, OP_STORE_SLOT,
    OP_JMP, OP_JNZ, OP_JZ, OP_RET, OP_UPLOAD_UINT64, OP_REGISTER_CALLBACK, OP_READ_MEM,
    OP_WRITE_MEM, OP_UPLOAD_BYTES, OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_AND, OP_OR, OP_XOR,
    OP_SHL, OP_SHR, OP_CALL_INDIRECT, T_U32,
)
from .tvx_layout import (
    SLOT, func_base, func_index, instr_addr, func_addr, extern_addr, string_addr, data_addr,
    get_module_info,
)

NUM_REGS = 256
NUM_ARG_REGS = 32
ARCH_NAME = "tunnelvx"


def _r(i):
    return f"r{i}"


def _decode(data: bytes):
    try:
        ins = Instruction.decode(data, 0)
    except (ModuleError, struct.error):
        return None
    if ins.op not in MNEMONICS or ins.length > SLOT:
        return None
    return ins


class TunnelVX(Architecture):
    name = ARCH_NAME
    address_size = 8
    default_int_size = 8
    instr_alignment = SLOT
    max_instr_length = SLOT
    endianness = Endianness.LittleEndian

    regs = {}
    for _i in range(NUM_REGS):
        regs[_r(_i)] = RegisterInfo(_r(_i), 8)
    for _i in range(NUM_ARG_REGS):
        regs[f"a{_i}"] = RegisterInfo(f"a{_i}", 8)
    regs["rv"] = RegisterInfo("rv", 8)
    regs["sp"] = RegisterInfo("sp", 8)
    regs["lr"] = RegisterInfo("lr", 8)
    stack_pointer = "sp"
    link_reg = "lr"

    _ptr = Type.pointer_of_width(8, Type.void())
    _u64 = Type.int(8, False)
    intrinsics = {
        "vm_alloc": IntrinsicInfo([IntrinsicInput(_u64, "size")], [_ptr]),
        "vm_upload_u64": IntrinsicInfo([IntrinsicInput(Type.pointer_of_width(8, Type.char()), "key"),
                                        IntrinsicInput(_u64, "value")], []),
        "vm_upload_bytes": IntrinsicInfo([IntrinsicInput(Type.pointer_of_width(8, Type.char()), "key"),
                                          IntrinsicInput(_ptr, "data"), IntrinsicInput(_u64, "length")], []),
        "vm_register_callback": IntrinsicInfo([IntrinsicInput(_ptr, "vm_function")], [_ptr]),
        "vm_read_bytes": IntrinsicInfo([IntrinsicInput(_ptr, "address"), IntrinsicInput(_u64, "size")], [_ptr]),
        "vm_write_bytes": IntrinsicInfo([IntrinsicInput(_ptr, "address"), IntrinsicInput(_ptr, "value"),
                                         IntrinsicInput(_u64, "size")], []),
    }

    # ------------------------------------------------------------------ info
    def get_instruction_info(self, data, addr):
        ins = _decode(data)
        if ins is None:
            return None
        info = InstructionInfo()
        info.length = SLOT
        op = ins.op
        if op == OP_JMP:
            info.add_branch(BranchType.UnconditionalBranch, instr_addr(func_index(addr), ins.int_0))
        elif op in (OP_JNZ, OP_JZ):
            info.add_branch(BranchType.TrueBranch, instr_addr(func_index(addr), ins.int_0))
            info.add_branch(BranchType.FalseBranch, addr + SLOT)
        elif op == OP_RET:
            info.add_branch(BranchType.FunctionReturn)
        elif op == OP_CALL_VM:
            info.add_branch(BranchType.CallDestination, func_addr(ins.int_0))
        return info

    # ------------------------------------------------------------------ text
    def get_instruction_text(self, data, addr):
        ins = _decode(data)
        if ins is None:
            return None
        T = InstructionTextToken
        reg = lambda r: T(TT.RegisterToken, _r(r))
        sep = lambda: T(TT.OperandSeparatorToken, ", ")
        txt = lambda s: T(TT.TextToken, s)
        num = lambda v: T(TT.IntegerToken, hex(v) if v > 9 else str(v), v)
        addr_tok = lambda a: T(TT.PossibleAddressToken, hex(a), a)
        op = ins.op
        toks = [T(TT.InstructionToken, ins.mnemonic.ljust(14))]

        def call_args():
            out = [txt("(")]
            for k, a in enumerate(ins.call_args):
                if k:
                    out.append(sep())
                out.append(reg(a))
            out.append(txt(")"))
            return out

        if op == OP_LOAD_DATA:
            toks += [reg(ins.index_0), sep(), addr_tok(data_addr(ins.int_0))]
        elif op == OP_MOVE:
            toks += [reg(ins.index_1), sep(), reg(ins.index_0)]
        elif op == OP_ALLOC:
            toks += [reg(ins.index_1), sep(), reg(ins.index_0)]
        elif op == OP_CALL_API:
            toks += [reg(ins.call_ret), txt(" = "), addr_tok(extern_addr(ins.int_1))] + call_args()
            toks += [T(TT.CommentToken, f"  ; dll=strings[{ins.int_0}] sig={ins.index_0}")]
        elif op == OP_CALL_VM:
            toks += [reg(ins.call_ret), txt(" = "),
                     T(TT.CodeRelativeAddressToken, hex(func_addr(ins.int_0)), func_addr(ins.int_0))] + call_args()
        elif op == OP_CALL_INDIRECT:
            toks += [reg(ins.call_ret), txt(" = ["), reg(ins.index_1), txt("]")] + call_args()
            toks += [T(TT.CommentToken, f"  ; sig={ins.index_0}")]
        elif op in (OP_LOAD_SLOT, OP_STORE_SLOT):
            slot = [txt("slot["), num(ins.int_0), txt("]")]
            toks += ([reg(ins.index_0), sep()] + slot) if op == OP_LOAD_SLOT else (slot + [sep(), reg(ins.index_0)])
        elif op == OP_JMP:
            t = instr_addr(func_index(addr), ins.int_0)
            toks += [T(TT.CodeRelativeAddressToken, hex(t), t)]
        elif op in (OP_JNZ, OP_JZ):
            t = instr_addr(func_index(addr), ins.int_0)
            toks += [reg(ins.index_0), sep(), T(TT.CodeRelativeAddressToken, hex(t), t)]
        elif op == OP_RET:
            toks += [reg(ins.index_0)]
        elif op == OP_UPLOAD_UINT64:
            toks += [addr_tok(string_addr(ins.int_0)), sep(), reg(ins.index_0)]
        elif op == OP_UPLOAD_BYTES:
            toks += [addr_tok(string_addr(ins.int_0)), sep(), reg(ins.index_0), sep(), reg(ins.index_1)]
        elif op == OP_REGISTER_CALLBACK:
            toks += [reg(ins.index_0), sep(), T(TT.CodeRelativeAddressToken, hex(func_addr(ins.int_0)),
                                               func_addr(ins.int_0))]
        elif op == OP_READ_MEM:
            toks += [reg(ins.index_0), sep(), T(TT.BeginMemoryOperandToken, "["), reg(ins.index_1), txt(" + "),
                     num(ins.int_0), T(TT.EndMemoryOperandToken, "]"), sep(), num(ins.int_1)]
        elif op == OP_WRITE_MEM:
            toks += [T(TT.BeginMemoryOperandToken, "["), reg(ins.index_1), txt(" + "), num(ins.int_0),
                     T(TT.EndMemoryOperandToken, "]"), sep(), reg(ins.index_0), sep(), num(ins.int_1)]
        elif op in BINOPS:
            toks += [reg(ins.index_0), sep(), reg(ins.index_1), sep(), reg(ins.int_0)]
        return toks, SLOT

    # ------------------------------------------------------------------ lifting
    def get_instruction_low_level_il(self, data, addr, il):
        ins = _decode(data)
        if ins is None:
            return None
        info = None
        try:
            if il.source_function is not None:
                info = get_module_info(il.source_function.view)
        except Exception:
            info = None

        fidx = func_index(addr)
        R = lambda i: il.reg(8, _r(i))
        setR = lambda i, e: il.append(il.set_reg(8, _r(i), e))
        op = ins.op

        # VM subroutine prologue: the VM copies the call arguments into r0..rN
        if addr == func_base(addr) and info is not None:
            for k in range(info.param_counts.get(fidx, 0)):
                setR(k, il.reg(8, f"a{k}"))

        def emit_call(target_expr, args, ret):
            for k, a in enumerate(args[:NUM_ARG_REGS]):
                il.append(il.set_reg(8, f"a{k}", R(a)))
            if len(args) > NUM_ARG_REGS:
                log_warn(f"tunnelvx: call at {addr:#x} has {len(args)} args; only {NUM_ARG_REGS} lifted")
            il.append(il.call(target_expr))
            if ret is not None:
                setR(ret, il.reg(8, "rv"))

        def branch_to(target):
            lbl = il.get_label_for_address(self, target)
            return lbl

        if op == OP_LOAD_DATA:
            c = info.module.constants[ins.int_0] if info and ins.int_0 < len(info.module.constants) else None
            if c is None:
                setR(ins.index_0, il.load(8, il.const_pointer(8, data_addr(ins.int_0))))
            elif c.is_scalar:
                setR(ins.index_0, il.const(8, c.value))
            else:
                setR(ins.index_0, il.const_pointer(8, data_addr(ins.int_0)))
        elif op == OP_MOVE:
            setR(ins.index_1, R(ins.index_0))
        elif op == OP_ALLOC:
            il.append(il.intrinsic([_r(ins.index_1)], "vm_alloc", [R(ins.index_0)]))
        elif op == OP_CALL_API:
            # like a PE import: call through an import-address slot named after the API
            emit_call(il.load(8, il.const_pointer(8, extern_addr(ins.int_1))), ins.call_args, ins.call_ret)
        elif op == OP_CALL_VM:
            emit_call(il.const_pointer(8, func_addr(ins.int_0)), ins.call_args, ins.call_ret)
        elif op == OP_CALL_INDIRECT:
            emit_call(R(ins.index_1), ins.call_args, ins.call_ret)
        elif op == OP_LOAD_SLOT:
            setR(ins.index_0, il.load(8, il.sub(8, il.reg(8, "sp"), il.const(8, 8 * (ins.int_0 + 1)))))
        elif op == OP_STORE_SLOT:
            il.append(il.store(8, il.sub(8, il.reg(8, "sp"), il.const(8, 8 * (ins.int_0 + 1))), R(ins.index_0)))
        elif op == OP_JMP:
            t = instr_addr(fidx, ins.int_0)
            lbl = branch_to(t)
            il.append(il.goto(lbl) if lbl is not None else il.jump(il.const_pointer(8, t)))
        elif op in (OP_JNZ, OP_JZ):
            t = instr_addr(fidx, ins.int_0)
            cond = (il.compare_not_equal if op == OP_JNZ else il.compare_equal)(8, R(ins.index_0), il.const(8, 0))
            tl = branch_to(t)
            fl = branch_to(addr + SLOT)
            if tl is not None and fl is not None:
                il.append(il.if_expr(cond, tl, fl))
            else:
                t_lbl, f_lbl = LowLevelILLabel(), LowLevelILLabel()
                il.append(il.if_expr(cond, t_lbl, f_lbl))
                il.mark_label(t_lbl)
                il.append(il.jump(il.const_pointer(8, t)))
                il.mark_label(f_lbl)
        elif op == OP_RET:
            il.append(il.set_reg(8, "rv", R(ins.index_0)))
            il.append(il.ret(il.reg(8, "lr")))
        elif op == OP_UPLOAD_UINT64:
            il.append(il.intrinsic([], "vm_upload_u64", [il.const_pointer(8, string_addr(ins.int_0)), R(ins.index_0)]))
        elif op == OP_UPLOAD_BYTES:
            il.append(il.intrinsic([], "vm_upload_bytes",
                                   [il.const_pointer(8, string_addr(ins.int_0)), R(ins.index_0), R(ins.index_1)]))
        elif op == OP_REGISTER_CALLBACK:
            il.append(il.intrinsic([_r(ins.index_0)], "vm_register_callback",
                                   [il.const_pointer(8, func_addr(ins.int_0))]))
        elif op == OP_READ_MEM:
            ea = il.add(8, R(ins.index_1), il.const(8, ins.int_0)) if ins.int_0 else R(ins.index_1)
            if ins.int_1 in (1, 2, 4, 8):
                v = il.load(ins.int_1, ea)
                setR(ins.index_0, v if ins.int_1 == 8 else il.zero_extend(8, v))
            else:
                il.append(il.intrinsic([_r(ins.index_0)], "vm_read_bytes", [ea, il.const(8, ins.int_1)]))
        elif op == OP_WRITE_MEM:
            ea = il.add(8, R(ins.index_1), il.const(8, ins.int_0)) if ins.int_0 else R(ins.index_1)
            if ins.int_1 in (1, 2, 4, 8):
                v = R(ins.index_0) if ins.int_1 == 8 else il.low_part(ins.int_1, R(ins.index_0))
                il.append(il.store(ins.int_1, ea, v))
            else:
                il.append(il.intrinsic([], "vm_write_bytes", [ea, R(ins.index_0), il.const(8, ins.int_1)]))
        elif op in BINOPS:
            a, b = R(ins.index_1), R(ins.int_0)
            fn = {OP_ADD: il.add, OP_SUB: il.sub, OP_MUL: il.mult, OP_DIV: il.div_unsigned, OP_AND: il.and_expr,
                  OP_OR: il.or_expr, OP_XOR: il.xor_expr, OP_SHL: il.shift_left, OP_SHR: il.logical_shift_right}[op]
            setR(ins.index_0, fn(8, a, b))
        else:
            il.append(il.unimplemented())
        return SLOT


class TunnelVXCallingConvention(CallingConvention):
    name = "tvx"
    int_arg_regs = [f"a{i}" for i in range(NUM_ARG_REGS)]
    int_return_reg = "rv"
    caller_saved_regs = [f"a{i}" for i in range(NUM_ARG_REGS)] + ["rv", "lr"]
    # r0..r255 are per-frame in the VM, so they are implicitly callee-saved
    callee_saved_regs = [_r(i) for i in range(NUM_REGS)]


class TunnelVXPlatform(Platform):
    name = "tunnelvx"
