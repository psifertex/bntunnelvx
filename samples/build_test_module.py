"""Synthetic module exercising the opcodes the agent-ID module doesn't use (branches, slots, CALL_VM, ...)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from tvx_module import (Module, Constant as C, Signature, Function, Asm as A, T_U32, T_U64, T_PTR,  # noqa: E402
                        OP_ADD, OP_SUB, OP_MUL, OP_XOR, OP_SHL, OP_SHR, OP_AND, disassemble)

STRINGS = ["kernel32.dll", "Sleep", "sum", "EnumWindows", "user32.dll", "hash", "GetProcAddress"]
CONSTS = [C.u64(0), C.u64(1), C.u64(10), C.u32(100), C.u64(0x1505), C.u64(5), C.null()]

# func_0 (entry): r0 = sum_to(10); upload "sum"; Sleep(100); EnumWindows(callback, 0); return r0
f0 = [
    A.load_data(1, 2),                       # 0 r1 = 10
    A.call_vm(1, [1], 0),                    # 1 r0 = func_1(r1)
    A.upload_u64(0, 2),                      # 2 upload "sum"
    A.load_data(2, 3),                       # 3 r2 = 100
    A.call_api(0, 0, 1, [2], 3),             # 4 Sleep(r2)
    A.store_slot(0, 0),                      # 5 slot0 = r0
    A.load_data(4, 6),                       # 6 r4 = NULL
    A.register_callback(5, 2),               # 7 r5 = callback(func_2)
    A.call_api(1, 4, 3, [5, 4], 6),          # 8 EnumWindows(r5, r4)
    A.load_slot(7, 0),                       # 9 r7 = slot0
    A.ret(7),                                # 10
]
# func_1(n): i = 0; s = 0; while (i != n) { s += i; i += 1 }; return s
f1 = [
    A.load_data(1, 0),                       # 0 i = 0
    A.load_data(2, 0),                       # 1 s = 0
    A.load_data(3, 1),                       # 2 one = 1
    A.binop(OP_SUB, 4, 1, 0),                  # 3 t = i - n
    A.jz(4, 8),                              # 4 if t == 0 goto 8
    A.binop(OP_ADD, 2, 2, 1),                # 5 s += i
    A.binop(OP_ADD, 1, 1, 3),                # 6 i += 1
    A.jmp(3),                                # 7
    A.ret(2),                                # 8
]
# func_2(hwnd, lparam): djb2-ish mixing, returns 1
f2 = [
    A.load_data(2, 4),                       # 0 h = 0x1505
    A.load_data(3, 5),                       # 1 five = 5
    A.binop(OP_SHL, 4, 2, 3),                # 2 t = h << 5
    A.binop(OP_ADD, 2, 4, 2),                # 3 h = t + h
    A.binop(OP_XOR, 2, 2, 0),                # 4 h ^= hwnd
    A.binop(OP_SHR, 5, 2, 3),                # 5
    A.binop(OP_AND, 2, 2, 5),                # 6
    A.binop(OP_MUL, 2, 2, 3),                # 7
    A.upload_u64(2, 5),                      # 8 upload "hash"
    A.read_mem(6, 1, 8, 16),                 # 9 oversized read -> intrinsic
    A.write_mem(2, 1, 0, 8),                 # 10 *(lparam) = h
    A.call_indirect(2, 6, [0], 7),           # 11 r7 = (*r6)(hwnd)
    A.load_data(8, 1),
    A.ret(8),
]

SIGS = [Signature(2, T_U32, (T_U32,)), Signature(2, T_U32, (T_PTR, T_U64)), Signature(2, T_U64, (T_U64,))]

if __name__ == "__main__":
    m = Module(entry_index=0, constants=CONSTS, strings=[s.encode() for s in STRINGS], signatures=SIGS,
               functions=[Function(1, f0), Function(0, f1), Function(0, f2)])
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_module.crip")
    open(out, "wb").write(m.encode())
    for i in range(3):
        print(f"func_{i}:"); print("\n".join(disassemble(Module.parse(m.encode()), i)))
