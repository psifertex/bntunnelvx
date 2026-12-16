"""
TunnelVX ("CRIP") bytecode module format: parser + assembler.

Pure Python (no Binary Ninja dependency) so it can be used from scripts too.

Format as documented by MalwareTech
(https://malwaretech.com/2026/12/tunnelvx-when-malware-brings-its-own-programming-language.html)
plus details recovered from the hex dumps of the agent-ID module shown in that article:

  * int_0 of CALL_API is the *DLL* string index and int_1 the *function* string index
    (the article's prose has these swapped; the bytes don't).
  * constant entries are {u32 type; value}, type 1 = u32 (4 bytes), 2 = u64 (8 bytes),
    3 = null / zero pointer (8 bytes).  Other types (byte[], char[], float, double) are
    mentioned in the article but never observed; their encoding here is a guess.
  * signature entries are {u8 conv; u8 ret_type; u8 argc; u8 reserved; u8 arg_types[argc]},
    with the same type codes (0 = void (guess), 1 = int32, 2 = int64, 3 = pointer).
  * modules received over the C2 are prefixed with {u8 msg_type=1; u64 job_id; u32 length}.
"""

import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

MAGIC = b"CRIP"
HEADER_FMT = "<4sHHIIIIIIIII"
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 0x2C
INSTR_FMT = "<BHHIII"
INSTR_FIXED = struct.calcsize(INSTR_FMT)  # 17

# opcode -> (mnemonic, operand kinds)
OP_LOAD_DATA = 0x01
OP_MOVE = 0x02
OP_ALLOC = 0x03
OP_CALL_API = 0x04
OP_CALL_VM = 0x05
OP_LOAD_SLOT = 0x06
OP_STORE_SLOT = 0x07
OP_JMP = 0x08
OP_JNZ = 0x09
OP_JZ = 0x0A
OP_RET = 0x0B
OP_UPLOAD_UINT64 = 0x0C
OP_REGISTER_CALLBACK = 0x0D
OP_READ_MEM = 0x0E
OP_WRITE_MEM = 0x0F
OP_UPLOAD_BYTES = 0x10
OP_ADD = 0x11
OP_SUB = 0x12
OP_MUL = 0x13
OP_DIV = 0x14
OP_AND = 0x15
OP_OR = 0x16
OP_XOR = 0x17
OP_SHL = 0x18
OP_SHR = 0x19
OP_CALL_INDIRECT = 0x1A

MNEMONICS = {
    OP_LOAD_DATA: "load_data",
    OP_MOVE: "move",
    OP_ALLOC: "alloc",
    OP_CALL_API: "call_api",
    OP_CALL_VM: "call_vm",
    OP_LOAD_SLOT: "load_slot",
    OP_STORE_SLOT: "store_slot",
    OP_JMP: "jmp",
    OP_JNZ: "jnz",
    OP_JZ: "jz",
    OP_RET: "ret",
    OP_UPLOAD_UINT64: "upload_u64",
    OP_REGISTER_CALLBACK: "reg_callback",
    OP_READ_MEM: "read_mem",
    OP_WRITE_MEM: "write_mem",
    OP_UPLOAD_BYTES: "upload_bytes",
    OP_ADD: "add",
    OP_SUB: "sub",
    OP_MUL: "mul",
    OP_DIV: "div",
    OP_AND: "and",
    OP_OR: "or",
    OP_XOR: "xor",
    OP_SHL: "shl",
    OP_SHR: "shr",
    OP_CALL_INDIRECT: "call_indirect",
}
BINOPS = {OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_AND, OP_OR, OP_XOR, OP_SHL, OP_SHR}
CALLS = {OP_CALL_API, OP_CALL_VM, OP_CALL_INDIRECT}

# value type codes shared by the constant table and call signatures
T_VOID = 0  # guess, never observed
T_U32 = 1
T_U64 = 2
T_PTR = 3
TYPE_NAMES = {T_VOID: "void", T_U32: "int32", T_U64: "int64", T_PTR: "ptr"}

C2_MSG_RUN_MODULE = 0x01
C2_PREFIX_SIZE = 13  # u8 type, u64 job_id, u32 length


class ModuleError(Exception):
    pass


@dataclass
class Instruction:
    op: int
    index_0: int = 0
    index_1: int = 0
    int_0: int = 0
    int_1: int = 0
    extra: Tuple[int, ...] = ()
    offset: int = 0  # file offset within the module (filled by parser)

    @property
    def length(self) -> int:
        return INSTR_FIXED + 2 * len(self.extra)

    @property
    def mnemonic(self) -> str:
        return MNEMONICS.get(self.op, f"op_{self.op:02x}")

    # call helpers: extra = [argc, arg_reg_0..arg_reg_{argc-1}, ret_reg]
    @property
    def call_args(self) -> List[int]:
        if not self.extra:
            return []
        n = self.extra[0]
        return list(self.extra[1:1 + n])

    @property
    def call_ret(self) -> Optional[int]:
        if not self.extra:
            return None
        n = self.extra[0]
        if len(self.extra) >= n + 2:
            return self.extra[n + 1]
        return None

    def encode(self) -> bytes:
        return struct.pack(INSTR_FMT, self.op, self.index_0, self.index_1, self.int_0, self.int_1,
                           len(self.extra)) + struct.pack(f"<{len(self.extra)}H", *self.extra)

    @classmethod
    def decode(cls, data: bytes, offset: int = 0) -> "Instruction":
        if len(data) - offset < INSTR_FIXED:
            raise ModuleError("truncated instruction")
        op, i0, i1, a, b, n = struct.unpack_from(INSTR_FMT, data, offset)
        if n > 0x1000 or len(data) - offset < INSTR_FIXED + 2 * n:
            raise ModuleError(f"bad args_count {n} at {offset:#x}")
        extra = struct.unpack_from(f"<{n}H", data, offset + INSTR_FIXED)
        return cls(op, i0, i1, a, b, tuple(extra), offset)


@dataclass
class Constant:
    type: int
    raw: bytes  # value bytes as stored
    offset: int = 0

    @property
    def value(self):
        if self.type == T_U32:
            return struct.unpack("<I", self.raw)[0]
        if self.type in (T_U64, T_PTR):
            return struct.unpack("<Q", self.raw)[0]
        return self.raw

    @property
    def is_scalar(self) -> bool:
        return self.type in (T_U32, T_U64, T_PTR)

    @property
    def size(self) -> int:
        return len(self.raw)

    def encode(self) -> bytes:
        if self.is_scalar:
            return struct.pack("<I", self.type) + self.raw
        # guessed encoding for array-like constants: {u32 type; u32 length; bytes}
        return struct.pack("<II", self.type, len(self.raw)) + self.raw

    @staticmethod
    def u32(v):
        return Constant(T_U32, struct.pack("<I", v & 0xFFFFFFFF))

    @staticmethod
    def u64(v):
        return Constant(T_U64, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    @staticmethod
    def null():
        return Constant(T_PTR, b"\0" * 8)


@dataclass
class Signature:
    conv: int
    ret: int
    args: Tuple[int, ...]
    reserved: int = 0
    offset: int = 0

    def encode(self) -> bytes:
        return bytes([self.conv, self.ret, len(self.args), self.reserved]) + bytes(self.args)


@dataclass
class Function:
    locals_count: int
    instructions: List[Instruction] = field(default_factory=list)
    offset: int = 0

    def encode(self) -> bytes:
        out = struct.pack("<II", len(self.instructions), self.locals_count)
        for ins in self.instructions:
            out += ins.encode()
        return out


@dataclass
class Module:
    version: int = 1
    unknown: int = 0
    entry_index: int = 0
    constants: List[Constant] = field(default_factory=list)
    strings: List[bytes] = field(default_factory=list)
    signatures: List[Signature] = field(default_factory=list)
    functions: List[Function] = field(default_factory=list)
    # section offsets as found in the header (parsing) - informational
    rdata_offset: int = 0
    strings_offset: int = 0
    signatures_offset: int = 0
    functions_offset: int = 0
    warnings: List[str] = field(default_factory=list)
    prefix: bytes = b""  # C2 wrapper, if one was stripped

    # -------- parsing --------
    @classmethod
    def parse(cls, data: bytes) -> "Module":
        data = bytes(data)
        prefix = b""
        if data[:4] != MAGIC and len(data) > C2_PREFIX_SIZE + 4 and data[C2_PREFIX_SIZE:C2_PREFIX_SIZE + 4] == MAGIC:
            prefix = data[:C2_PREFIX_SIZE]
            data = data[C2_PREFIX_SIZE:]
        if len(data) < HEADER_SIZE or data[:4] != MAGIC:
            raise ModuleError("not a CRIP module")
        (magic, version, unknown, rdata_off, str_off, sig_off, fn_off, entry,
         n_data, n_str, n_sig, n_fn) = struct.unpack_from(HEADER_FMT, data, 0)
        m = cls(version=version, unknown=unknown, entry_index=entry, rdata_offset=rdata_off,
                strings_offset=str_off, signatures_offset=sig_off, functions_offset=fn_off, prefix=prefix)

        off = rdata_off
        for i in range(n_data):
            (t,) = struct.unpack_from("<I", data, off)
            if t == T_U32:
                c = Constant(t, data[off + 4:off + 8], off)
                off += 8
            elif t in (T_U64, T_PTR):
                c = Constant(t, data[off + 4:off + 12], off)
                off += 12
            else:
                # unobserved types: assume {u32 type; u32 len; bytes}
                (n,) = struct.unpack_from("<I", data, off + 4)
                if n > len(data) - off - 8:
                    m.warnings.append(f"constant {i}: unknown type {t} at {off:#x}; stopping constant parse")
                    break
                c = Constant(t, data[off + 8:off + 8 + n], off)
                m.warnings.append(f"constant {i}: unverified type {t} parsed as length-prefixed blob")
                off += 8 + n
            m.constants.append(c)

        off = str_off
        for i in range(n_str):
            (n,) = struct.unpack_from("<I", data, off)
            m.strings.append(data[off + 4:off + 4 + n])
            off += 4 + n

        off = sig_off
        for i in range(n_sig):
            conv, ret, argc, rsv = data[off:off + 4]
            m.signatures.append(Signature(conv, ret, tuple(data[off + 4:off + 4 + argc]), rsv, off))
            off += 4 + argc

        off = fn_off
        for i in range(n_fn):
            count, nlocals = struct.unpack_from("<II", data, off)
            fn = Function(nlocals, [], off)
            off += 8
            for j in range(count):
                ins = Instruction.decode(data, off)
                fn.instructions.append(ins)
                off += ins.length
            m.functions.append(fn)
        return m

    # -------- building --------
    def encode(self) -> bytes:
        rdata = b"".join(c.encode() for c in self.constants)
        strs = b"".join(struct.pack("<I", len(s)) + s for s in self.strings)
        sigs = b"".join(s.encode() for s in self.signatures)
        fns = b"".join(f.encode() for f in self.functions)
        rdata_off = HEADER_SIZE
        str_off = rdata_off + len(rdata)
        sig_off = str_off + len(strs)
        fn_off = sig_off + len(sigs)
        hdr = struct.pack(HEADER_FMT, MAGIC, self.version, self.unknown, rdata_off, str_off, sig_off, fn_off,
                          self.entry_index, len(self.constants), len(self.strings), len(self.signatures),
                          len(self.functions))
        return hdr + rdata + strs + sigs + fns

    def c2_message(self, job_id: int = 0xFFFFFFFFFFFFFFFF) -> bytes:
        body = self.encode()
        return struct.pack("<BQI", C2_MSG_RUN_MODULE, job_id, len(body)) + body

    def string(self, i: int) -> str:
        if 0 <= i < len(self.strings):
            return self.strings[i].decode("utf-8", "replace")
        return f"strings[{i}]"


def reg_uses(ins: Instruction):
    """(registers read, registers written) by an instruction."""
    op = ins.op
    if op == OP_LOAD_DATA or op == OP_LOAD_SLOT or op == OP_REGISTER_CALLBACK:
        return [], [ins.index_0]
    if op in (OP_MOVE, OP_ALLOC):
        return [ins.index_0], [ins.index_1]
    if op in (OP_CALL_API, OP_CALL_VM):
        return ins.call_args, [ins.call_ret] if ins.call_ret is not None else []
    if op == OP_CALL_INDIRECT:
        return [ins.index_1] + ins.call_args, [ins.call_ret] if ins.call_ret is not None else []
    if op in (OP_STORE_SLOT, OP_JNZ, OP_JZ, OP_RET, OP_UPLOAD_UINT64):
        return [ins.index_0], []
    if op == OP_UPLOAD_BYTES or op == OP_WRITE_MEM:
        return [ins.index_0, ins.index_1], []
    if op == OP_READ_MEM:
        return [ins.index_1], [ins.index_0]
    if op in BINOPS:
        return [ins.index_1, ins.int_0], [ins.index_0]
    return [], []


def inferred_param_count(fn: Function) -> int:
    """Number of leading registers r0..rN-1 read before being written (linear scan heuristic)."""
    written, live_in = set(), set()
    for ins in fn.instructions:
        reads, writes = reg_uses(ins)
        live_in.update(r for r in reads if r not in written)
        written.update(writes)
    n = 0
    while n in live_in:
        n += 1
    return n


# ---------------------------------------------------------------------------
# tiny assembler helpers
# ---------------------------------------------------------------------------
class Asm:
    """Helpers that build Instruction objects with the operand layout used by the VM."""

    @staticmethod
    def load_data(dst, idx):
        return Instruction(OP_LOAD_DATA, dst, 0, idx)

    @staticmethod
    def move(src, dst):
        return Instruction(OP_MOVE, src, dst)

    @staticmethod
    def alloc(size_reg, dst):
        return Instruction(OP_ALLOC, size_reg, dst)

    @staticmethod
    def call_api(sig, dll, func, args, ret):
        return Instruction(OP_CALL_API, sig, 0, dll, func, (len(args), *args, ret))

    @staticmethod
    def call_vm(fn, args, ret):
        return Instruction(OP_CALL_VM, 0, 0, fn, 0, (len(args), *args, ret))

    @staticmethod
    def call_indirect(sig, target_reg, args, ret):
        return Instruction(OP_CALL_INDIRECT, sig, target_reg, 0, 0, (len(args), *args, ret))

    @staticmethod
    def load_slot(dst, slot):
        return Instruction(OP_LOAD_SLOT, dst, 0, slot)

    @staticmethod
    def store_slot(src, slot):
        return Instruction(OP_STORE_SLOT, src, 0, slot)

    @staticmethod
    def jmp(target):
        return Instruction(OP_JMP, 0, 0, target)

    @staticmethod
    def jnz(reg, target):
        return Instruction(OP_JNZ, reg, 0, target)

    @staticmethod
    def jz(reg, target):
        return Instruction(OP_JZ, reg, 0, target)

    @staticmethod
    def ret(reg):
        return Instruction(OP_RET, reg)

    @staticmethod
    def upload_u64(reg, key):
        return Instruction(OP_UPLOAD_UINT64, reg, 0, key)

    @staticmethod
    def upload_bytes(ptr_reg, len_reg, key):
        return Instruction(OP_UPLOAD_BYTES, ptr_reg, len_reg, key)

    @staticmethod
    def register_callback(dst, fn):
        return Instruction(OP_REGISTER_CALLBACK, dst, 0, fn)

    @staticmethod
    def read_mem(dst, addr_reg, off, size):
        return Instruction(OP_READ_MEM, dst, addr_reg, off, size)

    @staticmethod
    def write_mem(src, addr_reg, off, size):
        return Instruction(OP_WRITE_MEM, src, addr_reg, off, size)

    @staticmethod
    def binop(op, dst, a, b):
        return Instruction(op, dst, a, b)


def disassemble(m: Module, fn_index: int) -> List[str]:
    """Plain-text disassembly (used by the CLI and for diffing)."""
    out = []
    for i, ins in enumerate(m.functions[fn_index].instructions):
        out.append(f"{i:4d}  {format_instruction(m, ins)}")
    return out


def format_instruction(m: Optional[Module], ins: Instruction) -> str:
    R = lambda r: f"r{r}"
    s = (lambda i: repr(m.string(i))) if m else (lambda i: f"strings[{i}]")
    op = ins.op
    mn = ins.mnemonic
    if op == OP_LOAD_DATA:
        cv = ""
        if m and ins.int_0 < len(m.constants):
            c = m.constants[ins.int_0]
            cv = f"  ; {TYPE_NAMES.get(c.type, c.type)} {c.value:#x}" if c.is_scalar else f"  ; {c.raw!r}"
        return f"{mn:13} {R(ins.index_0)}, data[{ins.int_0}]{cv}"
    if op == OP_MOVE:
        return f"{mn:13} {R(ins.index_1)}, {R(ins.index_0)}"
    if op == OP_ALLOC:
        return f"{mn:13} {R(ins.index_1)}, {R(ins.index_0)}"
    if op == OP_CALL_API:
        args = ", ".join(R(a) for a in ins.call_args)
        return f"{mn:13} {R(ins.call_ret)} = {m.string(ins.int_0) if m else ins.int_0}!{m.string(ins.int_1) if m else ins.int_1}({args})  ; sig {ins.index_0}"
    if op == OP_CALL_VM:
        args = ", ".join(R(a) for a in ins.call_args)
        return f"{mn:13} {R(ins.call_ret)} = func_{ins.int_0}({args})"
    if op == OP_CALL_INDIRECT:
        args = ", ".join(R(a) for a in ins.call_args)
        return f"{mn:13} {R(ins.call_ret)} = [{R(ins.index_1)}]({args})  ; sig {ins.index_0}"
    if op == OP_LOAD_SLOT:
        return f"{mn:13} {R(ins.index_0)}, slot[{ins.int_0}]"
    if op == OP_STORE_SLOT:
        return f"{mn:13} slot[{ins.int_0}], {R(ins.index_0)}"
    if op == OP_JMP:
        return f"{mn:13} {ins.int_0}"
    if op in (OP_JNZ, OP_JZ):
        return f"{mn:13} {R(ins.index_0)}, {ins.int_0}"
    if op == OP_RET:
        return f"{mn:13} {R(ins.index_0)}"
    if op == OP_UPLOAD_UINT64:
        return f"{mn:13} {s(ins.int_0)}, {R(ins.index_0)}"
    if op == OP_UPLOAD_BYTES:
        return f"{mn:13} {s(ins.int_0)}, {R(ins.index_0)}, {R(ins.index_1)}"
    if op == OP_REGISTER_CALLBACK:
        return f"{mn:13} {R(ins.index_0)}, func_{ins.int_0}"
    if op == OP_READ_MEM:
        return f"{mn:13} {R(ins.index_0)}, [{R(ins.index_1)}+{ins.int_0:#x}], {ins.int_1}"
    if op == OP_WRITE_MEM:
        return f"{mn:13} [{R(ins.index_1)}+{ins.int_0:#x}], {R(ins.index_0)}, {ins.int_1}"
    if op in BINOPS:
        return f"{mn:13} {R(ins.index_0)}, {R(ins.index_1)}, {R(ins.int_0)}"
    return f"{mn:13} {ins.index_0}, {ins.index_1}, {ins.int_0:#x}, {ins.int_1:#x}, {ins.extra}"


if __name__ == "__main__":
    import sys
    m = Module.parse(open(sys.argv[1], "rb").read())
    for w in m.warnings:
        print("warning:", w)
    print(f"version {m.version}, entry func_{m.entry_index}, {len(m.constants)} constants, "
          f"{len(m.strings)} strings, {len(m.signatures)} signatures, {len(m.functions)} functions")
    for i, f in enumerate(m.functions):
        print(f"\nfunc_{i}:  ; {len(f.instructions)} instructions, {f.locals_count} locals")
        for line in disassemble(m, i):
            print(line)
