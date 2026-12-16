"""Virtual address layout shared by the architecture and the BinaryView, plus a per-view module cache."""

from dataclasses import dataclass, field
from typing import Dict

from .tvx_module import Module, OP_CALL_VM, OP_REGISTER_CALLBACK, inferred_param_count

SLOT = 0x100                       # bytes reserved per instruction (max 119 extra args)
CODE_BASE = 0x1_0000_0000
FUNC_STRIDE = 0x100_0000           # 65536 instructions per function
DATA_BASE = 0x2_0000_0000          # constant i at DATA_BASE + i * ENTRY_STRIDE
STR_BASE = 0x3_0000_0000           # string i at STR_BASE + i * ENTRY_STRIDE
EXTERN_BASE = 0x4_0000_0000        # CALL_API target for function-name string i
ENTRY_STRIDE = 0x1_0000
EXTERN_STRIDE = 0x10


def func_addr(f: int) -> int:
    return CODE_BASE + f * FUNC_STRIDE


def instr_addr(f: int, i: int) -> int:
    return func_addr(f) + i * SLOT


def func_base(addr: int) -> int:
    return addr & ~(FUNC_STRIDE - 1)


def func_index(addr: int) -> int:
    return (addr - CODE_BASE) // FUNC_STRIDE


def data_addr(i: int) -> int:
    return DATA_BASE + i * ENTRY_STRIDE


def string_addr(i: int) -> int:
    return STR_BASE + i * ENTRY_STRIDE


def extern_addr(name_idx: int) -> int:
    return EXTERN_BASE + name_idx * EXTERN_STRIDE


@dataclass
class ModuleInfo:
    module: Module
    param_counts: Dict[int, int] = field(default_factory=dict)
    callbacks: set = field(default_factory=set)


def analyze_module(m: Module) -> ModuleInfo:
    info = ModuleInfo(m)
    for fn in m.functions:
        for ins in fn.instructions:
            if ins.op == OP_CALL_VM:
                n = len(ins.call_args)
                info.param_counts[ins.int_0] = max(info.param_counts.get(ins.int_0, 0), n)
            elif ins.op == OP_REGISTER_CALLBACK:
                info.callbacks.add(ins.int_0)
    for i, fn in enumerate(m.functions):
        if i != m.entry_index:
            info.param_counts[i] = max(info.param_counts.get(i, 0), inferred_param_count(fn))
    return info


_CACHE: Dict[object, ModuleInfo] = {}


def _key(bv):
    f = bv.file
    try:
        return f.session_id
    except Exception:
        return f.filename


def register_module(bv, info: ModuleInfo):
    _CACHE[_key(bv)] = info


def get_module_info(bv):
    """Return the ModuleInfo for a TunnelVX view (re-parsing the raw file if necessary)."""
    if bv is None:
        return None
    info = _CACHE.get(_key(bv))
    if info is not None:
        return info
    raw = bv.file.raw if bv.file is not None else None
    if raw is None:
        return None
    try:
        m = Module.parse(raw.read(raw.start, raw.length))
    except Exception:
        return None
    info = analyze_module(m)
    register_module(bv, info)
    return info
