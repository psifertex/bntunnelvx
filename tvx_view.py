"""BinaryView for TunnelVX "CRIP" bytecode modules (raw, or wrapped in a RUN_MODULE C2 message)."""

import re

from binaryninja import (
    BinaryView, Architecture, Platform, Symbol, Type, FunctionParameter, log_info, log_warn,
)
from binaryninja.enums import SegmentFlag, SectionSemantics, SymbolType, Endianness, TypeClass

from .tvx_module import (
    Module, MAGIC, C2_PREFIX_SIZE, OP_CALL_API, OP_CALL_INDIRECT, T_VOID, T_U32, T_U64, T_PTR,
)
from .tvx_layout import (
    SLOT, ENTRY_STRIDE, EXTERN_BASE, EXTERN_STRIDE, func_addr, data_addr, string_addr, extern_addr,
    analyze_module, register_module,
)

R = SegmentFlag.SegmentReadable
X = SegmentFlag.SegmentExecutable
CODE = SegmentFlag.SegmentContainsCode
DATA = SegmentFlag.SegmentContainsData


def _vm_type(code):
    if code == T_U32:
        return Type.int(4, True)
    if code == T_U64:
        return Type.int(8, True)
    if code == T_PTR:
        return Type.pointer_of_width(8, Type.void())
    if code == T_VOID:
        return Type.void()
    return Type.int(8, False)


class TunnelVXView(BinaryView):
    name = "TunnelVX"
    long_name = "TunnelVX CRIP Bytecode Module"

    @classmethod
    def is_valid_for_data(cls, data):
        hdr = data.read(0, C2_PREFIX_SIZE + 4)
        if hdr[:4] == MAGIC:
            return True
        return len(hdr) == C2_PREFIX_SIZE + 4 and hdr[0] == 1 and hdr[C2_PREFIX_SIZE:] == MAGIC

    def __init__(self, data):
        BinaryView.__init__(self, parent_view=data, file_metadata=data.file)
        self.raw = data
        self.module = None

    def perform_get_address_size(self):
        return 8

    def perform_get_default_endianness(self):
        return Endianness.LittleEndian

    def perform_is_executable(self):
        return True

    def perform_get_entry_point(self):
        return func_addr(self.module.entry_index) if self.module else 0

    # ------------------------------------------------------------------
    def init(self):
        try:
            m = Module.parse(self.raw.read(0, self.raw.length))
        except Exception as e:
            log_warn(f"TunnelVX: failed to parse module: {e}")
            return False
        for w in m.warnings:
            log_warn(f"TunnelVX: {w}")
        self.module = m
        info = analyze_module(m)
        register_module(self, info)

        self.arch = Architecture["tunnelvx"]
        self.platform = Platform["tunnelvx"]
        cc = self.platform.default_calling_convention

        # ---- code: one region per VM function, one SLOT per instruction
        for fi, fn in enumerate(m.functions):
            buf = bytearray()
            for ins in fn.instructions:
                enc = ins.encode()
                if len(enc) > SLOT:
                    log_warn(f"TunnelVX: func_{fi} instruction too long ({len(enc)} bytes), truncated")
                    enc = enc[:SLOT]
                buf += enc + b"\0" * (SLOT - len(enc))
            if not buf:
                continue
            start = func_addr(fi)
            self.memory_map.add_memory_region(f"func_{fi}", start, bytes(buf), R | X | CODE)
            self.add_auto_section(f".text.func_{fi}", start, len(buf), SectionSemantics.ReadOnlyCodeSectionSemantics)

        # ---- constants
        for ci, c in enumerate(m.constants):
            a = data_addr(ci)
            raw = c.raw[:ENTRY_STRIDE] or b"\0"
            self.memory_map.add_memory_region(f"data_{ci}", a, raw, R | DATA)
            self.add_auto_section(f".rdata.{ci}", a, len(raw), SectionSemantics.ReadOnlyDataSectionSemantics)
            t = _vm_type(c.type) if c.is_scalar else Type.array(Type.int(1, False), len(raw))
            self.define_auto_symbol_and_var_or_function(Symbol(SymbolType.DataSymbol, a, f"data_{ci}"), t)

        # ---- strings (NUL terminated copies)
        for si, s in enumerate(m.strings):
            a = string_addr(si)
            raw = s[:ENTRY_STRIDE - 1] + b"\0"
            self.memory_map.add_memory_region(f"str_{si}", a, raw, R | DATA)
            self.add_auto_section(f".strings.{si}", a, len(raw), SectionSemantics.ReadOnlyDataSectionSemantics)
            self.define_data_var(a, Type.array(Type.char(), len(raw)))

        # ---- externs for CALL_API targets
        apis = {}
        for fn in m.functions:
            for ins in fn.instructions:
                if ins.op == OP_CALL_API and ins.int_1 not in apis:
                    apis[ins.int_1] = (ins.int_0, ins.index_0)
        if m.strings:
            size = len(m.strings) * EXTERN_STRIDE
            self.memory_map.add_memory_region("imports", EXTERN_BASE, b"\0" * size, R | DATA)
            self.add_auto_section(".idata", EXTERN_BASE, size, SectionSemantics.ReadOnlyDataSectionSemantics)
        for name_idx, (dll_idx, sig_idx) in apis.items():
            name = m.string(name_idx)
            dll = m.string(dll_idx)
            ftype = self._api_type(name, dll, m.signatures[sig_idx] if sig_idx < len(m.signatures) else None, cc)
            a = extern_addr(name_idx)
            self.define_auto_symbol(Symbol(SymbolType.ImportAddressSymbol, a, name, full_name=f"{dll}!{name}"))
            self.define_data_var(a, Type.pointer_of_width(8, ftype, const=True))

        # ---- VM functions
        i64 = Type.int(8, True)
        for fi, fn in enumerate(m.functions):
            if not fn.instructions:
                continue
            n = info.param_counts.get(fi, 0)
            name = "vm_entry" if fi == m.entry_index else (f"callback_{fi}" if fi in info.callbacks else f"func_{fi}")
            ftype = Type.function(i64, [FunctionParameter(i64, f"arg{k}") for k in range(n)], calling_convention=cc)
            self.define_auto_symbol_and_var_or_function(
                Symbol(SymbolType.FunctionSymbol, func_addr(fi), name), ftype, self.platform)
        if m.entry_index < len(m.functions):
            self.add_entry_point(func_addr(m.entry_index))

        log_info(f"TunnelVX: {len(m.functions)} functions, {len(m.constants)} constants, "
                 f"{len(m.strings)} strings, {len(m.signatures)} signatures, {len(apis)} APIs")
        return True

    # ------------------------------------------------------------------
    def _api_type(self, name, dll, sig, cc):
        """Prefer the real Windows prototype from the x64 type libraries, fall back to the VM signature."""
        ret = _vm_type(sig.ret) if sig else Type.int(8, True)
        params = [FunctionParameter(_vm_type(a), f"arg{k + 1}") for k, a in enumerate(sig.args)] if sig else []
        # NOTE: never add_type_library()/import_library_object() an x86_64 library into this view:
        # importing cross-architecture library objects crashes the core (BN 6.0).  Instead read the
        # prototype from the library and rebuild it from primitive types.
        try:
            winplat = Platform["windows-x86_64"]
            libs = winplat.get_type_libraries_by_name(dll.lower()) if winplat else []
            for lib in libs:
                t = lib.get_named_object(name)
                if t is None or t.type_class != TypeClass.FunctionTypeClass:
                    continue
                if sig and len(t.parameters) != len(sig.args):
                    log_warn(f"TunnelVX: {name}: VM signature has {len(sig.args)} args, typelib {len(t.parameters)}")
                    continue
                vm_args = sig.args if sig else [T_U64] * len(t.parameters)
                new_params = [FunctionParameter(_rebuild(p.type, (lib, winplat), _vm_type(a)), p.name)
                              for p, a in zip(t.parameters, vm_args)]
                return Type.function(_rebuild(t.return_value, (lib, winplat), ret), new_params, calling_convention=cc)
        except Exception as e:
            log_warn(f"TunnelVX: type library lookup for {dll}!{name} failed: {e}")
        return Type.function(ret, params, calling_convention=cc)


def _rebuild(t, lib, fallback, depth=0):
    """Rebuild a type-library type out of architecture-neutral primitives (no named types)."""
    if t is None or depth > 8:
        return fallback
    tc = t.type_class
    if tc == TypeClass.NamedTypeReferenceClass:
        typelib, plat = lib
        target = typelib.get_named_type(t.name)
        if target is None and plat is not None:
            target = plat.get_type_by_name(t.name)
        return _rebuild(target, lib, fallback, depth + 1) if target is not None else fallback
    if tc == TypeClass.VoidTypeClass:
        return Type.void()
    if tc == TypeClass.BoolTypeClass:
        return Type.bool()
    if tc == TypeClass.WideCharTypeClass:
        return Type.wide_char(t.width)
    if tc == TypeClass.IntegerTypeClass:
        if t.width == 1 and str(t) == "char":
            return Type.char()
        return Type.int(t.width, bool(t.signed))
    if tc == TypeClass.PointerTypeClass:
        return Type.pointer_of_width(8, _rebuild(t.target, lib, Type.void(), depth + 1), bool(t.const))
    return fallback
