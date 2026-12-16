# TunnelVX VM for Binary Ninja

> [!WARNING]
> **This project is 100% vibe coded.** Every line was written by an AI with no
> line-by-line human review. Expect bugs and wrong guesses about the format, and
> check its output against the original sample before you rely on it.

Architecture, calling convention, platform and BinaryView for the custom bytecode
("CRIP" modules) executed by the TunnelVX / VZLoader backdoor, as described in
[MalwareTech's write-up](https://malwaretech.com/2026/12/tunnelvx-when-malware-brings-its-own-programming-language.html).

| file | what |
| --- | --- |
| `tvx_module.py` | standalone parser / encoder / assembler / text disassembler (`python3 tvx_module.py file.crip`) |
| `tvx_arch.py` | `tunnelvx` Architecture (disassembly + LLIL lifting), `tvx` calling convention, `tunnelvx` platform |
| `tvx_view.py` | `TunnelVX` BinaryView: raw `CRIP` modules or `RUN_MODULE` C2 messages |
| `tvx_layout.py` | virtual address layout shared by arch and view; per-view module cache |
| `samples/` | recreated sample modules and their decompilation |

## Format details beyond the article

Recovered from the article's hex dumps of the agent-ID module:

* constant entries are `{u32 type; value}` with type `1` = u32, `2` = u64, `3` = null/zero
  (8 bytes). byte[]/char[]/float/double types are never observed; their parsing is a guess.
* signatures are `{u8 conv (=2); u8 ret; u8 argc; u8 0; u8 argtypes[argc]}` using the same type
  codes (`1` int32, `2` int64, `3` pointer).
* `CALL_API`: `int_0` = **DLL** string index, `int_1` = **function** string index (the
  article's prose has them swapped).  `extra_args = [argc, arg regs..., ret reg]`, so
  `args_count = argc + 2`.
* modules on the wire are prefixed with `{u8 1; u64 job_id; u32 length}` (13 bytes).

## How it is modeled

* Instruction *i* of function *f* is mapped at `0x1_0000_0000 + f*0x100_0000 + i*0x100`
  (one fixed slot per instruction), so jump/call operands, which are indices, become addresses
  without lookup tables. Constants live at `0x2_0000_0000 + i*0x10000`, strings at
  `0x3_0000_0000 + i*0x10000`, and API import slots at `0x4_0000_0000 + name_idx*0x10`.
* Registers `r0..r255` are per-frame, so they are callee-saved. Calls are lifted as
  `a0..aN = r<args>; call; r<ret> = rv`, and each subroutine starts with `r0..rN = a0..aN`
  (the VM's argument copy). Parameter counts come from `CALL_VM` sites plus a
  read-before-write scan.
* `CALL_API` calls through an import slot (`ImportAddressSymbol`) whose prototype is rebuilt
  from Binary Ninja's windows-x86_64 type libraries, falling back to the VM signature.
* `LOAD_SLOT`/`STORE_SLOT` are stack variables. `ALLOC`, `UPLOAD_*`, `REGISTER_CALLBACK` and
  odd-sized `READ_MEM`/`WRITE_MEM` are intrinsics.

## The sample: `samples/agent_id_module.crip`

The modules are streamed from the C2 and are not published. The backdoored libbfio.dll does
not contain them. The article shows the first module ("ID generator") as two hex dumps
covering bytes `0x000-0x4C9` of the `0x8B7`-byte module. `samples/build_agent_id_module.py`
rebuilds it:

* header, all 33 constants, 17 strings, 12 signatures and instructions 0-24 are
  **transcribed** and checked byte-for-byte against the screenshots;
* instructions 25-75 are **reconstructed**. What remains of the tables leaves exactly 12 API
  calls (74 extra_args), 3 uploads, 1 ret and 35 plain instructions. That is exactly the
  51 instructions / 1015 bytes the header requires. Register numbers and the order of
  independent instructions in that tail are inferred from the visible compiler pattern.

`samples/agent_id_module.hlil.txt` is Binary Ninja's decompilation; compare it with the
article's "pseudocode reimplementation" of the module.

Note: never `add_type_library()` / `import_library_object()` an x86_64 type library into a
tunnelvx view: it segfaults the core (6.0). Keep references to registered
CallingConvention/Platform objects alive (`_KEEPALIVE`), or the core calls freed callbacks.
