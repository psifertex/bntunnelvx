"""
Rebuild the "Module 1 - The ID Generator" TunnelVX module shown in MalwareTech's article.

Provenance
----------
The article shows this module twice as a hex dump (first_module.png, with the 13 byte C2
wrapper, and first_module_decoded_hex.png in ImHex).  Together they cover file offsets
0x000 - 0x4C9 of the 0x8B7 byte module:

  * header, constant table, string table, signature table: 100% visible  -> transcribed
  * function header + instructions 0..24 (of 76):          visible       -> transcribed
  * instructions 25..75:                                   NOT visible   -> reconstructed

The reconstruction is heavily constrained: the remaining strings/signatures/constants
leave exactly 12 API calls (74 extra_args u16s), 3 uploads, 1 ret and 35 plain
instructions, which is precisely 51 instructions / 1015 bytes - the size the header
and the ImHex "functions_table" (1472 bytes) demand.  Register numbering and the
ordering of a few independent instructions in that tail are educated guesses that follow
the compiler's visible pattern (monotonic fresh registers, constants used in index order).

Run:  python3 build_agent_id_module.py   -> writes agent_id_module.crip (+ .c2msg)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from tvx_module import Module, Constant, Signature, Function, Asm, T_U32, T_PTR, disassemble  # noqa: E402

A = Asm
K32, ADV = 0, 7  # string indices of the DLL names

STRINGS = [
    "kernel32.dll",            # 0
    "GetCommandLineA",         # 1
    "lstrlenA",                # 2
    "GetComputerNameW",        # 3
    "GetEnvironmentVariableW", # 4
    "lstrlenW",                # 5
    "WideCharToMultiByte",     # 6
    "advapi32.dll",            # 7
    "CryptAcquireContextA",    # 8
    "CryptCreateHash",         # 9
    "CryptHashData",           # 10
    "CryptGetHashParam",       # 11
    "CryptDestroyHash",        # 12
    "CryptReleaseContext",     # 13
    "agent_id",                # 14
    "computer_name",           # 15
    "username",                # 16
]

C = Constant
CONSTANTS = [
    C.null(),        # 0
    C.u64(0x200),    # 1  hostname buffer (WCHAR[256])
    C.u64(4),        # 2  DWORD
    C.u32(0xFF),     # 3  hostname_length = 255
    C.u64(0x14),     # 4  L"USERNAME" buffer
    *[C.u32(ord(ch)) for ch in "USERNAME"],  # 5..12
    C.u32(0),        # 13 terminator
    C.u64(0x200),    # 14 username buffer
    C.u32(0xFF),     # 15 nSize = 255
    C.u32(0xFDE9),   # 16 CP_UTF8
    C.null(),        # 17
    C.u32(0x200),    # 18 cbMultiByte
    C.u64(0x200),    # 19 utf8 hostname buffer
    C.u64(0x200),    # 20 utf8 username buffer
    C.null(),        # 21
    C.u32(1),        # 22 PROV_RSA_FULL
    C.u32(0xF0000000),  # 23 CRYPT_VERIFYCONTEXT
    C.u32(0x8003),   # 24 CALG_MD5
    C.u32(2),        # 25 HP_HASHVAL
    C.u64(8),        # 26 HCRYPTPROV
    C.u64(8),        # 27 HCRYPTHASH
    C.u64(0x10),     # 28 digest[16]
    C.u64(4),        # 29 digest_bytes
    C.u32(0x10),     # 30 sizeof(digest)
    C.u32(4),        # 31 agent_id length
    C.null(),        # 32 return 0
]

I, P = T_U32, T_PTR
SIGS = [
    Signature(2, P, ()),                       # 0 GetCommandLineA
    Signature(2, I, (P,)),                     # 1 lstrlenA
    Signature(2, I, (P, P)),                   # 2 GetComputerNameW
    Signature(2, I, (P, P, I)),                # 3 GetEnvironmentVariableW
    Signature(2, I, (P,)),                     # 4 lstrlenW
    Signature(2, I, (I, I, P, I, P, I, P, P)), # 5 WideCharToMultiByte
    Signature(2, I, (P, P, P, I, I)),          # 6 CryptAcquireContextA
    Signature(2, I, (P, I, P, I, P)),          # 7 CryptCreateHash
    Signature(2, I, (P, P, I, I)),             # 8 CryptHashData
    Signature(2, I, (P, I, P, P, I)),          # 9 CryptGetHashParam
    Signature(2, I, (P,)),                     # 10 CryptDestroyHash
    Signature(2, I, (P, I)),                   # 11 CryptReleaseContext
]

# ---- instructions 0..24: transcribed from the article's hex dumps ----
CODE_VISIBLE = [
    A.call_api(0, K32, 1, [], 0),             # r0 = GetCommandLineA()
    A.call_api(1, K32, 2, [0], 1),            # r1 = lstrlenA(r0)
    A.load_data(2, 0),
    A.load_data(3, 1),
    A.alloc(3, 4),                            # r4 = alloc(0x200)   hostname
    A.load_data(5, 2),
    A.alloc(5, 6),                            # r6 = alloc(4)       &hostname_length
    A.load_data(7, 3),
    A.write_mem(7, 6, 0, 4),                  # *r6 = 255
    A.call_api(2, K32, 3, [4, 6], 8),         # r8 = GetComputerNameW(r4, r6)
    A.call_api(4, K32, 5, [4], 9),            # r9 = lstrlenW(r4)
    A.load_data(10, 4),
    A.alloc(10, 11),                          # r11 = alloc(0x14)   L"USERNAME"
]
for k in range(8):                            # 'U','S','E','R','N','A' visible (k<6)
    CODE_VISIBLE += [A.load_data(12 + k, 5 + k), A.write_mem(12 + k, 11, 2 * k, 2)]
CODE_VISIBLE, CODE_TAIL_START = CODE_VISIBLE[:25], CODE_VISIBLE[25:]

# ---- instructions 25..75: reconstructed (see module docstring) ----
CODE_TAIL = CODE_TAIL_START + [               # 'M','E' writes (25..28)
    A.load_data(20, 13), A.write_mem(20, 11, 16, 2),       # L'\0'
    A.load_data(21, 14), A.alloc(21, 22),                  # r22 = alloc(0x200)  username
    A.load_data(23, 15),
    A.call_api(3, K32, 4, [11, 22, 23], 24),               # GetEnvironmentVariableW(L"USERNAME", r22, 255)
    A.call_api(4, K32, 5, [22], 25),                       # r25 = lstrlenW(r22)
    A.load_data(26, 16), A.load_data(27, 17), A.load_data(28, 18),
    A.load_data(29, 19), A.alloc(29, 30),
    A.load_data(31, 20), A.alloc(31, 32),
    A.load_data(33, 21),
    A.call_api(5, K32, 6, [26, 27, 4, 9, 30, 28, 33, 33], 34),   # hostname -> utf8
    A.call_api(5, K32, 6, [26, 27, 22, 25, 32, 28, 33, 33], 35), # username -> utf8
    A.load_data(36, 22), A.load_data(37, 23), A.load_data(38, 24), A.load_data(39, 25),
    A.load_data(40, 26), A.alloc(40, 41),                  # &provider
    A.load_data(42, 27), A.alloc(42, 43),                  # &hash
    A.load_data(44, 28), A.alloc(44, 45),                  # digest
    A.load_data(46, 29), A.alloc(46, 47),                  # &digest_bytes
    A.load_data(48, 30), A.write_mem(48, 47, 0, 4),        # digest_bytes = 16
    A.call_api(6, ADV, 8, [41, 33, 33, 36, 37], 49),       # CryptAcquireContextA
    A.read_mem(50, 41, 0, 8),                              # provider
    A.call_api(7, ADV, 9, [50, 38, 27, 27, 43], 51),       # CryptCreateHash
    A.read_mem(52, 43, 0, 8),                              # hash
    A.call_api(8, ADV, 10, [52, 0, 1, 27], 53),            # CryptHashData(cmdline)
    A.call_api(8, ADV, 10, [52, 30, 34, 27], 54),          # CryptHashData(hostname)
    A.call_api(8, ADV, 10, [52, 32, 35, 27], 55),          # CryptHashData(username)
    A.call_api(9, ADV, 11, [52, 39, 45, 47, 27], 56),      # CryptGetHashParam(HP_HASHVAL)
    A.call_api(10, ADV, 12, [52], 57),                     # CryptDestroyHash
    A.call_api(11, ADV, 13, [50, 27], 58),                 # CryptReleaseContext
    A.load_data(59, 31),
    A.upload_bytes(45, 59, 14),                            # "agent_id", digest, 4
    A.upload_bytes(30, 34, 15),                            # "computer_name"
    A.upload_bytes(32, 35, 16),                            # "username"
    A.load_data(60, 32),
    A.ret(60),
]


def build() -> Module:
    m = Module(version=1, entry_index=0)
    m.constants = CONSTANTS
    m.strings = [s.encode() for s in STRINGS]
    m.signatures = SIGS
    m.functions = [Function(0, CODE_VISIBLE + CODE_TAIL)]
    return m


# Bytes as read from first_module_decoded_hex.png (offset: hex).  Used as a regression check.
TRANSCRIBED = {
    0x000: "43 52 49 50 01 00 00 00 2C 00 00 00 6C 01 00 00 A2 02 00 00 F7 02 00 00 00 00 00 00 21 00 00 00 11 00 00",
    0x023: "00 0C 00 00 00 01 00 00 00 03 00 00 00 00 00 00 00 00 00 00 00 02 00 00 00 00 02 00 00 00 00 00 00 02 00",
    0x0AF: "00 00 02 00 00 00 00 00 00 01 00 00 00 FF 00 00 00 01 00 00 00 E9 FD 00 00 03 00 00 00 00 00 00 00 00 00",
    0x0D2: "00 00 01 00 00 00 00 02 00 00 02 00 00 00 00 02 00 00 00 00 00 00 02 00 00 00 00 02 00 00 00 00 00 00 03",
    0x0F5: "00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 01 00 00 00 01 00 00 00 00 00 00 F0 01 00 00 00 03 80 00 00",
    0x118: "01 00 00 00 02 00 00 00 02 00 00 00 08 00 00 00 00 00 00 00 02 00 00 00 08 00 00 00 00 00 00 00 02 00 00",
    0x13B: "00 10 00 00 00 00 00 00 00 02 00 00 00 04 00 00 00 00 00 00 00 01 00 00 00 10 00 00 00 01 00 00 00 04 00",
    0x299: "00 75 73 65 72 6E 61 6D 65 02 03 00 00 02 01 01 00 03 02 01 02 00 03 03 02 01 03 00 03 03 01 02 01 01 00",
    0x2BC: "03 02 01 08 00 01 01 03 01 03 01 03 03 02 01 05 00 03 03 03 01 01 02 01 05 00 03 01 03 01 03 02 01 04 00",
    0x2DF: "03 03 01 01 02 01 05 00 03 01 03 03 01 02 01 01 00 03 02 01 02 00 03 01 4C 00 00 00 00 00 00 00 04 00 00",
    0x302: "00 00 00 00 00 00 01 00 00 00 02 00 00 00 00 00 00 00 04 01 00 00 00 00 00 00 00 02 00 00 00 03 00 00 00",
    0x325: "01 00 00 00 01 00 01 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 03 00 00 00 01 00 00 00 00 00 00",
    0x348: "00 00 00 00 00 03 03 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 01 05 00 00 00 02 00 00 00 00 00 00 00",
    0x36B: "00 00 00 00 03 05 00 06 00 00 00 00 00 00 00 00 00 00 00 00 00 01 07 00 00 00 03 00 00 00 00 00 00 00 00",
    # 0x39A verified as 04 (not 00 04) against first_module.png
    0x38E: "00 00 00 0F 07 00 06 00 00 00 00 00 04 00 00 00 00 00 00 00 04 02 00 00 00 00 00 00 00 03 00 00 00 04 00",
    0x3B1: "00 00 02 00 04 00 06 00 08 00 04 04 00 00 00 00 00 00 00 05 00 00 00 03 00 00 00 01 00 04 00 09 00 01 0A",
    0x3D4: "00 00 00 04 00 00 00 00 00 00 00 00 00 00 00 03 0A 00 0B 00 00 00 00 00 00 00 00 00 00 00 00 00 01 0C 00",
    0x3F7: "00 00 05 00 00 00 00 00 00 00 00 00 00 00 0F 0C 00 0B 00 00 00 00 00 02 00 00 00 00 00 00 00 01 0D 00 00",
    0x41A: "00 06 00 00 00 00 00 00 00 00 00 00 00 0F 0D 00 0B 00 02 00 00 00 02 00 00 00 00 00 00 00 01 0E 00 00 00",
    0x43D: "07 00 00 00 00 00 00 00 00 00 00 00 0F 0E 00 0B 00 04 00 00 00 02 00 00 00 00 00 00 00 01 0F 00 00 00 08",
    0x460: "00 00 00 00 00 00 00 00 00 00 00 0F 0F 00 0B 00 06 00 00 00 02 00 00 00 00 00 00 00 01 10 00 00 00 09 00",
    0x483: "00 00 00 00 00 00 00 00 00 00 0F 10 00 0B 00 08 00 00 00 02 00 00 00 00 00 00 00 01 11 00 00 00 0A 00 00",
    0x4A6: "00 00 00 00 00 00 00 00 00 0F 11 00 0B 00 0A 00 00 00 02 00 00 00 00 00 00 00 01 12 00 00 00 0B 00 00 00",
}
EXPECTED_SIZE = 0x8B7       # from the C2 length field (first_module.png)
VISIBLE_END = 0x4C9


def verify(blob: bytes):
    assert len(blob) == EXPECTED_SIZE, f"size {len(blob):#x} != {EXPECTED_SIZE:#x}"
    bad = 0
    for off, hexs in TRANSCRIBED.items():
        exp = bytes.fromhex(hexs.replace(" ", ""))
        got = blob[off:off + len(exp)]
        if got != exp:
            bad += 1
            print(f"MISMATCH @ {off:#05x}\n  exp {exp.hex(' ')}\n  got {got.hex(' ')}")
    m = Module.parse(blob)
    assert (m.rdata_offset, m.strings_offset, m.signatures_offset, m.functions_offset) == (0x2C, 0x16C, 0x2A2, 0x2F7)
    assert len(m.functions[0].instructions) == 76
    assert m.functions[0].instructions[25].offset == 0x4C0
    return bad == 0


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    m = build()
    blob = m.encode()
    ok = verify(blob)
    with open(os.path.join(here, "agent_id_module.crip"), "wb") as f:
        f.write(blob)
    with open(os.path.join(here, "agent_id_module.c2msg"), "wb") as f:
        f.write(m.c2_message())
    print(f"wrote agent_id_module.crip ({len(blob):#x} bytes); transcription check: {'OK' if ok else 'FAILED'}")
    print(f"bytes 0x000-{VISIBLE_END:#x} are transcribed; instructions 25-75 (0x4C0-{len(blob):#x}) reconstructed")
    if "-d" in sys.argv:
        print("\n".join(disassemble(Module.parse(blob), 0)))
