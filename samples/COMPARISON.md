# Article hand-decompilation vs Binary Ninja: Module 1 (agent ID)

* Article: `agent_id_module.png` (his C, screenshot lines 27-63)
* Binary Ninja: open `agent_id_module.crip` and view HLIL (same output as `agent_id_module.hlil.txt`)

"Source" says where the bytes behind each BN line come from:
**T** = transcribed from the article's hex dumps (real bytes);
**R** = reconstructed tail (instructions 25-75). Its APIs, constants and strings are real, from the
transcribed tables, but register choice and ordering are inferred. Agreement on R lines is therefore
partly by construction. The T lines and the tables are the independent evidence.

| Article (line) | Binary Ninja HLIL | Source | Notes |
| --- | --- | --- | --- |
| 29 `GetCommandLineA()` | `char* rv_13 = GetCommandLineA();` | T | same |
| 30 `lstrlenA(commandline)` | `int32_t dwDataLen = lstrlenA(rv_13);` | T | same; BN names the var from its later use in CryptHashData |
| 32 `char hostname[256]` (stack) | `wchar16* r4 = vm_alloc(0x200);` | T | real module heap-allocates a **WCHAR**[256] (0x200 bytes) |
| 34 `hostname_length = 255` | `uint32_t* nSize = vm_alloc(4); *nSize = 0xff;` | T | same value; the VM has no address-of, so it allocates a DWORD |
| 36 `GetComputerNameA(...)` | `GetComputerNameW(r4, nSize);` | T | **article simplified A ← W** |
| (none) | `int32_t cchWideChar = lstrlenW(r4);` | T | real code measures the wide string |
| 38 `"USERNAME"` literal | `vm_alloc(0x14); __builtin_memcpy(lpName, "USERNAME", 0x12);` | T/R | built one WCHAR at a time (U..A transcribed, M/E/NUL reconstructed); BN folds it back into one copy. It is really `L"USERNAME"` |
| 38 `GetEnvironmentVariableA(..., 255)` | `GetEnvironmentVariableW(lpName, r22, 0xff);` | R | **A ← W**; 255 is constant #15 (real) |
| 39 `strlen(username)` | `lstrlenW(r22)` | R | |
| (none) | 2× `WideCharToMultiByte(0xfde9 /*CP_UTF8*/, 0, ..., 0x200, nullptr, nullptr)` | R | not in article; the API name, signature and CP_UTF8 constant are in the real tables |
| 44 `CryptAcquireContextA(&provider, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)` | `CryptAcquireContextA(phProv, nullptr, nullptr, 1, 0xf0000000);` | R | same (1 = PROV_RSA_FULL, 0xF0000000 = CRYPT_VERIFYCONTEXT) |
| 45 `CryptCreateHash(provider, CALG_MD5, 0, 0, &hash)` | `CryptCreateHash(hProv, 0x8003, 0, 0, phHash);` | R | same (0x8003 = CALG_MD5) |
| 47-49 `CryptHashData` × 3 (cmdline, hostname, username) | same three calls, same order | R | BN's hostname/username buffers are the UTF-8 copies |
| 51-52 `BYTE digest[16]; digest_bytes = sizeof(digest)` | `uint8_t* pbData = vm_alloc(0x10); *pdwDataLen = 0x10;` | R | same |
| 54 `CryptGetHashParam(hash, HP_HASHVAL, digest, &digest_bytes, 0)` | `CryptGetHashParam(hHash, 2, pbData, pdwDataLen, 0);` | R | same (2 = HP_HASHVAL) |
| 55-56 destroy / release | `CryptDestroyHash(hHash); CryptReleaseContext(hProv, 0);` | R | same |
| 58 `VM_UPLOAD_BYTES("agent_id", digest, 4)` | `vm_upload_bytes("agent_id", pbData, 4);` | R | same |
| 59-60 uploads of hostname / username | `vm_upload_bytes("computer_name", r30, rv_2);` etc. | R | same keys |
| 62 `return 0` | `return 0;` | R | same |

## Where they differ, and why

* **ANSI vs wide APIs.** The real module calls GetComputerNameW / GetEnvironmentVariableW / lstrlenW
  and converts to UTF-8 with WideCharToMultiByte. The article says some API calls were "changed for
  clarity". The bytes settle which ones.
* **Stack arrays vs `vm_alloc`.** The VM has no address-of operator, so every out-parameter
  (`&hostname_length`, `&provider`, `&hash`, `&digest_bytes`) is a heap allocation read back with
  `READ_MEM`. BN shows this as written; a human writes `&var`.
* **Named constants.** BN prints `0x8003`, `0xf0000000`, `2`, `0xfde9`, `1` where the article writes
  CALG_MD5, CRYPT_VERIFYCONTEXT and so on. The type library prototypes use plain `uint32_t`, so there are
  no enums to apply.
* **Variable names.** BN's names come from API parameter names (`phProv`, `hHash`, `pdwDataLen`) or
  VM registers (`r30`, `rv_2`).
