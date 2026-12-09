# Technical lookup of BYFRON...

---

## 1. Binary Profile, Threat Model, and Defensive Objectives

### 1.1 Static Profile and Non-Packing Confirmation

| Section | Virtual Address | Virtual Size | Raw Size | Raw Offset | Protection | Entropy (bits/byte) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `.data` | `0x10000` | `0x3fc16` | `0x3fe00` | `0x400` | `RW-` | 0.1841 |
| `.fptable` | `0x50000` | `0x100` | `0x200` | `0x40200` | `RW-` | -0.0000 |
| `.byfron` | `0x60000` | `0xedf376` | `0xedf400` | `0x40400` | `R-X` | 6.7755 |
| `.rdata` | `0xf40000` | `0x1e4814` | `0x1e4a00` | `0xf1f800` | `R--` | 5.8642 |
| `.rsrc` | `0x1130000` | `0x6ff8` | `0x7000` | `0x1104200` | `R--` | 7.9920 |
| `.reloc` | `0x1140000` | `0x6ec8` | `0x7000` | `0x110b200` | `R--` | 5.4515 |

### 1.2 Attacker Primitives Targeted by `loader.dll`

Every verified subsystem inside `loader.dll` counters specific user-mode tampering vectors directed at `RobloxPlayerBeta.exe` or the security library itself:
1. **Host Image and Module Tampering:** Inline patching of game `.text` pages, unsigned DLL mapping, manual mapping outside `InLoadOrderModuleList`, and certificate stripping.
2. **Syscall Return and API Interception:** Process-wide `ProcessInstrumentationCallback` monitors, `ntdll.dll` IAT/inline hooks, debugger attach routines (`DbgUiRemoteBreakin`), and single-step trace flags.
3. **Internal State Manipulation:** Modifying resolved API pointers inside `.fptable`, corrupting initialization state flags in `.data`, or stripping hardware debug registers used as self-protection traps.
4. **Offline / Synthetic Environment Execution:** Emulators, hypervisors with broken `CS = 0x23` or `MOV SS` semantics, synthetic `KUSER_SHARED_DATA` pages, and inconsistent NT system information tables.

---

## 2. Game-Process, Module, and Memory Integrity Architecture

### 2.1 Functional Map of the 15 Largest `.pdata` Megafunctions

The PE exception directory registers `1,810` `RUNTIME_FUNCTION` ranges (`0x6e1c0..0xf3f362`). Correlating static signatures (`PE\0\0`, `0x7ffe02d4`, `FNV-1a`, `syscall`, `cpuid`, `xgetbv`) with runtime traces reveals specialization across all 15 largest functions (Table 2).

| Rank | Function Range | Size (bytes) | Entropy | Shared Handler | `syscall` | `int 2e` | `cpuid` | `rdtsc` | TF-Clear | `gs:` | FNV | `PE\0\0` | Dynamic Calls |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `0x7ac70..0x2cca02` | 2,432,402 | 6.5390 | `0x90cef0` | 86 | 1 | 6 | 64 | 205 | 252 | 0 | 48 | 0 |
| 2 | `0x34b6a0..0x57b834` | 2,294,164 | 6.7500 | `0x90cef0` | 1086 | 7 | 387 | 738 | 849 | 1393 | 0 | 0 | 0 |
| 3 | `0x5b5c20..0x711a28` | 1,424,904 | 6.5083 | `0x90cef0` | 563 | 3 | 28 | 377 | 349 | 891 | 0 | 4 | 120 |
| 4 | `0xb75d30..0xc7ad7a` | 1,069,130 | 6.6768 | `0x90cef0` | 429 | 3 | 0 | 340 | 904 | 207 | 0 | 0 | 0 |
| 5 | `0xda3c50..0xe0fb69` | 442,137 | 6.7084 | `0x90cef0` | 121 | 0 | 0 | 108 | 113 | 176 | 0 | 0 | 0 |
| 6 | `0x7f95a0..0x85af97` | 399,863 | 6.7562 | `0x90cef0` | 256 | 0 | 3 | 240 | 186 | 82 | 1 | 0 | 0 |
| 7 | `0xa3b910..0xa98c88` | 381,816 | 6.4501 | `0x90cef0` | 4 | 0 | 1 | 9 | 0 | 4 | 21 | 0 | 0 |
| 8 | `0x899330..0x8e9be5` | 329,909 | 6.8436 | `0x90cef0` | 215 | 1 | 0 | 174 | 175 | 302 | 0 | 0 | 0 |
| 9 | `0x9136b0..0x954918` | 266,856 | 6.6385 | `0x90cef0` | 90 | 0 | 1 | 58 | 61 | 255 | 0 | 0 | 0 |
| 10 | `0x779680..0x7b9266` | 261,094 | 6.6605 | `0x90cef0` | 116 | 0 | 0 | 103 | 76 | 6 | 0 | 0 | 0 |
| 11 | `0xd3d470..0xd73560` | 221,424 | 6.6557 | `0x90cef0` | 54 | 1 | 0 | 40 | 38 | 208 | 0 | 0 | 0 |
| 12 | `0xb18420..0xb4bf48` | 211,752 | 5.8524 | `None` | 0 | 1 | 0 | 0 | 2 | 1 | 0 | 1 | 0 |
| 13 | `0x95ce70..0x98dd1e` | 200,366 | 6.3833 | `0x90cef0` | 1 | 0 | 0 | 5 | 6 | 18 | 0 | 0 | 0 |
| 14 | `0x729600..0x759cda` | 198,362 | 6.0597 | `0x90cef0` | 16 | 2 | 0 | 12 | 8 | 0 | 0 | 0 | 3 |
| 15 | `0xd76b00..0xda16e8` | 175,080 | 6.7808 | `None` | 108 | 1 | 0 | 104 | 126 | 1 | 0 | 0 | 0 |

Attributed engineering responsibilities:
- **Megafunction #1 (`0x7ac70..0x2cca02`, 2,432,402 bytes, `H=6.5390`):** Primary Host PE Header, Authenticode DataDirectory[4], and Module Integrity Engine (48 of 62 PE\0\0 checks). Unwind descriptor `0x7ac70` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push rsi; push rbx; push rdi`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #2 (`0x34b6a0..0x57b834`, 2,294,164 bytes, `H=6.7500`):** Core Memory-Descriptor Bitfield Extractor, Hardware/Hypervisor Interrogation, Watchpoint Reader (Dr0=0x180014d60), and Syscall Engine (1,086 syscalls, 387 cpuid). Unwind descriptor `0x34b6a0` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push r14; push r12; push rbx`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #3 (`0x5b5c20..0x711a28`, 1,424,904 bytes, `H=6.5083`):** Active Initialization Monolith: CRT Setup, 16-DLL Pinning, 32-Leaf CPUID Matrix, Dual ThreadHide Honeypots, ntdll Patching, ProcessInstrumentationCallback Clearing, Firmware Validation, and UTF-16 Scanner. Unwind descriptor `0x5b5c20` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push r14; push r13; push r12`. Runtime APIs traced inside range: LoadLibraryExA x16, LdrAddRefDll x16, NtQuerySystemInformation x10, NtSetInformationProcess x8, NtProtectVirtualMemory x8, NtSetInformationThread x3.
- **Megafunction #4 (`0xb75d30..0xc7ad7a`, 1,069,130 bytes, `H=6.6768`):** High-Density Trap-Flag Stripping and Extended-State (XGETBV) Defense Shield (904 Trap-Flag masks, 429 syscalls). Unwind descriptor `0xb75d30` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push r13; push r14; push r15`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #5 (`0xda3c50..0xe0fb69`, 442,137 bytes, `H=6.7084`):** Post-Initialization Runtime Monitor and Kernel Query Matrix Handler (121 syscalls, 176 gs: reads). Unwind descriptor `0xda3c50` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push rsi; push rbx; push r15`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #6 (`0x7f95a0..0x85af97`, 399,863 bytes, `H=6.7562`):** Direct Syscall Multiplexer paired with Standalone Byte-Wise FNV-1a Hash Loop (`0x81d2f8`) and Instrumentation Callback Reset (`0x7e911f`/`0x7e92d6`). Unwind descriptor `0x7f95a0` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push rsi; push rbx; push r15`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #7 (`0xa3b910..0xa98c88`, 381,816 bytes, `H=6.4501`):** Dedicated Unrolled 4-Byte FNV-1a Hashing and ChaCha20 Key-Constant Consumer (`0xa40aa4`, 21 of 22 FNV-1a prime sites). Unwind descriptor `0xa3b910` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push r15; push rbx; push r12`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #8 (`0x899330..0x8e9be5`, 329,909 bytes, `H=6.8436`):** Direct Syscall Verification and Segment Context Guard Block (215 syscalls, 302 gs: reads). Unwind descriptor `0x899330` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push r13; push r15; push rbx`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #9 (`0x9136b0..0x954918`, 266,856 bytes, `H=6.6385`):** Fatal Tamper Telemetry, Token Query (`0x2f`), Context Capture, Hard Error (`0x50000018`), and Temp Crash-Dump Dispatcher. Unwind descriptor `0x9136b0` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push r13; push r15; push r14`. Runtime APIs traced inside range: NtOpenProcessToken x1, NtQueryInformationToken x1, NtClose x1, RtlCaptureContext x1, NtRaiseHardError x1, GetTempPathW x1.
- **Megafunction #10 (`0x779680..0x7b9266`, 261,094 bytes, `H=6.6605`):** Mid-Band Obfuscated Syscall Dispatcher and Timing Mixer (116 syscalls, 103 rdtsc). Unwind descriptor `0x779680` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push rsi; push r13; push rdi`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #11 (`0xd3d470..0xd73560`, 221,424 bytes, `H=6.6557`):** TEB/PEB Segment Pointer Validator and Legacy Syscall Fallback Block (208 gs: reads, 54 syscalls). Unwind descriptor `0xd3d470` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push rbx; push rdi; push rsi`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #12 (`0xb18420..0xb4bf48`, 211,752 bytes, `H=5.8524`):** Low-Entropy Constant Dispatch Table paired with PE Header Validation (`0xb18420`, entropy 5.8524). Unwind descriptor `0xb18420` declares handler `None` (flags `0x0`). Entry sequence: `push r12; push rbp; push r15; push rdi`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #13 (`0x95ce70..0x98dd1e`, 200,366 bytes, `H=6.3833`):** Auxiliary State Transition Stub and Exception Guard Wrapper (200.3 KB). Unwind descriptor `0x95ce70` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push rbx; push r15; push r12`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).
- **Megafunction #14 (`0x729600..0x759cda`, 198,362 bytes, `H=6.0597`):** Systematic OS Information-Class Sweep Engine executing 424 Continuous System, Process, and Thread Class Queries plus Instrumentation Callback Clearing (`0x74a480`). Unwind descriptor `0x729600` declares handler `0x90cef0` (flags `0x3`). Entry sequence: `push rbp; push r12; push r13; push rdi`. Runtime APIs traced inside range: NtQuerySystemInformation x248, NtQueryInformationProcess x116, NtQueryInformationThread x60.
- **Megafunction #15 (`0xd76b00..0xda16e8`, 175,080 bytes, `H=6.7808`):** Standalone Syscall and Trap-Flag Shield Unit without Shared Handler `0x90cef0` (108 syscalls, 126 TF masks). Unwind descriptor `0xd76b00` declares handler `None` (flags `0x0`). Entry sequence: `push r12; push r14; push rbp; push rdi`. Runtime APIs traced inside range: None reached prior to v30 stop (unverified runtime entry).

### 2.2 Inline PE, Section, and Authenticode `WIN_CERTIFICATE` Verification (`#1` `0x7ac70..0x2cca02`)

Static binary scanning locates `62` explicit `PE\0\0` (`0x4550`) checks across `.byfron`, with `48` concentrated directly inside Megafunction `#1` (`0x7ac70..0x2cca02`) alongside `23` `MZ` (`0x5a4d`) comparisons. Rather than delegating module trust checks purely to external Windows WinVerifyTrust calls (which can be hooked in ring 3), `#1` parses mapped PE headers and embedded Authenticode security directories inline. Disassembly at `0x180086d50..0x180086e6c` reveals exact structure offset validation against module base `[rbp + 0x1468]` and mapped/file size `[rbp + 0x12f0]`:

```x86asm
0x180086d50: xor eax, dword ptr [rax]
0x180086d52: movabs r11, 0xa44d0d52b9bca9f
0x180086d5c: mov qword ptr [rbp + 0x1a8], r11
0x180086d63: cmp rax, -1
0x180086d67: je 0x180095e46
0x180086d6d: mov ebx, dword ptr [rbp + 0x1350]
0x180086d73: mov r10d, ebx
0x180086d76: not r10d
0x180086d79: rol r10d, 0x1c
0x180086d7d: imul r10d, r10d, 0xed04c147
0x180086d84: test r10d, r10d
0x180086d87: jne 0x1801139de
0x180086d8d: mov r10w, 0x2677
0x180086d92: imul r10d, r10d, 0x65e7
0x180086d99: mov rcx, qword ptr [rbp + 0x1468]
0x180086da0: test rcx, rcx
0x180086da3: sete dl
0x180086da6: mov rax, qword ptr [rbp + 0x1418]
0x180086dad: mov r8d, eax
0x180086db0: xor r8d, r10d
0x180086db3: imul r10d, r8d, 0xffffa305
0x180086dba: sub r10d, ebx
0x180086dbd: movzx r8d, r10w
0x180086dc1: cmp qword ptr [rbp + 0x12f0], r8
0x180086dc8: setb r10b
0x180086dcc: or r10b, dl
0x180086dcf: mov r13d, 1
0x180086dd5: jne 0x1801139ca
0x180086ddb: cmp word ptr [rcx], 0x5a4d
0x180086de0: jne 0x1801139ca
0x180086de6: mov r10d, dword ptr [rcx + 0x3c]
0x180086dea: cmp dword ptr [r10 + rcx], 0x4550
0x180086df2: jne 0x1801139ca
0x180086df8: mov r13d, 2
0x180086dfe: mov rax, qword ptr [rbp + 0x1468]
0x180086e05: cmp dword ptr [rax + r10 + 0x84], 4
0x180086e0e: jb 0x1801139ca
0x180086e14: mov r9d, dword ptr [rax + r10 + 0xa8]
0x180086e1c: test r9, r9
0x180086e1f: je 0x1801139ca
0x180086e25: mov r10d, dword ptr [rax + r10 + 0xac]
0x180086e2d: test r10, r10
0x180086e30: je 0x1801139ca
0x180086e36: lea rax, [r9 + r10]
0x180086e3a: mov r13d, 3
0x180086e40: cmp rax, qword ptr [rbp + 0x12f0]
0x180086e47: ja 0x1801139ca
0x180086e4d: cmp r10d, 8
0x180086e51: jb 0x1801139ca
0x180086e57: mov rcx, qword ptr [rbp + 0x1468]
0x180086e5e: mov r8d, dword ptr [r9 + rcx]
0x180086e62: cmp r8d, 8
0x180086e66: setb dl
0x180086e69: cmp r8d, r10d
0x180086e6c: seta r10b
```

Inspecting every offset checked between `0x180086ddb` and `0x180086e6c`:
- `[rcx]` checked equal to `0x5a4d` (`IMAGE_DOS_SIGNATURE` `'MZ'`), error tracking code `r13d = 1` if null pointer, size bound violated, or signature invalid.
- `[rcx + 0x3c]` loads `e_lfanew` (`r10d`), and `[rcx + r10]` is checked equal to `0x4550` (`IMAGE_NT_SIGNATURE` `'PE\0\0'`).
- `[rax + r10 + 0x84]` is compared with `4` (`OptionalHeader.NumberOfRvaAndSizes >= 4` for 64-bit `IMAGE_NT_HEADERS64`, setting `r13d = 2`).
- `[rax + r10 + 0xa8]` (`DataDirectory[4].VirtualAddress`, i.e., `IMAGE_DIRECTORY_ENTRY_SECURITY`) and `[rax + r10 + 0xac]` (`DataDirectory[4].Size`) are both required to be non-zero (`test r9, r9`, `test r10, r10`).
- `[r9 + r10]` is bounds-checked against total image size `[rbp + 0x12f0]`, `DataDirectory[4].Size >= 8`, and `WIN_CERTIFICATE.dwLength` (`[rcx + r9]`) must satisfy `8 <= dwLength <= DataDirectory[4].Size` (`setb dl`, `seta r10b`).

Reconstructed C validation logic from `0x180086d99..0x180086e6c`:
```c
int verify_module_authenticode_bounds(const uint8_t* base, uint64_t file_size, uint32_t* err_tag) {
    if (base == NULL || file_size < sizeof_dos_hdr) {
        *err_tag = 1;
        return 0;
    }
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
    if (dos->e_magic not_eq 0x5A4D) {
        *err_tag = 1;
        return 0;
    }
    const uint8_t* nt = base + dos->e_lfanew;
    if (*(const uint32_t*)nt not_eq 0x00004550) {
        *err_tag = 1;
        return 0;
    }
    *err_tag = 2;
    if (*(const uint32_t*)(nt + 0x84) < 4) {
        return 0;
    }
    uint32_t sec_off  = *(const uint32_t*)(nt + 0xA8); // IMAGE_DIRECTORY_ENTRY_SECURITY
    uint32_t sec_size = *(const uint32_t*)(nt + 0xAC);
    if (sec_off == 0 || sec_size == 0) {
        return 0;
    }
    *err_tag = 3;
    if ((uint64_t)sec_off + sec_size > file_size || sec_size < 8) {
        return 0;
    }
    uint32_t cert_len = *(const uint32_t*)(base + sec_off); // WIN_CERTIFICATE.dwLength
    if (cert_len < 8 || cert_len > sec_size) {
        return 0;
    }
    return 1;
}
```
This inline parser prevents an adversary from stripping `DataDirectory[4]` or forging out-of-bounds PKCS#7 lengths in memory before trusting a module's code sections or exports. Complementing `#1`, `loader.dll` preloads and `LdrAddRefDll(0x1)`-pins seven Windows cryptography DLLs (`crypt32.dll`, `bcrypt.dll`, `ncrypt.dll`, `cryptsp.dll`, `gpapi.dll`, `cryptnet.dll`, `cryptbase.dll`) plus three symbol/module inspection DLLs (`dbghelp.dll`, `psapi.dll`, `imagehlp.dll`) at startup (`0x5b6390..0x5bc5be`), ensuring full PKCS#7 chain validation and symbol walking primitives remain resident and un-unloadable. Note that live invocation of the `#1` verification loop across all 48 sites requires host module context after `DllMain` (`unverified` runtime loop cadence).

### 2.3 Virtual Memory Flags, Section Protection Checks, and `#2` 64-Bit Bitfield Extraction

Across `.byfron`, Capstone instruction decoding confirms heavy manipulation of PE executable-section characteristics (`0x20000000` `IMAGE_SCN_MEM_EXECUTE`, `689` raw pattern occurrences; `0x60000020` `IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE`) and immutable-section / protection constants (`0x00400000` `SEC_NO_CHANGE` / `PAGE_TARGETS_NO_UPDATE`, `492` raw pattern occurrences) concentrated heavily in Megafunction `#2` (`0x34b6a0..0x57b834`). Host Windows `ntdll.dll` SSNs mapped statically for memory-integrity services (`NtQueryVirtualMemory = 0x23`, `NtProtectVirtualMemory = 0x50`, `NtCreateSection = 0x4a`, `NtMapViewOfSection = 0x28`, `NtUnmapViewOfSection = 0x2a`, `NtReadVirtualMemory = 0x3f`, `NtFlushInstructionCache = 0xeb`, `NtQuerySection = 0x51`) match direct `syscall` dispatch infrastructure distributed inside `#2` (`1,086` syscalls) and `#4` (`429` syscalls).

Closer inspection inside Megafunction `#2` (`0x18034f4d5..0x18034f674` and `0x18035052f..0x1803505af`) uncovers dense 64-bit descriptor bitfield extraction over a `uint64_t` value held in `rdx`/`r10`:

```x86asm
0x18034f4d5: mov r8d, edx
0x18034f4d8: shr r8d, 0xc
0x18034f4e3: mov r8d, edx
0x18034f4e6: shr r8d, 0x10
0x18034f4ea: and r8d, 0x40
0x18034f4f5: mov rsi, rdx
0x18034f4f8: shr rsi, 0x17
0x18034f4fc: mov r8, rdx
0x18034f4ff: shr r8, 0x1a
0x18034f503: and r8d, 0x20000
0x18034f511: mov rdi, rdx
0x18034f514: shr rdi, 0x22
0x18034f57f: mov r15, rdx
0x18034f582: shr r15, 0x1f
0x18034f586: and r15d, 0x400000
0x18034f58d: mov rcx, rdx
0x18034f590: shr rcx, 0x1b
0x18034f594: and ecx, 0x40000
0x18034f5d5: mov r14, rdx
0x18034f5d8: shr r14, 0xe
0x18034f5dc: mov r11d, r14d
0x18034f5df: and r11d, 0x20
0x18034f5f8: and r14d, 0x10
0x18034f603: and eax, 0x18000000
0x18034f60f: and edi, 0x20000000
```

And in the adjacent block at `0x18035052f`:
```x86asm
0x18035052f: mov rcx, r10
0x180350532: shr rcx, 0x1e
0x180350536: ror edx, 1
0x180350538: and ecx, 0x20000000
0x18035053e: mov qword ptr [rbp + 0x5f0], r10
0x180350545: mov r8, r10
0x180350548: shr r8, 0x1f
0x1803505af: mov r10, qword ptr gs:[r11]
```

Reconstructing the exact bit masks applied to `uint64_t val = rdx` yields an isolated bit-permutation/flag-packing sequence extracting non-contiguous bit lanes (`bit 0`, `bit 2`, `bit 4`, `bit 7`, `bit 11`, `bit 18`, `bit 19` from `(rdx >> 14) & 0x20`, `bit 22`, `(rdx >> 31) & 0x400000` = `bit 53`, and `(r10 >> 30) & 0x20000000` = `bit 59`). While static analysis proves `#2` performs this 64-bit descriptor extraction alongside `NtQueryVirtualMemory`-adjacent syscalls (`#2` contains `1,086` `syscall` instructions and reads `0x180014d60`), exact attribution of whether `rdx` holds a packed internal tamper descriptor, a page-table attribute word, or `MEMORY_WORKING_SET_EX_BLOCK.VirtualAttributes` from runtime execution requires live post-initialization execution of `#2` and remains `unverified`.

| Static Flag Pattern | Sample RVA | Verified Instruction | Enclosing `.pdata` Function |
| :--- | :--- | :--- | :--- |
| `IMAGE_SCN_CNT_CODE_EXEC_0x60000020` | `0x94e57e` | `movabs r10, 0x600000206ae7feb0` | `0x9136b0` |
| `IMAGE_SCN_CNT_CODE_EXEC_0x60000020` | `0xdcdca4` | `mov dword ptr [rbx + rcx + 0x3c], 0x60000020` | `0xda3c50` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x7216b` | `test edi, 0x20000000` | `0x6f060` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x1ac065` | `movabs rax, 0x200000009db070cd` | `0x7ac70` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x32f6f7` | `movabs eax, dword ptr [0x20000000011db849]` | `0x329630` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x34f60f` | `and edi, 0x20000000` | `0x34b6a0` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x350538` | `and ecx, 0x20000000` | `0x34b6a0` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x350607` | `and ecx, 0x20000000` | `0x34b6a0` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x35193d` | `and eax, 0x20000000` | `0x34b6a0` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x3535c3` | `and ebx, 0x20000000` | `0x34b6a0` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x356017` | `and ecx, 0x20000000` | `0x34b6a0` |
| `IMAGE_SCN_MEM_EXECUTE_0x20000000` | `0x36da44` | `movabs r10, 0x2000000000000000` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x72285` | `push 0x400000` | `0x6f060` |
| `SEC_NO_CHANGE_0x00400000` | `0x754fc` | `test ecx, 0x400000` | `0x6f060` |
| `SEC_NO_CHANGE_0x00400000` | `0x34ba7b` | `add byte ptr [rax + 0x400000], al` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x34dcae` | `movabs r9, 0x40000008000001` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x34f587` | `and edi, 0x400000` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x35507f` | `and ecx, 0x400000` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x35617b` | `and ebx, 0x400000` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x3651ac` | `add byte ptr [rax + 0x400000], al` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x36549a` | `movabs r14, 0x40000008000001` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x36806a` | `and eax, 0x400000` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x36a142` | `movabs rcx, 0x40000008000001` | `0x34b6a0` |
| `SEC_NO_CHANGE_0x00400000` | `0x38263b` | `and ecx, 0x400000` | `0x34b6a0` |

---

## 3. `ProcessInstrumentationCallback` (`0x28`), Salted Direct Syscalls, and Non-Deterministic Execution

### 3.1 Empirical `ProcessInstrumentationCallback` (`0x28`) Clearing Protocol (`iterations 19 through 30`)

On 64-bit Windows, setting `ProcessInstrumentationCallback` (`NtSetInformationProcess` class `0x28`) registers or removes a kernel-to-user callback invoked upon every system call return (`R10` holds return RIP, `RAX` holds `NTSTATUS`). Calibrated runtime inspection (iterations 19 through 30) of the 16-byte `PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION` structure (`struct { uint32_t Version; uint32_t Reserved; uint64_t Callback; }`) at `r8` is that **every single executed `0x28` call inside `DllMain` clears the process callback to `NULL`** (`Version = 0`, `Reserved = 0`, `Callback = 0x0`) rather than registering a monitoring handler (Table 3).

| Trace Index | Caller RVA | Struct `Version` | Struct `Reserved` | Struct `Callback` VA | `Callback` RVA | Emulated Security Context |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 223 | `0x60c8f8` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |
| 225 | `0x60df2d` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |
| 227 | `0x60cc84` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |
| 229 | `0x60df2d` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |
| 231 | `0x60d1be` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |
| 233 | `0x60df2d` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |
| 235 | `0x60d682` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |
| 237 | `0x60eacf` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |
| 1647 | `0x74a480` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |
| 1674 | `0x7e95b6` | 0 | 0 | `0x0` | `0x0` | Cleared before sensitive ntdll or section checks |

Inspecting the execution order isolates two distinct defensive purposes for resetting `ProcessInstrumentationCallback` to `0x0`:
1. **Bracketing Self-Initiated `ntdll.dll` Modifications (`0x60c8f8..0x60ee07`):** Before and after each `NtProtectVirtualMemory` syscall unprotecting (`0x40`) and re-locking (`0x20`) `ntdll:DbgUiRemoteBreakin`, `ntdll:DbgBreakPoint`, `ntdll:DbgUserBreakPoint`, and `ntdll:RtlpQueryProcessDebugInformationRemote` with `0xC3`, `loader.dll` calls `NtSetInformationProcess(-1, 0x28, &{0, 0, NULL}, 16)`. Clearing any pre-existing external callback prevents an external instrumentation monitor or debugger-injected monitor from trapping or auditing `NtProtectVirtualMemory` syscall returns targeting `ntdll.dll`.
2. **Pre-Section and OS-Sweep Sanitation (`0x74a480`, `0x7e911f`/`0x7e92d6`):** Inside Megafunction `#14` (`0x74a480`) and `#6` (`0x7e911f` / `0x7e92d6`, immediately between `NtMapViewOfSection` and `NtUnmapViewOfSection` around the 32-bit `CS=0x23` trampoline), `loader.dll` re-clears class `0x28` to `0x0`, guaranteeing no external `KiSystemServiceExit` hook intercepts memory view mappings or compatibility-mode fault checks.

### 3.2 Cloned Syscall-Stub Randomization Across Identical Runs (iterations 19 through 30)

Cross-comparing telemetry logs across execution iterations iterations 19 through 30 reveals runtime polymorphism in control-flow dispatch: identical initialization runs execute structurally duplicated anti-tamper blocks at different `.byfron` RVAs depending on low-order bits of `GetSystemTimeAsFileTime`, `QueryPerformanceCounter`, and allocated heap pointers:
- In iteration 19, the negative `len = 4` `ThreadHideFromDebugger` probe fired from caller RVA `0x608717` and the `#6` instrumentation clear fired from `0x7e911f`, finishing `DllMain` at `0x180932f80`.
- In iteration 20, the identical negative `len = 4` probe selected cloned stub `0x60818e`, and the `ntdll:RtlpQueryProcessDebugInformationRemote` `NtProtectVirtualMemory` restore transitioned from `0x60ee07`/`0x60f0f4` to `0x60eacf`/`0x60f45f`.
- In iteration 21, the `#6` `0x28` reset fired from cloned stub `0x7e92d6` instead of `0x7e911f`, and the initial `0x28` clearing began at `0x60cc84` instead of `0x60c8f8`.
- In iterations 22 through 30, extended emulation unlocked `PEB->Ldr` module hashing, `EnumDisplayDevicesW`, GPU PnP / EDID registry queries, dual-tier hardware debug register arming, `int 3` SEH unwind traps, and the `#9` `MiniDumpWriteDump` crash-telemetry pipeline.
Because `loader.dll` replicates equivalent syscall stubs at randomized offsets inside `#3` and `#6`, static breakpoints on a single syscall site cannot reliably cover all execution paths across launches.

### 3.3 Spatial Syscall Distribution and Upper-Bit SSN Salting (`bit 12 == 0`)

Statically, `.byfron` embeds `5,211` `syscall` (`0f 05`) and `36` legacy `int 2e` (`cd 2e`) instructions across every 1-MB interval (Table 4).

| `.byfron` RVA Window | `syscall` (`0f 05`) Count | `int 2e` (`cd 2e`) Count |
| :--- | :--- | :--- |
| `0x000000-0x100000` | 67 | 0 |
| `0x100000-0x200000` | 4 | 0 |
| `0x200000-0x300000` | 22 | 1 |
| `0x300000-0x400000` | 486 | 2 |
| `0x400000-0x500000` | 366 | 2 |
| `0x500000-0x600000` | 381 | 8 |
| `0x600000-0x700000` | 539 | 0 |
| `0x700000-0x800000` | 434 | 4 |
| `0x800000-0x900000` | 577 | 1 |
| `0x900000-0xa00000` | 316 | 1 |
| `0xa00000-0xb00000` | 400 | 3 |
| `0xb00000-0xc00000` | 307 | 4 |
| `0xc00000-0xd00000` | 461 | 3 |
| `0xd00000-0xe00000` | 336 | 4 |
| `0xe00000-0xf00000` | 469 | 2 |
| `0xf00000-0x1000000` | 46 | 1 |

Across all `496` direct syscalls recorded dynamically in iteration 30 (Table 5), `100%` loaded random non-zero upper noise into bits `EAX[31:13]` while preserving `bit 12 == 0` (the Windows `ntoskrnl` vs `win32k` SSDT table bit) and valid OS ordinals in `EAX[11:0]`. Representative assembly at `0x18060c8f8` and `0x1807e911f` loads precomputed table entries from `[reg + offset]` directly into `EAX` before invoking `syscall`, defeating hook engines that compare `RAX` directly against bare SSN constants.

| NT Kernel Service | Masked SSN | Executed Count (iteration 30) | Sample Salted Raw `EAX` Values |
| :--- | :--- | :--- | :--- |
| `ntdll.dll:NtQuerySystemInformation` | `0x36` | 258 | `0x8b510036` |
| `ntdll.dll:NtQueryInformationProcess` | `0x19` | 118 | `0x8e11c019` |
| `ntdll.dll:NtQueryInformationThread` | `0x25` | 62 | `0x7ef04025` |
| `ntdll.dll:NtSetInformationProcess` | `0x1c` | 11 | `0x3300401c` |
| `ntdll.dll:NtProtectVirtualMemory` | `0x50` | 8 | `0xd3d80050` |
| `ntdll.dll:NtClose` | `0xf` | 7 | `0xf806000f` |
| `ntdll.dll:NtSetInformationThread` | `0xd` | 5 | `0x6c55400d` |
| `ntdll.dll:NtGetContextThread` | `0xf3` | 2 | `0x580c80f3` |
| `ntdll.dll:NtSetContextThread` | `0x18d` | 2 | `0xaff0418d` |
| `ntdll.dll:NtOpenKey` | `0x12` | 2 | `0x3a8f0012` |
| `ntdll.dll:NtEnumerateKey` | `0x32` | 2 | `0x2f948032` |
| `ntdll.dll:NtQueryValueKey` | `0x17` | 2 | `0x8ff24017` |
| `ntdll.dll:NtOpenProcessToken` | `0x129` | 2 | `0xc612c129` |
| `ntdll.dll:NtQueryInformationToken` | `0x21` | 2 | `0x8f8e8021` |
| `ntdll.dll:NtRaiseHardError` | `0x169` | 2 | `0x48bb4169` |
| `ntdll.dll:NtAllocateVirtualMemory` | `0x18` | 1 | `0x4a4a4018` |
| `ntdll.dll:NtFreeVirtualMemory` | `0x1e` | 1 | `0x1aab401e` |
| `ntdll.dll:NtDuplicateObject` | `0x3c` | 1 | `0x66a3803c` |
| `ntdll.dll:NtOpenMutant` | `0x125` | 1 | `0xdfab8125` |
| `ntdll.dll:NtCreateSection` | `0x4a` | 1 | `0x564e404a` |
| `ntdll.dll:NtMapViewOfSection` | `0x28` | 1 | `0x81288028` |
| `ntdll.dll:NtUnmapViewOfSection` | `0x2a` | 1 | `0xe7e4802a` |
| `ntdll.dll:NtOpenFile` | `0x33` | 1 | `0xd8154033` |
| `ntdll.dll:NtFsControlFile` | `0x39` | 1 | `0x9ad4c039` |
| `ntdll.dll:NtCreateFile` | `0x55` | 1 | `0x8cbc4055` |
| `ntdll.dll:NtTerminateProcess` | `0x2c` | 1 | `0xc5b0c02c` |

---

## 4. Hardware Watchpoint (`Dr0 = 0x180014d60`), `.data` Mutation State, `.fptable` Hardening, and Shared SEH (`0x18090cef0`)

### 4.1 `.data+0x4d60` State Structure Protected by Hardware Watchpoint `Dr0`

Comparing `loader.dll` disk `.data` (`0x10000..0x4fc16`) against post-initialization memory detects `527` distinct dirty byte runs totaling `16,864` modified bytes (`6.46%` of `.data`). One critical `48`-byte span starting at `.data+0x4d60` (`0x180014d60`) begins zero-initialized on disk and receives masked telemetry state during `DllMain`:

- **On-Disk Bytes (`0x14d60..0x14d90`):** `000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`
- **Post-Init Memory (`0x14d60..0x14d90`):** `000000001800453c1e0014273cc0b402bec1af03194043ac280081b906809d0d2f81c1422c80c036ce8162cf17005eaf`

Immediately following the compatibility-mode section test, `loader.dll` reads thread context via `NtGetContextThread(-2)` (`0xe9c394`) and writes hardware debug registers via `NtSetContextThread(-2)` (`0xe9ccb2`) with **`Dr0 = 0x180014d60`**, `Dr1..Dr3 = 0x0`, and **`Dr7 = 0x70003`**:

```x86asm
0x180e9c3c0: imul ecx, r9d
0x180e9c3c4: mov dword ptr [rsp + 0x530], ecx
0x180e9c3cb: mov ecx, dword ptr [rsp + 0x530]
0x180e9c3d2: mov qword ptr [rsp + 0xa8], r13
0x180e9c3da: mov ax, 0x4eb0
0x180e9c3de: not eax
0x180e9c3e0: lea ecx, [r14 + rax]
0x180e9c3e4: mov qword ptr [rsp + 0xd0], 0x70003
0x180e9c3f0: movzx r10d, cx
0x180e9c3f4: mov rdx, qword ptr gs:[r10]
0x180e9c3f8: mov rdx, qword ptr [rdx + 0x18]
0x180e9c3fc: movabs rcx, 0xbf55c10a798be8f
0x180e9c406: imul rcx, rdx
0x180e9c40a: movabs rdx, 0x6e52f9edd8753ad7
0x180e9c414: cmp rcx, rdx
0x180e9c417: je 0x180e9ccd2
```

Decoding `Dr7 = 0x70003` (`L0 = 1`, `G0 = 1`, `RW0 = 11b` Read/Write trap, `LEN0 = 01b` 2-byte/pointer width or active local+global watchpoint encoding) confirms that `loader.dll` weapons hardware debug registers as a defensive tripwire: any external debugger zeroing debug registers breaks integrity, while any external cheat scanner reading `0x180014d60` triggers a hardware `#DB` single-step fault caught by Hyperion's internal handler. Scanning all 15.59 MB of `.byfron` reveals **only two RIP-relative references** to `0x180014d60`, both inside Megafunction `#2` (`0x3cea45` and `0x3edf3e`) paired with obfuscated `PEB` (`gs:[0x60]`) reads:

```x86asm
0x1803cea20: xchg ebp, eax
0x1803cea21: xor byte ptr [rsi], al
0x1803cea23: add byte ptr [rax], al
0x1803cea25: lea r8, [rip - 0x383f46]
0x1803cea2c: movabs r10, 0xf83a9134f43808ca
0x1803cea36: cmp r8, r10
0x1803cea39: je 0x1803e1f54
0x1803cea3f: mov r10w, 0xd2eb
0x1803cea44: lea rbx, [rip - 0x3b9ceb]
0x1803cea4b: mov r9w, 0xc0e
0x1803cea50: mov ax, 0x985b
0x1803cea54: mov r13, qword ptr [rbp + 0x200]
0x1803cea5b: sub r9d, r13d
0x1803cea5e: mov r11, qword ptr [rbp + 0xd80]
0x1803cea65: xor r9d, r11d
0x1803cea68: xor r9d, 0x1b9a
```
```x86asm
0x1803edf20: scasd eax, dword ptr [rdi]
0x1803edf21: mov r9w, 0x801b
0x1803edf27: add r9d, r11d
0x1803edf2a: xor r9d, r13d
0x1803edf2d: imul r10d, r10d, 0x52dd
0x1803edf34: not r10d
0x1803edf37: add r10d, r11d
0x1803edf3a: add r10d, r13d
0x1803edf3d: lea rbx, [rip - 0x3d91e4]
0x1803edf44: imul r8d, r8d, 0xffff9cf7
0x1803edf4b: add r8d, 0xfffff90c
0x1803edf52: mov ecx, edi
0x1803edf54: ror r8w, cl
0x1803edf58: mov ecx, r11d
0x1803edf5b: rol r8w, cl
0x1803edf5f: mov r11, qword ptr [rbp + 0xd80]
0x1803edf66: xor r8d, r11d
0x1803edf69: movzx edx, r8w
0x1803edf6d: xor rsi, r11
```

Largest mutated `.data` initialization runs observed between disk image and post-`DllMain` dump (Table 6, complement to `/GS` security cookie initialization at `0x10040`: `0x48a6ecad7ad8`, inverted `0xffffb75913528527` at `0x10080`):

| `.data` RVA | Mutated Span Length (B) | Post-Initialization Leading 32 Bytes (Hex) |
| :--- | :--- | :--- |
| `0x4ad78` | 203 | `f7aed0fdd801736e65162b5fc442e33c4ac9e0185c843e01f4aa0670a679761d` |
| `0x4c57e` | 184 | `49ac9b80a845afea4d018326e04a60508ccbf517269f9f9f9f9f9f9f9f40104d` |
| `0x16410` | 171 | `d2a1d87a3ca15935e33b8650a248eb7e8804e6067c0b14612f9e9c1495454217` |
| `0x4be78` | 164 | `b2c2453c4fdf7c046673dcbafe922c59b78c35f3831af871d0378820c4f53b2f` |
| `0x15c84` | 154 | `883bb2e37c732804656768f266c6588bdf0f4f4f4f4f4f4f4f4f4f4f4f4f4f4f` |
| `0x4bd7a` | 149 | `cccccccccccccccc662f8e6c6725c1815ef5809c848fadb6cf46f19f6b6313f3` |
| `0x4fb78` | 146 | `d11cf780a0a91ad53821b9b452371a22588d631e2ad8de7a5b940209d7590e0e` |
| `0x4f1d0` | 143 | `0ff8b60d86037407ff3679065209fa07a07d2f85c5653d70f902a940d16b2645` |
| `0x4d4a9` | 140 | `7cf08081e413ea283fe6e503266e888ab8f4a23dc19073d3750cea95705a46ee` |
| `0x4fa08` | 138 | `d25550ee274e041ec433f2454aeebd20e33c5255db84cb402d0246f47763fe67` |
| `0x143e4` | 133 | `a994fdb87eaa42f2521292929292929292929292929292929292929292929292` |
| `0x4ab68` | 128 | `a3c8b0dd74fc60c4ceea991d5117b2c788a6841c6ba1e86e542163a92756112e` |
| `0x4f8cb` | 125 | `adaede22f54972a613ce92e6e9a117c05d100320d702d6e2ec01d72ae2ca2f08` |
| `0x16385` | 124 | `0d33475f45e5f2ebc3988ae227e0d3acba7ea402a0f3e82d52f6056323bcd105` |
| `0x4b7f8` | 119 | `337df35deb0c1910ace0e65a3d1e08d4ddbf97adc59cdf4c0d230f41e4740159` |
| `0x4f459` | 116 | `ebe1d174190701728ad8e9345e278a03e03af12f5cf7189857f26caecfa509a1` |
| `0x16810` | 115 | `b773c5bfe6e07854621e1de60266956438b65db7ec8d47ae0b087d3aa23edcf5` |
| `0x1538c` | 114 | `8087be8d36da01834bcbb5f8824364bfb35e3bc8bd051ae89c9c9c9c9c9c9c9c` |
| `0x4c3d8` | 112 | `dd26d264656005ec075f441510b12373b1f0511a405005f0fa860c8629e1baa5` |
| `0x14512` | 110 | `ea5d8869114a5810043eecbc9e5c1d4b572609b656dfbcd6692e50c752ca58e6` |

### 4.2 `.fptable` Atomic Cache Hardening (`0x50000`) and Shared FLS Exception Dispatcher (`0x18090cef0`)

To shield security API pointers from IAT tampering, `0x180d18ca4..0x180d18e56` resolves dynamic targets into the `0x100`-byte `.fptable` (`0x50000`, `77` RIP-relative references across `50` slots in `.byfron`, initialized under critical section `0xe` via `VirtualProtect(0x4 RW)` -> atomic `xchg` -> `VirtualProtect(0x2 RO)`):

```x86asm
0x180d18d09: mov ecx, ebp
0x180d18d0b: mov r8d, 0x800
0x180d18d11: call qword ptr [rip + 0x3ee901]
0x180d18d17: mov rbx, rax
0x180d18d1a: test rax, rax
0x180d18d1d: jne 0x180d18e23
0x180d18d23: call qword ptr [rip + 0x3ee837]
0x180d18d29: cmp eax, 0x57
0x180d18d2c: jne 0x180d18d77
0x180d18d2e: lea ebx, [rax - 0x50]
0x180d18d31: mov rcx, rbp
0x180d18d34: mov r8d, ebx
0x180d18d37: lea rdx, [rip + 0x3ed8ea]
0x180d18d3e: call 0x180b543b0
0x180d18d43: test eax, eax
0x180d18d45: je 0x180d18d77
0x180d18d47: mov r8d, ebx
0x180d18d4a: lea rdx, [rip + 0x3ed8c7]
0x180d18d51: mov rcx, rbp
0x180d18d54: call 0x180b543b0
0x180d18d59: test eax, eax
0x180d18d5b: je 0x180d18d77
0x180d18d5d: xor r8d, r8d
0x180d18d60: xor edx, edx
0x180d18d62: mov rcx, rbp
0x180d18d65: call qword ptr [rip + 0x3ee8ad]
0x180d18d6b: mov rbx, rax
0x180d18d6e: test rax, rax
0x180d18d71: jne 0x180d18e23
0x180d18d77: or rax, 0xffffffffffffffff
0x180d18d7b: xchg qword ptr [r13 + rdi*8 + 0x11e50], rax
0x180d18d83: or rax, 0xffffffffffffffff
0x180d18d87: add rsi, 4
0x180d18d8b: cmp rsi, r14
0x180d18d8e: jne 0x180d18ce0
0x180d18d94: xor ebx, ebx
```

At runtime, `.fptable+0x00` populates `kernel32.dll:AreFileApisANSI` and `.fptable+0x18` records `-1` (`0xffffffffffffffff`) for unresolved `kernelbase.dll:FlsGetValue2`, immediately relocking memory to `PAGE_READONLY`.

Simultaneously, `.pdata` attribution shows **13 of the top-15 megafunctions register identical SEH language handler `0x18090cef0`**. Disassembly reveals that `0x18090cef0` acts as a centralized C++ structured-exception dispatcher writing the `DISPATCHER_CONTEXT` faulting IP and `EXCEPTION_RECORD` code into per-thread Fiber Local Storage (FLS) obtained from `0x180ce39d0` (`kernels: GetLastError` at `0xce39e7`, `FlsGetValue` at `0xce39f5`, `FlsSetValue` at `0xce3a1a`/`0xce3a43`/`0xce3a50`/`0xce3a86`, `SetLastError` at `0xce3a6a`):

```x86asm
0x18090cef0: push rbx
0x18090cef2: push rbp
0x18090cef3: push rsi
0x18090cef4: push rdi
0x18090cef5: sub rsp, 0x48
0x18090cef9: mov rbx, qword ptr [r9 + 8]
0x18090cefd: mov rdi, r9
0x18090cf00: mov rsi, r8
0x18090cf03: mov qword ptr [rsp + 0x70], rdx
0x18090cf08: mov rbp, rcx
0x18090cf0b: call 0x180ce39d0
0x18090cf10: mov qword ptr [rax + 0x60], rbx
0x18090cf14: mov rbx, qword ptr [rbp + 0x38]
0x18090cf18: call 0x180ce39d0
0x18090cf1d: mov qword ptr [rax + 0x68], rbx
0x18090cf21: call 0x180ce39d0
0x18090cf26: mov rdx, qword ptr [rdi + 0x38]
0x18090cf2a: mov r9, rdi
0x18090cf2d: mov byte ptr [rsp + 0x38], 0
0x18090cf32: mov r8, rsi
```
```x86asm
0x180ce39d0: mov qword ptr [rsp + 8], rbx
0x180ce39d5: push rdi
0x180ce39d6: sub rsp, 0x20
0x180ce39da: cmp dword ptr [rip - 0xcd37a1], -1
0x180ce39e1: je 0x180ce3a9c
0x180ce39e7: call qword ptr [rip + 0x423b73]
0x180ce39ed: mov ecx, dword ptr [rip - 0xcd37b3]
0x180ce39f3: mov ebx, eax
0x180ce39f5: call qword ptr [rip + 0x423ae5]
0x180ce39fb: mov rdi, rax
0x180ce39fe: cmp rax, -1
0x180ce3a02: je 0x180ce3a94
0x180ce3a08: test rax, rax
0x180ce3a0b: jne 0x180ce3a68
0x180ce3a0d: mov ecx, dword ptr [rip - 0xcd37d3]
0x180ce3a13: mov rdx, 0xffffffffffffffff
0x180ce3a1a: call qword ptr [rip + 0x423ac8]
0x180ce3a20: test eax, eax
0x180ce3a22: je 0x180ce3a94
0x180ce3a24: mov edx, 0x80
0x180ce3a29: mov ecx, 1
0x180ce3a2e: call 0x180aa5110
0x180ce3a33: mov ecx, dword ptr [rip - 0xcd37f9]
0x180ce3a39: mov rdi, rax
0x180ce3a3c: test rax, rax
0x180ce3a3f: jne 0x180ce3a4d
0x180ce3a41: xor edx, edx
0x180ce3a43: call qword ptr [rip + 0x423a9f]
0x180ce3a49: xor ecx, ecx
0x180ce3a4b: jmp 0x180ce3a8f
0x180ce3a4d: mov rdx, rdi
0x180ce3a50: call qword ptr [rip + 0x423a92]
0x180ce3a56: test eax, eax
0x180ce3a58: je 0x180ce3a7e
0x180ce3a5a: xor ecx, ecx
0x180ce3a5c: mov dword ptr [rdi + 0x78], 0xfffffffe
0x180ce3a63: call 0x180b53bf0
0x180ce3a68: mov ecx, ebx
0x180ce3a6a: call qword ptr [rip + 0x423be0]
0x180ce3a70: mov rbx, qword ptr [rsp + 0x30]
0x180ce3a75: mov rax, rdi
0x180ce3a78: add rsp, 0x20
0x180ce3a7c: pop rdi
0x180ce3a7d: ret 
0x180ce3a7e: mov ecx, dword ptr [rip - 0xcd3844]
```

Centralizing SEH records in FLS slots protects stack-unwinding metadata from per-thread stack corruption across obfuscated megafunctions.

---

## 5. Offset-Obfuscated Cryptographic Integrity Engines and Resource `103`

### 5.1 Resolving Offset-Biased Constant Table Addressing (`SHA-256`, `AES`, `ChaCha20`)

Static cross-reference mapping shows that `loader.dll` avoids direct `[rip + disp32]` indexing to byte `+0` of cryptographic lookup tables (`0` exact `+0` hits for `SHA-256` `K` and `AES` S-box), instead loading **offset-biased interior pointers** via `lea` and subtracting the bias inside indexed operand scaling. Range-window scanning (`[table_base - 0x10 .. table_base + size]`) recovered the exact consumers:

1. **SHA-256 (`0x7d4890..0x7e36d6`, `K[0..63]` at `0x100fd60`):** Instruction `0x1807de5d0` executes `lea r14, [rip + 0x831790]`, computing `0x18100fd67` (`+7` bytes inside `K`), paired with canonical compression rotations (`Sigma0` = `ROTR(a,2)`, `Sigma1` = `ROTR(e,11)` / `ROTR(e,6)`) and XMM `pxor` mixing. Function entry prologue (`0x1807d4890`):
```x86asm
0x1807d4890: push rbp
0x1807d4891: push rbx
0x1807d4892: push r15
0x1807d4894: push r14
0x1807d4896: push rdi
0x1807d4897: push rsi
0x1807d4898: push r13
0x1807d489a: push r12
0x1807d489c: sub rsp, 0x6c8
0x1807d48a3: lea rbp, [rsp + 0x80]
0x1807d48ab: movdqa xmmword ptr [rbp + 0x630], xmm13
0x1807d48b4: movdqa xmmword ptr [rbp + 0x620], xmm9
0x1807d48bd: movdqa xmmword ptr [rbp + 0x610], xmm7
0x1807d48c5: movaps xmmword ptr [rbp + 0x600], xmm14
0x1807d48cd: movdqa xmmword ptr [rbp + 0x5f0], xmm12
0x1807d48d6: movdqa xmmword ptr [rbp + 0x5e0], xmm8
0x1807d48df: movdqa xmmword ptr [rbp + 0x5d0], xmm15
0x1807d48e8: movdqa xmmword ptr [rbp + 0x5c0], xmm10
0x1807d48f1: movdqa xmmword ptr [rbp + 0x5b0], xmm11
0x1807d48fa: movdqa xmmword ptr [rbp + 0x5a0], xmm6
```

2. **AES-128/256 Forward S-Box (`0xef9df0..0xf1783c`, S-box at `0x10e7bf0`):** Instruction `0x180f0175f` executes `lea r8, [rip + 0x1e64df]`, loading biased pointer `0x1810e7c45` (`+0x55` bytes inside the verified 256-byte FIPS-197 S-box) within dynamic rotate/add bit-slicing loops. Function entry prologue (`0x180ef9df0`):
```x86asm
0x180ef9df0: push r12
0x180ef9df2: push r13
0x180ef9df4: push r14
0x180ef9df6: push rbx
0x180ef9df7: push rdi
0x180ef9df8: push rbp
0x180ef9df9: push r15
0x180ef9dfb: push rsi
0x180ef9dfc: sub rsp, 0x548
0x180ef9e03: movdqa xmmword ptr [rsp + 0x530], xmm12
0x180ef9e0d: movdqa xmmword ptr [rsp + 0x520], xmm14
0x180ef9e17: movdqa xmmword ptr [rsp + 0x510], xmm15
0x180ef9e21: movdqa xmmword ptr [rsp + 0x500], xmm7
0x180ef9e2a: movdqa xmmword ptr [rsp + 0x4f0], xmm13
0x180ef9e34: movdqa xmmword ptr [rsp + 0x4e0], xmm11
0x180ef9e3e: movdqa xmmword ptr [rsp + 0x4d0], xmm10
0x180ef9e48: movdqa xmmword ptr [rsp + 0x4c0], xmm8
0x180ef9e52: movdqa xmmword ptr [rsp + 0x4b0], xmm9
0x180ef9e5c: movdqa xmmword ptr [rsp + 0x4a0], xmm6
0x180ef9e65: mov rbx, rdx
```

3. **ChaCha20 Key-Constant Neighborhood (`0xf49ca0..0xf49cc0`, `"expand 32-byte k"` at `0xf49cb0`):** Range-window scanning discovered `77` RIP-relative vector loads (`movq mm*/movdqa xmm*`) across Megafunctions `#2` (`0x4053f0..0x418803`) and `#7` (`0xa3b910..0xa98c88`), including `0x180a40aa4: movdqa xmm5, xmmword ptr [rip + 0x509204]` (`0x180f49cb0`) inside `#7`:
```x86asm
0x180a40a81: call 0x18075f8e0              ; memset helper
0x180a40a86: mov qword ptr [rbp + 0x560], r15
0x180a40a8d: pxor xmm1, xmm1
0x180a40a91: movdqu xmmword ptr [rbp + 0x570], xmm1
0x180a40a99: mov qword ptr [rbp + 0x580], 0
0x180a40aa4: movdqa xmm5, xmmword ptr [rip + 0x509204] ; "expand 32-byte k"
0x180a40aac: movdqu xmmword ptr [rbp + 0x588], xmm5
0x180a40ab4: movdqu xmmword ptr [rbp + 0x598], xmm1
```
Storing zeroed nonce/key vector state right alongside `"expand 32-byte k"` at `[rbp+0x570..0x5a8]` prepares active cipher state buffers, though runtime execution inside `#7` and `RT_RCDATA` resource `103` (`28,561` bytes, `H = 7.99403`, `chi2 = 236.55`) did not fire during `DllMain` (`unverified`).

### 5.2 Dual-Pattern FNV-1a 64-Bit Digest Engine (`22` Sites)

Both byte-wise (`0x18081d2f8` in `#6`) and 4-byte unrolled (`0x180a68238` in `#7`, `21` sites) FNV-1a loops (`basis = 0xcbf29ce484222325`, `prime = 0x100000001b3`) digest symbol names, module descriptors, and internal runtime blocks without revealing plaintext comparison strings:

```x86asm
0x18081d2f8: test r8d, r8d
0x18081d2fb: movabs r10, 0x100000001b3
0x18081d305: je 0x18081d335
0x18081d307: mov rax, qword ptr [rbp + 0x1548]
0x18081d30e: add r8, rax
0x18081d311: movabs rdx, 0xcbf29ce484222325
0x18081d31b: nop dword ptr [rax + rax]
0x18081d320: movzx ebx, byte ptr [rax]
0x18081d323: inc rax
0x18081d326: xor rbx, rdx
0x18081d329: imul rbx, r10
0x18081d32d: mov rdx, rbx
0x18081d330: cmp rax, r8
0x18081d333: jb 0x18081d320
0x18081d335: mov r14d, 8
```

Reconstructed C implementation:
```c
uint64_t fnv1a_64_byte(const uint8_t* ptr, uint32_t len) {
    uint64_t hash = 0xcbf29ce484222325ULL;
    for (uint32_t i = 0; i < len; ++i) {
        hash ^= ptr[i];
        hash *= 0x100000001b3ULL;
    }
    return hash;
}
```

---

## 6. Execution Architecture, Anti-Debug Checks, and Fatal Abort Pipeline

### 6.1 End-to-End Runtime Initialization Summary (`v1..v30`)

```
+----------------------------------------------------------------------------------+
|                    loader.dll Defensive Runtime Flow (v1..v30)                   |
+----------------------------------------------------------------------------------+
| [A] TLS_cb_0 (0x180d1feb0) -> CPUID leaves + [TEB+0xd48] ^ [ret-0x3a0] gate      |
+----------------------------------------+-----------------------------------------+
                                         v
| [B] DllMain (0x180cb7f00)                                                        |
|     1. CRT + .fptable PAGE_READWRITE/PAGE_READONLY Atomic Binding (0xd18ca4)     |
|     2. 16 Windows DLL Preload + LdrAddRefDll(0x1) Pinning (0x5b6390..0x5bc5be)   |
|     3. 32-Leaf CPUID Matrix (0x5bdf50) + ntdll RT_VERSION Probe (0x996474)       |
|     4. Dual ThreadHide Honeypots (len=4 -> C0000004, h=-1 -> C0000008, cls 17)   |
|     5. ProcessInstrumentationCallback Reset (0x28 -> NULL) + ntdll 0xC3 Patch    |
|     6. 424 OS Info-Class Consistency Probes (#14: Thread 0..59, Sys 1..247, P)   |
|     7. 192 KB Dynamic Section + CS=0x23 4GB Wraparound SEH Check (0x180ce1810)   |
|     8. Hardware Watchpoint Dr0=0x180014d60, Dr7=0x70003 (0xe9c394 -> 0xe9ccb2)   |
|     9. ACPI/RSMB/FIRM Firmware Table Checks (Cls 76) + UTF-16 Scan (0x625c10)    |
+----------------------------------------+-----------------------------------------+
                                         v (On failure at 0x625a6f)
| [C] Megafunction #9 Fatal Abort Dispatcher (0x9136b0..0x954918)                  |
|     NtOpenProcessToken -> QueryToken(0x2f) -> RtlCaptureContext                  |
|     -> NtRaiseHardError(0x50000018) -> GetTempPathW/NtCreateFile -> Terminate    |
+----------------------------------------------------------------------------------+
```

### 6.2 `TLS_cb_0` Stack Gate, Anti-Attach `ntdll.dll` Patching, and Compact Anti-Debug Summary

- **`TLS_cb_0` (`0x180d1feb0`):** Verifies stack readability `[ret_addr - 0x3a0]` XOR `[TEB + 0xd48] == 0xa711a6201acec779` without importing Win32 APIs:
```x86asm
0x180d2017a: mov rax, qword ptr gs:[r9]
0x180d2017e: mov r10, qword ptr [rsp + 0x1f8]
0x180d20186: mov rax, qword ptr [rax + 0xd48]
0x180d2018d: xor rax, qword ptr [r10 - 0x3a0]
0x180d20194: movabs r11, 0xa711a6201acec779
0x180d2019e: cmp rax, r11
0x180d201a1: jne 0x180d201a5
0x180d201a3: cmp edx, esi
0x180d201a5: lea rax, [rip - 0xd02a27]
0x180d201ac: mov r8d, ebx
```
- **Standard Hardware/Kernel Probes (Condensed Reference):** `loader.dll` integrates `1,249` static literal (`63` offsets, `33`x `KdDebuggerEnabled` at `0x7ffe02d4`) and `15` runtime `KUSER_SHARED_DATA` reads (sample `0x18016b258`), `32`-leaf `CPUID` enumeration (`0x5bdf50`), `VMCALL` (`0x180d18488`, `ECX=0x90909090`, `EDX=0x76543210`), `5` verified `xgetbv` probes, `4,474` inline Trap-Flag clears, `MOV SS` TF-shadowing (`0x180ce1890`), `\Device\ProcmonExternalLogger` mutant probing (`0x616adf`), dual invalid-parameter `ThreadHideFromDebugger` probes (`0x608717`/`0x60818e`, `0x6092ca`) plus enable (`0x609d5a`) and class `17` readback (`0x60ab70`), `16` `LdrAddRefDll`-pinned libraries (Section 11.1), `ntdll:RT_VERSION` validation (`0x996474`), and `0xC3` (`ret`) patching across four remote-attach functions in `ntdll.dll` (Table 7).

| Target Export in `ntdll.dll` | RVA | Post-Init Memory (16 B hex) | Patch Byte |
| :--- | :--- | :--- | :--- |
| `ntdll.dll:DbgUiRemoteBreakin` | `0xccaf0` | `c383ec2865488b04...` | `c383` (`ret`) |
| `ntdll.dll:DbgBreakPoint` | `0xa10e0` | `c3c3cccccccccccc...` | `c3c3` (`ret`) |
| `ntdll.dll:DbgUserBreakPoint` | `0xa10f0` | `c3c3cccccccccccc...` | `c3c3` (`ret`) |
| `ntdll.dll:RtlpQueryProcessDebugInformationRemote` | `0xd8d00` | `c3895c2408574883...` | `c389` (`ret`) |

### 6.3 32-Bit Compatibility-Mode `CS = 0x23` Wraparound SEH Verification (`0x180ce1810` / `0x180cb5e20`)

Trampoline `0x180ce1810` maps a `192 KB` section below 4 GB, writes `cpuid` (`0x0f 0xa2`) at `[Base + ViewSize - 2]`, backs up TEB stack limits, sets `r12 = 1`, truncates `RSP` via `lea esp, [edx - 0x100]`, and jumps via `67 ff 2a` (`jmp far fword ptr [edx]`) into `CS = 0x23`:

```x86asm
0x180ce1810: push rbx
0x180ce1811: push r12
0x180ce1813: push rbp
0x180ce1814: push rsi
0x180ce1815: push rdi
0x180ce1816: mov r12, 1
0x180ce181d: mov r8, qword ptr gs:[8]
0x180ce1826: mov r9, qword ptr gs:[0x10]
0x180ce182f: lea r10, [rip + 0x2d]
0x180ce1836: mov ax, cs
0x180ce1839: movzx rdi, ax
0x180ce183d: mov rsi, rsp
0x180ce1840: mov qword ptr gs:[8], rdx
0x180ce1849: mov qword ptr gs:[0x10], rcx
0x180ce1852: lea esp, [edx - 0x100]
0x180ce1859: call 0x180ce1860
0x180ce185e: jmp 0x180ce1864
0x180ce1860: jmp ptr [edx]
0x180ce1863: ret
0x180ce1864: mov rsp, rsi
0x180ce1867: mov qword ptr gs:[8], r8
0x180ce1870: mov qword ptr gs:[0x10], r9
0x180ce1879: mov rax, r12
0x180ce187c: pop rdi
0x180ce187d: pop rsi
0x180ce187e: pop rbp
0x180ce187f: pop r12
0x180ce1881: pop rbx
0x180ce1882: ret
0x180ce1883: nop word ptr cs:[rax + rax]
0x180ce1890: push rbx
0x180ce1891: mov rax, 1
0x180ce1898: pushfq
0x180ce1899: or dword ptr [rsp], 0x100
0x180ce18a0: popfq
0x180ce18a1: mov ss, word ptr [rcx]
0x180ce18a3: cpuid
0x180ce18a5: pop rbx
0x180ce18a6: ret
```

When 32-bit compatibility execution wraps `0xFFFFFFFE -> 0x00000000`, SEH handler `0x180cb5e20` verifies `(ExceptionCode + 0xf7562ee7 + 0x3ee2e32) == 0xbb445d1e` (`0xC0000005`), `ExceptionAddress == NULL`, and `Context.SegCs == 0x23` before restoring `R12 = 0`, `SegCs = 0x33`, and `Rip = R10` (`0x180ce1863`):

```x86asm
0x180cb5e44: mov r11d, 0xf7562ee7
0x180cb5e4a: mov edx, dword ptr [rcx]
0x180cb5e4c: lea r10d, [rdx + r11]
0x180cb5e50: add r10d, 0x3ee2e32
0x180cb5e57: mov eax, 1
0x180cb5e5c: cmp r10d, 0xbb445d1e
0x180cb5e63: jne 0x180cb5e6c
0x180cb5e65: cmp qword ptr [rcx + 0x10], 0
0x180cb5e6a: je 0x180cb5e6e
0x180cb5e6c: pop rcx
0x180cb5e6d: ret
0x180cb5e6e: cmp word ptr [r8 + 0x38], 0x23
0x180cb5e74: jne 0x180cb5e6c
0x180cb5e76: mov dword ptr [rsp + 4], 0xba155059
0x180cb5e7e: mov eax, dword ptr [rsp + 4]
0x180cb5e82: test al, 1
0x180cb5e84: jne 0x180cb5e89
0x180cb5e86: movabs byte ptr ss:[0x49000000c8888b49], al
0x180cb5e91: mov dword ptr [rax + 0xf8], ecx
0x180cb5e97: movzx r10d, word ptr [r8 + 0xb0]
0x180cb5e9f: mov qword ptr [r8 + 0xd8], 0
0x180cb5eaa: mov word ptr [r8 + 0x38], r10w
```

### 6.4 Post-Firmware UTF-16 Case-Folding Scanner (`0x625bb0..0x625e3b`) and Fatal Abort Pipeline (`#9` `0x9136b0`)

Calibrated `iterations 20 through 30` tracing past `NtQuerySystemInformation(76)` (`ACPI`/`RSMB` `FACP` checksum and UEFI `FIRM -> 0xC0000002`) unlocked execution through basic blocks `0x6229a8` -> `0x622a12` -> `0x622a8a` -> `0x622a9c` -> `0x622ad9` -> `0x622af2` -> `0x622bf2` -> `0x622c69` -> `0x622daa` -> `0x622ef4` -> `0x6230c2` -> `0x623168` -> `0x62318a` -> `0x623225` -> `0x623278` -> `0x6232b6` -> `0x62347c` -> `0x623581` -> `0x62359f` -> `0x6235a9` -> `0x623652` -> `0x623a66` -> `0x623b07` -> `0xf35f34` and entered a tight UTF-16 two-character-per-iteration lowercase hash scanner at `0x625be0..0x625e3b`:

```x86asm
0x180625be0: mov r15, qword ptr [r8 + 0x60]      ; pointer to wide string buffer
0x180625c61: movzx ecx, word ptr [r15 + rsi*2 - 4]
0x180625c67: lea r14d, [rcx - 0x41]
0x180625c72: cmp r14w, r12w
0x180625c76: jae 0x180625c7b
0x180625c78: or ecx, 0x20                         ; lowercase ASCII folding
0x180625cb9: movzx eax, word ptr [r15 + rsi*2 - 2]
0x180625cc5: or r14d, 0x20
```

After repeating across `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350` -> `0x626350`, the emulated initialization path branched at `0x625a6f` directly into Megafunction `#9` (`0x9136b0..0x954918`), triggering structured abort sequence:
1. `0x914e6f`: `NtOpenProcessToken(-1, 0x8)` -> `0x915876`: `NtQueryInformationToken(TokenAppContainerSid / 0x2f)` -> `0x9194c4`: `NtClose`.
2. `0x92aa6b`: `RtlCaptureContext` -> `0x92cc72`: `NtRaiseHardError(0x50000018)` -> `0x92d094`/`0x92da75`/`0xd1aabb`: `GetTempPathW` -> `GetTempFileNameW` -> `NtCreateFile(\??\C:\Windows\Temp\tmp1.tmp)` -> `0x932f9c`: `NtTerminateProcess`.

```x86asm
0x180914e30: add byte ptr [rax], al
0x180914e32: add byte ptr [rax - 0x77], cl
0x180914e35: test dword ptr [rax + 5], esi
0x180914e38: add byte ptr [rax], al
0x180914e3a: mov eax, dword ptr [rcx + 0x634c]
0x180914e40: mov r9w, 0xb2b9
0x180914e45: add r9d, 0x4e47
0x180914e4c: mov ecx, r14d
0x180914e4f: ror r9w, cl
0x180914e53: movzx edx, r9w
0x180914e57: add r10d, 0xebd7452b
0x180914e5e: xor r10d, r14d
0x180914e61: rol r10d, 0xd
0x180914e65: movsxd r10, r10d
0x180914e68: lea r8, [rbp + 0x1e0]
0x180914e6f: syscall 
0x180914e71: test eax, eax
0x180914e73: js 0x1809181f6
0x180914e79: pushfq 
0x180914e7a: and qword ptr [rsp], 0xfffffffffffffeff
0x180914e82: popfq 
0x180914e83: mov dword ptr [rbp + 0x570], 0xd5ab590c
0x180914e8d: mov r10d, dword ptr [rbp + 0x570]
0x180914e94: cmp r10d, 0x6a368ec8
0x180914e9b: ja 0x180914ea0
```
```x86asm
0x18092ca50: test dword ptr [rax + 0x1900000c], esp
0x18092ca56: out 0x5e, eax
0x18092ca58: movabs dword ptr [0x4100000ca0958b44], eax
0x18092ca61: mov edx, edi
0x18092ca63: or r10d, 1
0x18092ca67: mov r9w, 0x68ac
0x18092ca6c: add r9d, 0x71c7
0x18092ca73: xor r9d, 0xffffa2de
0x18092ca7a: imul r9d, r10d
0x18092ca7e: mov rcx, qword ptr [rbp + 0xbd0]
0x18092ca85: xor r9d, ecx
0x18092ca88: movzx edx, r9w
0x18092ca8c: pxor xmm4, xmm4
0x18092ca90: movdqa xmmword ptr [rbp + 0xca0], xmm4
0x18092ca98: mov rdx, qword ptr gs:[rdx]
0x18092ca9c: mov rdx, qword ptr [rdx + 0x3e8]
0x18092caa3: mov r9w, 0x7098
0x18092caa8: imul r9d, r10d
0x18092caac: rol r9w, cl
0x18092cab0: imul r10d, r9d, 0xffffdd81
0x18092cab7: add r10d, 0xffff8012
0x18092cabe: movzx ecx, r10w
0x18092cac2: mov rcx, qword ptr gs:[rcx]
0x18092cac6: xor rdx, qword ptr [rcx + 0x60]
0x18092caca: movabs rcx, 0x865ec5f82c359a41
0x18092cad4: cmp rdx, rcx
0x18092cad7: je 0x180931ac4
0x18092cadd: mov dword ptr [rbp + 0xca0], 0
0x18092cae7: test dword ptr [rbp + 0xe30], 0x100
0x18092caf1: je 0x18092caf6
```

### 6.5 Compiler-Injected MBA, Opaque Branches, and Unaligned Junk Bytes

Across `.byfron`, quantitative scanning measures `31,883` `cmov*` instructions, `30,277` `[rbp+d]` constants, `70` `[rsp+4]` predicates, `8,299` `call reg` edges, `468` `call [rip+d]` edges, `5,276` `gs:[reg]` reads, and `4,474` TF-clearing masks. Representative non-taken opaque branch injecting unaligned junk bytes (`0x180cb5e20`):

```x86asm
0x180cb5e20: push rax
0x180cb5e21: mov ax, 0x75d6
0x180cb5e25: add eax, 0xffff8a8a
0x180cb5e2a: movzx edx, ax
0x180cb5e2d: mov rdx, qword ptr gs:[rdx]
0x180cb5e31: movabs r9, 0xa6c028e728909989
0x180cb5e3b: cmp qword ptr [rdx + 0x30], r9
0x180cb5e3f: jne 0x180cb5e44
0x180cb5e41: imul ecx, dword ptr [rdx + 0x2ee7bb41], 0x118bf756
0x180cb5e4c: lea r10d, [rdx + r11]
```
Representative masked kernel read (`0x18016b258` targeting `0x7ffe02d4`):
```x86asm
0x18016b258: mov r8d, 0x9bb67f24
0x18016b25e: add r8d, 0xbbdb55f0
0x18016b265: mov rcx, qword ptr [rbp + 0x1418]
0x18016b26c: ror r8d, cl
0x18016b26f: xor r8d, 0x7ffe02d4
0x18016b276: mov r9, rax
0x18016b279: or r9, r11
0x18016b27c: mov edx, 0xb1e9ea61
0x18016b281: add edx, 0xbbc3110f
0x18016b287: rol edx, 0x14
0x18016b28a: sub edx, ecx
0x18016b28c: sub r11, rax
0x18016b28f: cmp rdx, r8
0x18016b292: cmovbe r11, r9
0x18016b296: cmp rbx, r11
```

---

## 7. Runtime Executable-Section Integrity, Module Attestation, Hardware Debug Traps, and Periodic Monitoring Infrastructure

### 7.1 Inline RWX Section Detector (`0x180720a7a..0x180720ad4`)

A dedicated inline function at `0x180720a7a` performs PE header parsing and section-characteristic inspection to detect any loaded module whose sections combine write and execute permissions (`IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE = 0xA0000000`). The detector first validates `e_lfanew`, checks `PE\\0\\0` (`0x4550`) at `[rdx + r8]`, reads `NumberOfSections` from `[rdx + 6]` and `SizeOfOptionalHeader` from `[rdx + 0x14]`, then iterates section headers at `+0x28` stride examining `Characteristics` at `+0x24` per entry:

```x86asm
0x180720a7f: jne 0x180720ad2
0x180720a81: mov edx, dword ptr [r8 + 0x3c]
0x180720a85: cmp dword ptr [rdx + r8], 0x4550
0x180720a8d: jne 0x180720ad2
0x180720a8f: add rdx, r8
0x180720a92: movzx r11d, word ptr [rdx + 6]
0x180720a97: test r11w, r11w
0x180720a9b: je 0x180720ad2
0x180720a9d: movzx r8d, word ptr [rdx + 0x14]
0x180720aa2: dec r11d
0x180720aa5: lea r10, [rdx + r8]
0x180720aa9: add r10, 0x3c
0x180720aad: nop dword ptr [rax]
0x180720ab0: mov eax, dword ptr [r10]
0x180720ab3: not eax
0x180720ab5: sub r11w, 1
```

The key detection logic at `0x180720ac0..0x180720ad4` applies:
```x86asm
0x180720ac0: not eax                    ; invert Characteristics
0x180720ac2: test eax, 0xa0000000       ; test against W|X mask
0x180720ac7: sete al                    ; al = 1 if (Chars & 0xA0000000) == 0xA0000000
```

Reconstructed C pseudocode:
```c
int detect_rwx_section(const uint8_t* mod_base) {
    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)mod_base;
    if (dos->e_magic not_eq 0x5A4D) return 0;
    const uint8_t* nt = mod_base + dos->e_lfanew;
    if (*(const uint32_t*)nt not_eq 0x00004550) return 0;
    uint16_t num_sec = *(const uint16_t*)(nt + 6);
    uint16_t opt_hdr_sz = *(const uint16_t*)(nt + 0x14);
    const uint8_t* sec = nt + 0x18 + opt_hdr_sz;
    for (uint16_t i = 0; i < num_sec; ++i, sec += 0x28) {
        uint32_t ch = *(const uint32_t*)(sec + 0x24);
        if ((ch & 0xA0000000u) == 0xA0000000u) return 1; // RWX detected
    }
    return 0;
}
```

This check identifies manually mapped DLLs, injected stubs, or modules compiled without `/NXCOMPAT` that maintain both writable and executable sections, a common indicator of code-injection or runtime code-generation tooling. For comparison, MSVC CRT function `_IsNonwritableInCurrentImage` at `0x180899290..0x18089931c` (`0x899290..0x899321`, called from `0xf2773b` before TLS callback dispatch) performs a similar `PE\\0\\0`/`OptionalHeader.Magic == 0x20b` parse but tests `IMAGE_SCN_MEM_WRITE` alone:

```x86asm
0x180899290: sub rsp, 0x18
0x180899294: mov r8, rcx
0x180899297: mov eax, 0x5a4d
0x18089929c: cmp word ptr [rip - 0x8992a3], ax
0x1808992a3: jne 0x180899316
0x1808992a5: movsxd rcx, dword ptr [rip - 0x899270]
0x1808992ac: lea rdx, [rip - 0x8992b3]
0x1808992b3: add rcx, rdx
0x1808992b6: cmp dword ptr [rcx], 0x4550
0x1808992bc: jne 0x180899316
0x1808992be: mov eax, 0x20b
0x1808992c3: cmp word ptr [rcx + 0x18], ax
0x1808992c7: jne 0x180899316
0x1808992c9: sub r8, rdx
0x1808992cc: movzx eax, word ptr [rcx + 0x14]
0x1808992d0: add rax, 0x18
0x1808992d4: add rax, rcx
0x1808992d7: movzx ecx, word ptr [rcx + 6]
```

### 7.2 `PEB->Ldr` Custom Module-Name Hashing Engine (`0x625be0..0x625d71`)

Immediately following the firmware table checks (after `NtQuerySystemInformation` class `76` probes for `ACPI`, `RSMB`, and `FIRM`), `loader.dll` walks `PEB->Ldr->InLoadOrderModuleList` and computes a custom 64-bit FNV-variant hash over each module's `BaseDllName.Buffer` (UTF-16 string at `[r8 + 0x60]`). The hash engine folds each UTF-16 character to ASCII lowercase via `or ecx, 0x20` for characters in `[0x41..0x5A]`, then applies:
- **Basis:** `0x7d8bfdc0ffdf6873` (loaded at `0x180625bfa: movabs rax, 0x7d8bfdc0ffdf6873`)
- **Multiplier:** `0x100000002a3` (identical to standard FNV-1a 64-bit prime `0x100000001b3` in its low 32 bits, but modified upper word)
- **Target:** `0x92f40b0b70a8c5fb` (the hash value being searched for)

```x86asm
0x180625be0: mov r15, qword ptr [r8 + 0x60]
0x180625be4: shr edi, 1
0x180625be6: cmp di, 1
0x180625bea: je 0x180625d00
0x180625bf0: mov ebx, edi
0x180625bf2: and ebx, 0xfffffffe
0x180625bf5: mov esi, 2
0x180625bfa: movabs rax, 0x7d8bfdc0ffdf6873
0x180625c04: nop word ptr cs:[rax + rax]
0x180625c10: mov r12w, 0x706f
0x180625c15: mov r11, rdx
0x180625c18: mov rcx, qword ptr [rbp + 0x820]
0x180625c1f: add r11, rcx
0x180625c22: add r12d, ecx
0x180625c25: mov rcx, qword ptr [rbp + 0x430]
0x180625c2c: rol r12w, cl
0x180625c30: imul r12d, r12d, 0x577b
0x180625c37: mov rcx, qword ptr [rbp + 0x410]
0x180625c3e: ror r12w, cl
0x180625c42: xor r12d, dword ptr [rbp + 0x1638]
0x180625c49: rol r12w, 0xe
0x180625c4e: imul r12d, dword ptr [rbp + 0x1598]
0x180625c56: mov rcx, qword ptr [rbp + 0x1398]
0x180625c5d: rol r12w, cl
0x180625c61: movzx ecx, word ptr [r15 + rsi*2 - 4]
0x180625c67: lea r14d, [rcx - 0x41]
0x180625c6b: sub r12d, dword ptr [rbp + 0x11c0]
0x180625c72: cmp r14w, r12w
0x180625c76: jae 0x180625c7b
0x180625c78: or ecx, 0x20
```

Calibrated runtime tracing (iterations 22 through 30) captured the hash engine processing all six loaded modules before matching, with the following computed digests:

| Module Name | Computed Hash (`RAX`) | Expected Target (`RBX`) | Result |
| :--- | :--- | :--- | :--- |
| `RobloxPlayerBeta.exe` | `0x37b34eafd5e28dbc` | `0x92f40b0b70a8c5fb` | No Match |
| `ntdll.dll` | `0xb34953036b380b3d` | `0x92f40b0b70a8c5fb` | No Match |
| `kernel32.dll` | `0x56979b3948a31fa1` | `0x92f40b0b70a8c5fb` | No Match |
| `KernelBase.dll` | `0x2e54449774c0695d` | `0x92f40b0b70a8c5fb` | No Match |
| `bcrypt.dll` | `0x37fca168c4fdf243` | `0x92f40b0b70a8c5fb` | No Match |
| `user32.dll` | `0x92f40b0b70a8c5fb` | `0x92f40b0b70a8c5fb` | Match |

The engine matches `user32.dll` (`hash = 0x92f40b0b70a8c5fb == target`), confirming that `loader.dll` resolves `user32.dll` by hash rather than by name, preventing trivial detection via `GetModuleHandleW` import monitoring. The custom basis `0x7d8bfdc0ffdf6873` (differing from standard FNV-1a basis `0xcbf29ce484222325`) and the modified multiplier upper bits serve as an obfuscation layer against hash-table precomputation.

### 7.3 Physical GPU PnP Enumeration, Monitor `EDID 1.4` Registry Attestation, and NTFS `C:\ProgramData` Volume Fingerprinting

After resolving `user32.dll`, `loader.dll` immediately invokes `user32.dll:EnumDisplayDevicesW` (traced at `0x626bdc` and `0x626d02`) to retrieve the GPU adapter and monitor `DISPLAY_DEVICEW.DeviceID` PnP path. The runtime sequence proceeds through hardware attestation:

   1. user32.dll:EnumDisplayDevicesW (0x626bdc, 0x626d02)
   2. Parse two backslash delimiters in DISPLAY_DEVICEW.DeviceID (0x626d6b, 0x626de0)
   3. NtOpenKey \REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Enum\Display\<DeviceID> (0x62921f)
   4. NtEnumerateKey subkey enumeration (0x62a1c7)
   5. NtOpenKey <subkey>\Device Parameters (0x62c4f1)
   6. NtQueryValueKey('EDID', KeyValueFullInformation cls=1) (0x62d3f2)
   7. NtOpenFile(\??\C:\ProgramData) (0x63f590) -> NtFsControlFile (0x6406a7) -> NtClose (0x642d79)

The `EDID` query specifically uses `KeyValueFullInformation` (`cls = 1`, 20-byte header) rather than `KeyValuePartialInformation` (12-byte header), extracting the full 128-byte VESA EDID 1.4 block containing manufacturer ID, serial number, week/year of manufacture, and supported video modes. This allows `loader.dll` to verify that a genuine physical monitor is attached, detecting headless servers, virtual display adapters, and RDP-only environments commonly used for automated analysis.

The subsequent `NtOpenFile(\\??\\C:\\ProgramData)` (`0x63f590`) followed by `NtFsControlFile` (`0x6406a7`) performs a volume-level NTFS Object ID or filesystem control query, fingerprinting the system partition. Combined with the EDID attestation, this creates a hardware identity anchor independent of easily spoofed environment variables, registry strings, or WMI queries.

### 7.4 Dual-Tier Hardware Debug Register Defense (`Dr7 = 0x70003` and `Dr7 = 0xff`)

`loader.dll` deploys hardware debug registers in two distinct operational tiers, verified both statically and in runtime traces iterations 22 through 30:

**Tier 1 -- Data Watchpoint (`Dr0 = 0x180014d60`, `Dr7 = 0x70003`):** Armed at `0xe9ccb2` via `NtSetContextThread(-2)` after the `CS = 0x23` compatibility check, this sets a single data read/write breakpoint on `.data+0x4d60`, the runtime-mutated telemetry state block read exclusively by Megafunction `#2` at `0x3cea45` and `0x3edf3e` (documented in Section 4.1). `Dr7 = 0x70003` decodes to `L0=1, G0=1, RW0=11b` (data R/W trap), monitoring external reads or writes to the anti-tamper state region.

**Tier 2 -- Four-Register Execute Traps (`Dr0..Dr3`, `Dr7 = 0xff`):** At `0x633cba` / `0x63756f`, `loader.dll` reprograms all four hardware debug registers as execute-on-RIP traps targeting four real `.byfron` function prologues:

| Register | Target VA | Enclosing `.pdata` Function | Function Size |
| :--- | :--- | :--- | :--- |
| `Dr0` | `0x180b5a210` | `0xb5a210..0xb5d2bd` | 12,461 |
| `Dr1` | `0x180ea9480` | `0xea9480..0xeac832` | 13,234 |
| `Dr2` | `0x180e23890` | `0xe23890..0xe26979` | 12,521 |
| `Dr3` | `0x180956030` | `0x956030..0x958e6f` | 11,839 |

Arming disassembly at `0x180633c90`:
```x86asm
0x180633c90: lea eax, [rax + 0xb]
0x180633c93: add byte ptr [rax], al
0x180633c95: ror r8d, cl
0x180633c98: xor r8d, dword ptr [rbp + 0x11c0]
0x180633c9f: sub r8d, dword ptr [rbp + 0x410]
0x180633ca6: xor r8d, dword ptr [rbp + 0x1350]
0x180633cad: not r8d
0x180633cb0: movsxd r10, r8d
0x180633cb3: lea rdx, [rbp + 0x1a40]
0x180633cba: syscall
0x180633cbc: mov rsi, qword ptr [rbp + 0x8c0]
0x180633cc3: jmp 0x180637571
0x180633cc8: mov dword ptr [rbp + 0x30], 0x2e8d6646
0x180633ccf: mov ecx, dword ptr [rbp + 0x30]
```

`Dr7 = 0xff` decodes to `L0=L1=L2=L3=1, G0=G1=G2=G3=1, RW0..3=00b` (execute-only), `LEN0..3=00b` (1-byte), meaning any instruction fetch at any of the four target addresses triggers a hardware `#DB` exception. Each target is a genuine obfuscated `.byfron` function (12,000--13,000 bytes, registered in `.pdata`), not a dead-code sentinel. This ensures that if an external debugger sets its own hardware breakpoints (overwriting `Dr0..Dr3`), `loader.dll` detects the modification via the subsequent `NtGetContextThread(-2)` readback at `0x7ab55`:

```x86asm
0x18007ab40: mov eax, 0xfe32380d
0x18007ab45: xor r8d, 0xe0bb65a8
0x18007ab4c: add r8d, r10d
0x18007ab4f: movsxd r10, r8d
0x18007ab52: mov rdx, rsi
0x18007ab55: syscall
0x18007ab57: mov r9d, eax
0x18007ab5a: shr r9d, 0xa
0x18007ab5e: xor r9d, eax
0x18007ab61: mov r10d, r9d
```

Additionally, function `0x18095604d` checks `EFLAGS.TF` (Trap Flag) inline, detecting single-stepping attempts directed at Megafunction `#9` or its exception-handler callees.

### 7.5 Intentional `int 3` SEH Unwind Trap and Post-Unwind Anti-Debug Continuation

Immediately following the Tier 2 HWBP arming and `NtQueryInformationProcess(-1, 7 [ProcessDebugPort])` probe at `0x639867`, `loader.dll` executes an intentional `int 3` (`0xCC`) instruction at `0x75ad5e` inside a guarded `__try` block:

```x86asm
0x18075ad50: push rax
0x18075ad51: mov dword ptr [rsp + 4], 0x20308440
0x18075ad59: mov r9d, dword ptr [rsp + 4]
0x18075ad5e: int3
0x18075ad5f: nop
0x18075ad60: pop rax
0x18075ad61: ret
0x18075ad62: outsb dx, byte ptr [rsi]
```

The enclosing function at `0xe467e0..0xe46935` (`.xdata` at `0x111f390`) registers language handler `0x180d065d0` with filter handler `0x180da1990`:

```x86asm
0x180e468a0: not byte ptr [rsi - 0x2e00be68]
0x180e468a6: lea rcx, [rip - 0x6e0863]
0x180e468ad: mov r8d, 0x61906e93
0x180e468b3: xor r8d, 0xa4d0780d
0x180e468ba: imul r8d, r8d, 0xc4c4d48d
0x180e468c1: movsxd rax, r8d
0x180e468c4: add rax, rcx
0x180e468c7: mov r9d, 0x8a5fff05
0x180e468cd: call rax
0x180e468cf: movzx eax, byte ptr [rbp - 0x41]
0x180e468d3: and al, 1
0x180e468d5: add rsp, 0x510
0x180e468dc: pop rbp
0x180e468dd: ret
0x180e468de: lea rcx, [rip - 0x524562]
0x180e468e5: mov r8d, 0xafe660b5
0x180e468eb: imul r8d, r8d, 0xeb98b99
0x180e468f2: movsxd r9, r8d
0x180e468f5: add r9, rcx
0x180e468f8: mov r10d, 0x285716d5
```

Runtime exception telemetry confirms the complete SEH unwind chain:
1. `int 3` raises `EXCEPTION_BREAKPOINT` (`0x80000003`) at `RIP = 0x18075ad5f`.
2. The Windows SEH dispatcher locates the enclosing `__try` via `.pdata -> .xdata -> lang_handler 0xd065d0`.
3. Filter handler `0xda1990` evaluates `EXCEPTION_EXECUTE_HANDLER`.
4. `ntdll.dll:RtlUnwindEx` (`0xd066e6`) unwinds to `TargetIp = 0xe46906`, `TargetFrame = 0x2ed3d8`, passing `ReturnValue = 0x80000003`.

The deliberate `int 3` serves dual purposes: (a) if an external debugger intercepts `EXCEPTION_BREAKPOINT` and swallows it rather than forwarding to the SEH chain, execution never reaches `0xe46906` and `loader.dll` stalls or diverges; (b) the exception code `0x80000003` flowing through `RtlUnwindEx` as `ReturnValue` becomes a live integrity token in registers at `0xe46906`, detectable if altered by exception-modifying hooks.

After the unwind completes at `0xe46906`, `loader.dll` continues with:
- `NtQueryInformationThread(-2, 1 [ThreadTimes])` at `0x63b725` (timing consistency check)
- `NtQueryInformationProcess(-1, 31 [ProcessDebugFlags])` at `0x63d439` (debugger flag readback)
- `NtOpenFile(\\??\\C:\\ProgramData)` / `NtFsControlFile` NTFS attestation (`0x63f590` / `0x6406a7`)
- `NtOpenProcessToken` / `NtQueryInformationToken(0x2f [TokenAppContainerSid])` (`0x651df8..0x6587f2`)
- `RtlLookupFunctionEntry` at `0xc965c2` (stack-frame integrity verification)

### 7.6 Periodic Memory-Integrity Monitoring Infrastructure (Static Architecture)

While the specific runtime cadence of background `.text` verification threads was not activated in offline emulation (`created_threads = 0`, `veh_handlers = 0`), `loader.dll` statically embeds the full architectural backbone for continuous periodic memory-integrity monitoring:

**IAT Wait/Synchronization/Thread Primitives (Representative Subset):**

| Imported DLL | Symbol | IAT RVA |
| :--- | :--- | :--- |
| `ntdll.dll` | `NtTerminateProcess` | `0x1107440` |
| `ntdll.dll` | `RtlPcToFileHeader` | `0x1107460` |
| `ntdll.dll` | `RtlVirtualUnwind` | `0x1107470` |
| `kernel32.dll` | `AcquireSRWLockExclusive` | `0x1107480` |
| `kernel32.dll` | `CloseHandle` | `0x1107488` |
| `kernel32.dll` | `CreateFileW` | `0x1107490` |
| `kernel32.dll` | `DeleteCriticalSection` | `0x1107498` |
| `kernel32.dll` | `EnterCriticalSection` | `0x11074a8` |
| `kernel32.dll` | `FindFirstFileExW` | `0x11074c0` |
| `kernel32.dll` | `FindNextFileW` | `0x11074c8` |
| `kernel32.dll` | `FlsAlloc` | `0x11074d0` |
| `kernel32.dll` | `FlsFree` | `0x11074d8` |
| `kernel32.dll` | `FlsGetValue` | `0x11074e0` |
| `kernel32.dll` | `FlsSetValue` | `0x11074e8` |
| `kernel32.dll` | `FlushFileBuffers` | `0x11074f0` |
| `kernel32.dll` | `GetCurrentThreadId` | `0x1107548` |
| `kernel32.dll` | `GetFileType` | `0x1107558` |
| `kernel32.dll` | `GetModuleFileNameW` | `0x1107568` |
| `kernel32.dll` | `GetModuleHandleExW` | `0x1107570` |
| `kernel32.dll` | `GetModuleHandleW` | `0x1107578` |
| `kernel32.dll` | `GetStdHandle` | `0x11075a0` |
| `kernel32.dll` | `GetSystemTimeAsFileTime` | `0x11075b0` |
| `kernel32.dll` | `InitializeCriticalSectionEx` | `0x11075d8` |
| `kernel32.dll` | `LeaveCriticalSection` | `0x1107610` |
| `kernel32.dll` | `QueryPerformanceCounter` | `0x1107628` |
| `kernel32.dll` | `QueryPerformanceFrequency` | `0x1107630` |
| `kernel32.dll` | `RaiseException` | `0x1107638` |
| `kernel32.dll` | `ReleaseSRWLockExclusive` | `0x1107640` |
| `kernel32.dll` | `SetFilePointerEx` | `0x1107648` |
| `kernel32.dll` | `SetStdHandle` | `0x1107658` |

**Timing Infrastructure:**
- `3,908` static `rdtsc` instructions distributed across all `.byfron` 256 KB windows, providing high-resolution cycle-accurate timing for interval measurements, anti-replay detection, and execution-speed anomaly triggers.
- `KUSER_SHARED_DATA` timer fields (`TickCountQuad` at `0x320`, `InterruptTime` at `0x8`, `SystemTime` at `0x14`, `QpcFrequency` at `0x3b8`) referenced across `1249` static sites, supplying wall-clock and monotonic timer sources independent of Win32 API hooks.
- IAT imports including `SleepConditionVariableSRW`, `WaitForSingleObjectEx`, `SleepEx`, `InitializeSRWLock`, `AcquireSRWLockExclusive`, and `InitializeCriticalSectionEx` provide the synchronization fabric for background worker threads executing periodic checks.

**Memory-Integrity Syscall Architecture:**
- Host `ntdll.dll` SSNs for `NtQueryVirtualMemory` (`0x23`), `NtProtectVirtualMemory` (`0x50`), `NtReadVirtualMemory` (`0x3f`), `NtFlushInstructionCache` (`0xeb`), `NtCreateSection` (`0x4a`), `NtMapViewOfSection` (`0x28`), `NtUnmapViewOfSection` (`0x2a`), and `NtQuerySection` (`0x51`) are embedded inside Megafunctions `#2` and `#4`, the two largest syscall-dense functions (`1,086` and `429` `syscall` instructions respectively).
- `IMAGE_SCN_MEM_EXECUTE` (`0x20000000`) appears in `689` raw pattern sites and `SEC_NO_CHANGE` (`0x00400000`) in `492` sites across `.byfron`, concentrated in `#2` bitfield extraction sequences documented in Section 2.3.
- The `NtQueryVirtualMemory` class `2` (`MemoryWorkingSetExInformation`) path, used for `MEMORY_WORKING_SET_EX_BLOCK.VirtualAttributes` extraction to detect page-level Copy-on-Write (`CoW`) tampering, is architecturally present but requires live process attachment to exercise (`unverified` runtime cadence).

**MiniDumpWriteDump Crash Telemetry (`#9`):**

When any integrity check fails, the fatal abort pipeline in Megafunction `#9` (`0x9136b0..0x954918`) loads `dbgcore.dll` dynamically (`LoadLibraryExA` at `0xb4e1ed`) and pins it via `LdrAddRefDll(0x1)` (`0xb4e303`), then invokes `dbgcore.dll:MiniDumpWriteDump` (`0x92edbd`) to capture a process minidump:

```x86asm
0x18092ed90: mov qword ptr [rbp + 0xc78], r8
0x18092ed97: pxor xmm4, xmm4
0x18092ed9b: movdqu xmmword ptr [rsp + 0x28], xmm4
0x18092eda1: lea rcx, [rbp + 0xb40]
0x18092eda8: mov qword ptr [rsp + 0x20], rcx
0x18092edad: mov rcx, 0xffffffffffffffff
0x18092edb4: mov r9d, 0xfbb67
0x18092edba: call r11
0x18092edbd: mov r10w, 0x67f8
0x18092edc2: sub r10d, dword ptr [rbp + 0xbd0]
0x18092edc9: imul r10d, r10d, 0x3687
0x18092edd0: add r10d, 0xffffd48b
0x18092edd7: mov rcx, qword ptr [rbp + 0xc10]
```

The `MiniDumpWriteDump` call uses `MiniDumpType = 0xFBB67` (a bitmask combining `MiniDumpWithFullMemory`, `MiniDumpWithHandleData`, `MiniDumpWithThreadInfo`, `MiniDumpWithUnloadedModules`, `MiniDumpWithFullMemoryInfo`, `MiniDumpWithCodeSegs`, and `MiniDumpFilterMemory`), writing to a temporary file created via `GetTempPathW` / `GetTempFileNameW` / `NtCreateFile(\\??\\C:\\Windows\\Temp\\tmp<N>.tmp)`. After the dump is written, `NtRaiseHardError(0x50000018)` displays a system error dialog, `NtClose` releases the temp file handle, and `NtTerminateProcess(-1)` at `0x953272` terminates the entire process, ensuring no tampered state persists past detection.

---

## 8. Explicit Unverified Boundaries and Defensive Limitations

To maintain strict empirical accuracy, mechanisms statically present in `loader.dll` that require live host-process attachment (`RobloxPlayerBeta.exe`), Windows kernel callbacks, or post-`0x625a6f` initialization are reported explicitly as `unverified`:
- **Continuous Background Memory-Integrity Worker Threads and VEH:** Neither `CreateThread`/`NtCreateThreadEx` nor `RtlAddVectoredExceptionHandler` executed before the `0x625a6f -> 0x9136b0` branch (`created_threads = 0`, `veh = 0`); active background `.text` SHA-256 verification cadences, `NtQueryVirtualMemory` working-set (`MemoryWorkingSetExInformation`) runtime polling, and live `Dr0` `#DB` fault recovery paths remain `unverified`.
- **Consumer of Encrypted `RT_RCDATA` Blob `ID 103` (`0x1130060`):** Although verified `AES` (`0xef9df0`), `SHA-256` (`0x7d4890`), and `ChaCha20` (`0xf49cb0`) tables exist in `.rdata`/`.byfron`, offline initialization stopped prior to decrypting resource `103` (`unverified`).
- **Host Attestation Protocol and Export `run` Arguments:** Invoking `run` (`0x1807f5ce0`) with zeroed registers executed zero Win32 APIs and returned cleanly; live shared context parameters passed by `RobloxPlayerBeta.exe` remain `unverified`.

---

## 9. Conclusion

Static cross-reference mapping paired with 30 calibrated emulation iterations (1,766 API events, 496 direct syscalls) establishes `loader.dll` as a native, un-packed 64-bit Hyperion anti-tamper module centered on layered memory and execution integrity. Rather than masking code on disk, `loader.dll` relies on `13` SEH-unified `.pdata` megafunctions implementing inline `PE\0\0` + Authenticode `WIN_CERTIFICATE` bounds verification (`48` sites in `#1`), 64-bit descriptor bitfield extraction (`#2`), `ProcessInstrumentationCallback` (`0x28`) zeroing prior to `ntdll.dll` anti-attach patching and memory-mapping operations, non-deterministic cloned syscall stubs using upper-bit `bit 12 == 0` SSN salting (`5,211` stubs), hardware `Dr0 = 0x180014d60` (`Dr7 = 0x70003`) watchpoints guarding runtime `.data` state, `PAGE_READONLY`-locked `.fptable` caching, offset-biased `SHA-256`/`AES`/`ChaCha20`/`FNV-1a` engines, `CS = 0x23` 32-bit compatibility wraparound SEH checks, `#9` crash-telemetry enforcement, RWX section detection (`0x180720a7a`, `0xA0000000` mask), `PEB->Ldr` custom module-name hashing (`basis 0x7d8bfdc0ffdf6873`, matching `user32.dll`), physical monitor `EDID 1.4` and NTFS `C:\\ProgramData` volume attestation, dual-tier hardware debug register defense (`Dr7 = 0x70003` data watchpoint + `Dr7 = 0xff` four-register execute traps on `.byfron` function prologues at `0xb5a210`, `0xea9480`, `0xe23890`, `0x956030`), intentional `int 3` SEH unwind traps dispatched via `RtlUnwindEx` to `0xe46906`, and `dbgcore.dll:MiniDumpWriteDump` (`MiniDumpType = 0xFBB67`) crash-telemetry enforcement at `0x92edbd`.

---

## 10. Complete 60-Window Spatial Profile Across `.byfron` (`0x60000..0xf3f376`)

| Window | RVA Range | Size (B) | Entropy | `syscall` | `cpuid` | `rdtsc` | TF-Clear | `gs:` Reads |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `0x060000-0x0a0000` | 262,144 | 7.1366 | 63 | 0 | 43 | 31 | 4 |
| 2 | `0x0a0000-0x0e0000` | 262,144 | 6.4787 | 4 | 0 | 1 | 14 | 7 |
| 3 | `0x0e0000-0x120000` | 262,144 | 6.5069 | 0 | 1 | 3 | 26 | 10 |
| 4 | `0x120000-0x160000` | 262,144 | 6.4981 | 2 | 1 | 3 | 34 | 22 |
| 5 | `0x160000-0x1a0000` | 262,144 | 6.5750 | 1 | 1 | 3 | 35 | 44 |
| 6 | `0x1a0000-0x1e0000` | 262,144 | 6.5151 | 1 | 0 | 2 | 9 | 55 |
| 7 | `0x1e0000-0x220000` | 262,144 | 6.5481 | 1 | 3 | 2 | 5 | 35 |
| 8 | `0x220000-0x260000` | 262,144 | 6.4308 | 18 | 0 | 10 | 18 | 12 |
| 9 | `0x260000-0x2a0000` | 262,144 | 6.5670 | 1 | 0 | 4 | 25 | 29 |
| 10 | `0x2a0000-0x2e0000` | 262,144 | 6.6000 | 1 | 0 | 0 | 18 | 65 |
| 11 | `0x2e0000-0x320000` | 262,144 | 6.7324 | 27 | 1 | 23 | 41 | 66 |
| 12 | `0x320000-0x360000` | 262,144 | 6.7635 | 83 | 24 | 96 | 91 | 98 |
| 13 | `0x360000-0x3a0000` | 262,144 | 6.5598 | 23 | 28 | 14 | 25 | 56 |
| 14 | `0x3a0000-0x3e0000` | 262,144 | 6.7213 | 231 | 18 | 108 | 116 | 211 |
| 15 | `0x3e0000-0x420000` | 262,144 | 6.6720 | 141 | 56 | 65 | 67 | 113 |
| 16 | `0x420000-0x460000` | 262,144 | 6.7384 | 158 | 106 | 50 | 91 | 138 |
| 17 | `0x460000-0x4a0000` | 262,144 | 6.6973 | 33 | 54 | 17 | 53 | 93 |
| 18 | `0x4a0000-0x4e0000` | 262,144 | 6.7942 | 149 | 54 | 111 | 106 | 172 |
| 19 | `0x4e0000-0x520000` | 262,144 | 6.7460 | 83 | 47 | 120 | 106 | 210 |
| 20 | `0x520000-0x560000` | 262,144 | 6.7094 | 163 | 0 | 160 | 182 | 266 |
| 21 | `0x560000-0x5a0000` | 262,144 | 6.8412 | 120 | 0 | 94 | 98 | 146 |
| 22 | `0x5a0000-0x5e0000` | 262,144 | 6.4246 | 23 | 16 | 16 | 54 | 86 |
| 23 | `0x5e0000-0x620000` | 262,144 | 6.6017 | 70 | 3 | 44 | 27 | 252 |
| 24 | `0x620000-0x660000` | 262,144 | 6.5069 | 127 | 2 | 108 | 70 | 168 |
| 25 | `0x660000-0x6a0000` | 262,144 | 6.4793 | 124 | 5 | 61 | 78 | 127 |
| 26 | `0x6a0000-0x6e0000` | 262,144 | 6.4942 | 128 | 2 | 79 | 71 | 161 |
| 27 | `0x6e0000-0x720000` | 262,144 | 6.5368 | 143 | 0 | 92 | 74 | 121 |
| 28 | `0x720000-0x760000` | 262,144 | 6.4033 | 33 | 0 | 32 | 19 | 20 |
| 29 | `0x760000-0x7a0000` | 262,144 | 6.7833 | 131 | 1 | 125 | 92 | 8 |
| 30 | `0x7a0000-0x7e0000` | 262,144 | 6.7876 | 149 | 1 | 126 | 80 | 68 |
| 31 | `0x7e0000-0x820000` | 262,144 | 6.7819 | 148 | 1 | 110 | 107 | 38 |
| 32 | `0x820000-0x860000` | 262,144 | 6.7483 | 167 | 2 | 170 | 118 | 58 |
| 33 | `0x860000-0x8a0000` | 262,144 | 6.7639 | 135 | 3 | 66 | 79 | 118 |
| 34 | `0x8a0000-0x8e0000` | 262,144 | 6.8266 | 133 | 0 | 154 | 140 | 247 |
| 35 | `0x8e0000-0x920000` | 262,144 | 6.7420 | 107 | 0 | 53 | 65 | 70 |
| 36 | `0x920000-0x960000` | 262,144 | 6.6770 | 65 | 1 | 48 | 46 | 246 |
| 37 | `0x960000-0x9a0000` | 262,144 | 6.5865 | 40 | 2 | 46 | 37 | 37 |
| 38 | `0x9a0000-0x9e0000` | 262,144 | 6.8547 | 139 | 3 | 85 | 112 | 147 |
| 39 | `0x9e0000-0xa20000` | 262,144 | 6.8535 | 114 | 1 | 101 | 77 | 61 |
| 40 | `0xa20000-0xa60000` | 262,144 | 6.6395 | 94 | 1 | 47 | 59 | 41 |
| 41 | `0xa60000-0xaa0000` | 262,144 | 6.4790 | 1 | 0 | 4 | 0 | 2 |
| 42 | `0xaa0000-0xae0000` | 262,144 | 6.8100 | 163 | 6 | 69 | 79 | 71 |
| 43 | `0xae0000-0xb20000` | 262,144 | 6.8787 | 69 | 0 | 72 | 56 | 42 |
| 44 | `0xb20000-0xb60000` | 262,144 | 6.3882 | 19 | 0 | 29 | 25 | 57 |
| 45 | `0xb60000-0xba0000` | 262,144 | 6.7244 | 112 | 0 | 67 | 596 | 32 |
| 46 | `0xba0000-0xbe0000` | 262,144 | 6.6136 | 146 | 0 | 71 | 86 | 22 |
| 47 | `0xbe0000-0xc20000` | 262,144 | 6.7502 | 113 | 0 | 113 | 127 | 58 |
| 48 | `0xc20000-0xc60000` | 262,144 | 6.6631 | 103 | 0 | 103 | 96 | 74 |
| 49 | `0xc60000-0xca0000` | 262,144 | 6.7667 | 102 | 0 | 83 | 73 | 173 |
| 50 | `0xca0000-0xce0000` | 262,144 | 6.8423 | 81 | 0 | 66 | 31 | 150 |
| 51 | `0xce0000-0xd20000` | 262,144 | 6.8767 | 120 | 3 | 84 | 84 | 75 |
| 52 | `0xd20000-0xd60000` | 262,144 | 6.8189 | 72 | 6 | 73 | 60 | 127 |
| 53 | `0xd60000-0xda0000` | 262,144 | 6.7660 | 116 | 0 | 111 | 128 | 98 |
| 54 | `0xda0000-0xde0000` | 262,144 | 6.7044 | 106 | 0 | 79 | 81 | 123 |
| 55 | `0xde0000-0xe20000` | 262,144 | 6.7774 | 78 | 0 | 72 | 84 | 63 |
| 56 | `0xe20000-0xe60000` | 262,144 | 6.7662 | 55 | 0 | 45 | 39 | 16 |
| 57 | `0xe60000-0xea0000` | 262,144 | 6.8298 | 77 | 0 | 77 | 58 | 48 |
| 58 | `0xea0000-0xee0000` | 262,144 | 6.8450 | 213 | 0 | 130 | 114 | 64 |
| 59 | `0xee0000-0xf20000` | 262,144 | 6.7440 | 51 | 2 | 38 | 40 | 32 |
| 60 | `0xf20000-0xf3f376` | 127,862 | 6.8592 | 41 | 0 | 30 | 20 | 23 |

---

## 11. Static and Dynamic System-Integrity Reference Tables

### 11.1 Preloaded and `LdrAddRefDll(0x1)`-Pinned System Libraries (`16` Modules)

| Order | Module | Functional Role | `LoadLibraryExA` Caller RVA | `LdrAddRefDll` Caller RVA | Emulated Base |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `dbghelp.dll` | debugging and symbols | `0x5b6390` | `0x5b64dc` | `0x7ff8b0000000` |
| 2 | `psapi.dll` | debugging and symbols | `0x5b6c88` | `0x5b6dd5` | `0x7ff8c0000000` |
| 3 | `version.dll` | os session and power | `0x5b7261` | `0x5b7391` | `0x7ff8d0000000` |
| 4 | `verifier.dll` | debugging and symbols | `0x5b7721` | `0x5b7985` | `0x7ff8e0000000` |
| 5 | `powrprof.dll` | os session and power | `0x5b7df2` | `0x5b8014` | `0x7ff8f0000000` |
| 6 | `CRYPTSP.dll` | crypto and authenticode | `0x5b8545` | `0x5b875d` | `0x7ff900000000` |
| 7 | `bcrypt.dll` | crypto and authenticode | `0x5b8c8a` | `0x5b8e7b` | `0x7ff830000000` |
| 8 | `ncrypt.dll` | crypto and authenticode | `0x5b9327` | `0x5b945e` | `0x7ff910000000` |
| 9 | `GPAPI.dll` | crypto and authenticode | `0x5b997f` | `0x5b9ad9` | `0x7ff920000000` |
| 10 | `cryptnet.dll` | crypto and authenticode | `0x5b9e6a` | `0x5b9ff2` | `0x7ff930000000` |
| 11 | `cryptbase.dll` | crypto and authenticode | `0x5ba3e2` | `0x5ba513` | `0x7ff8a0000000` |
| 12 | `imagehlp.dll` | debugging and symbols | `0x5ba87e` | `0x5ba9b1` | `0x7ff940000000` |
| 13 | `advapi32.dll` | os session and power | `0x5baee7` | `0x5bb01e` | `0x7ff890000000` |
| 14 | `crypt32.dll` | crypto and authenticode | `0x5bb41d` | `0x5bb65d` | `0x7ff950000000` |
| 15 | `wtsapi32.dll` | os session and power | `0x5bbd54` | `0x5bbf95` | `0x7ff960000000` |
| 16 | `winsta.dll` | os session and power | `0x5bc471` | `0x5bc5be` | `0x7ff970000000` |

### 11.2 All `48` `PE\0\0` Integrity Validation Sites Inside Megafunction `#1` (`0x7ac70..0x2cca02`)

| # | Check RVA | Containing Functional Unit |
| :--- | :--- | :--- |
| 1 | `0x86dee` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 2 | `0x87ef0` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 3 | `0x884b0` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 4 | `0x89021` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 5 | `0x92adf` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 6 | `0x9417c` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 7 | `0xa1f20` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 8 | `0xa3a6d` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 9 | `0xa8b6a` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 10 | `0xaa63c` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 11 | `0xada9b` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 12 | `0xadecc` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 13 | `0xbe06c` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 14 | `0xc3889` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 15 | `0xd27dc` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 16 | `0xd973a` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 17 | `0xddfff` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 18 | `0xde4ac` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 19 | `0xed4a7` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 20 | `0xfb3d8` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 21 | `0xfb86c` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 22 | `0xfbe9c` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 23 | `0x103f82` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 24 | `0x10992b` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 25 | `0x10f6f7` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 26 | `0x12ed47` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 27 | `0x12f527` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 28 | `0x12f84a` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 29 | `0x136fab` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 30 | `0x13e126` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 31 | `0x13e669` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 32 | `0x13eb62` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 33 | `0x13f15d` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 34 | `0x13f51c` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 35 | `0x13fb55` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 36 | `0x1401e7` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 37 | `0x14b885` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 38 | `0x152d1c` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 39 | `0x174fcc` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 40 | `0x175357` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 41 | `0x1769e7` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 42 | `0x195dbc` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 43 | `0x22c48c` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 44 | `0x257f04` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 45 | `0x25d658` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 46 | `0x269907` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 47 | `0x2804cf` | Megafunction `#1` (`0x7ac70..0x2cca02`) |
| 48 | `0x285cab` | Megafunction `#1` (`0x7ac70..0x2cca02`) |

### 11.3 Verified `KUSER_SHARED_DATA` (`0x7ffe0000`) Static Literal vs. Runtime References

| Offset | Window Kernel Field / Interpretation | Static `.byfron` Refs | Runtime Emulated Reads (iteration 30) |
| :--- | :--- | :--- | :--- |
| `0x260` | Other KUSER_SHARED_DATA Field | 47 | 0 |
| `0x270` | Other KUSER_SHARED_DATA Field | 45 | 0 |
| `0x2c4` | TimeZoneId / BootId | 42 | 22 |
| `0x320` | TickCountQuad (KSYSTEM_TIME) | 41 | 1 |
| `0x2e4` | Other KUSER_SHARED_DATA Field | 39 | 0 |
| `0x240` | ProcessorFeatures / XState / FeatureMask | 38 | 168 |
| `0x324` | Other KUSER_SHARED_DATA Field | 38 | 0 |
| `0x3e0` | Other KUSER_SHARED_DATA Field | 38 | 0 |
| `0x26c` | Other KUSER_SHARED_DATA Field | 36 | 0 |
| `0x4` | Other KUSER_SHARED_DATA Field | 36 | 1 |
| `0x3d8` | Other KUSER_SHARED_DATA Field | 34 | 0 |
| `0x5` | Other KUSER_SHARED_DATA Field | 33 | 0 |
| `0x2d4` | KdDebuggerEnabled | 33 | 1 |
| `0x3c0` | QpcFrequency / TimeZone | 32 | 9 |
| `0x8` | InterruptTime (KSYSTEM_TIME) | 32 | 82 |
| `0x14` | SystemTime (KSYSTEM_TIME) | 32 | 129 |
| `0x381` | Other KUSER_SHARED_DATA Field | 31 | 0 |
| `0x330` | Other KUSER_SHARED_DATA Field | 31 | 0 |
| `0x325` | Other KUSER_SHARED_DATA Field | 29 | 0 |
| `0x31` | Other KUSER_SHARED_DATA Field | 29 | 0 |
| `0x2e5` | Other KUSER_SHARED_DATA Field | 29 | 0 |
| `0x328` | Other KUSER_SHARED_DATA Field | 29 | 0 |
| `0x2f0` | Other KUSER_SHARED_DATA Field | 28 | 0 |
| `0x9` | Other KUSER_SHARED_DATA Field | 27 | 0 |
| `0x3d9` | Other KUSER_SHARED_DATA Field | 27 | 0 |
| `0x380` | Other KUSER_SHARED_DATA Field | 27 | 0 |
| `0x2c5` | Other KUSER_SHARED_DATA Field | 25 | 0 |
| `0x261` | Other KUSER_SHARED_DATA Field | 25 | 0 |
| `0x15` | Other KUSER_SHARED_DATA Field | 24 | 0 |
| `0x26d` | Other KUSER_SHARED_DATA Field | 24 | 0 |
| `0x271` | Other KUSER_SHARED_DATA Field | 22 | 0 |
| `0x2d5` | Other KUSER_SHARED_DATA Field | 21 | 0 |
| `0x329` | Other KUSER_SHARED_DATA Field | 21 | 0 |
| `0x331` | Other KUSER_SHARED_DATA Field | 20 | 0 |
| `0x30` | Other KUSER_SHARED_DATA Field | 19 | 1 |
| `0x3c1` | Other KUSER_SHARED_DATA Field | 19 | 0 |
| `0x241` | Other KUSER_SHARED_DATA Field | 18 | 0 |
| `0x321` | Other KUSER_SHARED_DATA Field | 17 | 0 |
| `0x3e1` | Other KUSER_SHARED_DATA Field | 17 | 0 |
| `0x2f1` | Other KUSER_SHARED_DATA Field | 15 | 0 |
| `0x26b` | Other KUSER_SHARED_DATA Field | 9 | 0 |
| `0x2d3` | Other KUSER_SHARED_DATA Field | 7 | 0 |
| `0x2ef` | Other KUSER_SHARED_DATA Field | 7 | 0 |
| `0x2c3` | Other KUSER_SHARED_DATA Field | 7 | 0 |
| `0x323` | Other KUSER_SHARED_DATA Field | 6 | 0 |
| `0x3` | Other KUSER_SHARED_DATA Field | 5 | 0 |
| `0x23f` | Other KUSER_SHARED_DATA Field | 4 | 0 |
| `0x7` | Other KUSER_SHARED_DATA Field | 4 | 0 |
| `0x3d7` | Other KUSER_SHARED_DATA Field | 3 | 0 |
| `0x13` | Other KUSER_SHARED_DATA Field | 3 | 0 |
| `0x26f` | Other KUSER_SHARED_DATA Field | 3 | 0 |
| `0x2f` | Other KUSER_SHARED_DATA Field | 3 | 0 |
| `0x37f` | Other KUSER_SHARED_DATA Field | 2 | 0 |
| `0x3bf` | Other KUSER_SHARED_DATA Field | 2 | 0 |
| `0x31f` | Other KUSER_SHARED_DATA Field | 2 | 0 |
| `0x327` | Other KUSER_SHARED_DATA Field | 2 | 0 |
| `0x3df` | Other KUSER_SHARED_DATA Field | 2 | 0 |
| `0x25f` | Other KUSER_SHARED_DATA Field | 2 | 0 |
| `0x32f` | Other KUSER_SHARED_DATA Field | 2 | 0 |
| `0x37c` | Other KUSER_SHARED_DATA Field | 1 | 0 |
| `0x470` | Other KUSER_SHARED_DATA Field | 1 | 0 |
| `0x0` | Other KUSER_SHARED_DATA Field | 1 | 0 |
| `0x2e3` | Other KUSER_SHARED_DATA Field | 1 | 0 |
| `0xee8` | Runtime Obfuscated Computed Reference | 0 | 64 |
| `0x3b0` | Runtime Obfuscated Computed Reference | 0 | 36 |
| `0xb28` | Runtime Obfuscated Computed Reference | 0 | 2 |
| `0xd8` | Runtime Obfuscated Computed Reference | 0 | 2 |
| `0x5b8` | Runtime Obfuscated Computed Reference | 0 | 2 |
| `0x88` | Runtime Obfuscated Computed Reference | 0 | 1 |
| `0x500` | Runtime Obfuscated Computed Reference | 0 | 1 |
| `0x290` | Runtime Obfuscated Computed Reference | 0 | 1 |
| `0xcb8` | Runtime Obfuscated Computed Reference | 0 | 1 |
| `0x448` | Runtime Obfuscated Computed Reference | 0 | 1 |

### 11.4 Host `ntdll.dll` Integrity and Memory Service SSNs vs. `ntdll.dll` Attach Protect Events

| Memory / Security Kernel Export | Host Windows SSN |
| :--- | :--- |
| `ntdll.dll:NtAllocateVirtualMemory` | `0x18` |
| `ntdll.dll:NtCreateDebugObject` | `0xa6` |
| `ntdll.dll:NtCreateSection` | `0x4a` |
| `ntdll.dll:NtCreateThreadEx` | `0xc2` |
| `ntdll.dll:NtDebugActiveProcess` | `0xce` |
| `ntdll.dll:NtExtendSection` | `0xe3` |
| `ntdll.dll:NtFlushInstructionCache` | `0xe9` |
| `ntdll.dll:NtFreeVirtualMemory` | `0x1e` |
| `ntdll.dll:NtGetContextThread` | `0xf3` |
| `ntdll.dll:NtLockVirtualMemory` | `0x10e` |
| `ntdll.dll:NtMapViewOfSection` | `0x28` |
| `ntdll.dll:NtOpenProcessToken` | `0x129` |
| `ntdll.dll:NtOpenSection` | `0x37` |
| `ntdll.dll:NtProtectVirtualMemory` | `0x50` |
| `ntdll.dll:NtQueryInformationProcess` | `0x19` |
| `ntdll.dll:NtQueryInformationThread` | `0x25` |
| `ntdll.dll:NtQueryInformationToken` | `0x21` |
| `ntdll.dll:NtQuerySection` | `0x51` |
| `ntdll.dll:NtQuerySystemInformation` | `0x36` |
| `ntdll.dll:NtQueryVirtualMemory` | `0x23` |
| `ntdll.dll:NtRaiseHardError` | `0x169` |
| `ntdll.dll:NtReadVirtualMemory` | `0x3f` |
| `ntdll.dll:NtResumeThread` | `0x52` |
| `ntdll.dll:NtSetContextThread` | `0x18d` |
| `ntdll.dll:NtSetInformationProcess` | `0x1c` |
| `ntdll.dll:NtSetInformationThread` | `0xd` |
| `ntdll.dll:NtSuspendThread` | `0x1be` |
| `ntdll.dll:NtTerminateProcess` | `0x2c` |
| `ntdll.dll:NtUnmapViewOfSection` | `0x2a` |
| `ntdll.dll:NtWriteVirtualMemory` | `0x3a` |

Observed `ntdll.dll` virtual protection flips bracketing `0xC3` writes:

| Event # | Caller RVA | Target Address in `ntdll.dll` | Size | Memory Protection Constant |
| :--- | :--- | :--- | :--- | :--- |
| 224 | `0x60cd3d` | `0x7ff8000ccaf0` | `0x1` | `0x40` |
| 226 | `0x60f0f4` | `0x7ff8000ccaf0` | `0x1` | `0x20` |
| 228 | `0x60d26f` | `0x7ff8000a10e0` | `0x1` | `0x40` |
| 230 | `0x60f0f4` | `0x7ff8000a10e0` | `0x1` | `0x20` |
| 232 | `0x60d748` | `0x7ff8000a10f0` | `0x1` | `0x40` |
| 234 | `0x60f0f4` | `0x7ff8000a10f0` | `0x1` | `0x20` |
| 236 | `0x60d26f` | `0x7ff8000d8d00` | `0x1` | `0x40` |
| 238 | `0x60f45f` | `0x7ff8000d8d00` | `0x1` | `0x20` |

---

## 12. Function Pointer Table Dispatch Slots, FNV-1a Sites, and Megafunction Entries

### 12.1 `.fptable` (`0x50000..0x500ff`) All Referenced Offsets Across `.byfron`

| Slot RVA | Static Ref Count | First Reference RVA | Representative Instruction |
| :--- | :--- | :--- | :--- |
| `0x50000` | 2 | `0xb69098` | `mov rax, qword ptr [rip - 0xb1909f]` |
| `0x50005` | 1 | `0x467631` | `lea rdx, [rip - 0x417633]` |
| `0x50018` | 2 | `0x8738e0` | `mov rax, qword ptr [rip - 0x8238cf]` |
| `0x50019` | 1 | `0xc8795c` | `lea r10, [rip - 0xc3794a]` |
| `0x5001e` | 2 | `0x9bc8d1` | `lea rdx, [rip - 0x96c8ba]` |
| `0x50025` | 2 | `0x196395` | `lea r11, [rip - 0x146377]` |
| `0x50029` | 1 | `0xa3b381` | `lea rax, [rip - 0x9eb35f]` |
| `0x50032` | 1 | `0xbd2202` | `lea r8, [rip - 0xb821d7]` |
| `0x50033` | 1 | `0xc7de77` | `lea r10, [rip - 0xc2de4b]` |
| `0x50035` | 1 | `0x232dae` | `lea rax, [rip - 0x1e2d80]` |
| `0x5003c` | 1 | `0x9bf202` | `lea r11, [rip - 0x96f1cd]` |
| `0x50042` | 1 | `0xd3f830` | `lea r11, [rip - 0xcef7f5]` |
| `0x50048` | 1 | `0xe6fe0d` | `lea rbx, [rip - 0xe1fdcc]` |
| `0x5004e` | 1 | `0x42c05e` | `lea r10, [rip - 0x3dc017]` |
| `0x5004f` | 1 | `0x9f911b` | `lea r10, [rip - 0x9a90d3]` |
| `0x50055` | 1 | `0xf50e0` | `lea r10, [rip - 0xa5092]` |
| `0x50062` | 1 | `0x4b7cef` | `lea r9, [rip - 0x467c94]` |
| `0x50063` | 1 | `0x4bdc5a` | `lea r10, [rip - 0x46dbfe]` |
| `0x50067` | 1 | `0xa91cee` | `lea r11, [rip - 0xa41c8e]` |
| `0x50069` | 1 | `0x9bb03d` | `lea r9, [rip - 0x96afdb]` |
| `0x5006b` | 1 | `0x605476` | `lea rax, [rip - 0x5b5412]` |
| `0x5006c` | 2 | `0x4ef895` | `lea r10, [rip - 0x49f830]` |
| `0x5006e` | 5 | `0x9576d9` | `lea r9, [rip - 0x907672]` |
| `0x50072` | 1 | `0x38991d` | `lea rdx, [rip - 0x3398b2]` |
| `0x5007f` | 6 | `0x84f38` | `lea rcx, [rip - 0x34ec0]` |
| `0x50087` | 1 | `0x71ef73` | `lea r11, [rip - 0x6ceef3]` |
| `0x5008c` | 1 | `0x952cd2` | `lea rcx, [rip - 0x902c4d]` |
| `0x50090` | 1 | `0x9d7148` | `mov r10, qword ptr [rip - 0x9870bf]` |
| `0x50091` | 1 | `0x1964d7` | `lea r9, [rip - 0x14644d]` |
| `0x5009f` | 1 | `0xc7ea01` | `lea r10, [rip - 0xc2e969]` |
| `0x500a0` | 1 | `0x89815a` | `mov rax, qword ptr [rip - 0x8480c1]` |
| `0x500a4` | 1 | `0x2e31e6` | `lea rax, [rip - 0x293149]` |
| `0x500a6` | 1 | `0xc9ceb6` | `lea r8, [rip - 0xc4ce17]` |
| `0x500ae` | 1 | `0x1377db` | `lea rax, [rip - 0xe7734]` |
| `0x500af` | 1 | `0x4ec40a` | `lea r10, [rip - 0x49c362]` |
| `0x500b5` | 2 | `0xe7a6a1` | `lea rbx, [rip - 0xe2a5f3]` |
| `0x500ba` | 1 | `0xf23173` | `lea r9, [rip - 0xed30c0]` |
| `0x500c1` | 1 | `0x585304` | `lea rcx, [rip - 0x53524a]` |
| `0x500c5` | 1 | `0x3d5f70` | `lea r10, [rip - 0x385eb2]` |
| `0x500cc` | 8 | `0x995b85` | `lea r9, [rip - 0x945ac0]` |
| `0x500d0` | 1 | `0xd17f12` | `mov rax, qword ptr [rip - 0xcc7e49]` |
| `0x500d1` | 3 | `0x4241e8` | `lea r14, [rip - 0x3d411e]` |
| `0x500d3` | 1 | `0x20d428` | `lea r8, [rip - 0x1bd35c]` |
| `0x500d4` | 1 | `0xa99386` | `lea rax, [rip - 0xa492b9]` |
| `0x500d5` | 1 | `0xa995fa` | `lea r11, [rip - 0xa4952c]` |
| `0x500d8` | 1 | `0x2195e6` | `lea rax, [rip - 0x1c9515]` |
| `0x500da` | 2 | `0x59daee` | `lea rbx, [rip - 0x54da1b]` |
| `0x500dd` | 1 | `0xe120a9` | `lea rax, [rip - 0xdc1fd3]` |
| `0x500e5` | 3 | `0x3347c3` | `lea r9, [rip - 0x2e46e5]` |
| `0x500f8` | 1 | `0x9d508a` | `mov rax, qword ptr [rip - 0x984f99]` |

### 12.2 Complete Inventory of `22` 64-Bit FNV-1a Prime (`0x100000001b3`) Sites

| # | FNV Prime RVA | Enclosing Function | Function Size (B) | Adjacent Instruction Context |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `0x81d2fd` | `0x7f95a0` | 399,863 | `test ah, ah; pushfq; bnd retf; test r8d, r8d; movabs r10, 0x100000001b3` |
| 2 | `0xa6823a` | `0xa3b910` | 381,816 | `movq mm7, qword ptr [rbp + 0x5c0]; movabs rdx, 0x100000001b3; test rax, rax; mov qword ptr [rbp + 0x758], rax; je 0x180a68388` |
| 3 | `0xa68354` | `0xa3b910` | 381,816 | `ret 0xf48; scasd eax, dword ptr [rdi]` |
| 4 | `0xa6c9b0` | `0xa3b910` | 381,816 | `movzx r10d, byte ptr [rdi + r9]; xor r10, rax; movabs rsi, 0x100000001b3; imul r10, rsi; xor r10, r8` |
| 5 | `0xa6d04c` | `0xa3b910` | 381,816 | `jo 0x180a6d047; add byte ptr [rax], al; mov rcx, qword ptr [rbp + 8]; movabs rdx, 0x100000001b3; je 0x180a6d15e` |
| 6 | `0xa6f635` | `0xa3b910` | 381,816 | `add byte ptr [rbx + rcx*4 - 0x5b], cl; js 0x180a6f635; add byte ptr [rax], al; movabs rbx, 0x100000001b3; jmp 0x180a6f678` |
| 7 | `0xa6fa90` | `0xa3b910` | 381,816 | `js 0x180a6fa8c; add byte ptr [rax], al; mov r14, qword ptr [rbp + 0x78]; movabs rbx, 0x100000001b3; mov rax, qword ptr [rbp + 0x810]` |
| 8 | `0xa6fec1` | `0xa3b910` | 381,816 | `movq mm4, qword ptr [rbp + 0x370]; movabs rbx, 0x100000001b3; jne 0x180a6ff5e; movabs r13, 0xcbf29ce484222325; mov r11, qword ptr [rbp + 0x3b8]` |
| 9 | `0xa6ffe6` | `0xa3b910` | 381,816 | `add al, 7; xor rsi, r13; mov rbx, rdx; movabs r13, 0x100000001b3; imul rsi, r13` |
| 10 | `0xa70012` | `0xa3b910` | 381,816 | `movd mm1, esi; movq xmm5, rbx; movabs rbx, 0x100000001b3; movdqa xmm0, xmm1; psrlq xmm0, 0x20` |
| 11 | `0xa70693` | `0xa3b910` | 381,816 | `add byte ptr [rbx + rcx*4 - 0x4b], cl` |
| 12 | `0xa707c5` | `0xa3b910` | 381,816 | `add byte ptr [rax], al; add byte ptr [rax], al; add byte ptr [rbp + 0x31], al; leave; movabs rbx, 0x100000001b3` |
| 13 | `0xa732e7` | `0xa3b910` | 381,816 | `movzx r10d, byte ptr [rdi + r9]; xor r11, r10; movabs r12, 0x100000001b3; imul r11, r12; xor r11, rcx` |
| 14 | `0xa73434` | `0xa3b910` | 381,816 | `pxor mm5, mm1; movq rdx, xmm5; movabs r12, 0x100000001b3; jmp 0x180a7333f; nop word ptr cs:[rax + rax]` |
| 15 | `0xa738e0` | `0xa3b910` | 381,816 | `cmp byte ptr [rax], cl; add byte ptr [rax], al; mov r15, qword ptr [rbp + 0x18]; movabs rbx, 0x100000001b3; xor edx, edx` |
| 16 | `0xa73c3a` | `0xa3b910` | 381,816 | `add byte ptr [rbx + rcx*4 - 0x4b], cl; call 0x1c8a73c3d; mov ebx, 0x1b3; add byte ptr [rcx], al; add byte ptr [rax], al` |
| 17 | `0xa740b7` | `0xa3b910` | 381,816 | `add byte ptr [rbx + rcx*4 - 0x4b], cl; call 0x1c8a740ba; mov ebx, 0x1b3; add byte ptr [rcx], al; add byte ptr [rax], al` |
| 18 | `0xa745f6` | `0xa3b910` | 381,816 | `ror dword ptr [rcx + rcx*4 - 0x4b], cl; adc byte ptr [rip - 0x44b80000], al; mov bl, 1; add byte ptr [rax], al; add byte ptr [rcx], al` |
| 19 | `0xa74835` | `0xa3b910` | 381,816 | `adc byte ptr [rip - 0x74b40000], al; push rbp; or byte ptr [rax - 0x45], cl; mov bl, 1; add byte ptr [rax], al` |
| 20 | `0xa74ba0` | `0xa3b910` | 381,816 | `adc byte ptr [rip - 0x74b40000], al; push rbp; or byte ptr [rax - 0x45], cl; mov bl, 1; add byte ptr [rax], al` |
| 21 | `0xa750c0` | `0xa3b910` | 381,816 | `add byte ptr [rcx + rcx*4 - 0x4b], cl; adc byte ptr [rip - 0x44b80000], al; mov bl, 1; add byte ptr [rax], al; add byte ptr [rcx], al` |
| 22 | `0xa7533b` | `0xa3b910` | 381,816 | `pop rax` |

### 12.3 Entry Disassemblies Across Top-15 `.pdata` Megafunctions

**Megafunction #1 Entry (`0x7ac70`, size 2,432,402 B, unwind `0x3`):**
```x86asm
0x18007ac70: push rbp
0x18007ac71: push rsi
0x18007ac72: push rbx
0x18007ac73: push rdi
0x18007ac74: push r12
0x18007ac76: push r13
```

**Megafunction #2 Entry (`0x34b6a0`, size 2,294,164 B, unwind `0x3`):**
```x86asm
0x18034b6a0: push rbp
0x18034b6a1: push r14
0x18034b6a3: push r12
0x18034b6a5: push rbx
0x18034b6a6: push r15
0x18034b6a8: push rdi
```

**Megafunction #3 Entry (`0x5b5c20`, size 1,424,904 B, unwind `0x3`):**
```x86asm
0x1805b5c20: push rbp
0x1805b5c21: push r14
0x1805b5c23: push r13
0x1805b5c25: push r12
0x1805b5c27: push rdi
0x1805b5c28: push rbx
```

**Megafunction #4 Entry (`0xb75d30`, size 1,069,130 B, unwind `0x3`):**
```x86asm
0x180b75d30: push rbp
0x180b75d31: push r13
0x180b75d33: push r14
0x180b75d35: push r15
0x180b75d37: push rbx
0x180b75d38: push rsi
```

**Megafunction #5 Entry (`0xda3c50`, size 442,137 B, unwind `0x3`):**
```x86asm
0x180da3c50: push rbp
0x180da3c51: push rsi
0x180da3c52: push rbx
0x180da3c53: push r15
0x180da3c55: push rdi
0x180da3c56: push r12
```

**Megafunction #6 Entry (`0x7f95a0`, size 399,863 B, unwind `0x3`):**
```x86asm
0x1807f95a0: push rbp
0x1807f95a1: push rsi
0x1807f95a2: push rbx
0x1807f95a3: push r15
0x1807f95a5: push r12
0x1807f95a7: push rdi
```

**Megafunction #7 Entry (`0xa3b910`, size 381,816 B, unwind `0x3`):**
```x86asm
0x180a3b910: push rbp
0x180a3b911: push r15
0x180a3b913: push rbx
0x180a3b914: push r12
0x180a3b916: push rsi
0x180a3b917: push r13
```

**Megafunction #8 Entry (`0x899330`, size 329,909 B, unwind `0x3`):**
```x86asm
0x180899330: push rbp
0x180899331: push r13
0x180899333: push r15
0x180899335: push rbx
0x180899336: push r12
0x180899338: push r14
```

**Megafunction #9 Entry (`0x9136b0`, size 266,856 B, unwind `0x3`):**
```x86asm
0x1809136b0: push rbp
0x1809136b1: push r13
0x1809136b3: push r15
0x1809136b5: push r14
0x1809136b7: push rdi
0x1809136b8: push rsi
```

**Megafunction #10 Entry (`0x779680`, size 261,094 B, unwind `0x3`):**
```x86asm
0x180779680: push rbp
0x180779681: push rsi
0x180779682: push r13
0x180779684: push rdi
0x180779685: push r12
0x180779687: push r15
```

**Megafunction #11 Entry (`0xd3d470`, size 221,424 B, unwind `0x3`):**
```x86asm
0x180d3d470: push rbp
0x180d3d471: push rbx
0x180d3d472: push rdi
0x180d3d473: push rsi
0x180d3d474: push r12
0x180d3d476: push r14
```

**Megafunction #12 Entry (`0xb18420`, size 211,752 B, unwind `0x0`):**
```x86asm
0x180b18420: push r12
0x180b18422: push rbp
0x180b18423: push r15
0x180b18425: push rdi
0x180b18426: push rbx
0x180b18427: push r14
```

**Megafunction #13 Entry (`0x95ce70`, size 200,366 B, unwind `0x3`):**
```x86asm
0x18095ce70: push rbp
0x18095ce71: push rbx
0x18095ce72: push r15
0x18095ce74: push r12
0x18095ce76: push rsi
0x18095ce77: push r13
```

**Megafunction #14 Entry (`0x729600`, size 198,362 B, unwind `0x3`):**
```x86asm
0x180729600: push rbp
0x180729601: push r12
0x180729603: push r13
0x180729605: push rdi
0x180729606: push rbx
0x180729607: push r14
```

**Megafunction #15 Entry (`0xd76b00`, size 175,080 B, unwind `0x0`):**
```x86asm
0x180d76b00: push r12
0x180d76b02: push r14
0x180d76b04: push rbp
0x180d76b05: push rdi
0x180d76b06: push r13
0x180d76b08: push r15
```

---

## 13. Dynamic Execution Trace Data (iteration 30)

### 13.1 Observed `CPUID` Leaf Invocations (`40` Earliest Events)

| Index | Caller RVA | Requested `CPUID` Leaf (`EAX`) |
| :--- | :--- | :--- |
| 1 | `0xd2001e` | `0x8000001b` |
| 2 | `0xd20c9b` | `0x15` |
| 3 | `0xd20f12` | `0x80000007` |
| 4 | `0xd213f5` | `0x8000000b` |
| 5 | `0xd215b5` | `0x19` |
| 6 | `0xab5582` | `0x0` |
| 7 | `0xab55a7` | `0x1` |
| 8 | `0xab562c` | `0x7` |
| 9 | `0x9d4a87` | `0x1` |
| 10 | `0x5b5d05` | `0x19` |
| 11 | `0x5bc84d` | `0x19` |
| 12 | `0x5bd904` | `0x40000016` |
| 13 | `0x5bdf68` | `0x0` |
| 14 | `0x5bdf68` | `0x1` |
| 15 | `0x5bdf68` | `0x2` |
| 16 | `0x5bdf68` | `0x3` |
| 17 | `0x5bdf68` | `0x4` |
| 18 | `0x5bdf68` | `0x5` |
| 19 | `0x5bdf68` | `0x6` |
| 20 | `0x5bdf68` | `0x7` |
| 21 | `0x5bdf68` | `0x8` |
| 22 | `0x5bdf68` | `0x9` |
| 23 | `0x5bdf68` | `0xa` |
| 24 | `0x5bdf68` | `0xb` |
| 25 | `0x5bdf68` | `0xc` |
| 26 | `0x5bdf68` | `0xd` |
| 27 | `0x5bdf68` | `0xe` |
| 28 | `0x5bdf68` | `0xf` |
| 29 | `0x5bdf68` | `0x10` |
| 30 | `0x5bdf68` | `0x11` |
| 31 | `0x5bdf68` | `0x12` |
| 32 | `0x5bdf68` | `0x13` |
| 33 | `0x5bdf68` | `0x14` |
| 34 | `0x5bdf68` | `0x15` |
| 35 | `0x5bdf68` | `0x16` |
| 36 | `0x5bdf68` | `0x17` |
| 37 | `0x5bdf68` | `0x18` |
| 38 | `0x5bdf68` | `0x19` |
| 39 | `0x5bdf68` | `0x1a` |
| 40 | `0x5bdf68` | `0x1b` |

### 13.2 Initial `.data` Section Runtime Mutations (`40` Earliest Writes)

| Write # | Target RVA in `.data` | Width (B) | Value Written | Writer RVA in `.byfron` |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `0x167a0` | 8 | `0x7ff80016d530` | `0xd20bd5` |
| 2 | `0x4b1d0` | 8 | `0x103006909d` | `0xd20cad` |
| 3 | `0x16640` | 8 | `0x1dd7f25ad3a0c34` | `0xd20ccb` |
| 4 | `0x10040` | 8 | `0x48a6ecad7ad8` | `0xaa0648` |
| 5 | `0x10080` | 8 | `-0x48a6ecad7ad9` | `0xaa0652` |
| 6 | `0x11bc0` | 1 | `0x1` | `0xc90398` |
| 7 | `0x100e8` | 8 | `0x8000` | `0xab55b2` |
| 8 | `0x100f0` | 8 | `-0x1` | `0xab55bd` |
| 9 | `0x100e0` | 4 | `0x1` | `0xab5692` |
| 10 | `0x100e4` | 4 | `0x2` | `0xab569c` |
| 11 | `0x100f8` | 8 | `-0x2` | `0xab56a6` |
| 12 | `0x100e0` | 4 | `0x2` | `0xab56b7` |
| 13 | `0x100f8` | 8 | `-0x12` | `0xab56c1` |
| 14 | `0x100e4` | 4 | `0x6` | `0xab56c8` |
| 15 | `0x11e48` | 4 | `0x1` | `0xe95aaa` |
| 16 | `0x10240` | 4 | `0x1` | `0x3426a1` |
| 17 | `0x11e18` | 4 | `0xfffffffe` | `0x3426bf` |
| 18 | `0x12608` | 8 | `0x180010790` | `0xe9adb7` |
| 19 | `0x125d8` | 8 | `0x48a6ecad7ad8` | `0xb5f298` |
| 20 | `0x11c40` | 8 | `0x48a6ecad7ad8` | `0x98ed00` |
| 21 | `0x125e0` | 8 | `0x48a6ecad7ad8` | `0xf2b30c` |
| 22 | `0x125e8` | 8 | `0x48a6ecad7ad8` | `0xf2b313` |
| 23 | `0x125f0` | 8 | `0x48a6ecad7ad8` | `0xf2b31a` |
| 24 | `0x125f8` | 8 | `0x48a6ecad7ad8` | `0xf2b321` |
| 25 | `0x12600` | 8 | `0x48a6ecad7ad8` | `0xedc070` |
| 26 | `0x11c48` | 8 | `0x48a6ecad7ad8` | `0xaa3ecc` |
| 27 | `0x12168` | 4 | `0x1` | `0xd76940` |
| 28 | `0x12168` | 4 | `0x2` | `0xd76940` |
| 29 | `0x12168` | 4 | `0x3` | `0xd76940` |
| 30 | `0x12168` | 4 | `0x4` | `0xd76940` |
| 31 | `0x12168` | 4 | `0x5` | `0xd76940` |
| 32 | `0x12168` | 4 | `0x6` | `0xd76940` |
| 33 | `0x12168` | 4 | `0x7` | `0xd76940` |
| 34 | `0x12168` | 4 | `0x8` | `0xd76940` |
| 35 | `0x12168` | 4 | `0x9` | `0xd76940` |
| 36 | `0x12168` | 4 | `0xa` | `0xd76940` |
| 37 | `0x12168` | 4 | `0xb` | `0xd76940` |
| 38 | `0x12168` | 4 | `0xc` | `0xd76940` |
| 39 | `0x12168` | 4 | `0xd` | `0xd76940` |
| 40 | `0x12168` | 4 | `0xe` | `0xd76940` |

### 13.3 Post-Sweep Watchpoint, Firmware, and Abort Milestones (`#1650..#1766`, Excluding Heap Allocs)

| Event Index | Service / API Symbol | Call Mechanism | Caller RVA |
| :--- | :--- | :--- | :--- |
| 1643 | `ntdll.dll:NtQueryInformationProcess` | `syscall` | `0x74a59d` |
| 1647 | `ntdll.dll:NtSetInformationProcess` | `syscall` | `0x74a480` |
| 1648 | `ntdll.dll:NtQueryInformationProcess` | `syscall` | `0x74a59d` |
| 1652 | `ntdll.dll:NtQueryInformationProcess` | `syscall` | `0x74a59d` |
| 1656 | `ntdll.dll:NtQueryInformationProcess` | `syscall` | `0x74a59d` |
| 1660 | `ntdll.dll:NtQueryInformationProcess` | `syscall` | `0x74a59d` |
| 1664 | `ntdll.dll:NtQueryInformationProcess` | `syscall` | `0x74a59d` |
| 1668 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1669 | `ntdll.dll:NtOpenMutant` | `syscall` | `0x616adf` |
| 1670 | `ntdll.dll:RtlGetExtendedContextLength` | `call` | `0x7e4a98` |
| 1671 | `ntdll.dll:NtCreateSection` | `syscall` | `0x7e547b` |
| 1672 | `ntdll.dll:RtlAcquireSRWLockExclusive` | `call` | `0x7e737c` |
| 1673 | `ntdll.dll:NtMapViewOfSection` | `syscall` | `0x7e8760` |
| 1674 | `ntdll.dll:NtSetInformationProcess` | `syscall` | `0x7e95b6` |
| 1675 | `ntdll.dll:NtUnmapViewOfSection` | `syscall` | `0x7e989d` |
| 1676 | `ntdll.dll:RtlReleaseSRWLockExclusive` | `call` | `0x7e98b8` |
| 1677 | `ntdll.dll:NtClose` | `syscall` | `0x7eaec8` |
| 1678 | `ntdll.dll:NtGetContextThread` | `syscall` | `0xe9c394` |
| 1679 | `ntdll.dll:NtSetContextThread` | `syscall` | `0xe9ccb2` |
| 1681 | `ntdll.dll:NtQuerySystemInformation` | `syscall` | `0x620579` |
| 1683 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1684 | `ntdll.dll:NtQuerySystemInformation` | `syscall` | `0x620579` |
| 1686 | `ntdll.dll:NtQuerySystemInformation` | `syscall` | `0x621ecf` |
| 1688 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1689 | `ntdll.dll:NtQuerySystemInformation` | `syscall` | `0x621ecf` |
| 1690 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1691 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1693 | `ntdll.dll:NtQuerySystemInformation` | `syscall` | `0x620579` |
| 1695 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1696 | `ntdll.dll:NtQuerySystemInformation` | `syscall` | `0x620579` |
| 1698 | `ntdll.dll:NtQuerySystemInformation` | `syscall` | `0x621ecf` |
| 1700 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1701 | `ntdll.dll:NtQuerySystemInformation` | `syscall` | `0x621ecf` |
| 1702 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1703 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1705 | `ntdll.dll:NtQuerySystemInformation` | `syscall` | `0x620579` |
| 1706 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1707 | `user32.dll:EnumDisplayDevicesW` | `call` | `0x626bdc` |
| 1708 | `user32.dll:EnumDisplayDevicesW` | `call` | `0x626d02` |
| 1712 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1713 | `ntdll.dll:NtOpenKey` | `syscall` | `0x62921f` |
| 1714 | `ntdll.dll:NtEnumerateKey` | `syscall` | `0x62a1c7` |
| 1716 | `ntdll.dll:NtEnumerateKey` | `syscall` | `0x62a1c7` |
| 1718 | `ntdll.dll:NtOpenKey` | `syscall` | `0x62c4f1` |
| 1719 | `ntdll.dll:NtQueryValueKey` | `syscall` | `0x62db0c` |
| 1721 | `ntdll.dll:NtQueryValueKey` | `syscall` | `0x62d3f2` |
| 1722 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1723 | `ntdll.dll:NtClose` | `syscall` | `0x62e940` |
| 1724 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1725 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1726 | `ntdll.dll:NtClose` | `syscall` | `0x6312ed` |
| 1727 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1728 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1729 | `ntdll.dll:NtSetContextThread` | `syscall` | `0x63756f` |
| 1730 | `ntdll.dll:NtQueryInformationProcess` | `syscall` | `0x639867` |
| 1731 | `ntdll.dll:NtGetContextThread` | `syscall` | `0x7ab55` |
| 1732 | `ntdll.dll:RtlUnwindEx` | `call` | `0xd066e6` |
| 1733 | `ntdll.dll:NtQueryInformationThread` | `syscall` | `0x63b725` |
| 1734 | `ntdll.dll:NtQueryInformationProcess` | `syscall` | `0x63d439` |
| 1735 | `ntdll.dll:NtOpenFile` | `syscall` | `0x63f590` |
| 1736 | `ntdll.dll:NtFsControlFile` | `syscall` | `0x6406a7` |
| 1737 | `ntdll.dll:NtClose` | `syscall` | `0x642d79` |
| 1738 | `ntdll.dll:NtOpenProcessToken` | `syscall` | `0x651df8` |
| 1739 | `ntdll.dll:NtQueryInformationToken` | `syscall` | `0x652f6f` |
| 1740 | `ntdll.dll:NtClose` | `syscall` | `0x6587f2` |
| 1741 | `ntdll.dll:RtlLookupFunctionEntry` | `call` | `0xc965c2` |
| 1742 | `ntdll.dll:NtOpenProcessToken` | `syscall` | `0x914e6f` |
| 1743 | `ntdll.dll:NtQueryInformationToken` | `syscall` | `0x915876` |
| 1744 | `ntdll.dll:NtClose` | `syscall` | `0x9194c4` |
| 1745 | `ntdll.dll:RtlCaptureContext` | `call` | `0x92aa6b` |
| 1746 | `ntdll.dll:NtRaiseHardError` | `syscall` | `0x92cc72` |
| 1747 | `kernel32.dll:GetTempPathW` | `call` | `0x92d094` |
| 1749 | `kernel32.dll:GetTempFileNameW` | `call` | `0x92da75` |
| 1751 | `ntdll.dll:NtCreateFile` | `syscall` | `0xd1aabb` |
| 1752 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1755 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1756 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1757 | `kernel32.dll:LoadLibraryExA` | `call` | `0xb4e1ed` |
| 1758 | `ntdll.dll:LdrAddRefDll` | `call` | `0xb4e303` |
| 1759 | `dbgcore.dll:MiniDumpWriteDump` | `call` | `0x92edbd` |
| 1761 | `kernel32.dll:FormatMessageW` | `call` | `0xea4e57` |
| 1762 | `ntdll.dll:NtRaiseHardError` | `syscall` | `0x938036` |
| 1763 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1764 | `ntdll.dll:NtClose` | `syscall` | `0x939d76` |
| 1765 | `kernel32.dll:HeapFree` | `call` | `0xf17c71` |
| 1766 | `ntdll.dll:NtTerminateProcess` | `syscall` | `0x953272` |

Recovered strs(not of all):
- `                          `
- `                                    `
- `                                                                                                    `
- `"C:\Program Files\Roblox\Versions\RobloxPlayerBeta.exe"`
- `01/01/2023`
- `ABCDEFGHIJKLMNOPQRSTUVWXYZ`
- `ALASKAA M I   `
- `American Megatrends Inc.`
- `C:\Program Files\Roblox\Versions\RobloxPlayerBeta.exe`
- `C:\Windows\Temp\tmp1.tmp`
- `PATH=C:\Windows\System32`
- `PRIME Z690`
- `SN123456`
- `SYSTEMROOT=C:\Windows`
- `\??\C:\Windows\Temp\tmp1.tmp`
- `abcdefghijklmnopqrstuvwxyz`
