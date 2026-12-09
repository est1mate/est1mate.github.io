# Reverse Engineering Riot Vanguard (`vgk.sys`) — Part 2
## HVCI, VBS/CET, Secure Boot, Bare-Metal TPM 2.0 CRB MMIO & Kernel Callback Shielding (`VALORANT` / `League of Legends`)

**Target:** `vgk.sys` `1.19.2-31+20261120.172731` (`111,818,504` bytes, PE32+ x86-64 native kernel driver)  
**SHA-256:** `245060da618ebe125a7b7c399ef132fec431535767e240468774594f9a93965b`  
**ImageBase:** `0x140000000` | 
In Part 1, we unpacked Vanguardian, lifted Griffin's MBA obfuscation, reached `DriverEntry` (`OEP 0x140098B14`), and mapped the 89-code IOCTL dispatcher. Part 2 walks through two concrete kernel subsystems inside `vgk.sys`:

1. **Platform Security & Hardware Identity (Sections 1–4):** How `vgk.sys` checks HVCI (`ZwQuerySystemInformation(0x67)` + `IA32_LSTAR` write-fault probing), Kernel CET (`0xDD`), CI certificates (`0xB7` & `CI.dll`), UEFI NVRAM (`BootCurrent` / `Boot0000..0009`), and **how it talks directly to TPM 2.0 hardware in Ring-0 via a bare-metal CRB MMIO driver (`0x14017259C`)** while bypassing `tbs.sys`.
2. **Game Process Shielding (Section 5):** How `vgk.sys` classifies `VALORANT-Win64-Shipping.exe`, `vgc.exe`, and `League of Legends`, strips external handles via `ObRegisterCallbacks` and `ExEnumHandleTable`, audits new threads for `MEM_PRIVATE` shellcode, and cloaks protected registry keys.

```mermaid
flowchart TD
    BOOT["vgk.sys DriverEntry (OEP 0x140098B14)"] --> HVCI["HVCI / Code Integrity\nZwQSI(0x67) & 0x1C00\nZwQSI(0xB7) + CI.dll"]
    BOOT --> VBS["VBS / CET / Hypervisor\nZwQSI(0xDD) Bit 8 (KernelCetEnabled)\nIA32_LSTAR WRMSR Probe (0x1401CF560)\nCPUID / KVM MSR / AMD SVM"]
    BOOT --> TPM["UEFI / TPM 2.0 / HWID\nVgk_Tpm20_CrbMmioExecuteCommand (0x14017259C)\nExGetFirmwareEnvironmentVariable (Boot0000..0009)\nSMBIOS 'RSMB' + ATA PhysicalDrive0..4\nDevice-Stack Auditor (0x1400E8D90)"]
    BOOT --> CB["Kernel Callbacks (alt='13371')\nObRegisterCallbacks / CreateProcessEx\nCreateThread / LoadImage / SeImageVerif / CmReg"]
    CB --> SHIELD["VALORANT / LoL / vgc.exe Shielding\nTable 1 (0x1401AF0D8) + Table 2 (0x1401AF4F0)\n'RIOT' PE Stamp (0x1400119F8)\nRetroactive ExEnumHandleTable (0x14000A240)"]
```

---

## 1. HVCI & Kernel Code Integrity Verification

`vgk.sys` does not rely on registry keys to determine whether HVCI is active. Instead, it checks OS Code Integrity flags directly through `ZwQuerySystemInformation`, tests `IA32_LSTAR` writability in hardware, and calls undocumented `CI.dll` exports.

### 1.1 `ZwQuerySystemInformation(0x67)` & LBR MSR Gating (`0x14016BA88`)

Inside `Vgk_LbrMsr_DetectAndQueryHvci` (`0x14016BA88`, `.text`), Vanguard decrypts `g_dyn_ZwQuerySystemInformation` (`0x1401BA8C0`) from its double-buffered XOR import table and calls `ZwQuerySystemInformation(0x67 /* SystemCodeIntegrityInformation */, &info, 8, NULL)`. It then tests `info.CodeIntegrityOptions` against **`0x1C00`**:

| Bit | Windows Flag | Meaning |
|---|---|---|
| `0x0400` | `CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED` | HVCI / KMCI active |
| `0x0800` | `CODEINTEGRITY_OPTION_HVCI_KMCI_STRICTMODE_ENABLED` | HVCI Strict Mode |
| `0x1000` | `CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED` | HVCI Audit Mode |
| **`0x1C00`** | **`0x0400 \| 0x0800 \| 0x1000`** | **Mask tested at `0x14016BD16`** |

```asm
; Vgk_LbrMsr_DetectAndQueryHvci @ 0x14016BCE3 (.text)
0x14016BCE3  41 B8 08 00 00 00        mov     r8d, 8                                ; sizeof(SYSTEM_CODEINTEGRITY_INFORMATION)
0x14016BCE9  44 89 44 24 38           mov     dword ptr [rsp+38h], r8d              ; info.Length = 8
0x14016BCEE  0F B6 05 D3 EB 04 00     movzx   eax, cs:g_dyn_ZwQuerySystemInformation_idx
0x14016BCF5  48 8B 1D D4 EB 04 00     mov     rbx, cs:g_dyn_ZwQuerySystemInformation_key
0x14016BCFC  48 33 9C C7 D8 A8 1B 00  xor     rbx, [rdi+rax*8+1BA8D8h]              ; decrypt ZwQuerySystemInformation
0x14016BD04  45 33 C9                 xor     r9d, r9d                              ; ReturnLength = NULL
0x14016BD07  48 8D 54 24 38           lea     rdx, [rsp+38h]                        ; &info
0x14016BD0C  41 8D 48 5F              lea     ecx, [r8+5Fh]                         ; 8 + 0x5F = 0x67
0x14016BD10  FF D3                    call    rbx                                   ; ZwQuerySystemInformation(0x67, &info, 8, NULL)
0x14016BD12  85 C0                    test    eax, eax
0x14016BD14  78 0D                    js      short loc_14016BD23
0x14016BD16  F7 44 24 3C 00 1C 00 00  test    dword ptr [rsp+3Ch], 1C00h            ; HVCI KMCI | STRICT | AUDIT
0x14016BD1E  0F 95 C0                 setnz   al
0x14016BD21  EB 02                    jmp     short loc_14016BD25
0x14016BD23  32 C0                    xor     al, al
0x14016BD25  84 C0                    test    al, al
0x14016BD27  75 0F                    jnz     short loc_14016BD38                   ; HVCI is ON
0x14016BD29  B8 01 00 00 00           mov     eax, 1
0x14016BD2E  87 05 C4 4D 05 00        xchg    eax, cs:g_HvciDisabled_LbrAllowedFlag ; [0x1401C0AF8] = 1 -> allow LBR MSRs
0x14016BD34  B3 01                    mov     bl, 1
0x14016BD36  EB 52                    jmp     short loc_14016BD8A
0x14016BD38  E8 77 5B FF FF           call    loc_1401618B4                         ; secondary HVCI check (.grfn1 0x1404E8CFB)
0x14016BD3D  84 C0                    test    al, al
0x14016BD3F  75 0B                    jnz     short loc_14016BD4C
0x14016BD41  B8 01 00 00 00           mov     eax, 1
0x14016BD46  87 05 B0 4D 05 00        xchg    eax, cs:g_HvciEnabled_SecondaryFlag   ; [0x1401C0AFC] = 1
```

If HVCI is **off** (`g_HvciDisabled_LbrAllowedFlag == 1`), `Vgk_LbrMsr_CaptureAndEnable` (`0x14016AD78`) enables bare-metal Last Branch Record (LBR) hardware tracing by reading `MSR_LASTBRANCH_TOS (0x1C9)` / `0x680+TOS` (Intel) or `0x1DB` (AMD/legacy) and setting bit 0 of `IA32_DEBUGCTL (0x1D9)`:

```asm
; Vgk_LbrMsr_CaptureAndEnable @ 0x14016ADF4 — LBR MSR reads gated on HVCI == OFF
0x14016ADF4  8B 05 FE 5C 05 00        mov     eax, cs:g_HvciDisabled_LbrAllowedFlag
0x14016ADFA  33 FF                    xor     edi, edi
0x14016ADFC  85 C0                    test    eax, eax
0x14016ADFE  0F 84 FB 00 00 00        jz      loc_14016AEFF                         ; HVCI ON -> skip bare-metal LBR
0x14016AE04  0F B6 05 FD 5C 05 00     movzx   eax, cs:g_CpuLbrVendorMode            ; 1=AMD/Legacy, 2=Intel Arch LBR
...
0x14016AE2A  B9 C9 01 00 00           mov     ecx, 1C9h                             ; MSR_LASTBRANCH_TOS
0x14016AE2F  0F 32                    rdmsr
0x14016AE31  48 C1 E2 20              shl     rdx, 20h
0x14016AE35  48 0B C2                 or      rax, rdx
0x14016AE38  41 8D 0C 00              lea     ecx, [r8+rax]                         ; 0x680 + TOS
0x14016AE3C  EB 05                    jmp     short loc_14016AE43
0x14016AE3E  B9 DB 01 00 00           mov     ecx, 1DBh                             ; Legacy LBR FROM_IP
0x14016AE43  0F 32                    rdmsr

; @ 0x14016BA04 — WRMSR IA32_DEBUGCTL (0x1D9) |= 1 gated on HVCI == OFF
0x14016BA04  8B 05 EE 50 05 00        mov     eax, cs:g_HvciDisabled_LbrAllowedFlag
0x14016BA0A  85 C0                    test    eax, eax
0x14016BA0C  74 24                    jz      short loc_14016BA32                   ; HVCI ON -> do not touch 0x1D9
0x14016BA0E  80 3D F3 50 05 00 00     cmp     cs:g_CpuLbrVendorMode, 0
0x14016BA15  74 1B                    jz      short loc_14016BA32
0x14016BA17  B9 D9 01 00 00           mov     ecx, 1D9h                             ; IA32_DEBUGCTL
0x14016BA1C  0F 32                    rdmsr
0x14016BA1E  48 C1 E2 20 48 0B C2     shl     rdx, 20h ; or rax, rdx
0x14016BA25  48 83 C8 01              or      rax, 1                                ; LBR enable bit
0x14016BA29  48 8B D0 48 C1 EA 20     mov     rdx, rax ; shr rdx, 20h
0x14016BA30  0F 30                    wrmsr
```

When HVCI / VBS is active, Hyper-V intercepts or virtualizes LBR MSR access; skipping bare-metal LBR avoids VM-exit overhead and `#GP` traps.

### 1.2 Boot-Time `DriverEntry` Check (`0x140574F62`) & CI Certificate Query (`0x1401DBFA4`)

- **Boot-time query:** Early in `DriverEntry`, `.grfn1 0x140574F5F` (return address `0x140574F62`) calls `ZwQuerySystemInformation(0x67, ...)` and logs `[B00000D8]`. Under Unicorn emulation with `CodeIntegrityOptions = 0x0401`, `DriverEntry` leaves `g_HvciDisabled_LbrAllowedFlag = 0` and completes with `STATUS_SUCCESS (0x0)`.
- **CI Certificate query (`0x1401DBFA4`, `.stub0`):** `Vgk_QueryCodeIntegrityCert_0xB7_Stub0` (entered from `.text 0x1401274EC`, canary `0x4E4F92C9`) calls `ZwQuerySystemInformation(0xB7 /* SystemCodeIntegrityCertificateInformation */, &buf16, 0x10, &retLen)` with a file handle to verify Code Integrity backing:

```asm
0x1401DBFDA  41 B8 10 00 00 00        mov     r8d, 10h                              ; 16-byte buffer
0x1401DBFFC  B9 B7 00 00 00           mov     ecx, 0B7h                             ; SystemCodeIntegrityCertificateInformation
0x1401DC01E  4D 8B 14 C2              mov     r10, [r10+rax*8]
0x1401DC028  4C 33 15 A1 E8 FD FF     xor     r10, cs:g_dyn_ZwQuerySystemInformation_key
0x1401DC02F  41 FF D2                 call    r10
0x1401DC032  85 C0                    test    eax, eax
0x1401DC034  0F 99 C0                 setns   al                                    ; NT_SUCCESS(status)
```

### 1.3 Hardware-Level VTL1 / HVCI Probe: `IA32_LSTAR` Write Test (`0x140002B58 -> .stub0 0x1401CF560`)

To detect whether Hyper-V VTL1 / HVCI is actually enforcing sensitive MSR write protection in silicon (rather than trusting OS API return values alone), `Vgk_CheckLstarHypervisorShadow` (`0x140002B58 -> 0x1401CF560`) disables interrupts, reads `IA32_LSTAR (0xC0000082)`, attempts to overwrite it with `nullsub_1 (0x14000109C)`, and immediately restores the original value:

```asm
; Vgk_CheckLstarHypervisorShadow (.stub0 0x1401CF584..0x1401CF624)
0x1401CF584  FA                       cli
0x1401CF588  32 DB                    xor     bl, bl                                ; SEH trap flag
0x1401CF592  B9 82 00 00 C0           mov     ecx, 0C0000082h                       ; IA32_LSTAR
0x1401CF597  0F 32                    rdmsr
0x1401CF599  48 C1 E2 20 48 0B C2     shl     rdx, 20h ; or rax, rdx
0x1401CF5A7  4C 8B C0                 mov     r8, rax                               ; save original KiSystemCall64
0x1401CF5B4  48 89 44 24 30           mov     [rsp+30h], rax
0x1401CF5C2  48 8D 15 D3 1A E3 FF     lea     rdx, nullsub_1                        ; 0x14000109C
0x1401CF5CE  48 8B C2 48 C1 EA 20     mov     rax, rdx ; shr rdx, 20h
0x1401CF5DE  0F 30                    wrmsr                                         ; #GP under VTL1/HVCI protection
0x1401CF5E0  E9 19 00 00 00           jmp     loc_1401CF5FE
0x1401CF5E5  B3 01                    mov     bl, 1                                 ; caught fault
...
0x1401CF606  49 8B D0 49 8B C0        mov     rdx, r8 ; mov rax, r8
0x1401CF619  48 C1 EA 20 0F 30        shr     rdx, 20h ; wrmsr                      ; restore IA32_LSTAR
```

```c
// Hex-Rays F5 — Vgk_CheckLstarHypervisorShadow (0x140002B58)
char Vgk_CheckLstarHypervisorShadow(void) {
    g_BreadcrumbCanary_Prev = g_BreadcrumbCanary_Curr;
    g_BreadcrumbCanary_Curr = 0xF7273C88;
    _disable();
    unsigned __int64 orig_lstar = __readmsr(0xC0000082);
    __writemsr(0xC0000082, (unsigned __int64)nullsub_1);
    __writemsr(0xC0000082, orig_lstar);
    _enable();
    if (_InterlockedCompareExchange(&g_Ia32LstarWritableFlag, 1, 0) == 0)
        Vgk_LogTelemetry(4, 0xB0000001u, L"\n"); // logs [B0000001] if WRMSR succeeded
    return 0;
}
```

When `WRMSR 0xC0000082` completes without faulting (unprotected bare metal), `g_Ia32LstarWritableFlag (0x14018CB80)` flips to `1` and `[B0000001]` is written to `vgk_*.log`.

### 1.4 Direct `CI.dll` Imports

`vgk.sys` dynamically resolves four undocumented `CI.dll` exports (`0x1401BBA40..0x1401BBAD8`):
- `CI.dll!CiCheckSignedFile` (`0x1401BBA68`) — called **8 times** during `DriverEntry` (`ret=0x1401DB3BA`), branching on `KUSER_SHARED_DATA.NtBuildNumber >= 0x42EE` (`17134`).
- `CI.dll!CiValidateFileObject` (`0x1401BBAB8`) — called on every IOCTL caller's on-disk `FILE_OBJECT` (`ret=0x140297CD1`).
- `CI.dll!CiVerifyHashInCatalog` & `CI.dll!CiFreePolicyInfo` — catalog signature validation and policy cleanup.

---

## 2. VBS, Intel CET Shadow Stack & Hypervisor Posture

### 2.1 Kernel-Mode Hardware-Enforced Stack Protection: `ZwQuerySystemInformation(0xDD)` (`0x1401605A0`)

`Vgk_CheckKernelCetShadowStack_0xDD` (`0x1401605A0`, 75 bytes in `.text`, referenced by 6 `.grfn1` SEH tables) queries `SystemShadowStackInformation (0xDD)` and extracts **Bit 8 (`0x100` = `KernelCetEnabled`)**:

```asm
; Vgk_CheckKernelCetShadowStack_0xDD @ 0x1401605A0 (.text)
0x1401605A0  48 83 EC 28              sub     rsp, 28h
0x1401605A4  0F B6 05 1D A3 05 00     movzx   eax, cs:g_dyn_ZwQuerySystemInformation_idx
0x1401605AB  4C 8D 15 26 A3 05 00     lea     r10, g_dyn_ZwQuerySystemInformation_enc
0x1401605B2  4C 8D 4C 24 38           lea     r9, [rsp+38h]                         ; &ReturnLength
0x1401605B7  41 B8 04 00 00 00        mov     r8d, 4                                ; sizeof(SYSTEM_SHADOW_STACK_INFORMATION)
0x1401605BD  48 8D 54 24 30           lea     rdx, [rsp+30h]                        ; &Flags
0x1401605C2  B9 DD 00 00 00           mov     ecx, 0DDh                             ; 221 = SystemShadowStackInformation
0x1401605C7  4D 8B 14 C2              mov     r10, [r10+rax*8]
0x1401605CB  4C 33 15 FE A2 05 00     xor     r10, cs:g_dyn_ZwQuerySystemInformation_key
0x1401605D2  41 FF D2                 call    r10
0x1401605D5  85 C0                    test    eax, eax
0x1401605D7  78 0B                    js      short loc_1401605E4
0x1401605D9  8B 44 24 30              mov     eax, [rsp+30h]                        ; SYSTEM_SHADOW_STACK_INFORMATION.Flags
0x1401605DD  C1 E8 08                 shr     eax, 8                                ; Bit 8 (0x100) = KernelCetEnabled
0x1401605E0  24 01                    and     al, 1
0x1401605E2  EB 02                    jmp     short loc_1401605E6
0x1401605E4  32 C0                    xor     al, al
0x1401605E6  48 83 C4 28 C3           add     rsp, 28h ; retn
```

`vgk.sys` itself also carries `IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT (0x1)` in its PE Debug Directory (`RVA 0x1840A0`) so Windows 11 permits it to load with Kernel CET enabled.

### 2.2 Boot-Time `CPUID` & Hypervisor Checks

Tracing `DriverEntry` in Unicorn captures every `CPUID` leaf executed at boot:

| `CPUID` Leaf | Calls | Call Sites | Purpose |
|---|---|---|---|
| `EAX=0x0` | 3 | `0x140162CF2`, `0x142EB405D` | Vendor string (`GenuineIntel` / `AuthenticAMD`) |
| `EAX=0x1` | 20 | `0x140162D01`, `0x14001EAFC`, `0x141B75A44` | `ECX[31]` Hypervisor Present bit, VMX (`ECX[5]`), XSAVE |
| `EAX=0x6` | 2 | `0x142AFDAE5` | Thermal / APERF-MPERF telemetry |
| `EAX=0x7` | 1 | `0x140162D52` | SMEP (`EBX[7]`), SMAP (`EBX[20]`), AVX2, CET -> `g_CpuFeatureMask (0x14018C200) = 0x0B` |
| `EAX=0x80000000` | 3 | `0x141506011` | Extended leaf ceiling |
| `EAX=0x80000002..04` | 9 | `0x14435A398`, `0x14435CDD8`, `0x14435CF79` | 48-byte CPU Brand String |
| `EAX=0x80000008` | 1 | `0x14290B601` | `MAXPHYADDR` for physical page walks |

Additional hypervisor checks include a KVM synthetic MSR probe (`RDMSR 0x4B564D00` at `0x1405778CE`), an AMD SVM `MSR_VM_HSAVE_PA (0xC0010117)` read at `0x14533DD80`, and the bare-metal timing/trap suite at `0x140001000..0x1400012FD` 

### 2.3 Ring-0 (`vgk.sys`) vs Ring-3 (`vgc.exe`) Split

| Check | Where It Runs | Mechanism |
|---|---|---|
| **HVCI / KMCI (`0x67`, `& 0x1C00`)** | `vgk.sys` (Ring-0) | `0x140574F62` (boot) & `0x14016BCE3` (LBR gate) |
| **Kernel CET (`0xDD`, Bit 8)** | `vgk.sys` (Ring-0) | `Vgk_CheckKernelCetShadowStack_0xDD` (`0x1401605A0`) |
| **CI Certificates (`0xB7`) & `CI.dll`** | `vgk.sys` (Ring-0) | `0x1401DBFA4`, `CiCheckSignedFile`, `CiValidateFileObject` |
| **`IA32_LSTAR` Write-Protection** | `vgk.sys` (Ring-0) | `Vgk_CheckLstarHypervisorShadow` (`0x140002B58 -> 0x1401CF560`) |
| **UEFI Boot Chain (`Boot0000..0009`)** | `vgk.sys` (Ring-0, Boot) | `ExGetFirmwareEnvironmentVariable` (`EFI_GLOBAL_VARIABLE`) |
| **TPM 2.0 Hardware Commands** | **Both (`vgk.sys` CRB MMIO + `vgc.exe` TBS)** | Direct Ring-0 CRB MMIO driver at `0x14017259C` (bypasses `tbs.sys`) + Ring-3 `vgc.exe` TBS/PCP attestation |
| **`DeviceGuard` / `SecureBoot\State` Registry & `VAN9001`/`VAN9003` Policy UI** | `vgc.exe` (Ring-3) + post-boot IOCTLs | `vgk.sys` opens zero `DeviceGuard` or `SecureBoot\State` registry keys during `DriverEntry` |

---

## 3. Secure Boot, UEFI NVRAM & Firmware Acquisition

### 3.1 Runtime-Materialized UEFI NVRAM Queries (`ExGetFirmwareEnvironmentVariable`)

Searching `vgk.sys` on disk for the `EFI_GLOBAL_VARIABLE` GUID (`8be4df61-93ca-11d2-aa0d-00e098032b8c`) yields zero hits because `.grfn1` constructs both the GUID and the UTF-16LE variable names on the stack at runtime. Emulating `DriverEntry` captures all 12 `ExGetFirmwareEnvironmentVariable` calls directly:

| # | Return RIP (`.grfn1`) | Variable Name | Vendor GUID | Buffer Size | Purpose |
|---|---|---|---|---|---|
| 1 | `0x140372D3A` | `BootCurrent` | `{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}` | `2` bytes | Reads current active UEFI boot index |
| 2 | `0x140550323` | `Boot0000` *(active)* | `{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}` | `4,096` bytes | Reads active `EFI_LOAD_OPTION` (device path + `.efi` binary path) |
| 3–12 | `0x140471672` | `Boot0000` .. `Boot0009` | `{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}` | `4,096` bytes each | Audits first 10 UEFI boot entries for EFI bootkits / chain-loaders |

### 3.2 Raw SMBIOS & Boot-Time Registry Reads

- **Raw SMBIOS (`0x1402FB5DE`):** Calls `ZwQuerySystemInformation(0x4C /* SystemFirmwareTableInformation */)` for provider `'RSMB'` (`0x52534D42`, `4,080` bytes) to extract motherboard, BIOS, and system UUIDs; logs `[E000005E]: C0000225` if missing.
- **Physical Memory Map:** Opens `\REGISTRY\MACHINE\HARDWARE\RESOURCEMAP\System Resources\Physical Memory` (`ZwQueryValueKey(".Translated")`) alongside `MmGetPhysicalMemoryRanges` (`0x14057EB31`).
- **Service Key:** Reads `svgk` (checked by `.text 0x14016EEFE`), `PowerToggled`, and `SplashScreen` under `Services\vgk`.

---

## 4. TPM 2.0 Bare-Metal CRB MMIO Driver & HWID Anti-Spoofing

A common misconception when looking only at `vgk.sys`'s import table is that Vanguard cannot talk to the TPM from Ring-0 because `vgk.sys` has **zero `tbs.sys` imports** and **zero `MmMapIoSpace` imports**. That assumption is wrong.

Sitting in plaintext `.text` at **`0x14017259C` (`1,155` bytes)** is **`Vgk_Tpm20_CrbMmioExecuteCommand`** — a complete, self-contained **TCG PC Client PTP TPM 2.0 Command Response Buffer (CRB) MMIO driver** that writes raw TPM 2.0 commands directly to physical hardware registers (`+0x30 .. +0x80`), completely bypassing Windows `tbs.sys`, `tpm.sys`, and `\Device\TPM`.

### 4.1 TCG CRB Register Map Inside `Vgk_Tpm20_CrbMmioExecuteCommand` (`0x14017259C`)

Every register offset touched by `0x14017259C` matches the **TCG PC Client Platform TPM Profile (PTP) Specification Table 15 (CRB Register Map)** one-to-one:

| Offset from `crb_base` | TCG CRB Register | Usage in `0x14017259C` |
|---|---|---|
| `+0x30` | `TPM_CRB_INTF_ID` | Tests bit 9 (`0x200` = `CapCRBIdleBypass`); skips initial idle wait when set |
| `+0x40` | `TPM_CRB_CTRL_REQ` | Writes `1` (`cmdReady`), polls until cleared (`*err_stage = 16`); writes `2` (`goIdle`) on exit |
| `+0x44` | `TPM_CRB_CTRL_STS` | Polls bit 1 (`0x2` = `tpmIdle`) with `200ms` (`0x30D40` us) timeout (`*err_stage = 15/17`) |
| `+0x48` | `TPM_CRB_CTRL_CANCEL` | Writes `1` on `10s` (`0x989680` us) timeout (`*err_stage = 18`), waits `2s` (`0x1E8480` us), clears to `0` |
| `+0x4C` | `TPM_CRB_CTRL_START` | Writes `1` to launch command execution; polls bit 0 until TPM clears it |
| `+0x58` | `TPM_CRB_CTRL_CMD_SIZE` | Programs **`3968` (`0x0F80`)** — exact `4096 - 128` CRB data buffer size |
| `+0x5C` / `+0x60` | `TPM_CRB_CTRL_CMD_LADDR` / `HADDR` | Programs 64-bit buffer address `crb_base + 0x80` |
| `+0x64` / `+0x68` | `TPM_CRB_CTRL_RSP_SIZE` / `RSP_ADDR` | Programs **`3968` (`0x0F80`)** and `(uint32_t)(crb_base + 0x80)` |
| `+0x80` | `TPM_CRB_DATA_BUFFER` | Byte-wise `_mm_mfence()` upload of `cmd_buf`, reads 10B response header, rejects **TPM 1.2 (`bswap16(tag) == 0x00C4` -> `STATUS_NOT_SUPPORTED 0xC00000BB`)**, copies remaining `rsp_size - 10` bytes |

Rather than calling `ntoskrnl!KeStallExecutionProcessor` (which a rootkit could hook), `0x14017259C` inlines a **30-microsecond `CPUID(0x80000000/0x80000001) + RDTSC + KPRCB.MHz` (`gs:[0x1C4]`) busy-wait** inside every register poll loop. It is called from two `.grfn1` sites: `0x14029A389` and `0x1402F6568`.

### 4.2 Disassembly — Command Submission & Response Parsing (`0x1401727E7..0x1401729E6`)

```asm
; --- Part A: Upload TPM 2.0 command bytes to DATA_BUFFER (+0x80), program sizes (0xF80), fire CTRL_START (+0x4C) ---
0x1401727E7  49 8D 9A 80 00 00 00        lea     rbx, [r10+80h]                ; r10 = crb_base; rbx = crb_base + 0x80
0x1401727EE  45 85 DB                    test    r11d, r11d                    ; r11d = cmd_len
0x1401727F1  74 15                       jz      short loc_140172808
0x1401727F3  8A 04 17                    mov     al, [rdi+rdx]                 ; cmd_buf[i]
0x1401727F6  41 88 84 12 80 00 00 00     mov     [r10+rdx+80h], al             ; TPM_CRB_DATA_BUFFER[i] = cmd_buf[i]
0x1401727FE  0F AE F0                    mfence
0x140172801  FF C2                       inc     edx
0x140172803  41 3B D3                    cmp     edx, r11d
0x140172806  72 EB                       jb      short loc_1401727F3
0x140172808  48 C1 EB 20                 shr     rbx, 20h
0x14017280C  41 89 5A 60                 mov     [r10+60h], ebx                ; TPM_CRB_CTRL_CMD_HADDR
0x140172810  0F AE F0                    mfence
0x140172813  41 8D 82 80 00 00 00        lea     eax, [r10+80h]
0x14017281A  41 89 42 5C                 mov     [r10+5Ch], eax                ; TPM_CRB_CTRL_CMD_LADDR
0x14017281E  0F AE F0                    mfence
0x140172821  B9 80 0F 00 00              mov     ecx, 0F80h                    ; 3968 bytes (4096 - 128)
0x140172826  41 89 4A 58                 mov     [r10+58h], ecx                ; TPM_CRB_CTRL_CMD_SIZE = 3968
0x14017282A  0F AE F0                    mfence
0x14017282D  49 89 42 68                 mov     [r10+68h], rax                ; TPM_CRB_CTRL_RSP_ADDR
0x140172831  0F AE F0                    mfence
0x140172834  41 89 4A 64                 mov     [r10+64h], ecx                ; TPM_CRB_CTRL_RSP_SIZE = 3968
0x140172838  0F AE F0                    mfence
0x14017283B  41 C7 42 4C 01 00 00 00     mov     dword ptr [r10+4Ch], 1        ; TPM_CRB_CTRL_START = 1 (execute!)
0x140172843  0F AE F0                    mfence
0x140172854  41 8B 42 4C                 mov     eax, [r10+4Ch]                ; poll CTRL_START bit 0
0x140172858  0F AE F0                    mfence
0x14017285B  A8 01                       test    al, 1
0x14017285D  0F 84 F9 00 00 00           jz      loc_14017295C                 ; command complete!
0x140172863  65 8B 04 25 C4 01 00 00     mov     eax, gs:1C4h                  ; KPRCB.MHz -> 30us CPUID+RDTSC stall

; --- Part B: Read 10B TPM header, reject TPM 1.2 (0x00C4), copy remaining response payload ---
0x14017295E  33 C9                       xor     ecx, ecx
0x140172960  44 8D 41 0A                 lea     r8d, [rcx+0Ah]                ; 10-byte TPM 2.0 header (tag+size+rc)
0x140172964  41 8A 84 0A 80 00 00 00     mov     al, [r10+rcx+80h]             ; read TPM_CRB_DATA_BUFFER[i]
0x14017296C  0F AE F0                    mfence
0x14017296F  88 04 0E                    mov     [rsi+rcx], al                 ; rsp_buf[i] = al
0x140172972  48 FF C1 49 3B C8 75 EA     inc     rcx ; cmp rcx, r8 ; jnz -22
0x14017297A  0F B7 06                    movzx   eax, word ptr [rsi]           ; big-endian TPM_ST tag
0x14017297D  B9 C4 00 00 00              mov     ecx, 0C4h                     ; TPM_TAG_RSP_COMMAND (TPM 1.2!)
0x140172982  66 C1 C8 08                 ror     ax, 8                         ; bswap16(tag)
0x140172986  66 3B C1                    cmp     ax, cx                        ; Is this a TPM 1.2 response?
0x140172989  75 0A                       jnz     short loc_140172995           ; No -> TPM 2.0 (0x8001/0x8002)
0x14017298B  BA BB 00 00 C0              mov     edx, 0C00000BBh               ; STATUS_NOT_SUPPORTED (reject TPM 1.2!)
0x140172990  E9 C9 FC FF FF              jmp     loc_14017265E                 ; goIdle(2) & return error
0x140172995  48 8B 45 50                 mov     rax, [rbp+arg_20]             ; uint32_t *rsp_len
0x140172999  8B 5E 02                    mov     ebx, [rsi+2]                  ; big-endian responseSize
0x14017299C  0F CB                       bswap   ebx
0x14017299E  39 18                       cmp     [rax], ebx                    ; *rsp_len >= responseSize?
0x1401729A0  73 07                       jnb     short loc_1401729A9
0x1401729A2  BA 23 00 00 C0              mov     edx, 0C0000023h               ; STATUS_BUFFER_TOO_SMALL
0x1401729A7  EB 20                       jmp     short loc_1401729C9
0x1401729A9  89 18                       mov     [rax], ebx                    ; *rsp_len = responseSize
0x1401729AB  41 3B D8 76 19              cmp     ebx, r8d ; jbe +25
0x1401729B0  41 8B C8                    mov     ecx, r8d
0x1401729B3  41 8A 84 0A 80 00 00 00     mov     al, [r10+rcx+80h]             ; copy remaining payload [10..responseSize-1]
0x1401729BB  0F AE F0 41 FF C0 88 04 0E  mfence ; inc r8d ; mov [rsi+rcx], al
0x1401729C4  44 3B C3 72 E7              cmp     r8d, ebx ; jb -25
0x1401729C9  49 8B 4A 30 0F AE F0        mov     rcx, [r10+30h] ; mfence       ; check CapCRBIdleBypass (bit 9)
0x1401729D0  48 0F BA E1 09              bt      rcx, 9
0x1401729D5  0F 83 83 FC FF FF           jnb     loc_14017265E                 ; IdleBypass==0 -> CTRL_REQ = goIdle(2)
0x1401729DB  41 C7 42 40 01 00 00 00     mov     dword ptr [r10+40h], 1        ; IdleBypass==1 -> leave cmdReady(1)
```

### 4.3 Hex-Rays Decompilation of `Vgk_Tpm20_CrbMmioExecuteCommand` (`0x14017259C`)

Below is the cleaned Hex-Rays C decompilation of `0x14017259C` (variable names mapped to the TCG CRB registers, logic 1:1 with IDA's 292-line F5 output):

```c
static void crb_stall_30us(void) {
    uint64_t ticks = 30ULL * HIDWORD(KeGetPcr()[1].Unused[1]); // 30 * KPRCB.MHz (gs:[0x1C4])
    int cpuInfo[4];
    __cpuid(cpuInfo, 0x80000000);
    if ((cpuInfo[0] & 0xFFFFFF00u) == 0x80000000u && (uint32_t)cpuInfo[0] >= 0x80000001u)
        __cpuid(cpuInfo, 0x80000001); // serialize
    uint64_t deadline = __rdtsc() + ticks;
    while (__rdtsc() < deadline)
        _mm_pause();
}

NTSTATUS __fastcall Vgk_Tpm20_CrbMmioExecuteCommand(
    volatile uint8_t *crb_base,   // rcx: mapped TPM 2.0 CRB MMIO (0xFED40000)
    const uint8_t    *cmd_buf,    // rdx: raw TPM 2.0 command bytes
    uint32_t          cmd_len,    // r8d: command length
    uint8_t          *rsp_buf,    // r9:  caller response buffer
    uint32_t         *rsp_len,    // [rsp+28h]: in/out response buffer size
    uint32_t         *err_stage)  // [rsp+30h]: timeout diagnostic code (15..18)
{
    NTSTATUS status = STATUS_SUCCESS;
    uint64_t intf_id = *(volatile uint64_t *)(crb_base + 0x30); // TPM_CRB_INTF_ID
    _mm_mfence();

    // 1. If CapCRBIdleBypass (bit 9) is clear, wait up to 200ms for tpmIdle (bit 1)
    if ((intf_id & 0x200) == 0) {
        for (uint32_t us = 0; (*(volatile uint32_t *)(crb_base + 0x44) & 2) == 0; us += 30) {
            _mm_mfence();
            if (us >= 200000) { *err_stage = 15; status = STATUS_IO_DEVICE_ERROR; goto go_idle; }
            crb_stall_30us();
        }
    }

    // 2. Request cmdReady (+0x40 = 1), wait for hardware to clear cmdReady and tpmIdle
    *(volatile uint32_t *)(crb_base + 0x40) = 1; _mm_mfence();
    for (uint32_t us = 0; (*(volatile uint32_t *)(crb_base + 0x40) & 1) != 0; us += 30) {
        _mm_mfence();
        if (us >= 200000) { *err_stage = 16; status = STATUS_IO_DEVICE_ERROR; goto go_idle; }
        crb_stall_30us();
    }
    for (uint32_t us = 0; (*(volatile uint32_t *)(crb_base + 0x44) & 2) != 0; us += 30) {
        _mm_mfence();
        if (us >= 200000) { *err_stage = 17; status = STATUS_IO_DEVICE_ERROR; goto go_idle; }
        crb_stall_30us();
    }

    // 3. Copy command into CRB data buffer (+0x80), set 3968-byte buffers, trigger START (+0x4C = 1)
    for (uint32_t i = 0; i < cmd_len; ++i) {
        crb_base[0x80 + i] = cmd_buf[i]; _mm_mfence();
    }
    *(volatile uint32_t *)(crb_base + 0x60) = (uint32_t)((uint64_t)(crb_base + 0x80) >> 32);
    *(volatile uint32_t *)(crb_base + 0x5C) = (uint32_t)(uint64_t)(crb_base + 0x80);
    *(volatile uint32_t *)(crb_base + 0x58) = 3968;
    *(volatile uint64_t *)(crb_base + 0x68) = (uint32_t)(uint64_t)(crb_base + 0x80);
    *(volatile uint32_t *)(crb_base + 0x64) = 3968;
    *(volatile uint32_t *)(crb_base + 0x4C) = 1; _mm_mfence();

    // 4. Poll START for up to 10s (0x989680 us); cancel (+0x48 = 1) with 2s grace on hang
    bool done = false;
    for (uint32_t us = 0; us < 10000000; us += 30) {
        if ((*(volatile uint32_t *)(crb_base + 0x4C) & 1) == 0) { done = true; break; }
        _mm_mfence();
        crb_stall_30us();
    }
    if (!done) {
        *err_stage = 18;
        *(volatile uint32_t *)(crb_base + 0x48) = 1; _mm_mfence();
        status = STATUS_IO_TIMEOUT; // 0xC0000189
        for (uint32_t us = 0; us < 2000000; us += 30) {
            if ((*(volatile uint32_t *)(crb_base + 0x4C) & 1) == 0) { status = STATUS_SUCCESS; break; }
            _mm_mfence();
            crb_stall_30us();
        }
        *(volatile uint32_t *)(crb_base + 0x48) = 0; _mm_mfence();
        if (status < 0) { status = STATUS_IO_DEVICE_ERROR; goto go_idle; }
    }

    // 5. Read 10B response header, reject TPM 1.2 (0x00C4), copy full response payload
    for (uint32_t i = 0; i < 10; ++i) { rsp_buf[i] = crb_base[0x80 + i]; _mm_mfence(); }
    if (_byteswap_ushort(*(uint16_t *)rsp_buf) == 0x00C4) { // TPM_TAG_RSP_COMMAND (TPM 1.2)
        status = STATUS_NOT_SUPPORTED; // 0xC00000BB
        goto go_idle;
    }
    uint32_t total_size = _byteswap_ulong(*(uint32_t *)(rsp_buf + 2));
    if (*rsp_len < total_size) {
        status = STATUS_BUFFER_TOO_SMALL; // 0xC0000023
    } else {
        *rsp_len = total_size;
        for (uint32_t i = 10; i < total_size; ++i) { rsp_buf[i] = crb_base[0x80 + i]; _mm_mfence(); }
    }

    if ((*(volatile uint64_t *)(crb_base + 0x30) & 0x200) != 0) {
        *(volatile uint32_t *)(crb_base + 0x40) = 1; _mm_mfence();
        return status;
    }

go_idle:
    *(volatile uint32_t *)(crb_base + 0x40) = 2; _mm_mfence(); // goIdle
    if ((*(volatile uint64_t *)(crb_base + 0x30) & 0x200) != 0) {
        for (uint32_t us = 0; (*(volatile uint32_t *)(crb_base + 0x44) & 2) == 0; us += 30) {
            _mm_mfence();
            if (us >= 200000) return STATUS_IO_TIMEOUT;
            crb_stall_30us();
        }
        return STATUS_SUCCESS;
    }
    return status;
}
```

### 4.4 Live Unicorn Emulation Verification of `0x14017259C`

Executing the unmodified `vgk.sys` bytes at `0x14017259C` against a synthetic 4 KiB TPM 2.0 CRB MMIO page confirmed both paths:

| Test Case | Input Command / Emulated TPM Hardware Reply | Observed CRB Sequence | Return Status |
|---|---|---|---|
| **Valid TPM 2.0** | 22B `TPM2_GetCapability` (`0x8001`), hardware replies with 16B `0x8001...deadbeefcafe` | `CTRL_REQ=cmdReady(1)` -> `CMD_SIZE=3968` -> `RSP_SIZE=3968` -> `CTRL_START=1 (cmd_match=True)` -> `*rsp_len=16` | **`STATUS_SUCCESS (0x0)`** |
| **TPM 1.2 Rejection** | Same command, hardware replies with TPM 1.2 tag `0x00C4` (`INTF_ID=0`) | `CTRL_REQ=cmdReady(1)` -> `CTRL_START=1` -> detects `bswap16(0x00C4)` -> `CTRL_REQ=goIdle(2)` | **`STATUS_NOT_SUPPORTED (0xC00000BB)`** |

### 4.5 Dual-Layer TPM HWID Pipeline & Anti-Spoofing

```mermaid
flowchart TD
    subgraph R3["Ring-3: vgc.exe"]
        TBS["Windows TBS / PCP KSP (tbs.dll)\nTPM2_GetCapability / ReadPublic (0x81010001..2)\nNV_Read (0x01C00002 / 0x01C0000A EK Cert)\nActivateCredential / Quote"]
    end

    subgraph OS["Windows TPM Stack"]
        DEVTPM["\\Device\\TPM -> tpm.sys -> tbs.sys"]
    end

    subgraph HW["TPM 2.0 Hardware (CRB MMIO 0xFED40000)"]
        CRBHW["CRB Registers (+0x30..+0x80)\n3968B Data Buffer + Silicon EK Seed"]
    end

    subgraph R0["Ring-0: vgk.sys"]
        CRBEXEC["Vgk_Tpm20_CrbMmioExecuteCommand (.text 0x14017259C)\nDirect CRB MMIO (Bypasses tbs.sys & \\Device\\TPM!)\nRejects TPM 1.2 (0x00C4 -> 0xC00000BB)"]
        GUARD1["Vgk_AuditDeviceObjectStack (0x1400E8D90 / .bss 0x1401AFF50)\nIoGetRelatedDeviceObject / IoGetAttachedDevice\nDetects tpm.sys / disk.sys Filter & IRP Hooks"]
        HWID["Other Ring-0 HWID Anchors\nATA PhysicalDrive0..4 (0x0004D02C) | SMBIOS 'RSMB'\nUEFI Boot0000..0009 | CPUID | HalGetBusDataByOffset"]
    end

    TBS -->|"DeviceIoControl"| DEVTPM --> CRBHW
    CRBEXEC ==>|"Direct MMIO _mm_mfence()"| CRBHW
    GUARD1 -.->|"Audits Device Stack"| DEVTPM
    CRBEXEC -->|"Encrypted IOCTLs (0x22C06C..9C)"| R3
    HWID -->|"Encrypted IOCTLs"| R3
    R3 -->|"Correlated Ring-0 CRB + Ring-3 TBS + Disk/SMBIOS/UEFI"| RIOT["Riot Backend"]
```

Why Vanguard builds both paths:
1. **Bypassing `tbs.sys` / `\Device\TPM` Spoofers (`0x14017259C`):** Any spoofer that hooks `tpm.sys`'s `IRP_MJ_DEVICE_CONTROL`, attaches a filter driver over `\Device\TPM`, or intercepts `tbs.dll` in Ring-3 never sees commands sent directly over CRB MMIO by `Vgk_Tpm20_CrbMmioExecuteCommand`. Comparing the direct Ring-0 silicon reply against `vgc.exe`'s TBS output immediately flags mismatched or hooked TPM stacks.
2. **No `MmMapIoSpace` Import:** `vgk.sys` deliberately omits `MmMapIoSpace` / `MmMapIoSpaceEx` from both its static and dynamic IATs, avoiding standard physical-mapping hooks when mapping the CRB page (`ZwMapViewOfSection(\Device\PhysicalMemory)` / direct PTE mapping).
3. **Kernel Device-Stack Auditor (`Vgk_AuditDeviceObjectStack @ 0x1400E8D90`, `.bss 0x1401AFF50`):** Walks attached kernel device stacks (`IoGetRelatedDeviceObject`, `IoGetAttachedDevice`, `IoGetLowerDeviceObject`, `IoEnumerateDeviceObjectList`) against a `0x214`-byte-stride table at `0x1401AFF50` to catch rogue filter drivers on `tpm.sys`, `disk.sys`, `storport.sys`, `ndis.sys`, and `kbdclass.sys`:
   ```asm
   ; Vgk_AuditDeviceObjectStack @ 0x1400E8E8F (.text)
   0x1400E8E8F  48 8B 4C 24 70           mov     rcx, [rsp+70h]                ; FILE_OBJECT*
   0x1400E8E94  F7 41 50 00 08 00 00     test    dword ptr [rcx+50h], 800h     ; FO_DIRECT_DEVICE_OPEN?
   0x1400E8E9B  75 18                    jnz     short loc_1400E8EB5
   0x1400E8E9D  0F B6 05 64 C0 0C 00     movzx   eax, cs:g_dyn_IoGetRelatedDeviceObject_idx
   ...
   0x1400E8EB5  0F B6 05 24 C0 0C 00     movzx   eax, cs:g_dyn_IoGetAttachedDevice_idx
   0x1400E8EBC  48 8B 49 08              mov     rcx, [rcx+8]                  ; FileObject->DeviceObject
   0x1400E8ECF  FF D2                    call    rdx                           ; top DEVICE_OBJECT in stack
   0x1400E8F09  48 69 C8 14 02 00 00     imul    rcx, rax, 214h                ; 0x214B-stride table
   0x1400E8F15  41 8B 84 0E 50 FF 1A 00  mov     eax, [rcx+r14+1AFF50h]        ; g_DeviceStackIntegrityTable_0x214
   ```
4. **Cross-Hardware HWID Anchors:** Combined with direct ATA `IDENTIFY_DEVICE` on `\??\PhysicalDrive0..4` (`IOCTL_ATA_PASS_THROUGH 0x0004D02C`, `ret=0x140460910`), raw SMBIOS `'RSMB'` (`ret=0x1402FB5DE`), UEFI `Boot0000..0009`, `CPUID`, and PCI config space (`HalGetBusDataByOffset` @ `0x1401BC238`), plus `PiDDBCacheTable` (`0x1400E7180`) and 30 BYOVD rules (`0x14017A400`).

> [!NOTE]
> **Two Static-Analysis Traps in `vgk.sys` Worth Avoiding:**
> 1. **`.grfn1 0x144049038` is SEH metadata, not a TPM MMIO address table:** Searching the raw binary for `00 00 D4 FE` (`0xFED40000` LE) hits 2 bytes misaligned inside `UNWIND_INFO_HDR` (`0x144049038`) + 186 `C_SCOPE_TABLE` entries starting at `0x144049044` (`rva 0x0034FED4` preceded by `0x00000000`). The real TPM CRB MMIO code is at `.text 0x14017259C`.
> 2. **`g_DerPublicKeys_44` Key `#9` (`0x14017F120`, 97-byte ECDSA P-384) is PE Authenticode, not a TPM AIK:** Its only caller (`Vgk_VerifyPeAuthenticode_Der44_Stub0 @ 0x1401D8A42`, 160L F5) hashes PE Authenticode regions with `BCryptHashData` (skipping `CheckSum` and the Certificate Table directory entry).

---

## 5. Kernel-Mode Game Process Shielding (`VALORANT` & `League of Legends`)

Vanguard shields `VALORANT-Win64-Shipping.exe`, `League of Legends`, and `vgc.exe` through a process classifier, two spinlock-protected `.bss` tables, a PE DOS-header fast-path check, `ObRegisterCallbacks`, a retroactive `ExEnumHandleTable` scrubber, `CreateThreadNotify`, and `CmRegisterCallbackEx`.

```mermaid
flowchart LR
    SPAWN["CreateProcessEx\n0x14001061C"] --> CLASSIFY["Vgk_ClassifyRiotProcess\n0x140144C70 -> .stub0 0x1401DDA89"]
    CLASSIFY -->|"Dynamic PE Rules\n(LoL / Riot)"| DYN["Vgk_MatchDynamicRiotProcessRules\n0x140125B20"]
    CLASSIFY -->|"Hardcoded Fallback"| HC["vgc.exe -> Type=7, Policy=0x00020122\nVALORANT-Win64-Shipping.exe -> Type=6, Policy=0x00021FDF\nOther Riot -> Type=1, Policy=0x00000102"]
    CLASSIFY -->|"Invalid PE"| NEGCACHE["Vgk_MarkEprocessNegativeCache_0xEE\nEPROC + 0x391 = 0xEE"]
    DYN --> TBL1["Tier-1 Table (0x1401AF0D8)\n32 x 32B, Lock 0x1401AF4D8"]
    HC --> TBL1
    TBL1 --> OB["ObRegisterCallbacks (alt='13371')\n0x14000FDCC -> .stub0 0x1401D0996\nProc: ~0x3A | Thread: ~0x19"]
    TBL1 --> HT["ExEnumHandleTable Scrubber\n0x14000A240 -> 0x140007C80\nMutates [HANDLE_TABLE_ENTRY+8]"]
    TBL1 --> CT["CreateThreadNotify\n0x140011AF8 -> 0x140011BC4\nPolicy & 0x80: MEM_PRIVATE -> Bit 26"]
    STAMP["'RIOT' PE DOS-Header Stamp\nVgk_IsRiotStampedProcess (0x1400119F8)\n*(ImageBase + 0x0E) == 'RIOT'"] --> OB
```

### 5.1 Process Classification (`Vgk_ClassifyRiotProcess @ 0x140144C70 -> .stub0 0x1401DDA89`)

`Vgk_ClassifyRiotProcess` (canary `0x807ED5F7`) attaches to the target via `KeStackAttachProcess`, verifies the PE headers/signature (`loc_14012617C`), and stamps invalid binaries with **`0xEE`** at `EPROCESS + g_EprocessNegativeCacheOffset` (`0x14018CC58`, dynamically resolved to `0x391` on Windows 10 `19045`). Valid Riot binaries pass through `Vgk_MatchDynamicRiotProcessRules` (`0x140125B20`, handling `League of Legends.exe` and manifest-driven titles) and fall back to case-insensitive matching against two hardcoded strings:

| Image Name (`PsGetProcessImageFileName`) | `ProcessType` | `PolicyFlags` | Effect of Key Policy Bits |
|---|---|---|---|
| **`"vgc.exe"`** (`0x140176230`) | **`7`** | **`0x00020122`** | **Bit `0x100` SET:** exempts `vgc.exe` as a trusted caller in `ObPreOperation` so it can open full handles to VALORANT/LoL |
| **`"VALORANT-Win64-Shipping.exe"`** (`0x140176240`) | **`6`** | **`0x00021FDF`** | **Bit `0x80` SET:** enables `CreateThreadNotify` `MEM_PRIVATE` shellcode inspection; **Bit `0x2000` CLEAR:** external handles are stripped |
| *Other verified Riot binary* | **`1`** | **`0x00000102`** | Base Riot client policy |

```asm
; Vgk_ClassifyRiotProcess (.stub0 0x1401DDC90..0x1401DDE51)
0x1401DDC90  4C 8D 15 99 85 F9 FF     lea     r10, aVgcExe_Hardcoded                  ; "vgc.exe"
... [case-insensitive ASCII loop] ...
0x1401DDD56  45 3A C3                 cmp     r8b, r11b
0x1401DDD5E  0F 85 15 00 00 00        jnz     loc_Classify_CheckValorant
0x1401DDD64  66 C7 07 07 00           mov     word ptr [rdi], 7                       ; *OutType = 7 (vgc.exe)
0x1401DDD69  C7 06 22 01 02 00        mov     dword ptr [rsi], 20122h                 ; *OutPolicyFlags = 0x00020122 (Bit 0x100 SET)
0x1401DDD74  E9 E4 00 00 00           jmp     loc_1401DDE5D

loc_Classify_CheckValorant:
0x1401DDD79  4C 8D 1D C0 84 F9 FF     lea     r11, aValorantWin64Shipping_Hardcoded   ; "VALORANT-Win64-Shipping.exe"
... [case-insensitive ASCII loop] ...
0x1401DDE25  45 3A C2                 cmp     r8b, r10b
0x1401DDE2D  0F 85 1A 00 00 00        jnz     loc_Classify_DefaultRiot_Type1
0x1401DDE33  66 C7 07 06 00           mov     word ptr [rdi], 6                       ; *OutType = 6 (VALORANT)
0x1401DDE3D  C7 06 DF 1F 02 00        mov     dword ptr [rsi], 21FDFh                 ; *OutPolicyFlags = 0x00021FDF (Bit 0x80 SET)
0x1401DDE48  E9 10 00 00 00           jmp     loc_1401DDE5D

loc_Classify_DefaultRiot_Type1:
0x1401DDE4D  66 44 89 27              mov     [rdi], r12w                             ; *OutType = 1
0x1401DDE51  C7 06 02 01 00 00        mov     dword ptr [rsi], 102h                   ; *OutPolicyFlags = 0x00000102
```

#### Zero-Window `"RIOT"` PE DOS-Header Stamp (`Vgk_IsRiotStampedProcess @ 0x1400119F8`)

To close the process-creation race window before Table 1 insertion finishes, `ObPreOperation` falls back to `Vgk_IsRiotStampedProcess`: it attaches to the target, checks whether offset **`+0x0E`** in the user-mode PE DOS header equals ASCII **`"RIOT"` (`0x544F4952`)**, and rejects the process if `EPROCESS + 0x391 == 0xEE`:

```asm
; Vgk_IsRiotStampedProcess @ 0x140011A24 (.text)
0x140011A24  39 35 2E B2 17 00        cmp     cs:g_EprocessNegativeCacheOffset, esi
0x140011A2A  0F 84 A3 00 00 00        jz      loc_140011AD3
...
0x140011A4D  FF D2                    call    rdx                                     ; PsGetProcessSectionBaseAddress
0x140011A4F  4C 8B F8                 mov     r15, rax
...
0x140011A75  41 FF D0                 call    r8                                      ; KeStackAttachProcess
0x140011A80  41 81 7F 0E 52 49 4F 54  cmp     dword ptr [r15+0Eh], 544F4952h          ; *(ImageBase + 0x0E) == "RIOT"
0x140011A88  0F 45 D8                 cmovnz  ebx, eax
...
0x140011AC4  8B 05 8E B1 17 00        mov     eax, cs:g_EprocessNegativeCacheOffset
0x140011ACA  80 3C 38 EE              cmp     byte ptr [rax+rdi], 0EEh                ; failed Authenticode earlier?
0x140011ACE  0F 95 C0                 setnz   al                                      ; TRUE if "RIOT" && != 0xEE

; Vgk_MarkEprocessNegativeCache_0xEE @ 0x14000D7C0 (.text)
0x14000D7C0  8B 05 92 F4 17 00        mov     eax, cs:g_EprocessNegativeCacheOffset
0x14000D7C6  85 C0 74 04              test    eax, eax ; jz ret
0x14000D7CA  C6 04 08 EE              mov     byte ptr [rax+rcx], 0EEh                ; stamp 0xEE negative cache
0x14000D7CE  C3                       retn
```

### 5.2 Dual 32-Entry Protected Process Tables in `.bss`

| Table | VA Range | Layout | SpinLock | Lookup | Stripping Tier |
|---|---|---|---|---|---|
| `g_Tier1ProtectedProcTable_32` | `0x1401AF0D8..0x1401AF4D7` | `32 × 0x20`B | `0x1401AF4D8` | `Vgk_LookupProtectedGameProcess (0x14014470C)` | **Tier-1 Full:** `~0x3A` process, `~0x19` thread (`VALORANT`, `LoL`, `vgc.exe`) |
| `g_Tier2ProtectedProcTable_32` | `0x1401AF4F0..0x1401AF8DF` | `32 × 0x20`B | `0x1401AF8E0` | `Vgk_IsTier2ProtectedProcess (0x140144A5C)` | **Tier-2 Write:** `~0x2A` process (keeps `VM_READ`), `~0x10` thread |

### 5.3 `ObRegisterCallbacks` Handle Stripping (`Altitude = "13371"`, `0x14000FDCC -> .stub0 0x1401D0996`)

`ObRegisterCallbacks` registers for `OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE (0x3)` on both `PsProcessType` and `PsThreadType`.

1. **Return-Address Guard (`0x1401D0852`):** If the callback's return address falls outside `ntoskrnl.exe` (decrypted via `g_ObfNtosBase_ReturnAddrGuard @ 0x14018CEC8`), sets **Bit 11 (`0x800`)** in `g_TamperAnomalyBitmask (0x1401AF0C8)`.
2. **Kernel Handle Skip:** Ignores `OB_PRE_OPERATION_KERNEL_HANDLE` (`Flags & 1`).
3. **5-Factor Caller Whitelist (`Vgk_IsCallerWhitelistedForHandle @ 0x14000D728`):** Exempts callers that are PPL (`PsIsProtectedProcessLight`), PP (`PsIsProtectedProcess`), `System` (`PID 4`), `PolicyFlags & 0x100` (`vgc.exe`), or in Tier-2 (`Vgk_IsTier2ProtectedProcess`).
4. **Access Mask Stripping:**

| Object Type | Target Tier | Keep Mask | Stripped Bits | Stripped Rights |
|---|---|---|---|---|
| `PsProcessType` | **Tier-1** (`VALORANT`, `LoL`, `"RIOT"`, `vgc.exe`) | **`0xFFFFFFC5`** | **`0x0000003A`** | `PROCESS_CREATE_THREAD (0x02)` \| `VM_OPERATION (0x08)` \| `VM_READ (0x10)` \| `VM_WRITE (0x20)` |
| `PsProcessType` | **Tier-2** | **`0xFFFFFFD5`** | **`0x0000002A`** | `PROCESS_CREATE_THREAD (0x02)` \| `VM_OPERATION (0x08)` \| `VM_WRITE (0x20)` *(keeps `VM_READ`)* |
| `PsThreadType` | **Tier-1** | **`0xFFFFFFE6`** | **`0x00000019`** | `THREAD_TERMINATE (0x01)` \| `GET_CONTEXT (0x08)` \| `SET_CONTEXT (0x10)` |
| `PsThreadType` | **Tier-2** | **`0xFFFFFFEF`** | **`0x00000010`** | `THREAD_SET_CONTEXT (0x10)` |

Whenever bits are actually stripped, up to 1,000 events (`g_ObStripTelemetryCount @ 0x14018CF00`) are logged under `[B0000041]`.

```asm
; Vgk_ObPreOp_HandleStripper_Stub0 @ 0x1401D0ECC — Process Handle Stripping (~0x3A / ~0x2A)
0x1401D0ECC  48 8B 4F 08              mov     rcx, [rdi+8]                            ; OperationInfo->Object
0x1401D0ED5  E8 1E 0B E4 FF           call    Vgk_IsRiotStampedProcess
0x1401D0EDA  84 C0 0F 84 AA 04 00 00  test    al, al ; jz loc_1401D1391
0x1401D0EE7  48 8B 4F 20              mov     rcx, [rdi+20h]                          ; &DesiredAccess
0x1401D0EEB  41 8B C6                 mov     eax, r14d                               ; isTier2 (0 or 1)
0x1401D0EF2  C1 E0 04                 shl     eax, 4                                  ; 16 * isTier2
0x1401D0EFE  83 E8 3B                 sub     eax, 3Bh                                ; 0xFFFFFFC5 or 0xFFFFFFD5
0x1401D0F0A  8B 19                    mov     ebx, [rcx]                              ; orig DesiredAccess
0x1401D0F16  23 C3                    and     eax, ebx
0x1401D0F18  89 01                    mov     [rcx], eax                              ; write clipped DesiredAccess
0x1401D0F27  3B 18                    cmp     ebx, [rax]                              ; changed -> log [B0000041] (cap 1000)

; @ 0x1401D11A0 — Thread Handle Stripping (~0x19 / ~0x10)
0x1401D11D3  48 8B 4F 20              mov     rcx, [rdi+20h]                          ; &DesiredAccess
0x1401D11DA  F6 DB 1B C0 83 E0 09     neg     bl ; sbb eax, eax ; and eax, 9          ; 9 if Tier-2 else 0
0x1401D11F5  8B 11                    mov     edx, [rcx]
0x1401D11FF  83 C0 E6 23 C2           add     eax, 0FFFFFFE6h ; and eax, edx          ; 0xFFFFFFE6 (~0x19) or 0xFFFFFFEF (~0x10)
```

#### Live Unicorn Verification (`ObPreOperation @ 0x14000FDCC`)

Calling `Vgk_Cb_ObPreOperation` directly on a live post-`DriverEntry` Unicorn image with `VALORANT-Win64-Shipping.exe` (`Type=6`, `0x00021FDF`) and `vgc.exe` (`Type=7`, `0x00020122`) loaded in `0x1401AF0D8` and a Tier-2 entry in `0x1401AF4F0`:

| Caller -> Target | Op | Original | Clipped | Stripped | Path Verified |
|---|---|---|---|---|---|
| `External (PID 4919) -> VALORANT` | `CREATE` | `0x001FFFFF` | **`0x001FFFC5`** | **`0x0000003A`** | Tier-1 full strip |
| `External (PID 4919) -> VALORANT` | `DUPLICATE` | `0x001FFFFF` | **`0x001FFFC5`** | **`0x0000003A`** | Tier-1 duplicate strip |
| `External (PID 4919) -> vgc.exe` | `CREATE` | `0x001FFFFF` | **`0x001FFFC5`** | **`0x0000003A`** | Tier-1 strip on `vgc.exe` |
| `External (PID 4919) -> Tier-2` | `CREATE` | `0x001FFFFF` | **`0x001FFFD5`** | **`0x0000002A`** | Tier-2 write strip (`VM_READ` kept) |
| `External (PID 4919) -> Normal` | `CREATE` | `0x001FFFFF` | **`0x001FFFFF`** | `0x00000000` | Untouched |
| `vgc.exe (0x20122) -> VALORANT` | `CREATE` | `0x001FFFFF` | **`0x001FFFFF`** | `0x00000000` | Exempt (`Policy & 0x100`) |
| `System (PID 4) -> VALORANT` | `CREATE` | `0x001FFFFF` | **`0x001FFFFF`** | `0x00000000` | Exempt (`PID == 4`) |

### 5.4 Retroactive Handle Table Scrubber (`0x14000A240` & `0x140007C80`)

To strip handles that were opened *before* a target process was registered (or obtained via handle-leaking system processes), `Vgk_ProcessHandleTableScanner` (`0x14000A240`) walks `ZwQuerySystemInformation(5)`, skips whitelisted callers (`0x14000D728`), attaches with `KeStackAttachProcess`, and invokes `ExEnumHandleTable` with `Vgk_HandleEnumCb_Win10Plus` (`0x140007C80`). The callback decodes each `HANDLE_TABLE_ENTRY` pointer (`sar rbx, 16/19; and rbx, ~0xF; +0x30`) and **directly mutates `[HANDLE_TABLE_ENTRY + 0x08]` (`GrantedAccessBits`)** using the exact same masks (`~0x3A`/`~0x2A` -> `[B0000028]`; `~0x19`/`~0x10` -> `[B0000029]`):

```asm
; Vgk_HandleEnumCb_Win10Plus @ 0x140007DC0 (.text)
0x140007DC0  49 8B CC E8 95 CC 13 00  mov     rcx, r12 ; call Vgk_IsTier2ProtectedProcess
0x140007DCA  0F B6 D8                 movzx   ebx, al
0x140007DCF  49 8B CC E8 35 C9 13 00  mov     rcx, r12 ; call Vgk_LookupProtectedGameProcess
...
loc_HandleEnum_StripProcessAccess:
0x140007DE3  41 8B 77 08              mov     esi, [r15+8]                            ; GrantedAccessBits
0x140007DE7  8B FB C1 E7 04 83 EF 3B  mov     edi, ebx ; shl edi, 4 ; sub edi, 3Bh    ; ~0x3A or ~0x2A
0x140007DEF  23 FE                    and     edi, esi
0x140007DF1  41 89 7F 08              mov     [r15+8], edi                            ; overwrite HANDLE_TABLE_ENTRY+8
0x140007E5B  BA 28 00 00 B0           mov     edx, 0B0000028h                         ; log [B0000028]

loc_HandleEnum_StripThreadAccess:
0x140007F54  45 8B 6F 08              mov     r13d, [r15+8]
0x140007F58  F6 DB 45 1B F6 41 83 E6 09 41 83 C6 E6  ; 0xFFFFFFE6 (~0x19) or 0xFFFFFFEF (~0x10)
0x140007F65  45 23 F5 45 89 77 08     and     r14d, r13d ; mov [r15+8], r14d          ; overwrite HANDLE_TABLE_ENTRY+8 (-> [B0000029])
```

### 5.5 `CreateThreadNotify` Shellcode Audit (`0x140011AF8 -> 0x140011BC4 -> .stub0 0x1401D2B7B`)

After running the same `ntoskrnl.exe` return-address check (`Bit 11` of `g_TamperAnomalyBitmask`), `Vgk_CreateThread_InjectionAudit` (`0x140011BC4`, 161L F5) checks `Vgk_CheckProcPolicyFlag(targetProc, 0x80)` (set on `VALORANT-Win64-Shipping.exe`, `0x00021FDF`). For matching targets, it queries `ZwQueryInformationThread(hThread, ThreadQuerySetWin32StartAddress = 9)` followed by `ZwQueryVirtualMemory(hProcess, startAddr, MemoryBasicInformation = 0)`:
- **`MEM_PRIVATE (0x20000)`:** Validates the allocation via `Vgk_GrfnThunk_CreateThreadHelper (0x1401076E4)`. If unauthorized, sets **Bit 26 (`0x04000000`)** of `g_TamperAnomalyBitmask (0x1401AF0C8)`.
- **`MEM_MAPPED (0x40000)`:** Attaches via `KeStackAttachProcess`, reads `PsGetProcessPeb`, and walks `PEB->Ldr->InLoadOrderModuleList` to verify backing module bounds.

```asm
; Vgk_CreateThread_InjectionAudit (.stub0 0x1401D2F3E..0x1401D2FEB)
0x1401D2F3E  48 8B 4C 24 68 41 FF D2  mov     rcx, [rsp+68h] ; call r10               ; ZwQueryVirtualMemory(MBI)
0x1401D2F53  F7 84 24 D8 00 00 00 00 00 02 00 test [rsp+0D8h], 20000h                 ; MEM_PRIVATE?
0x1401D2F63  0F 84 72 00 00 00        jz      loc_CreateThread_CheckMemMapped
0x1401D2F69  C6 44 24 40 4D           mov     byte ptr [rsp+40h], 4Dh                 ; tag 'M'
0x1401D2FB7  E8 28 47 F3 FF           call    Vgk_GrfnThunk_CreateThreadHelper
0x1401D2FBC  84 C0 0F 85 2D 02 00 00  test    al, al ; jnz exit
0x1401D2FC9  0F BA 2D F7 C0 FD ff 1A  bts     cs:g_TamperAnomalyBitmask, 1Ah          ; Bit 26 (0x04000000) -> shellcode alert!
```

### 5.6 Remaining Kernel Callbacks (`LoadImage`, `SeImageVerification`, `CmRegisterCallbackEx`)

| Callback | Entry VA | Role |
|---|---|---|
| `PsSetCreateProcessNotifyRoutine` / `Ex` | `0x14001055C`, `0x14001061C` | Populates & evicts `g_Tier1ProtectedProcTable_32` via `Vgk_ClassifyRiotProcess` |
| `PsSetLoadImageNotifyRoutine` | `0x14000F7AC` | Acquires `g_DriverRundownProtection (0x14018CE58)`; audits game DLLs & `.sys` loads against 30 BYOVD rules + Authenticode |
| `SeRegisterImageVerificationCallback` | `0x14000FC3C -> .stub0 0x1401D05D7` | Copies `BDSI_IMAGE_VERIFICATION_DATA` (path + hash) into a `2744`B-stride circular ring (`qword_14018CCE8`) |
| `CmRegisterCallbackEx` (`alt="13371"`) | `0x1400117B4 -> .stub0 0x1401D2632` | Filters `RegNtPreQueryValueKey (8)`: resolves key path via `ObQueryNameString`, logs `[B00000DE]`, and hides protected keys by returning `STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034)` |

```asm
; Vgk_CmRegistry_KeyCloaker (.stub0 0x1401D28F8..0x1401D294F)
0x1401D28F8  E8 0F 88 E3 FF           call    loc_14000B10C                           ; protected key matcher
0x1401D28FD  80 7D F7 00 0F 84 4D 00 00 00 cmp byte ptr [rbp-9], 0 ; jz allow
0x1401D2933  BA DE 00 00 B0           mov     edx, 0B00000DEh                         ; log [B00000DE]
0x1401D293D  E8 FA 13 F3 FF           call    Vgk_LogTelemetry
0x1401D294A  BB 34 00 00 C0           mov     ebx, 0C0000034h                         ; STATUS_OBJECT_NAME_NOT_FOUND
```

---

## 6. Key C Structs & Helpers

```c
/* .bss 0x1401AF0D8 — 32-entry Tier-1 Protected Game Process Table (SpinLock @ 0x1401AF4D8) */
typedef struct _VGK_PROTECTED_PROCESS_ENTRY {
    uint16_t  ProcessType;    /* +0x00: 6 = VALORANT, 7 = vgc.exe, 1 = default Riot */
    uint16_t  Pad02;
    uint32_t  Pad04;
    uint32_t  PolicyFlags;    /* +0x08: VALORANT=0x00021FDF, vgc.exe=0x00020122 */
    uint32_t  Pad0C;
    PEPROCESS Eprocess;       /* +0x10 */
    uint64_t  Aux18;          /* +0x18 */
} VGK_PROTECTED_PROCESS_ENTRY; /* sizeof == 0x20 */

#define VGK_POLICY_THREAD_STARTADDR_AUDIT  0x00000080u /* VALORANT CreateThread MEM_PRIVATE check */
#define VGK_POLICY_TRUSTED_HANDLE_CALLER   0x00000100u /* vgc.exe ObPreOperation caller exemption */
#define VGK_POLICY_EXEMPT_TARGET_STRIPPING 0x00002000u /* ObPreOperation target exemption */

/* 0x14000D728 — 5-Factor Caller Whitelist */
bool Vgk_IsCallerWhitelistedForHandle(PEPROCESS caller) {
    if (!caller) return false;
    if (g_dyn_PsIsProtectedProcessLight(caller))   return true;
    if (g_dyn_PsIsProtectedProcess(caller))        return true;
    if (g_dyn_PsGetProcessId(caller) == (HANDLE)4) return true;
    if (Vgk_CheckProcPolicyFlag(caller, 0x100u))   return true; /* vgc.exe */
    return Vgk_IsTier2ProtectedProcess(caller);
}

/* 0x1401D0996 — Exact Handle Stripping Expression */
void Vgk_StripHandleDesiredAccess(bool is_thread, bool is_tier2, uint32_t *desired_access) {
    if (!is_thread)
        *desired_access &= (uint32_t)(16 * (int)is_tier2 - 59); /* 0xFFFFFFC5 / 0xFFFFFFD5 */
    else
        *desired_access &= is_tier2 ? 0xFFFFFFEFu : 0xFFFFFFE6u; /* ~0x10 / ~0x19 */
}
```