# Riot Vanguard kernel driver (`vgk.sys`)
 
Notes on the packer, the virtualizer, the initialization path and the ring-0 telemetry hooks.
 
> **Scope:** This is a limited reverse engineering pass, not a full audit of Vanguard. It covers the packer, the virtualizer, driver initialization and the main kernel-mode hooks. Everything was derived from the binary and from emulated runs, not from Riot documentation.
 
## Binary metadata
 
| Field | Value |
|---|---|
| Target | `vgk.sys` (Riot Games Vanguard kernel driver) |
| Product version | `1.19.2-31+20261120.172731` |
| File size | `111,818,504` bytes (106.64 MiB, `0x06AA3708`) |
| Format | PE32+, AMD64, native Windows kernel driver |
| ImageBase / SizeOfImage | `0x140000000` / `0x069ED000` (111,071,232 bytes) |
| PE EntryPoint | RVA `0x05CA48DC` (VA `0x145CA48DC`, section `.riot1`) |
| Original entry point (OEP) | RVA `0x00098B14` (VA `0x140098B14`, section `.text`) |
| MD5 | `7464f47f031867927f0e29fc2938c0a9` |
| SHA-1 | `e2fff156752103674e02852239a1c8742e66c3bb` |
| SHA-256 | `245060da618ebe125a7b7c399ef132fec431535767e240468774594f9a93965b` |
| Imphash | `fd4ca30cf4d91f90d94e983407cfd96f` |
| Authentihash (SHA-256) | `745ba10d2c8516302e6902a6a28746b32fa1039f2343f625f9baa2e7ef47557c` |
| Authentihash (SHA-1) | `55451e7dd68fdc1961ee6a61ece1f73215a08c3e` |
| Signature | Valid, `Riot Games, Inc.`, DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1, valid 2024-10-30 to 2026-12-04 |
| PE checksum | Header `0x06AB130A`, computed `0x06AB130A` (matches) |
| Characteristics | `0x22` (`EXECUTABLE_IMAGE`, `LARGE_ADDRESS_AWARE`) |
| DllCharacteristics | `0x01E0` (`HIGH_ENTROPY_VA`, `DYNAMIC_BASE`, `FORCE_INTEGRITY`, `NX_COMPAT`) |
| CET | `EX_DLLCHARACTERISTICS` debug entry (RVA `0x1840A0`) is `0x1`, so the image is CET shadow stack compatible |
 
---
 
## 1. Overview
 
`vgk.sys` is Riot's ring-0 anti-cheat driver for 64-bit Windows 10 and 11. It is a boot-start service (`SERVICE_BOOT_START`), so it loads early and can inspect every kernel driver that loads after it. The image has four layers:
 
- an outer packer stub (the PDB path calls it `vanguardian`),
- a virtualizer (called Griffin here) that holds most of the driver logic,
- code that builds and toggles page table entries on demand,
- code that reads hardware registers and MMIO ranges directly.
 
```
PE EntryPoint 0x145CA48DC (.riot1)
  |  BootDescriptor @ 0x145CA4860 (magic 0xB007)
  v
Packer loader 0x145C9A783 -> 0x145D63916
  |  find ntoskrnl exports via KPCR.LockArray[6]
  |  allocate 3 'tbut' pools (0x6140, 0x1000, 0x321B28 bytes)
  |  decrypt the 224-byte section table at 0x145C265F4 (512 bijective ciphers)
  |  apply 578 backup relocations, check 13 integrity regions
  v
OEP 0x140098B14 (.text) -> GsDriverEntry 0x140464C58 (.grfn1)
  |  __security_init_cookie 0x1401034D4
  v
DriverEntry_Main 0x1402F0028
  |  telemetry: vgk_*.log ('pvpv' header) and a 4 MB vgtrace ring buffer (0x14015CA8C)
  |  bugcheck callback: KeRegisterBugCheckReasonCallback (0x1400988F4, 'VGKT')
  |  anti-debug: DbgPrompt via INT 2Dh and SEH, KdChangeOption (0xC0000354)
  |  anti-VM: KVM MSR 0x4B564D00 (#GP on bare metal), IA32_DEBUGCTL 0x1D9 (LBR)
  |  memory layout discovery: PML4 self-map slot 0x1ED (PteBase), slot 0x1F6 (MmPfnDatabase)
  |  import resolution: 249 kernel APIs into 252 XOR-protected slots in .bss
  |  devices: \Device\vgk_PLZNOHACK and \DosDevices\vgk
  |  callbacks: 10 kernel callbacks (altitude '13371')
  |  checks: 8 calls to CI.dll!CiCheckSignedFile, hardware MMIO whitelist (0xFED40000)
  v
STATUS_SUCCESS (emulated run: 75.871 s, 0 unmapped pages, 91 distinct kernel APIs called)
```
 
---
 
## 2. Compilers
 
The Rich Header and the debug directory show two different toolchains.
 
**Core driver (MSVC 19.51).** Rich Header checksum `0xB6B8AC81`, 15 records. The detection and hook code was built with Visual Studio 2026 / MSVC 19.51 (compiler build `36257`, linker build `14.44.35225`, product IDs `259`, `260`, `261`).
 
| # | Component ID | Product ID | Build | Objects | Tool |
|---|---|---|---|---|---|
| 0 | `0x01058DA1` | 261 | 36257 | 5 | MSVC C compiler |
| 1 | `0x01038DA1` | 259 | 36257 | 1 | MSVC linker |
| 2 | `0x0104899C` | 260 | 35228 | 1 | MSVC C++ compiler |
| 3 | `0x01058179` | 261 | 33145 | 1 | MSVC C compiler |
| 4 | `0x01038179` | 259 | 33145 | 5 | MSVC linker |
| 5 | `0x01048179` | 260 | 33145 | 8 | MSVC C++ compiler |
| 6 | `0x0103899C` | 259 | 35228 | 2 | MSVC linker |
| 7 | `0x01015E97` | 257 | 24215 | 2 | Import / header |
| 8 | `0x01018179` | 257 | 33145 | 7 | Import / header |
| 9 | `0x00010000` | 1 | 0 | 134 | Unknown |
| 10 | `0x01038999` | 259 | 35225 | 5 | MSVC linker |
| 11 | `0x01058999` | 261 | 35225 | 53 | MSVC C compiler |
| 12 | `0x01008999` | 256 | 35225 | 1 | Import / header |
| 13 | `0x00FF8999` | 255 | 35225 | 1 | Import / header |
| 14 | `0x01028999` | 258 | 35225 | 1 | Import / header |
 
**Outer packer (Clang/LLD).** Section `.riot1` has its own RSDS debug entry at `0x145CA74E4`:
 
- GUID `8C8983BE-5127-68C2-4C4C-44205044422E`; the last 8 bytes are ASCII `"LLD PDB."`.
- PDB path: `C:\jenkins\vanguardian\develop\build\windows-clang-x64-release\packer\stub\stub.pdb`.
 
So the packer stub was built with Clang/LLD on a Jenkins machine and wraps the MSVC-built driver.
 
**Second debug entry.** A second RSDS entry at `0x140183E00` points at `https://imgur.com/a/PiWvsB0`. It is not a real PDB reference and looks like a decoy.
 
---
 
## 3. Sections
 
There are 16 sections and none is both writable and executable.
 
| # | Name | VA | Virtual size | Raw size | Entropy | Flags | Contents |
|---:|---|---|---|---|---:|---|---|
| 0 | `.text` | `0x140001000` | `0x1756A5` | 1,529,856 | 7.843 | RX | 300 plaintext functions, 890 `E9` jumps into `.grfn1`, 95 `E9` jumps into `.stub0`, overwritten bodies of moved functions |
| 1 | (unnamed; POGO name `$$PUKE`) | `0x140177000` | `0x1000` | 4,096 | 0.378 | RX | 137-byte PTE Present-bit toggle and `CR4.PGE` TLB flush routine, rest is `0xCC` padding |
| 2 | `_ENTROPY` | `0x140178000` | `0x40` | 512 | 0.000 | RX | 64 zero bytes separating code from `.rdata` (first 0x40 bytes excluded from the `.riot0` hash table) |
| 3 | `.rdata` | `0x140179000` | `0xEB50` | 60,416 | 6.138 | R | IAT, `.00cfg`, 431 log format strings, 30 BYOVD rules, LoadConfig (`0x140183C10`), exception data |
| 4 | `.data` | `0x140188000` | `0x38C08` | 17,408 | 5.975 | RW | 27 root CAs, 44 DER public keys, SecurityCookie (`0x140188248`), `.bss` (`0x348C8` bytes) with the 252 dynamic IAT slots |
| 5 | `.pdata` | `0x1401C1000` | `0x3234` | 13,312 | 7.910 | R | Decoy exception directory; the real one was moved to `.riot0` (`0x145ADD138`) |
| 6 | `.NT` | `0x1401C5000` | `0x6000` | 24,576 | 0.000 | RW | 24 KB zero-filled scratch buffer |
| 7 | `.edata` | `0x1401CB000` | `0x4D` | 512 | 0.814 | R | Decoy export directory (`Egg` = `0x15F2F8`, `Egg2` = `0x15F5BC`); the real one is in `.riot0` (`0x145C260D0`) |
| 8 | `INIT` | `0x1401CC000` | `0x1092` | 4,608 | 5.027 | RW | Import directory: 3 DLLs, 131 imports (discardable, non-executable) |
| 9 | `.stub0` | `0x1401CE000` | `0x15324` | 87,040 | 5.850 | RX | 96 canary routines, the 249-API import resolver, client PE validator (gate 2), `ObPreOperation` filter, SEH single-step test |
| 10 | `.riot2` | `0x1E4000` | `0x4F8` | 1,536 | 0.000 | R, discardable | 1,272 zero bytes of padding |
| 11 | `.rsrc` | `0x1E5000` | `0x5DAC` | 24,064 | 3.339 | R, discardable | Resources (5 icons, version info). Linked at `0x1CE000`, shifted to `0x1E5000` when `.stub0` was inserted |
| 12 | `.grfn1` | `0x1401EB000` | `0x58F16F8` | 93,263,872 | 6.212 | RX | 93.26 MB virtualized code: 71,832 `.pdata` functions, MBA arithmetic, flattened control flow, IOCTL router (`0x141816320`) |
| 13 | `.riot0` | `0x145ADD000` | `0x169000` | 1,478,656 | 6.991 | RW | 1.48 MB of packer state: `"VG"` header, moved `.pdata` (112,290 records), moved export directory, backup relocations, 512 ciphers |
| 14 | `.riot1` | `0x145C46000` | `0xDA6000` | 14,309,376 | 6.560 | RX | 14.31 MB packer stub and VM: EntryPoint (`0x145CA48DC`), BootDescriptor (`0x145CA4860`), unrolled crypto, 39,636 `.pdata` records |
| 15 | `.reloc` | `0x1469EC000` | `0x1000` | 1,536 | 4.960 | R, discardable | 12 blocks, 589 active `DIR64` relocations for the packer stub |
 
Some sections (`.edata`, `.pdata`, `INIT`) look like normal driver sections but are decoys or partial, because the packer moved the real tables.
 
### 3.1 POGO records (`0x140183E34`)
 
31 profile-guided optimization records in `.rdata` show the linker's original layout before the packer changed the PE structure.
 
| # | RVA | Size | Original section |
|---|---|---|---|
| 0 | `0x1000` | `0x173c80` | `.text$mn` |
| 1 | `0x174c80` | `0x9c0` | `.text$mn$00` |
| 2 | `0x175640` | `0x590` | `.text$mn$21` |
| 3 | `0x175bd0` | `0xaaa` | `.text$s` |
| 4 | `0x17667a` | `0x2b` | `.text$x` |
| 5 | `0x177000` | `0x1000` | `$$PUKE` |
| 6 | `0x178000` | `0x40` | `_ENTROPY` |
| 7 | `0x179000` | `0x450` | `.idata$5` |
| 8 | `0x179450` | `0x180` | `.00cfg` |
| 9 | `0x1795d0` | `0x8` | `.CRT$XCA` |
| 10 | `0x1795d8` | `0x8` | `.CRT$XCZ` |
| 11 | `0x1795e0` | `0x8` | `.CRT$XIA` |
| 12 | `0x1795e8` | `0x8` | `.CRT$XIZ` |
| 13 | `0x1795f0` | `0x8` | `.CRT$XPA` |
| 14 | `0x1795f8` | `0x8` | `.CRT$XPZ` |
| 15 | `0x179600` | `0x8` | `.CRT$XTA` |
| 16 | `0x179608` | `0x38` | `.CRT$XTZ` |
| 17 | `0x179640` | `0xa7c0` | `.rdata` |
| 18 | `0x183e00` | `0x2a8` | `.rdata$zzzdbg` |
| 19 | `0x1840a8` | `0x3aa8` | `.xdata` |
| 20 | `0x188000` | `0x4340` | `.data` |
| 21 | `0x18c340` | `0x348c8` | `.bss` |
| 22 | `0x1c1000` | `0x3234` | `.pdata` |
| 23 | `0x1c5000` | `0x6000` | `.NT` |
| 24 | `0x1cb000` | `0x4d` | `.edata` |
| 25 | `0x1cc000` | `0x50` | `.idata$2` |
| 26 | `0x1cc050` | `0x18` | `.idata$3` |
| 27 | `0x1cc068` | `0x448` | `.idata$4` |
| 28 | `0x1cc4b0` | `0xbe2` | `.idata$6` |
| 29 | `0x1ce000` | `0x1c0` | `.rsrc$01` |
| 30 | `0x1ce1c0` | `0x5bf0` | `.rsrc$02` |
 
---
 
## 4. The signature overlay
 
The file ends with a 995,336-byte overlay (`0x069AE800` to `0x06AA3708`). Parsing it shows it is only the Authenticode data, not a hidden payload.
 
- The last section ends at raw offset `0x69B0600`, exactly where `IMAGE_DIRECTORY_ENTRY_SECURITY` starts (no gap).
- At file offset `0x69B0690` there is an attribute with OID `1.3.6.1.4.1.311.2.3.2` (`SPC_PE_IMAGE_PAGE_HASHES_V2`).
- It holds 27,066 entries of 36 bytes each (974,376 bytes): a 4-byte page offset followed by the SHA-256 of that 4 KB page. 27,066 pages × 4 KB is about 110.9 MiB, which matches `SizeOfImage`.
 
This is the normal page-hash table used for kernel-mode code signing. It lets Windows verify single pages as they are paged in, without reading the whole 106 MiB image.
 
---
 
## 5. `.text` is moved, not encrypted
 
`.text` has entropy 7.843, so entropy-based tools call it compressed. It is not. Under HVCI, executable pages cannot be made writable, and trying to do so ends in a bugcheck (`0xFC` or `0x7E`).
 
A byte-by-byte comparison of the full 111,071,232-byte image at the moment OEP is reached showed 0 modified bytes in `.text`. Only 4 pages in `.riot0` changed.
 
What actually happens is a build-time transformation:
 
- 890 functions (426 with `.pdata` entries and 464 leaf functions) were moved from `.text` into `.grfn1`.
- At each original function start, a 5-byte jump was left behind: `E9 <rel32>` to `.grfn1`.
- The rest of each original body was overwritten with random bytes and `90 90 90` runs. That filler is what raises the entropy.
 
---
 
## 6. The outer packer (`.riot0`, `.riot1`)
 
Execution starts at `0x145CA48DC` in `.riot1`.
 
### 6.1 Boot descriptor (`0x145CA4860`, 124 bytes)
 
| Offset | Value | Meaning |
|---|---|---|
| `+0x00` | `EB 7A` | Short jump to `0x145CA48DC`, skipping the magic |
| `+0x02` | `07 B0 07 B0 07 B0` | Magic `0xB007` ×3 ("BOOT") |
| `+0x08` | `0x6B0085F8` | Build timestamp (2026-11-20T17:40:08Z) |
| `+0x10` | `0x00000018` | Feature flags (bit 3: kernel mode) |
| `+0x14` | `0x00000100` | Cipher pair count (256 pairs, 512 transforms) |
| `+0x1C` | `0x0005002A` | Packer version 5.0.42 |
| `+0x20` | `+0x00D33DE8` | Relative offset to the `.riot1` tail (`0x1469D8648`, 512 cipher thunks) |
| `+0x24` | `-0x0005E860` | Relative offset to `.riot1` base (`0x145C46000`) |
| `+0x28` | `-0x001C7860` | Relative offset to `.riot0` base (`0x145ADD000`) |
| `+0x34` | `0x00000138` | Offset of the moved exception directory (`0x145ADD138`) |
| `+0x38` | `0x00148F98` | Size of the moved exception directory (1,347,480 bytes) |
| `+0x4C` | `0x001496D4` | Offset of the integrity table (`0x145C266D4`) |
| `+0x50` | `0x6D39531D1032E9E1` | 64-bit integrity hash seed |
| `+0x58` | `13` | Number of integrity regions |
| `+0x5C` | `0x00098B14` | OEP RVA (`0x140098B14`) |
| `+0x78` | `-0x05CA4860` | Relative offset to ImageBase (`0x140000000`) |
 
### 6.2 Backup base relocations (`.riot0`, `0x145C26120`)
 
The packer applies 578 relocations in 10 blocks before it makes code pages executable.
 
| Block | Page RVA | Size | Relocs | Target |
|---|---|---|---|---|
| 0 | `0x1000` | 12 B | 2 | `.text` (RVA `0x104E`, anti-hypervisor routine) |
| 1 | `0x17A000` | 108 B | 50 | `.rdata` (BYOVD string tables) |
| 2 | `0x17B000` | 76 B | 34 | `.rdata` (BYOVD rule descriptors) |
| 3 | `0x17C000` | 20 B | 6 | `.rdata` |
| 4 | `0x17E000` | 16 B | 4 | `.rdata` (DER key pointers) |
| 5 | `0x181000` | 96 B | 44 | `.rdata` (DER key descriptors) |
| 6 | `0x182000` | 100 B | 46 | `.rdata` (log format strings) |
| 7 | `0x183000` | 780 B | 386 | `.rdata` (LoadConfig, debug tables) |
| 8 | `0x188000` | 16 B | 4 | `.data` (SecurityCookie, root CAs) |
| 9 | `0x18C000` | 12 B | 2 | `.data` (global anchors) |
 
### 6.3 Integrity regions (`.riot0`, `0x145C266D4`)
 
The packer checks 13 regions, described by 120-byte (`0x78`) records. All have flags `0x2005`.
 
| # | Start RVA | Size | Region |
|---|---|---|---|
| 0 | `0x00001000` | `0x00175800` | `.text` |
| 1 | `0x00177000` | `0x00001000` | `$$PUKE` |
| 2 | `0x00178040` | `0x000001C0` | `_ENTROPY` (skips first 0x40 bytes) |
| 3 | `0x001795D0` | `0x0000A640` | `.rdata` CRT tables and strings |
| 4 | `0x00183D58` | `0x000000DC` | `.rdata` tail |
| 5 | `0x00184078` | `0x00000028` | `.rdata` alignment block |
| 6 | `0x001840A4` | `0x00003B5C` | `.xdata` |
| 7 | `0x00188000` | `0x00000248` | `.data` static variables |
| 8 | `0x00188250` | `0x000041B0` | `.data` root CAs |
| 9 | `0x001C1000` | `0x00003400` | `.pdata` |
| 10 | `0x001CE000` | `0x00015400` | `.stub0` |
| 11 | `0x001EB000` | `0x000B7BFC` | `.grfn1` head |
| 12 | `0x002A2C84` | `0x05839B7C` | `.grfn1` virtualized code (about 92.5 MB) |
 
### 6.4 Boot sequence (26 checkpoints)
 
| # | Address | Operation | Detail |
|---|---|---|---|
| 1 | `0x145CA48DC` | EntryPoint | Save non-volatile registers, check BootDescriptor magic |
| 2 | `0x145C9A783` | KPCR read | Read `gs:[0x18]` and require kernel-mode `KPCR.Self` (negative as signed) |
| 3 | `0x145D463FF` | Find ntoskrnl | Take `KPCR.LockArray[6]` (`LockQueue[6].Lock`), then `RtlPcToFileHeader` |
| 4 | `0x145D63916` | Resolve exports | Find `ExAllocatePoolWithTag` and `ExFreePoolWithTag` by export hash |
| 5 | `0x145D63A30` | Pool 0 | `0x6140` bytes (`'tbut'`), cipher scratch buffer |
| 6 | `0x145D781A0` | Pool 1 | `0x1000` bytes (`'tbut'`), allocation bitmap and permutation table |
| 7 | `0x145D9F642` | Pool 2 | `0x321B28` bytes (about 3.13 MiB, `'tbut'`), exception unwind directory |
| 8 | `0x145DC1200` | Unwind setup | Fill 112,281 runtime function entries with chained unwind info (`0x4`) |
| 9 | `0x145C26D24` | Cipher walk | Iterate 256 bijective cipher records (`0x48` bytes each) |
| 10 | `0x145C265F4` | Section table | Decrypt the 224-byte table of 8 sections |
| 11 | `0x145C2B524` | Dispatch table | Build the 4,664-byte table from the decrypted section data |
| 12 | `0x145C26120` | Relocations | Apply 10 blocks (578 relocations) |
| 13 | `0x145C266D4` | Integrity check | Hash the 13 protected regions |
| 14 | `0x145ADD008` | Commit state | Store `0x70004109` and runtime XOR keys in the `.riot0` header |
| 15 | `0x145CA491E` | Jump to OEP | `jmp rax` to `0x140098B14` |
| 16 | `0x140098B14` | GsDriverEntry | Jump into the `.grfn1` init stub (`0x140464C58`) |
| 17 | `0x1401034D4` | Cookie | `__security_init_cookie` |
| 18 | `0x1402F0028` | DriverEntry_Main | Main init routine |
| 19 | `0x1402BC4C1` | Telemetry | Open `vgk_*.log`, set up the 4 MB `vgtrace` ring buffer |
| 20 | `0x14048E537` | DbgPrompt | SEH-based check that no debugger is attached |
| 21 | `0x140492D16` | KdChangeOption | Expect `0xC0000354` from `KdChangeOption(0)` |
| 22 | `0x1405775C7` | KVM MSR | Read MSR `0x4B564D00`, expect `#GP` on bare metal |
| 23 | `0x1401CF746` | LBR | `WRMSR(0x1D9, 3)` to check Last Branch Record state |
| 24 | `0x1413BF302` | PML4 self-map | Find slot `0x1ED`, giving `PteBase = 0xFFFFF68000000000` |
| 25 | `0x140DDF793` | PFN database | Match PFN `0x10400` to slot `0x1F6`, giving `MmPfnDatabase = 0xFFFFFB0000000000` |
| 26 | `0x140243B4F` | Finish | Check the `'svgk'` hash, register 10 callbacks, create devices, return 0 |
 
---
 
## 7. Analysis log
 
The work was done in the following order. Each entry lists what was examined and what came out of it.
 
**PE static triage.** Checked headers, data directories, debug entries and the signature. 16 sections, no RWX. The Rich Header shows MSVC 19.51, and `.riot1` carries a separate RSDS entry pointing at a Clang/LLD `stub.pdb`. The overlay is 27,066 SHA-256 page hashes.
 
**Packer stub and boot descriptor.** Disassembled the EntryPoint (`0x145CA48DC`) and recovered the BootDescriptor layout: magic `0xB007`, offset `-0x1C7860` to `.riot0`, OEP RVA `0x00098B14`. Also found the error code `0xD4494E49` (`'INI\xD4'`).
 
**Griffin layout and anti-disassembly tricks.** Mapped `.grfn1` and the `.stub0` helpers. Found `$$PUKE` (137-byte PTE toggle plus `CR4.PGE` flush). Identified four anti-analysis tricks: overlapping split-LEA (`EB FF; FF F0`), the `0x210`-byte shuffled VFrame, `movsxd` without REX.W (`41 63 CA`), and opaque jumps into immediates (`EB 0F`).
 
**Emulating the packer up to OEP.** Ran the stub in a 52-bit canonical-address x64 Unicorn emulator. This needed a synthesized `ntoskrnl.exe` with 3,070 exports for the `KPCR.LockArray[6]` lookup, and a workaround for the signed pointer check on `gs:[0x18]`. All 26 checkpoints ran in 26.29 s and reached OEP `0x140098B14`.
 
**Memory dump at OEP.** Compared the dump to the disk image byte by byte. Nothing changed in `.text`, `.rdata`, `.data`, `.grfn1` or `.riot1`; only 4 pages in `.riot0` differ. Decrypted the 224-byte section table at `0x145C265F4`.
 
**`.text` engines and telemetry.** Looked at the 300 plaintext functions in `.text`: the LBR MSR code (`0x1D9`), 431 log templates, 27 embedded root CAs (#26 is `Gamerdoc Inc`), 30 BYOVD rules and the `vgtrace` worker loop (`0x14015CA8C`).
 
**Dynamic imports.** Emulated against real Windows 10 `ntoskrnl.exe` and `CI.dll` and traced the string comparisons in `.stub0` (`0x1401DC3AC`). This recovered all 249 dynamically resolved kernel APIs.
 
**Security features.** Checked the cheat detection paths, HVCI, SVM/VMX checks, IOMMU, TPM and Secure Boot code. Found a custom ring-0 `#PF` handler (IDT 14, `0x140174B80`), a `SWAPGS` check (`0x140174C0D`), an `IA32_LSTAR` test (`0x1401CF560`), an AMD SVM `VM_CR` check (`0xC0010117`, `0x14533DD80`), IOMMU access through `\Device\IommuChipsetEnabler`, and 44 DER public keys.
 
**Getting past `STATUS_ACCESS_DENIED (0xC0000022)`.** The emulated driver aborted early with this status, and 17 separate blockers had to be solved:
- `DbgPrompt("Hello, it Vanguard, who dis? ")` at `0x14048E537`, handled through the `INT 2Dh` SEH path.
- `KdChangeOption(0)` must return `STATUS_DEBUGGER_INACTIVE (0xC0000354)`.
- The KVM MSR `0x4B564D00` must raise `#GP` as on bare metal.
- Griffin's CMOV-based branch obfuscation (the `0x39598653` gate) and the breadcrumb canaries on the execution path.
- The 252 contiguous 40-byte XOR-protected slots in `.bss`.
 
**Lifting Griffin functions.** Lifted `Egg()` (`0x14015F2F8`), `Egg2()` (`0x14015F5BC`), the bugcheck callback (`0x1400988F4`, 52-byte `'VGKT'` record) and `DriverUnload` (`0x140097230`).
 
**Full DriverEntry run.** Got `DriverEntry` to return `STATUS_SUCCESS` in 75.871 s. This required:
- `CR3 = 0x1AD000`, so the PML4 self-map walk finds `PteBase = 0xFFFFF68000000000` through slot `0x1ED`.
- Slot `0x1F6` (`0xFFFFFB0000000000`) for PFN `0x10400`, which satisfies the `MmPfnDatabase` search.
- Synthesized versions of unexported `ntoskrnl.exe` routines: `KdCopyDataBlock` (`0x510688`), `MmAllocateIndependentPages` (`0x751BA0`), `MmFreeIndependentPages` (`0x754440`).
- Clean on-disk `ntdll.dll` and `win32k.sys`, which the driver maps to read syscall tables.
- Answers for 8 calls to `CI.dll!CiCheckSignedFile` (verifying `ntoskrnl.exe` and `hal.dll`).
- A passing `'svgk'` registry check.
 
**IOCTL validation and shutdown handling.** Analyzed the `MajorFunction` entry points: the default handler (`0x1400ED2C8`, returns `0xC0000010`); the shutdown handler (`0x1400F5770`, updates `vgkbootstatus.dat` and deletes `BlockedImage`, `DetectedImage`, `DetectedImageId`); gate 1 (EPROCESS table lookup, fails with `0xC0000022`); gate 2 (client `MZ`/`PE` and `MEM_IMAGE` checks, fails with `0xC000042A`); and the `'svgk'` SHA-256 block hash code at `0x14016EEFE`.
 
**IOCTL tree and `ObPreOperation`.** Decoded the binary search tree at `0x1400F5568` to `0x1400F576E`, which accepts 88 IOCTL codes. Confirmed that `ObPreOperation` (`0x1401D0EE8` to `0x1401D0F18`) clips handle access rights (`and eax, ebx`) and logs tampering as `[E000012E]`.
 
**Session handshake and worker threads.** Ran the two-step IOCTL handshake end to end. Step 1 (`0x0022C1B8`) returns a 16-byte nonce (`78 6D 69 F2...`); step 2 (`0x0022C1BC`) returns a 64-byte session ticket (`83 34 8A 9D...`). Traced `Thread_Worker1` (`0x1400993D4`), `Thread_Worker2` (`0x140148BC0`) and `Thread_PeriodicScanner` (`0x140009A94`).
 
**Process and thread callbacks.** Ran `CB_CreateProcessNotifyEx` with `VALORANT.exe` and saw it approved (`CreationStatus = 0x0`). Called `CB_CreateThreadNotify` with a spoofed return address and saw bit 11 (`0x800`) set in `g_TamperAnomalyBitmask` (`0x0540` to `0x0D40`). Decoded `VGK_PERIODIC_SCANNER_CTX`.
 
**IOCTL router and honeypot.** Located the BST caller at `0x141816320` and the router at `0x141808090`. Examined the decoy named section `\Device\vgk_CHEATINGBAD` (`0x14054F620`), which exists to catch `ZwOpenSection` probes, and the coordination callback `\Callback\542875F90F9B47F497B64BA219CACF69`.
 
**Embedded tables.** Extracted all 30 BYOVD rules (`0x14017A400`), 44 DER public keys (`0x1401811A0`), 27 root CAs (`0x140188260`) and 431 log format strings.
 
**TPM, MMIO and SMBIOS.** Decoded the 16-entry physical MMIO whitelist at `.grfn1 0x144049042`. It covers `0xFED40000` to `0xFEDF0034` (TPM 2.0 TIS/CRB), AMD PSP (`0xFB360000`), Intel TXT (`0xFBA40000`) and the PCIe root complex (`0xFE0C0000`). Confirmed that `ZwQuerySystemInformation(0x4C)` requests the raw SMBIOS table (`'RSMB'`, 4,080 bytes). Key #9 (an ECDSA P-384 point) is likely used for TPM 2.0 attestation key validation.
 
**Disk serial reads and LSTAR check.** Captured `ZwDeviceIoControlFile` calls on `\??\PhysicalDrive0` to `4` with `IOCTL_ATA_PASS_THROUGH` (`0x0004D02C`): 48-byte `ATA_PASS_THROUGH_EX` in, 512-byte `IDENTIFY_DEVICE_DATA` out, from which it takes the serial number (words 10 to 19) and rotation rate (word 217). Also decoded the `IA32_LSTAR` (`0xC0000082`) write-and-restore test at `0x1401CF560` and the low-level CPU primitives at `0x140001090`.
 
**Shadow page guard, SVM and CI checks.** Decoded `Vgk_ShadowPage_IpiMemoryGuard` (`0x14015F9B8`): it takes `g_ShadowPageLock` (`0x1401BCC68`), calls `ZwProtectVirtualMemory(PAGE_EXECUTE_READWRITE)`, builds a `PUKE_CTX`, and uses `KeIpiGenericCall` to run `$$PUKE` (`0x140177000`) on all cores for TLB shootdowns. Also covered the AMD SVM `VM_CR` check (`0x14533DD80`) and the `CiCheckSignedFile` caller at `.stub0 0x1401DB3B7`, which tests `KUSER_SHARED_DATA.NtBuildNumber` for Redstone 4 compatibility.
 
---
 
## 8. Griffin: virtualization and obfuscation
 
Griffin is `.grfn1` (93.26 MiB, 83.41% of the image) and holds 71,832 virtualized `.pdata` functions.
 
### 8.1 Virtual frame (VFrame)
 
On entry to a virtualized function, native registers are saved to a stack frame:
 
```asm
0x145D63916: pushfq                       ; save RFLAGS
0x145D63917: lea    rsp, [rsp - 0x210]    ; allocate a 528-byte frame
```
 
Register layout in the function at `0x145D63916`:
 
| Offset | Register |
|---|---|
| `+0xC0` | RFLAGS |
| `+0x48` | RAX |
| `+0x68` | RCX |
| `+0x90` | RDX |
| `+0xD8` | RBX |
| `+0x100` | RSP |
| `+0x120` | RBP |
| `+0x148` | RSI |
| `+0x170` | RDI |
| `+0x198` to `+0x208` | R8 to R15 |
 
Larger routines, such as the periodic scanner at `0x142591C3A`, use a `0x558`-byte (1,368-byte) frame that also holds `XMM0` to `XMM7` and scratch registers `V0` to `V7`.
 
### 8.2 Control-flow flattening
 
Basic blocks are merged into one state machine. A central dispatcher reads a virtual instruction pointer (`VIP`) and jumps through a table; each block updates `VIP` and returns to the dispatcher. The update has the form
 
$$\text{VIP}_{next} = (\text{VIP}_{curr} \times M + C) \oplus K$$
 
where $M$ is odd (so the step is invertible mod $2^{64}$), $C$ is an additive constant and $K$ is a per-round constant.
 
### 8.3 Mixed boolean-arithmetic (MBA)
 
Integer arithmetic is rewritten with identities such as:
 
$$x + y = (x \oplus y) + 2(x \land y) = (x \lor y) + (x \land y)$$
 
$$x - y = (x \oplus \neg y) + 2(\neg x \land y) + 1$$
 
$$(x == y) = ((x \oplus y) - 1) \gg 63$$
 
Example: the range check for physical MMIO addresses at `0x144048DA1`:
 
```asm
0x144048DA1: mov    rbx, rbp
0x144048DA4: not    rbx
0x144048DA7: and    rbx, r15
0x144048DBD: mov    rcx, rdx
0x144048DC0: xor    rcx, rbp
0x144048DD6: mov    rsi, rcx
0x144048DD9: not    rsi
0x144048DDC: and    rsi, r15
0x144048DDF: mov    rdi, r15
0x144048DE2: or     rdi, rbp
0x144048DF7: not    r14
0x144048DFA: and    r14, rbx
0x144048DFD: xor    r11, r14
0x144048E12: imul   r9, r14
0x144048E19: imul   r15, r14
0x144048E85: sub    r8, r11
```
 
This block computes `PhysBase <= Candidate && Candidate <= PhysEnd`. The boolean terms and multiplications keep decompiler simplification passes from reducing it to a plain comparison.
 
### 8.4 Overlapping split-LEA trampolines
 
```asm
0x145CAA607: jmp    0x145CAA608     ; EB FF
```
 
The `FF` displacement byte is also the first byte of the next instruction:
 
```asm
0x145CAA608: push   rax                         ; FF F0
0x145CAA60A: lea    rax, [rip + 0x1dc5b2a5]     ; points at unmapped 0x1639058B6
0x145CAA611: lea    rax, [rax - 0x1dba1fa0]     ; corrects it to 0x145D63916
0x145CAA618: jmp    rax                         ; real VM entry
```
 
A tool that follows the first `lea` sees an unmapped address and stops building the control-flow graph.
 
### 8.5 `movsxd` without REX.W
 
At `0x145D63970` and `0x145D597C6`:
 
```asm
41 63 CA    ; movsxd ecx, r10d (REX.W = 0)
```
 
`movsxd` is normally encoded with REX.W (`48 63 ...`). Without it the CPU executes a plain 32-bit move (`mov ecx, r10d`), but some disassemblers treat it as invalid and cut the function short.
 
### 8.6 Opaque predicate with an embedded jump
 
```asm
0x145D63A1C: mov    r11, 0x403c0feb ; immediate contains the bytes EB 0F
0x145D63A26: test   r11, r9         ; always clears CF and OF
0x145D63A29: jae    0x145d63a1f     ; always taken
```
 
The target `0x145D63A1F` is inside the immediate of the `mov`:
 
```asm
0x145D63A1F: jmp    0x145d63a30     ; skips 3 junk bytes (E8 48 C7)
0x145D63A30: jmp    0x1468f77e0     ; VM dispatcher
```
 
---
 
## 9. Dynamic imports and the 252 XOR slots
 
Only 131 imports are visible in the PE import directory. The rest are resolved at runtime.
 
### 9.1 Resolver (`.stub0 0x1401DC3AC`)
 
At startup the driver passes obfuscated names to the routine at `.stub0 0x1401DC3AC`, which compares them to exports of `ntoskrnl.exe`, `hal.dll`, `ci.dll` and `cng.sys`. It resolves 249 kernel APIs.
 
### 9.2 The 249 resolved APIs
 
**Debugging and system globals (12):** `KdDebuggerNotPresent`, `KdDebuggerEnabled`, `KdEnteredDebugger`, `KdChangeOption`, `DbgPrompt`, `PsInitialSystemProcess`, `PsProcessType`, `PsThreadType`, `IoDriverObjectType`, `IoFileObjectType`, `MmSectionObjectType`, `HalPrivateDispatchTable`.
 
**Process, thread and notification (37):** `PsCreateSystemThread`, `PsTerminateSystemThread`, `PsLookupProcessByProcessId`, `PsLookupThreadByThreadId`, `PsGetThreadId`, `PsGetThreadTeb`, `PsGetThreadProcess`, `PsGetThreadProcessId`, `PsGetThreadExitStatus`, `PsSetCreateProcessNotifyRoutine`, `PsSetCreateProcessNotifyRoutineEx`, `PsSetCreateThreadNotifyRoutine`, `PsRemoveCreateThreadNotifyRoutine`, `PsSetLoadImageNotifyRoutine`, `PsRemoveLoadImageNotifyRoutine`, `PsIsProtectedProcess`, `PsIsProtectedProcessLight`, `PsGetCurrentThreadPreviousMode`, `PsGetProcessDebugPort`, `PsGetProcessPeb`, `PsGetProcessImageFileName`, `PsGetProcessWin32Process`, `PsGetProcessWow64Process`, `PsGetCurrentProcessWow64Process`, `PsGetProcessExitStatus`, `PsGetProcessId`, `PsGetProcessCreateTimeQuadPart`, `PsGetProcessSectionBaseAddress`, `PsGetProcessSessionId`, `PsGetProcessExitProcessCalled`, `PsReferenceProcessFilePointer`, `PsAcquireProcessExitSynchronization`, `PsReleaseProcessExitSynchronization`, `PsSetContextThread`, `SeLocateProcessImageName`, `SeRegisterImageVerificationCallback`, `SeUnregisterImageVerificationCallback`.
 
**Object manager and callbacks (15):** `ObOpenObjectByPointer`, `ObRegisterCallbacks`, `ObUnRegisterCallbacks`, `ObGetObjectType`, `ObfReferenceObject`, `ObfDereferenceObject`, `ObReferenceObjectByHandle`, `ObReferenceObjectByName`, `ObQueryNameString`, `ObFindHandleForObject`, `ExEnumHandleTable`, `ExCreateCallback`, `ExRegisterCallback`, `ExUnregisterCallback`, `ZwMakeTemporaryObject`.
 
**Memory management and MDLs (28):** `MmUserProbeAddress`, `MmHighestUserAddress`, `MmIsAddressValid`, `MmGetPhysicalMemoryRanges`, `MmGetPhysicalAddress`, `MmMapMemoryDumpMdl`, `MmProbeAndLockPages`, `MmMapLockedPagesSpecifyCache`, `MmProtectMdlSystemAddress`, `MmUnlockPages`, `MmUnmapLockedPages`, `MmBuildMdlForNonPagedPool`, `MmFreeContiguousMemory`, `MmAllocateContiguousMemory`, `MmFreeContiguousMemorySpecifyCache`, `MmAllocateContiguousMemorySpecifyCache`, `MmCreateSection`, `MmMapViewInSystemSpace`, `MmMapViewOfSection`, `MmUnmapViewOfSection`, `MmUnmapViewInSystemSpace`, `IoAllocateMdl`, `IoFreeMdl`, `ZwQueryVirtualMemory`, `NtQueryVirtualMemory`, `ZwAllocateVirtualMemory`, `ZwFreeVirtualMemory`, `ZwProtectVirtualMemory`.
 
**Devices, driver stacks, IRPs and files (42):** `IoCreateDevice`, `IoDeleteDevice`, `IoCreateSymbolicLink`, `IoDeleteSymbolicLink`, `IoDetachDevice`, `IoRegisterShutdownNotification`, `IoUnregisterShutdownNotification`, `IoGetCurrentProcess`, `IoGetInitialStack`, `IoGetDeviceObjectPointer`, `IoGetLowerDeviceObject`, `IoGetDeviceProperty`, `IoGetDeviceAttachmentBaseRef`, `IoGetAttachedDeviceReference`, `IoGetAttachedDevice`, `IoGetRelatedDeviceObject`, `IoAttachDeviceToDeviceStack`, `IoAttachDeviceToDeviceStackSafe`, `IoEnumerateDeviceObjectList`, `IoBuildSynchronousFsdRequest`, `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `IofCompleteRequest`, `PoCallDriver`, `PoStartNextPowerIrp`, `IoAllocateWorkItem`, `IoFreeWorkItem`, `IoQueueWorkItem`, `ExQueueWorkItem`, `IoCreateFileEx`, `ZwCreateFile`, `ZwDeviceIoControlFile`, `ZwReadFile`, `NtReadFile`, `ZwWriteFile`, `NtWriteFile`, `ZwFlushBuffersFile`, `ZwQueryInformationFile`, `NtQueryInformationFile`, `FsRtlQueryKernelEaFile`, `FsRtlSetKernelEaFile`, `ZwLoadDriver`.
 
**Code integrity and crypto (9):** `CiFreePolicyInfo`, `CiCheckSignedFile`, `CiVerifyHashInCatalog`, `CiValidateFileObject`, `BCryptOpenAlgorithmProvider`, `BCryptGetProperty`, `BCryptCreateHash`, `BCryptHashData`, `BCryptFinishHash`.
 
**Registry, sections, system information and ETW (29):** `CmRegisterCallbackEx`, `CmUnRegisterCallback`, `ZwOpenKey`, `ZwQueryValueKey`, `ZwSetValueKey`, `ZwDeleteValueKey`, `ZwCreateSection`, `ZwMapViewOfSection`, `ZwUnmapViewOfSection`, `ZwOpenSection`, `ZwClose`, `NtClose`, `ZwQueryObject`, `ZwWaitForSingleObject`, `ZwQuerySystemInformation`, `ZwSetSystemInformation`, `ZwQueryInformationProcess`, `ZwOpenThread`, `ZwGetNextThread`, `ZwQueryInformationThread`, `ZwTerminateProcess`, `ZwDisplayString`, `KeCapturePersistentThreadState`, `KeInitializeCrashDumpHeader`, `NtTraceControl`, `EtwEnableTrace`, `HalGetBusDataByOffset`, `RtlImageDirectoryEntryToData`, `RtlPcToFileHeader`.
 
**Synchronization, timers, APC/DPC/IPI and RTL helpers (77):** `KeStackAttachProcess`, `KeUnstackDetachProcess`, `KeInitializeApc`, `KeInsertQueueApc`, `KeTestAlertThread`, `KeDelayExecutionThread`, `KeInitializeEvent`, `KeClearEvent`, `KeSetEvent`, `KeReadStateEvent`, `KeWaitForSingleObject`, `KeWaitForMultipleObjects`, `KeIpiGenericCall`, `KeReadStateTimer`, `KeInitializeDpc`, `KeSetTimerEx`, `KeInitializeTimer`, `KeSetTimer`, `KeCancelTimer`, `KeAreAllApcsDisabled`, `KeQueryPriorityThread`, `KeSetPriorityThread`, `KeSetBasePriorityThread`, `KeInitializeGuardedMutex`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `KeTryToAcquireGuardedMutex`, `KeAcquireSpinLockRaiseToDpc`, `KeReleaseSpinLock`, `KeAcquireSpinLockAtDpcLevel`, `KeReleaseSpinLockFromDpcLevel`, `KeAcquireQueuedSpinLock`, `KeReleaseQueuedSpinLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `KeSetSystemAffinityThreadEx`, `KeRevertToUserAffinityThreadEx`, `KeExpandKernelStackAndCalloutEx`, `KeQueryActiveProcessorCountEx`, `KeGenericCallDpc`, `KeSignalCallDpcDone`, `KeSignalCallDpcSynchronize`, `ExAcquireFastMutex`, `ExReleaseFastMutex`, `ExTryToAcquireFastMutex`, `ExInitializeRundownProtection`, `ExReInitializeRundownProtection`, `ExWaitForRundownProtectionRelease`, `ExAcquireRundownProtection`, `ExReleaseRundownProtection`, `ExAcquireSpinLockExclusive`, `ExAcquireSpinLockShared`, `ExReleaseSpinLockExclusive`, `ExReleaseSpinLockShared`, `ExAcquirePushLockExclusiveEx`, `ExReleasePushLockExclusiveEx`, `ExAcquirePushLockSharedEx`, `ExReleasePushLockSharedEx`, `ExTryAcquirePushLockExclusiveEx`, `ExTryAcquirePushLockSharedEx`, `ExTryConvertSharedSpinLockExclusive`, `ExfUnblockPushLock`, `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `InitializeSListHead`, `FirstEntrySList`, `ExpInterlockedPopEntrySList`, `ExpInterlockedPushEntrySList`, `RtlInitUnicodeString`, `RtlFreeUnicodeString`, `RtlEqualUnicodeString`, `RtlDuplicateUnicodeString`, `RtlInitAnsiString`, `RtlAnsiStringToUnicodeString`, `RtlStringFromGUID`, `RtlGetVersion`, `RtlRandomEx`, `RtlAreBitsSet`, `RtlSetBits`, `RtlEnumerateGenericTableWithoutSplaying`, `swprintf_s`, `qsort`, `bsearch`.
 
### 9.3 XOR-protected API slots
 
In `.bss`, from `0x1401B9D30` to `0x1401BC5A8`, there are 252 consecutive 40-byte (`0x28`) slots:
 
```c
typedef struct _VGK_ENCRYPTED_API_SLOT {
    uint64_t initialized_flag; // +0x00
    uint64_t active_idx;       // +0x08, 0 or 1
    uint64_t xor_key;          // +0x10, 64-bit RDTSC-derived key
    uint64_t enc_ptr[2];       // +0x18 and +0x20, two buffers
} VGK_ENCRYPTED_API_SLOT;
```
 
Each slot stores a function pointer XORed with a per-slot key. It has two buffers, and a writer fills the inactive one and then flips `active_idx`, so readers never see a half-written pointer and no lock is needed.
 
Writer (`0x140E17A3D`):
 
```asm
0x140E17A3D: mov  al, [rcx - 0x80000000]       ; old_idx = slot->active_idx
0x140E17A43: xor  r9, [rcx - 0x7ffffff8]       ; r9 = real_api_va ^ slot->xor_key
0x140E17A4A: dec  al; and al, 1                ; new_idx = old_idx ^ 1
0x140E17A52: mov  [rsi + r11*8 + 0x18], r9     ; write to the inactive buffer
0x140E17A57: mov  [rcx - 0x80000000], r11b     ; commit by storing active_idx
```
 
Reader (`0x14101815A`):
 
```asm
0x14101815A: movzx r9d, [rax - 0x7fe462c8]     ; active_idx
0x141018169: mov   r9, [rcx + r9*8 + 0x1b9d48] ; encrypted pointer from the active buffer
0x141018171: xor   r9, [rax - 0x7fe462c0]      ; decrypt with xor_key to get the API address
```
 
---
 
## 10. IOCTL interface
 
### 10.1 Client checks
 
- **Gate 1** (`0x1401DD1A9` to `0x1401DD2B2`): the caller's `EPROCESS` must be in a spinlock-protected table of trusted clients. On failure it logs `[E0000089]: <EPROCESS> ; <ImageName>` and returns `STATUS_ACCESS_DENIED (0xC0000022)`.
- **Gate 2** (`0x1401D9C52` to `0x1401DA078`): the client's user-mode image must have valid `MZ` and `PE\0\0` headers and be backed by a `MEM_IMAGE (0x1000000)` region. On failure it logs `[E00001AB]` and returns `STATUS_INVALID_IMAGE_HASH (0xC000042A)`.
 
### 10.2 Code validation tree (`0x1400F5568` to `0x1400F576E`)
 
Valid codes are `METHOD_BUFFERED`, `FILE_ANY_ACCESS`, device type `0x0022` (`FILE_DEVICE_UNKNOWN`). A code that is not in the tree makes the routine return `AL = 0`, log `[E000012D]: <EPROCESS> ; vgc.exe ; <IOCTL>` and fail with `STATUS_INVALID_PARAMETER (0xC000000D)`.
 
```asm
0x1400F5568: mov    eax, 0x22c10c
0x1400F556D: cmp    ecx, eax
0x1400F556F: ja     0x1400f56ac
0x1400F5575: je     0x1400f576c          ; match, AL = 1
0x1400F557B: mov    eax, 0x22c070
0x1400F5580: cmp    ecx, eax
0x1400F5582: ja     0x1400f5632
0x1400F5588: je     0x1400f576c          ; match, AL = 1
0x1400F558E: mov    eax, 0x22c030
0x1400F5593: cmp    ecx, eax
...
0x1400F5769: xor    al, al               ; no match, AL = 0
0x1400F576B: ret
0x1400F576C: mov    al, 1                ; match, AL = 1
0x1400F576E: ret
```
 
### 10.3 The 88 accepted codes
 
The tree accepts 88 codes. They are listed below in ranges. All are `CTL_CODE(0x0022, Function, METHOD_BUFFERED, FILE_ANY_ACCESS)`, so the code is `0x00220000 | (Function << 2)`. The subsystem names are inferred from the surrounding code and are not confirmed by symbols.
 
| Function IDs | IOCTL range | Count | Subsystem (inferred) |
|---|---|---|---|
| `0x00` to `0x01` | `0x00220000` to `0x00220004` | 2 | Session heartbeat / keepalive |
| `0x03` to `0x06` | `0x0022000C` to `0x00220018` | 4 | Telemetry and status queries |
| `0x07` to `0x12` | `0x0022001C` to `0x00220048` | 12 | Protected process and module list configuration |
| `0x13` to `0x15` | `0x0022004C` to `0x00220054` | 3 | Handle table and hook inspection |
| `0x1B` to `0x27` | `0x0022006C` to `0x0022009C` | 13 | Hardware identity (serials, NVRAM, SMBIOS) |
| `0x33` to `0x3F` | `0x002200CC` to `0x002200FC` | 13 | Page table checks (PML4 self-map, PTEs) |
| `0x40` to `0x5B` | `0x00220100` to `0x0022016C` | 28 | Memory signature scanning |
| `0x5C` to `0x68` | `0x00220170` to `0x002201A0` | 13 | Event queue flush and logging |
 
Total: 2 + 4 + 12 + 3 + 13 + 13 + 28 + 13 = 88. Function IDs 2, 22 to 26 and 40 to 50 are not accepted.
 
### 10.4 Two-step handshake
 
- **Step 1**, IOCTL `0x0022C1B8`, handled at `0x14055D99B`. The driver outputs a 16-byte random nonce (observed: `78 6D 69 F2 F7 CF 03 9F 3D C0 D0 41 F1 1A 1F 32`), stores the code in `.bss 0x1401AFA30`, and returns `STATUS_UNSUCCESSFUL (0xC0000001)`.
- **Step 2**, IOCTL `0x0022C1BC`, handled at `0x1418081D3`. The client signs the nonce and sends it back. The driver stores the code in `.bss 0x1401AFA2C`, writes a 64-byte session ticket (observed: `83 34 8A 9D ...`) to the output buffer, and marks the session authenticated.
 
---
 
## 11. Hardware checks
 
### 11.1 Physical MMIO whitelist (`.grfn1 0x144049042`, stride `0x10`)
 
The driver carries a fixed table of 16 physical address ranges. Component names are inferred from the address ranges, not from symbols.
 
| # | Entry VA | Base | End | Aux | Flags | Likely component |
|---|---|---|---|---|---|---|
| 0 | `0x144049042` | `0xFE0C0000` | `0xFE190034` | `0x5C8C0034` | `0x10` | PCIe root complex / root port |
| 1 | `0x144049052` | `0xF7590000` | `0xF75E0034` | `0x1E0C0034` | `0x0` | Chipset reserved |
| 2 | `0x144049062` | `0xFED40000` | `0xFEDF0034` | `0x49380034` | `0x14` | TPM 2.0 interface (TIS / CRB / FIFO) |
| 3 | `0x144049072` | `0xFEAF0000` | `0xFEBF0034` | `0x04F40034` | `0x1` | PCH flash / Management Engine |
| 4 | `0x144049082` | `0x00120000` | `0x001E0035` | `0x709C0035` | `0xE` | Chipset reserved |
| 5 | `0x144049092` | `0xFB360000` | `0xFB410034` | `0xD3100034` | `0x3` | AMD Platform Security Processor |
| 6 | `0x1440490A2` | `0xFDE80000` | `0xFDEF0034` | `0x84200034` | `0x11` | Intel HECI |
| 7 | `0x1440490B2` | `0xFB670000` | `0xFB770034` | `0x84200034` | `0x11` | GPU display BAR / MMIO |
| 8 | `0x1440490C2` | `0x009C0000` | `0x00A50035` | `0x65340035` | `0x14` | Chipset reserved |
| 9 | `0x1440490D2` | `0xFBA40000` | `0xFBAD0034` | `0x3DD80034` | `0x0` | Intel TXT private space |
| 10 | `0x1440490E2` | `0xFCE50000` | `0xFCEC0034` | `0xDE7C0034` | `0x11` | SMBus / host controller |
| 11 | `0x1440490F2` | `0xFE260000` | `0xFE360034` | `0x6E080034` | `0x10` | USB xHCI controller |
| 12 | `0x144049102` | `0xFBAD0000` | `0xFBB50034` | `0x47840034` | `0xE` | Intel TXT private space |
| 13 | `0x144049112` | `0xF76B0000` | `0xF7700034` | `0x20440034` | `0x1` | Chipset reserved |
| 14 | `0x144049122` | `0xFACE0000` | `0xFAD90034` | `0x5E980034` | `0x9` | Chipset reserved |
| 15 | `0x144049132` | `0xF9C70000` | `0xF9CE0034` | `0x30B40034` | `0x0` | Chipset reserved |
 
**TPM.** Base `0xFED40000` is the TCG TIS locality 0 register block (`TPM_ACCESS_0` at `+0x00`, `TPM_STS_0` at `+0x18`, `TPM_DATA_FIFO_0` at `+0x24`, `TPM_DID_VID_0` at `+0xF00`). The check runs in `0x14404882C` to `0x144048E9E`. By comparing PCI BAR allocations with `0xFED40000`, the driver can detect a virtual TPM. Key #9 in the DER key table (`0x14017F120`, 97 bytes, an ECDSA P-384 point) is probably used for TPM attestation key validation.
 
### 11.2 SMBIOS
 
The driver calls `ZwQuerySystemInformation(0x4C)` (`SystemFirmwareTableInformation`) with `ProviderSignature = 0x52534D42` (`'RSMB'`) and a 4,080-byte buffer. If the table is missing it logs `[E000005E]: C0000225` (`STATUS_NOT_FOUND`).
 
### 11.3 Disk serials through ATA pass-through
 
To collect drive identifiers, the driver opens `\??\PhysicalDrive0` to `\??\PhysicalDrive4` and sends `IOCTL_ATA_PASS_THROUGH` (`0x0004D02C`, call at `0x140460910`):
 
- Input: 48 bytes, an `ATA_PASS_THROUGH_EX` with ATA command `0xEC` (IDENTIFY DEVICE).
- Output: a 512-byte sector. Words 10 to 19 hold the serial number, words 23 to 26 the firmware revision, words 27 to 46 the model number, and word 217 the rotation rate (`0x0001` means non-rotating media).
 
Because this goes to the device directly, spoofing done at the volume level does not change what it reads.
 
---
 
## 12. Callbacks, handle stripping and files
 
### 12.1 The 10 kernel callbacks
 
1. `KeRegisterBugCheckReasonCallback` at `0x1400988F4` (`reason = 2`, `KbCallbackSecondaryDumpData`, component `'VGKT'`). It writes a 52-byte record into crash dumps; `g_BreadcrumbCanary_Curr` (`0x1401AFA24`) is at offset `+0x28`.
2. `IoRegisterShutdownNotification` at `0x1400F5770` (`\Device\vgk_PLZNOHACK`).
3. `PsSetCreateProcessNotifyRoutine` at `0x14001055C`.
4. `PsSetCreateProcessNotifyRoutineEx` at `0x14001061C` (to `0x140339E2C`). It evaluates `PS_CREATE_NOTIFY_INFO`; in the emulated run it approved `VALORANT.exe`.
5. `PsSetCreateThreadNotifyRoutine` at `0x140011AF8` (to `.stub0 0x1401D2A20`).
6. `PsSetLoadImageNotifyRoutine` at `0x14000F7AC` (to `0x140210A33`).
7. `SeRegisterImageVerificationCallback` at `0x14000FC3C` (to `.stub0 0x1401D05D7`).
8. `ObRegisterCallbacks`: pre-operation `0x14000FDCC`, post-operation `0x14000FD98`, altitude `'13371'`, for process and thread handles.
9. `CmRegisterCallbackEx` at `0x1400117B4` (to `.stub0 0x1401D2632`), altitude `'13371'`, filtering `RegNtPreQueryValueKey (8)`.
10. `ExRegisterCallback` at `0x1400104F4` (to `0x140217AAB`) on the built-in `\Callback\PowerState`; it logs `[B00000E7]` on power transitions.
 
### 12.2 Return-address check
 
`CB_CreateThreadNotify` (`0x140011AF8`, `.stub0 0x1401D2A20`) and `CB_ObPreOperation` (`0x14000FDCC`, `.stub0 0x1401D0852`) check that the return address at `[rsp + 0x28]` is inside `ntoskrnl.exe`. If it is not, they set bit 11 (`0x800`) of `g_TamperAnomalyBitmask`:
 
```asm
0x1401D2AFE: bts dword ptr [0x1401AF0C8], 0x0B
```
 
In the emulated run, the mask changed from `0x0540` to `0x0D40`.
 
### 12.3 Handle rights stripping
 
At `.stub0 0x1401D0EE8` the driver reads `Parameters->CreateHandleInformation.DesiredAccess` and applies `and eax, ebx`. This removes `PROCESS_VM_READ (0x10)`, `PROCESS_VM_WRITE (0x20)`, `PROCESS_VM_OPERATION (0x08)`, `PROCESS_SUSPEND_RESUME (0x0800)` and `PROCESS_TERMINATE (0x01)` from handles opened to protected processes. The reduced mask is written back to `[rcx]`; if it changed, the driver logs `[E000012E]`.
 
### 12.4 Boot status file and log files
 
- **`vgkbootstatus.dat` (348 bytes).** Opened with `IoCreateFileEx('\??\C:\Windows\vgkbootstatus.dat', FILE_OPEN_IF)`. If newly created (`FILE_CREATED = 2`) the driver writes a 348-byte header and logs `[1000006D]`. At shutdown (`0x1400F5770`) it updates the file and deletes the `BlockedImage`, `DetectedImage` and `DetectedImageId` values.
- **`vgk_*.log`.** A 40-byte header tagged `'pvpv'`. Entries are encrypted with a stream cipher seeded from boot timestamps before they are written.
- **Exports `Egg` and `Egg2`.**
  - `Egg` (`0x14015F2F8` to `0x14047FD29`) reads and writes `g_BreadcrumbCanary_Curr` (`0x1401AFA24`), updates `0x1401AFA28`, returns `0x30666F0F` or `0x9398B5DB`, and sets the canary `0xC2C433E6`.
  - `Egg2` (`0x14015F5BC` to `0x14037A3CF` to `0x140560AEA`) clears `[0x1401AFA24]` and returns a base pointer masked with `& ~0xFFF` (`0xFF45B7AF60A23000`).
 
---
 
## 13. System threads
 
1. **`Thread_VgTrace`** (`0x14015CA8C`): priority 15 (`LOW_REALTIME_PRIORITY`). Manages the 4 MB ring buffer, takes packets from it and writes them to `vgk_*.log`, with a 1-second wait timeout.
2. **`Thread_Worker1`** (`0x1400993D4`): waits on 6 events (`0x1401AFA90` to `0x1401AFB58`). Event 0, signaled by `DriverUnload`, ends the thread with `PsTerminateSystemThread(0xC00002FE)`.
3. **`Thread_Worker2`** (`0x140148BC0`, context `0x1401BC640`): priority 2. Watches the 252 dynamic IAT slots and checks the active index (`0x1401BBDB8`) and the RDTSC XOR keys.
4. **`Thread_PeriodicScanner`** (`0x140009A94`), two instances:
   - Instance 0 (`0x14018CB90`, TypeId 0): code integrity scan; hashes `.text` pages (`0x140554600`, `0x140555038`).
   - Instance 1 (`0x14018CBA8`, TypeId 1): scans process handle tables and SSDT/IDT hooks.
 
---
 
## 14. CPU-level checks
 
1. **Custom `#PF` handler** (IDT 14, `0x140174B80`). Catches instruction fetch faults (`ErrCode & 0x10`) on pages where Vanguard cleared the Present bit. Raises IRQL to 2, calls `g_PfNxFaultCallback` (`0x14018C328`), and returns with `IRETQ` if handled.
2. **`SWAPGS` check** (`0x140174C0D`). Confirms the GS base is the real `KPCR`.
3. **LBR telemetry** (`0x14016AD78`, `0x14016BA88`). Enables branch recording through `IA32_DEBUGCTL (0x1D9)` so execution history before an anomaly can be reconstructed.
4. **`IA32_LSTAR` test** (`0x1401CF560`). Writes MSR `0xC0000082` and reads it back to detect a hypervisor that shadows the MSR.
5. **AMD SVM `VM_CR`** (`0xC0010117`, `0x14533DD80`). Reads bit 3 (`SVM_DIS`) and bit 4 (`LOCK`).
6. **IOMMU DMA protection** (`0x140173A00`). Opens `\Device\IommuChipsetEnabler` and calls `HalpDmaGetIommuInterface` to set up DMA blocking against PCIe DMA devices.
7. **`$$PUKE` and `Vgk_ShadowPage_IpiMemoryGuard`** (`0x140177000`, `0x14015F9B8`). Uses `KeIpiGenericCall` to clear PTE Present bits and toggle `CR4.PGE` (bit 7) on every core, forcing TLB flushes.
8. **`PiDDBCacheTable` audit.** Walks the table with `RtlEnumerateGenericTableWithoutSplaying` to find vulnerable drivers that were loaded and unloaded quickly.
9. **Anti-hypervisor routines** (`0x140001000` to `0x140001120`):
   - `0x140001000`: two `CPUID(1)` plus `RDTSC` timing measurements.
   - `0x14000103F`: `CLFLUSH [rsp]`, `CPUID`, `RDTSC`, `IRETQ` to `0x140001058` (the only relocation in `.text`, RVA `0x104E`).
   - `0x1400010AC`: `SMSW` plus `RDTSC`, testing CR0 bits.
   - `0x1400010C0`: sets `RFLAGS.TF` and uses `IRETQ` to `0x140001101` (`mov rax, cr3`) to raise a `#DB` single-step exception, which the SEH handler at `.stub0 0x1401CF4B3` checks.
   - `0x14000110D`: `xor rax, 0xdeadbeefcafebabe`, an anti-analysis canary.
 
---
 
## 15. Embedded detection data
 
### 15.1 BYOVD rules (30 entries, `0x14017A400`)
 
Each rule is 32 bytes and points to a string or byte signature used to recognize a vulnerable driver. Entries 0 to 3 are generic strings or byte patterns, not driver names. In the last row the flag fields are not flags: `0x4f5f545059524342` and `0x454c5f5443454a42` are ASCII (`BCRYPT_O`, `BJECT_LE`), so the record was read past its end.
 
| # | Rule address | String VA | Matched string or signature | Flags |
|---|---|---|---|---|
| 0 | `0x14017a400` | `0x140179e30` | `BCRYPT_OBJECT_LENGTH alg failure` | `(0x9, 0x2, 0x62)` |
| 1 | `0x14017a420` | `0x140179e60` | `WindowsKernelExplorerFalsifyDriverCharacteristic` | `(0x9, 0x3, 0x58)` |
| 2 | `0x14017a440` | `0x140179ed0` | Byte signature `48 39 48 F8 74 04 33 C0...` | `(0x9, 0x4, 0x71)` |
| 3 | `0x14017a460` | `0x140179f30` | Byte signature `48 85 C0 48 8B E8 75 05...` | `(0x8, 0x5, 0x24)` |
| 4 | `0x14017a480` | `0x140179fa8` | `\DosDevices\inpout` | `(0x8, 0x6, 0x3c)` |
| 5 | `0x14017a4a0` | `0x140179fd0` | `\DosDevices\ZemanaAntiMalware` | `(0x8, 0x7, 0x28)` |
| 6 | `0x14017a4c0` | `0x14017a010` | `NalDeviceControl: InputBuffer was NULL` | `(0x8, 0x8, 0x28)` |
| 7 | `0x14017a4e0` | `0x14017a038` | `MAPMEM.SYS: memory successfully mapped` | `(0x8, 0x9, 0x26)` |
| 8 | `0x14017a500` | `0x14017a060` | `\DosDevices\NTIOLib` | `(0x8, 0xa, 0x28)` |
| 9 | `0x14017a520` | `0x14017a088` | `\DosDevices\ALSysIO` | `(0x8, 0xb, 0x2e)` |
| 10 | `0x14017a540` | `0x14017a0b0` | `\DosDevices\Global\CPUZ` | `(0x8, 0xc, 0x24)` |
| 11 | `0x14017a560` | `0x14017a0e0` | `\DosDevices\RTCore` | `(0x8, 0xd, 0x1e)` |
| 12 | `0x14017a580` | `0x14017a108` | `\Device\ATSZIO` | `(0x8, 0xe, 0x15)` |
| 13 | `0x14017a5a0` | `0x14017a128` | `Leaving MsIoDispatch` | `(0x8, 0xf, 0x16)` |
| 14 | `0x14017a5c0` | `0x14017a140` | `Leaving WinIoDispatch` | `(0x8, 0x10, 0x28)` |
| 15 | `0x14017a5e0` | `0x14017a158` | `\DosDevices\GLCKIo2` | `(0x8, 0x11, 0x2c)` |
| 16 | `0x14017a600` | `0x14017a180` | `\DosDevices\EneTechIo` | `(0x8, 0x12, 0x28)` |
| 17 | `0x14017a620` | `0x14017a1b0` | `\DosDevices\WinRing0\DosDevices\HOSTNT` | `(0x8, 0x13, 0x26)` |
| 18 | `0x14017a640` | `0x14017a1d8` | `\DosDevices\HOSTNT` | `(0x8, 0x14, 0x28)` |
| 19 | `0x14017a660` | `0x14017a200` | `\DosDevices\Asusgio` | `(0x8, 0x15, 0x34)` |
| 20 | `0x14017a680` | `0x14017a228` | `\DosDevices\driveragent%d` | `(0x8, 0x16, 0x26)` |
| 21 | `0x14017a6a0` | `0x14017a260` | `\Device\genericdrv` | `(0x8, 0x17, 0x2e)` |
| 22 | `0x14017a6c0` | `0x14017a288` | `\DosDevices\AsUpdateio` | `(0x8, 0x18, 0x26)` |
| 23 | `0x14017a6e0` | `0x14017a2b8` | `\DosDevices\BS_Def` | `(0x8, 0x19, 0x28)` |
| 24 | `0x14017a700` | `0x14017a2e0` | `\DosDevices\CITMDRV` | `(0x8, 0x1a, 0x22)` |
| 25 | `0x14017a720` | `0x14017a308` | `\DosDevices\SE64` | `(0x8, 0x1b, 0x26)` |
| 26 | `0x14017a740` | `0x14017a330` | `\DosDevices\WinIoB` | `(0x8, 0x1c, 0x2b)` |
| 27 | `0x14017a760` | `0x14017a358` | `Nov 14 2013` | `(0x8, 0x1d, 0x32)` |
| 28 | `0x14017a780` | `0x14017a388` | `\DosDevices\AIDA64Driver` | `(0x8, 0x1e, 0x25)` |
| 29 | `0x14017a7a0` | `0x14017a3c0` | `\DosDevices\NVFLASH` | see note above |
 
### 15.2 Embedded root CAs (27 entries, `0x140188260`)
 
| # | Entry VA | Subject | SHA-256 |
|---|---|---|---|
| 0 | `0x140188260` | AAA Certificate Services | `e161893ad058b48f70c2cbd200ee91fa7dba5cf99ff2dd953104da419c1edcc9` |
| 1 | `0x1401884b8` | Certum CA | `36376a6ea5bc6dac792be54b859620757d0f3f8dc328aa9740485e0d47971915` |
| 2 | `0x140188710` | Certum Trusted Network CA 2 | `2e3773f4f7c2bf912fc4602f21cba35cb1cc665b017b461e18709245fc2b8333` |
| 3 | `0x140188968` | DigiCert Assured ID Root CA | `8afc0bf85d2ba9377e5a0b3a006d9466242bb63a71df9d6045ef5dd05c7b4a50` |
| 4 | `0x140188bc0` | DigiCert CS RSA4096 Root G5 | `0e448d01cd5da60166a2582b166c47c45d6a9814c080aaf21525cebb79e098f3` |
| 5 | `0x140188e18` | DigiCert Global Root CA | `810ffd1c4edb7cc3ccacb73ef48d8cf06e4b98b9273ef6877412465e6ea9f946` |
| 6 | `0x140189070` | DigiCert Global Root G2 | `708e4897f8c39dc1127bc2eb413cf87af7a5217d1f0ab06254bc9279d8640211` |
| 7 | `0x1401892c8` | DigiCert High Assurance EV Root CA | `3b9d8b56334536df647fa82337cc51064ec6f80359ea80ae2e26e73c1c1ba2a1` |
| 8 | `0x140189520` | DigiCert Trusted Root G4 | `876154448b4a9d008e51e80d490841d5ad66aee824a3deccec3bba4d484b9bb7` |
| 9 | `0x140189778` | GlobalSign Root CA | `80abf4f6505afb0c92e2d89de2bd8aca41a2b184f52ea98463c4a5c8899ab588` |
| 10 | `0x1401899d0` | Sectigo Public Code Signing Root R46 | `d66060722d7ba77c30e223da7d694e70f3d680b11e29bea4b964c8c0933025db` |
| 11 | `0x140189c28` | GlobalSign | `1b161bde154415bf34399bb3a4f76b35dca8604a9cc3c881f18a8f704ce47ba3` |
| 12 | `0x140189e80` | VeriSign Universal Root Certification Authority | `69013c61f0159165935433ab15896948e58679a9e8bbd564d6ea7fa43a4bb927` |
| 13 | `0x14018a0d8` | VeriSign Class 3 Public Primary Certification Authority - G5 | `204487bbea083edc41b0d5e4522765e0db634f9fa4b5537c360b490f58d17dc8` |
| 14 | `0x14018a330` | COMODO RSA Certification Authority | `7f012eb3beeb28ec280e4bb172436476d0c46842983faee140ce6d47171f2556` |
| 15 | `0x14018a588` | DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1 | `d6f056ce4a2d5a281e16a25864a10d0f0b328eac31df8bf6030218ec7e0ff232` |
| 16 | `0x14018a7e0` | Entrust Root Certification Authority - G2 | `544037a5876374a9422bb53eddb49955a4fa63288fdd50ac2e4877770a9a276f` |
| 17 | `0x14018aa38` | Microsoft Root Certificate Authority 2010 | `4746f899674382eef1aed90468b5aaae16a523403d4fa789906355caadbfd9b1` |
| 18 | `0x14018ac90` | Microsoft Development Root Certificate Authority 2014 | `21a088dde6d0665fa5b4c835816cd0f84430574e2161d6d303698cab3eb40fa7` |
| 19 | `0x14018aee8` | GlobalSign Code Signing Root R45 | `ade6e9cfdf4e958ae6d133847acebd975052a91046fd0a2395379918d31f51a6` |
| 20 | `0x14018b140` | DigiCert EV Code Signing CA | `9d17f8622bd98192a6223b6cea85e002c8fdc5efbce69ba50424abe9b9f8b9ce` |
| 21 | `0x14018b398` | Microsoft Identity Verification Root Certificate Authority 2020 | `b4efc215a65ff6b46fd3f979296ba88977e8157c67cb9c2dc5536bf7c0cf5949` |
| 22 | `0x14018b5f0` | thawte Primary Root CA | `6b72316d2c8d239dda6a9ac31d1e425df88f11b034b64dea2c4bddb29d04864d` |
| 23 | `0x14018b848` | VeriSign Class 3 Code Signing 2010 CA | `cb27b31d8082a28b8a1a038d9ea482bbda12f6c5128ae069d24b21edf0207a51` |
| 24 | `0x14018baa0` | Class 3 Public Primary Certification Authority | `39f7efb5b72266a610e563e060593bcbc59db71469a00934edcfd2b6dcb20663` |
| 25 | `0x14018bcf8` | Certum Trusted Network CA | `a8014c1bc112e823c626c8f6c8f53ed60e718a04fdd394ac485b939a0111fdc6` |
| 26 | `0x14018bf50` | Gamerdoc Inc | `66023c1049565e8f32993c800e68be540feccb689ed9b0a7558df48533afc4f4` |
 
Entry 26 (`Gamerdoc Inc`) is the only one that is not a standard public CA.
 
### 15.3 DER public keys (44 entries, `0x1401811A0`)
 
| # | Entry VA | Key VA | Size | Type | Exp. | SHA-256 |
|---|---|---|---|---|---|---|
| 0 | `0x1401811a0` | `0x14017e280` | 270 | RSA-2048 | 65537 | `ad33b9428240ef631f82b25b18f9fdf296d8bc674c219d25f0f73e1a0a06cf59` |
| 1 | `0x1401811b0` | `0x14017e9c0` | 270 | RSA-2048 | 65537 | `87b5f8a333422a76f8447e186bf33ae76c2963707f281ca5fcd47c52a94b5786` |
| 2 | `0x1401811c0` | `0x14017ead0` | 526 | RSA-4096 | 65537 | `74c891acdd624e1afd3865a4e7bd787a87cf208b92c5fd39f83c666a38200d62` |
| 3 | `0x1401811d0` | `0x14017e390` | 526 | RSA-4096 | 65537 | `74c891acdd624e1afd3865a4e7bd787a87cf208b92c5fd39f83c666a38200d62` |
| 4 | `0x1401811e0` | `0x14017e5a0` | 526 | RSA-4096 | 65537 | `7531ac572583992b030f054e5288f2c5a71a6ecf815943607cc2e30f7b29b704` |
| 5 | `0x1401811f0` | `0x14017e7b0` | 526 | RSA-4096 | 65537 | `f15bd37b5f11afe61f9e3c401d18a82fd440075c6a42a82cb65cb1c147e663bf` |
| 6 | `0x140181200` | `0x14017ece0` | 270 | RSA-2048 | 65537 | `238485081d98385b8fef320fafba63bea6a3372d680ea1bdbbf8a647ac1e2ade` |
| 7 | `0x140181210` | `0x14017edf0` | 270 | RSA-2048 | 65537 | `96d090238f4152d94dd1c514872830a585b2c49f75d5a15c82d4cc5d7249bf8e` |
| 8 | `0x140181220` | `0x14017f010` | 270 | RSA-2048 | 65537 | `504813b168a41b75e26939f8c279b7ba156c146d9c4e87a099288233e8a3d0b1` |
| 9 | `0x140181230` | `0x14017f120` | 97 | ECDSA P-384 (raw point) | n/a | `5fba575c3c1fd657ee50ff1a232d5c87d0830d362b9fe9562f071825ee2891fa` |
| 10 | `0x140181240` | `0x14017f190` | 270 | RSA-2048 | 65537 | `a3cd4d31197ee2060cfa2ada2bac5f9289720153f51d257f6a82a9039bb6237b` |
| 11 | `0x140181250` | `0x14017f2a0` | 526 | RSA-4096 | 65537 | `48fd4f2a76987fd405fab59e448f2deee8a4c88dc729e23e01ec250bcc4b9c6d` |
| 12 | `0x140181260` | `0x14017f4b0` | 270 | RSA-2048 | 65537 | `36421cd8d0ffefa10ba1c3682744cbb82133f04585c30f92f931d29f56a9aa27` |
| 13 | `0x140181270` | `0x14017f5c0` | 270 | RSA-2048 | 65537 | `6c39c167d5a56b2bffb497993a1396982451a50a0c7a97746e36f229c7afea78` |
| 14 | `0x140181280` | `0x14017f6d0` | 270 | RSA-2048 | 65537 | `e331b9dbeefa73929fc573c0df79a82cafb1a785913dd77edd535d8e7cd76dbb` |
| 15 | `0x140181290` | `0x14017f7e0` | 268 | RSA-2048 | 3 | `d5916b911eeb30cdc1d81b7f7a9f2ce24786ac77f68e787479138d7551550b76` |
| 16 | `0x1401812a0` | `0x14017f8f0` | 140 | RSA-1024 | 65537 | `69d610dc4ee031a68ce6e74d0a714a832787e0bf5725a9206f669925d5e6b4e8` |
| 17 | `0x1401812b0` | `0x14017f980` | 270 | RSA-2048 | 65537 | `7129e45dbdad1d312f78a88ec03afe485cbfc9003c8e36da75284e0dd4b99877` |
| 18 | `0x1401812c0` | `0x14017fa90` | 140 | RSA-1024 | 65537 | `efb6b19a70165fc286df90cbfeb996b6bde8d35119ee6ba50e9d7d636dd97f82` |
| 19 | `0x1401812d0` | `0x14017fb20` | 140 | RSA-1024 | 65537 | `799c7f302d30d8d1b974fa566e9bd5b6b8943fb685e955a32aa7f150f0b21519` |
| 20 | `0x1401812e0` | `0x14017fbb0` | 140 | RSA-1024 | 65537 | `8ab62b6ea889a777f91aa75c11c02d62f3b86381fac846affe8b3f30e65a90ca` |
| 21 | `0x1401812f0` | `0x14017fc40` | 140 | RSA-1024 | 65537 | `103daa6db0326343985070c92dc9cdd1cbaf3af984f9315f7ad6b9a2d2dc16cc` |
| 22 | `0x140181300` | `0x14017fcd0` | 270 | RSA-2048 | 65537 | `b4b4a7be4a5abab79b9cbc6f35f44081d3bbf1ff84d31da50c40548bea932702` |
| 23 | `0x140181310` | `0x14017fde0` | 270 | RSA-2048 | 65537 | `71929a96b8fb97be14b1d159ec16dfe202b90dfde2d0cbeec30760222170587c` |
| 24 | `0x140181320` | `0x14017fef0` | 270 | RSA-2048 | 65537 | `7dd2485da4e04998df29adb4d16332ab35815bb71993aa3777e2d409b8b027c5` |
| 25 | `0x140181330` | `0x140180000` | 270 | RSA-2048 | 65537 | `c7e58480a1ee95326a4e7a6fe6e61a5f12b1b44eebba5d48c42fc5b433d48c92` |
| 26 | `0x140181340` | `0x140180110` | 270 | RSA-2048 | 65537 | `8fb18361e5dd09627579134375412ec5077674915d371689dafa2113cf16df6a` |
| 27 | `0x140181350` | `0x140180220` | 140 | RSA-1024 | 65537 | `4fc080166a9669128e9610e4cf47df9682b5d60cf54714d037562bde708760bc` |
| 28 | `0x140181360` | `0x140180340` | 270 | RSA-2048 | 65537 | `3b0c8783e7209a974853a0229b03b8c657b09f74282ac4665706b9056e6ab060` |
| 29 | `0x140181370` | `0x14017ef00` | 270 | RSA-2048 | 65537 | `fd0f8a36504fcc40b64df80ec152281818cae4d6f9ac0a6434a0d0a624ea7681` |
| 30 | `0x140181380` | `0x140180450` | 270 | RSA-2048 | 65537 | `677e725322f860841ca93d14ed5e100097ef6ad820fbb73a5680ff4c7ddffdf9` |
| 31 | `0x140181390` | `0x140180560` | 270 | RSA-2048 | 65537 | `2e0871fb6398709c21b2fae372333bd8e2fbb52b1d909c625819a93ce29dbc53` |
| 32 | `0x1401813a0` | `0x1401802b0` | 140 | RSA-1024 | 65537 | `32a75487501b727cfc5f5c0b5fdfbd970d4d66b85a6f142c67f57dc9d70af564` |
| 33 | `0x1401813b0` | `0x140180670` | 270 | RSA-2048 | 65537 | `3f85d34b7bf31ca0a49c91f74ec4774e5b360a6f3009917558b968552f09c5dd` |
| 34 | `0x1401813c0` | `0x140180780` | 270 | RSA-2048 | 65537 | `61a2d9b720767ad2d91b9952b775e26fe4f461dff13e6b9955f21561f38036d7` |
| 35 | `0x1401813d0` | `0x140180890` | 270 | RSA-2048 | 65537 | `827fe1ff59a5e944282a88f77f1e664f5df42fca3052e678cba6641a13200263` |
| 36 | `0x1401813e0` | `0x1401809a0` | 270 | RSA-2048 | 65537 | `dc99dba8e077f46f06026eb9ac7a5f4bffb0a272bc07513ba1e7b977a7cc3515` |
| 37 | `0x1401813f0` | `0x140180ab0` | 140 | RSA-1024 | 65537 | `1dbd5ef0e9c4be23e89e693bdfcfd5e8f5a3a2b692a2b63f59049469c54c5e59` |
| 38 | `0x140181400` | `0x140180b40` | 270 | RSA-2048 | 65537 | `c5b404fa65e10e3358c077dfee4e5db38d7416b27a6ab1720cb342dc65056ad3` |
| 39 | `0x140181410` | `0x140180c50` | 270 | RSA-2048 | 65537 | `9d5ac9311fe38a0026d34c64f85bef929f79d1abd2f28a2b8d762bc4c257ba49` |
| 40 | `0x140181420` | `0x140180d60` | 270 | RSA-2048 | 65537 | `df4b62e51ee9c5eab41a90285cd2d76bd21ccc827d7de4119b956c119c74bd27` |
| 41 | `0x140181430` | `0x140180e70` | 270 | RSA-2048 | 65537 | `bf4714835e406b8999d6d36916412f0536637b209ad947597dad5c1256374e52` |
| 42 | `0x140181440` | `0x140181090` | 270 | RSA-2048 | 65537 | `3fdae2d835564f8378de1415f4c00ee43164eb5a4ae8ec2e0662f33b63c9aea0` |
| 43 | `0x140181450` | `0x140180f80` | 270 | RSA-2048 | 65537 | `408c737d370b7a8153cde479d454e6953876f228472b4bf7517e6571563e7e3d` |
 
Keys 2 and 3 have the same fingerprint (same key stored twice). Key 15 uses exponent 3.
 
### 15.4 Notable log format IDs
 
| ID | Meaning | Arguments |
|---|---|---|
| `[1000004A]` | Driver version and build timestamp | `%s ; %s` |
| `[B0000002]` | Periodic scanner initialized | |
| `[E0000089]` | Gate 1 rejected the client | `%p ; %s` |
| `[E00001AB]` | Gate 2 rejected the client image | `%p ; %s` |
| `[E000012D]` | Unsupported IOCTL code | `%p ; %s ; 0x%X` |
| `[E0000193]` | Result of querying the honeypot section `\Device\vgk_CHEATINGBAD` | `0x%X ; %s ; %u` |
 
---
 
## 16. Instruction traces
 
Selected instruction-level traces from the emulated run.
 
| ID | Address | Bytes | Instruction | Meaning |
|---|---|---|---|---|
| T1 | `0x145CA48DC` | `53` | `push rbx` | Packer entry, saves RBX |
| T1 | `0x145CA48E7` | `488d1d72ffffff` | `lea rbx, [rip-0x8e]` | Load BootDescriptor address (`0x145CA4860`) |
| T1 | `0x145CA48EE` | `4989d8` | `mov r8, rbx` | Pass BootDescriptor as 3rd argument |
| T1 | `0x145CA48F1` | `e88d5e0000` | `call 0x145c9a783` | Call the main loader |
| T1 | `0x145CA491E` | `ffe0` | `jmp rax` | Jump to OEP `0x140098B14` |
| T2 | `0x140098B14` | `e93fa13c00` | `jmp 0x140464c58` | OEP jumps to GsDriverEntry in `.grfn1` |
| T2 | `0x140464CD1` | `e8fea7c9ff` | `call 0x1401034d4` | Call `__security_init_cookie` |
| T2 | `0x1401034D4` | `0f31` | `rdtsc` | Entropy for the security cookie |
| T2 | `0x1401034E5` | `4889055ce70700` | `mov [0x140188248], rax` | Store `SecurityCookie` |
| T2 | `0x1401034EC` | `48f7d0` | `not rax` | Complement of the cookie |
| T2 | `0x1401034EF` | `4889055ae70700` | `mov [0x140188250], rax` | Store `~SecurityCookie` |
| T3 | `0x14069F021` | `48894168` | `mov [rcx+0x68], rax` | Set `DriverUnload` to `0x140097230` |
| T4 | `0x1400ED2C8` | `b8100000c0` | `mov eax, 0xc0000010` | Default dispatch: `STATUS_INVALID_DEVICE_REQUEST` |
| T5 | `0x1400F5770` | `e9c1b64600` | `jmp 0x140560e36` | Jump to the shutdown handler |
| T5 | `0x1402FC65D` | `ff159decfdff` | `call [0x1400DB300]` | Delete `BlockedImage` value |
| T5 | `0x1404E6530` | `ff15ca4dfdff` | `call [0x1400DB300]` | Delete `DetectedImage` value |
| T5 | `0x1402D6369` | `ff15914ffdff` | `call [0x1400DB300]` | Delete `DetectedImageId` value |
| T6 | `0x1400EB770` | `e9128d2f00` | `jmp 0x1402e4487` | Jump to the IOCTL handler |
| T6 | `0x1404F07AB` | `e800b5b1ff` | `call 0x1400ebcb0` | Run the two-gate client check |
| T7 | `0x1401DD1A9` | `ff1551ddfdff` | `call [0x1401BAF00]` | Gate 1: take the trusted-process spinlock |
| T7 | `0x1401DD272` | `88d8` | `mov al, bl` | Gate 1 result (`AL = 1` means authorized) |
| T8 | `0x1401D9CC7` | `0fb703` | `movzx eax, word [rbx]` | Gate 2: read `e_magic` |
| T8 | `0x1401D9CCA` | `3d4d5a0000` | `cmp eax, 0x5a4d` | Gate 2: check for `MZ` |
| T8 | `0x1401D9D08` | `8b433c` | `mov eax, [rbx+0x3c]` | Gate 2: read `e_lfanew` |
| T8 | `0x1401D9DAA` | `8b02` | `mov eax, [rdx]` | Gate 2: read NT header signature |
| T8 | `0x1401D9DAC` | `3d50450000` | `cmp eax, 0x4550` | Gate 2: check for `PE\0\0` |
| T9 | `0x1400F5568` | `b80cc12200` | `mov eax, 0x22c10c` | IOCTL tree root `0x0022C10C` |
| T9 | `0x1400F556D` | `39c1` | `cmp ecx, eax` | Compare input code |
| T9 | `0x1400F576C` | `b001` | `mov al, 1` | Match: return valid |
| T10 | `0x1400F5470` | `81e9b8c12200` | `sub ecx, 0x22c1b8` | Handshake filter: test `0x0022C1B8` |
| T10 | `0x1400F5478` | `83f904` | `cmp ecx, 4` | Handshake filter: test `0x0022C1BC` |
| T11 | `0x1418081CC` | `44898230fa0180` | `mov [rdx-0x7fe605d0], r8d` | Record handshake step 1 IOCTL (to `0x1401AFA30`) |
| T11 | `0x1418081D3` | `4489822cfa0180` | `mov [rdx-0x7fe605d4], r8d` | Record handshake step 2 IOCTL (to `0x1401AFA2C`) |
| T12 | `0x1401D0EE8` | `488b4f20` | `mov rcx, [rdi+0x20]` | `ObPreOp`: read `Parameters` |
| T12 | `0x1401D0F0A` | `8b19` | `mov ebx, [rcx]` | `ObPreOp`: read original `DesiredAccess` |
| T12 | `0x1401D0F16` | `21d8` | `and eax, ebx` | `ObPreOp`: strip rights |
| T12 | `0x1401D0F18` | `8901` | `mov [rcx], eax` | `ObPreOp`: write the reduced mask back |
| T12 | `0x1401D0F27` | `3900` | `cmp [rax], ebx` | `ObPreOp`: check whether the mask changed |
| T13 | `0x1401D2AFE` | `0fba2dbe25fdff0b` | `bts [0x1401AF0C8], 11` | Set bit 11 for a bad caller |
| T14 | `0x14046090D` | `41ffd2` | `call r10` | Issue `IOCTL_ATA_PASS_THROUGH` |
| T15 | `0x1401CF592` | `b9820000c0` | `mov ecx, 0xc0000082` | Select `IA32_LSTAR` |
| T15 | `0x1401CF597` | `0f32` | `rdmsr` | Read original `KiSystemCall64` target |
| T15 | `0x1401CF5DE` | `0f30` | `wrmsr` | Write a temporary test target (`0x14000109C`) |
| T15 | `0x1401CF629` | `0f32` | `rdmsr` | Read back to detect MSR shadowing |
| T15 | `0x1401CF622` | `0f30` | `wrmsr` | Restore the original target |
| T16 | `0x14533DD80` | `41bc170101c0` | `mov r12d, 0xc0010117` | Select AMD `VM_CR` |
| T16 | `0x14533DD89` | `0f32` | `rdmsr` | Read `VM_CR` |
| T16 | `0x14533DDB4` | `49894660` | `mov [r14+0x60], rax` | Store `VM_CR` in the security context |
 
---
 
## 17. C declarations
 
```c
#include <ntddk.h>
#include <stdint.h>
#include <stdbool.h>
 
#pragma pack(push, 1)
 
/* Packer boot descriptor (0x145CA4860, 124 bytes) */
typedef struct _VANGUARD_BOOT_DESC {
    uint8_t  JmpOpcode[2];            /* +0x00: EB 7A (jmp 0x145CA48DC) */
    uint16_t Magic[3];                /* +0x02: 0xB007 x 3 */
    uint32_t BuildTimestamp;          /* +0x08: 0x6B0085F8 (2026-11-20T17:40:08Z) */
    uint32_t Reserved0C;              /* +0x0C */
    uint32_t FeatureFlags;            /* +0x10: 0x18 (bit 3 = kernel mode) */
    uint32_t CipherPairCount;         /* +0x14: 0x100 (256 pairs = 512 transforms) */
    uint32_t Reserved18;              /* +0x18 */
    uint32_t PackerVersion;           /* +0x1C: 0x0005002A (5.0.42) */
    int32_t  RelRiot1Tail;            /* +0x20: +0x00D33DE8 -> 0x1469D8648 */
    int32_t  RelRiot1Base;            /* +0x24: -0x0005E860 -> 0x145C46000 */
    int32_t  RelRiot0Base;            /* +0x28: -0x001C7860 -> 0x145ADD000 */
    int32_t  RelExtra2C;              /* +0x2C */
    uint32_t Reserved30;              /* +0x30 */
    uint32_t Riot0PdataOff;           /* +0x34: 0x00000138 -> 0x145ADD138 */
    uint32_t Riot0PdataSize;          /* +0x38: 0x00148F98 (1,347,480 bytes) */
    uint32_t Unk3C;                   /* +0x3C */
    uint32_t Riot0BlobOff;            /* +0x40: 0x001495F4 -> 0x145C265F4 */
    uint32_t Riot0RelocOff;           /* +0x44: 0x00149120 -> 0x145C26120 */
    uint32_t Riot0RelocEnd;           /* +0x48: 0x001495F4 */
    uint32_t Riot0IntegrityTblOff;    /* +0x4C: 0x001496D4 -> 0x145C266D4 */
    uint64_t MasterIntegrityHashSeed; /* +0x50: 0x6D39531D1032E9E1 */
    uint32_t IntegrityRegionCount;    /* +0x58: 13 */
    uint32_t OepRva;                  /* +0x5C: 0x00098B14 -> 0x140098B14 */
    uint32_t Flags60;                 /* +0x60: 0x40000000 */
    uint32_t Flags64;                 /* +0x64: 0x00000001 */
    uint32_t Riot1RawSize;            /* +0x68: 0x00DA5800 (14,309,376 bytes) */
    uint32_t RelocSectionRva;         /* +0x6C: 0x069EC000 */
    uint32_t Seed70;                  /* +0x70: 0x8664E28C */
    int32_t  RelExtra74;              /* +0x74 */
    int32_t  RelImageBase;            /* +0x78: -0x05CA4860 -> 0x140000000 */
} VANGUARD_BOOT_DESC;
 
/* XOR-protected API slot (.bss 0x1401B9D30..0x1401BC5A8, 252 slots) */
typedef struct _VGK_ENCRYPTED_API_SLOT {
    uint64_t InitializedFlag;         /* +0x00: 1 when active */
    uint64_t ActiveIndex;             /* +0x08: 0 or 1 */
    uint64_t XorKey;                  /* +0x10: 64-bit RDTSC-derived key */
    uint64_t EncryptedPointers[2];    /* +0x18, +0x20: VA ^ XorKey */
} VGK_ENCRYPTED_API_SLOT;
 
/* Physical MMIO whitelist entry (.grfn1 0x144049042, 16 entries) */
typedef struct _VGK_HARDWARE_MMIO_DESCRIPTOR {
    uint32_t PhysicalBaseAddress;     /* +0x00: e.g. 0xFED40000 */
    uint32_t PhysicalEndAddress;      /* +0x04: e.g. 0xFEDF0034 */
    uint32_t AuxDescriptor;           /* +0x08 */
    uint32_t ComponentFlags;          /* +0x0C: e.g. 0x00000014 */
} VGK_HARDWARE_MMIO_DESCRIPTOR;
 
/* Periodic scanner context */
typedef struct _VGK_PERIODIC_SCANNER_CTX {
    HANDLE   EventHandle;             /* +0x00: 0x8000103C / 0x80001040 */
    uint64_t ScannerTypeId;           /* +0x08: 0 = code integrity, 1 = process/hook */
    PVOID    DedicatedBuffer;         /* +0x10: 4 KB NonPagedPool scratch buffer */
} VGK_PERIODIC_SCANNER_CTX;
 
/* ATA pass-through request */
typedef struct _ATA_PASS_THROUGH_EX {
    USHORT    Length;                 /* 48 */
    USHORT    AtaFlags;
    UCHAR     PathId;
    UCHAR     TargetId;
    UCHAR     Lun;
    UCHAR     ReservedAsUchar;
    ULONG     DataTransferLength;     /* 512 */
    ULONG     TimeOutValue;
    ULONG     ReservedAsUlong;
    ULONG_PTR DataBufferOffset;
    UCHAR     PreviousTaskFile[8];
    UCHAR     CurrentTaskFile[8];
} ATA_PASS_THROUGH_EX;
 
/* ATA IDENTIFY DEVICE sector (512 bytes) */
typedef struct _IDENTIFY_DEVICE_DATA {
    USHORT GeneralConfiguration;      /* +0x00 */
    USHORT Reserved1[9];              /* +0x02 */
    CHAR   SerialNumber[20];          /* +0x14: words 10..19 */
    USHORT Reserved2[3];              /* +0x28 */
    CHAR   FirmwareRevision[8];       /* +0x2E: words 23..26 */
    CHAR   ModelNumber[40];           /* +0x36: words 27..46 */
    USHORT Reserved3[170];            /* +0x5E */
    USHORT NominalMediaRotationRate;  /* +0x1B2: word 217 (0x0001 = non-rotating) */
    USHORT Reserved4[38];             /* +0x1B4 */
} IDENTIFY_DEVICE_DATA;
 
/* $$PUKE inter-processor context (0x140177000) */
typedef struct _PUKE_CTX {
    volatile uint32_t Flags;          /* +0x00: bit 0 = busy, bit 15 = TLB flushed */
    uint32_t          PteCount;       /* +0x04: number of PTEs to clear */
    uint64_t         *PtePointers[1]; /* +0x08: array of PTE virtual addresses */
} PUKE_CTX;
 
#pragma pack(pop)
```
 