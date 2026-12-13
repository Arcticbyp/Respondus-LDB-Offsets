# Respondus LockDown Browser: Offsets, Signatures & Analysis

Offsets, IOCTL protocol, RLDB commands and analysis for **LockDownBrowser 2.1.6.0.3** (EXE) +
**LockDownBrowser.dll** + **LockDownService215.sys**.

**Version:** 2.1.6.0.3
**Updated:** 2026-12-03

---

## What's inside

### Offsets (`offsets/`)

| File | Description |
| :--- | :--- |
| `offsets.hpp` | C++ header with all offsets, signatures, GSO layout, AKD RVAs, hook module data, IOCTL codes and RLDB command VAs, **re-derived for 0.3** |
| `verification.md` | Runtime verification: what got checked in a live 2.1.6.0.3 process, and what could not be checked |
| `exports.md` | LockDownBrowser.dll export map (4 obfuscated exports). The DLL did not change in 0.3 |
| `process_blacklist.hpp` | Blacklisted process names, dumped from a live 2.1.6.0.2 process and still enforced by 2.1.6.0.3 (see `verification.md` §3 for how that was proven) |
| `ioctl.md` | Driver communication protocol (filter port opcodes), **0x16 added** |
| `rldb_commands.md` | RLDB URL command reference (57 `rldb*` strings in 0.3, **every VA re-read from the 0.3 image**) |
| `usermode.md` | What the usermode side checks and how: blacklist, VM, services, PTC tags, webcam, trust, 24 check families with 0.3 RVAs |

---

## 2.1.6.0.3 on one page

| | 2.1.6.0.2 | 2.1.6.0.3 |
| :--- | :--- | :--- |
| EXE size | 20,826,048 | 20,977,592 |
| EXE `TimeDateStamp` | `0x6AB9D59C` (2026-09-28) | `0x6AF10675` (2026-11-05) |
| File version | `2,1,6,02` | `2,1,6,03` |
| `.text` | `0x1000` / `0xB08E00` | `0x1000` / `0xB18800` |
| `.rdata` | `0x140B0A000` | `0x140B1A000` (**+0x10000**) |
| `.data` | `0x140CB0000` | `0x140CC1000` (**+0x11000**) |
| `.pdata` functions | 21,325 | 21,383 |
| Imports | 598 | 603 |
| `LockDownBrowser.dll` | 118,720 B | **identical**, same sha256 |
| Driver | 71,944 B, file ver `2.16.0.0` | 72,496 B, file ver `2.16.0.1` |

**Don't bother byte-diffing this release.** The obfuscator re-randomises `.text` and `.rdata`
every build: *every* 16-byte block of both sections differs between 0.2 and 0.3, even where
the code does exactly the same thing. Function identity has to come from `.pdata` alignment
plus masked-prologue matching (RIP displacements and `call rel32` operands wildcarded), and
globals from comparing the *set* of `.data` references of a 1:1-paired function. That's the
method used for everything here, and the live run in `verification.md` backs it up.

### EXE: what actually changed

* **Import table**: five additions, nothing removed. `Process32FirstW`, `Process32NextW`,
  `ReadProcessMemory`, `GetLongPathNameW`, `cef_parse_url`.
* **Canvas navigation hook** (`layerA::CANVAS_20603`, `0x14007AB00`, 3,282 → 4,088 B):
  exactly two new strings and no removals, `respondus/ldb_handshake?target_url=` and
  `/lockdown_browser_required`.
* **Driver client** (`akd::RVA_HELP_THREAD_20603`, `0x14002F230`): 6,910 → 5,913 B, and **all of
  its human-readable messages are gone**. Status is reported numerically now, so in 0.3 a
  missing string does not mean missing code. That one bit the earlier pass on this repo.
* **New driver opcode `0x16`**, sent from `layerA::MSG_0x16_20603` (`0x140030950`), built as
  `mov dword ptr [rcx+rdi], 0x16`, then encrypted and pushed through the `FilterSendMessage`
  wrapper.
* **Detours self-check rewritten**, details below.
* **AKD `parent`** grew 4,707 → 5,086 B. `wrapper_reflection` and `wrapper_threadhacks` are
  the same size as before (1,949 / 966 B), `step1`/`step2` too (3,047 / 3,200 B), but all
  four moved.

### Driver (0.3)

Exactly **two** behavioural changes, worth +322 bytes of function code:

1. **Opcode `0x16`, "forget DWM state"** (new). Clears the DWM slot at `ImageMonitor+0x318`
   and resets the DWM thread cache. No reply payload.
2. **`FUN_140008FE0` split** into `FUN_140009114` + `FUN_1400090A0`, the per-thread probe
   moved to `FUN_140009620`, and a new 132-byte helper `FUN_140006F54` latches the DWM PID
   from a request PID. Practical effect: the DWM PID can be learned *after* the fact, so the
   old "driver started after DWM, DWM check skipped" blind spot is closed.

The driver string table is untouched (272 strings, none added or removed), so this is a
logic-only release.

> **Retracted claim:** an earlier report on this release said opcode `0x14` had *gained*
> input validation in 0.3. Nope. The `0x14` branch is instruction-for-instruction identical
> in both drivers (0.2 `0x140001AF7`, 0.3 `0x140001C03`), the bounds checks were already
> there. See `ioctl.md` §4.

### Detours checks: scope

The detours subsystem only ever inspects **LockDownBrowser.exe itself**. The parent routine
(`detours::PARENT_20603`, `0x140285A10`) opens a handle with
`OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId())`, its own PID, and there is no
PID parameter anywhere in the call chain. Then it walks a **40-byte** table from
`[ctx+0x4AC10]` to `[ctx+0x4AC18]`. Each entry gives a module id at `+0x00` (resolved through
`FUN_14028C280`), a selector at `+0x04` (`0/1` goes to the KB32 checker, `2/3` to JumpDirect,
anything else is skipped) and a 32-byte ASCII name at `+0x08`. The stride comes straight out
of the loop at `0x2862A0` (`add qword [rsp+0x48], 0x28` plus the divide-by-40 magic
`0x6666666666666667`), and 26 entries were live on the verified run.

Both checkers read the module image through a raw pointer with **zero imports and no
`ReadProcessMemory`**, so they physically cannot be looking at another process.
`ReadProcessMemory` is imported in 0.3, but a separate module-enumeration routine
(`FUN_140283790`) uses it, not this path.

What they look for is a direct jump (`0xE9`) at a watched function entry, the
Detours/trampoline footprint. `KB32` is the same test down a different code path, and the 0.2
message strings are gone in 0.3, so the name no longer appears in the binary at all.

### Detours checkers were replaced, not moved

| | 0.2 | 0.3 |
| :--- | :--- | :--- |
| JumpDirect | `0x14027A320` (6,518 B) | `0x1402821B0` (571 B) |
| KB32 | `0x14027BCA0` (6,857 B) | `0x1402823F0` (688 B) |
| parent | `0x14027F2B0` (3,884 B) | `0x140285A10` (3,891 B) |

The 0.2 hook test `cmp byte ptr [r14], 0xE9` (`41 80 3E E9`) **does not exist anywhere in
0.3's `.text`**. The only two surviving `0xE9` compares are inside the new KB32 checker and
in unrelated PACE/iLok code (`0x1403FCE10`), so the old hook-check pattern
is dead for 0.3. Both rewrites share the same 23-byte
prologue and sit next to each other, so tell them apart by order and size.

### GlobalSecurityObject: layout correction

The GSO is **0x158 bytes**, allocated by `init_stub`, and it stops at `+0x150`. The fields
that older notes put at `+0x178`, `+0x1B0`, `+0x1B9`, `+0x248`, `+0x250` and `+0x5F70` are
**not part of it**. `init_stub` writes those through `rsi`, the caller's AKD context pointer
(`akd_ctx` in `offsets.hpp`). The `0x101` word that used to be listed as `GSO+0x18` actually
lives at `GSO+0x60 → node+0x18`, since each of the two subobject nodes is 0x78 bytes with
three self-pointers.

0.3's `init_stub` sits at `0x14027A4F0` and has the same shape as 0.2's, only the addresses
moved. The live run confirmed all of it: `+0x08 == 2`, `+0x50 == -1`, both nodes at `+0x60`
and `+0x70` with `0x101` at `+0x18`, and exactly one heap block linking the GSO at `+0x08`
(that block is the AKD context).

### Globals

`.data` is **not** uniformly shifted. The security/AKD/monitor cluster moved by a flat
`+0x11040`, confirmed four independent ways (the 1:1-paired `SEC_INIT`, `MONITOR_CB`,
`MONITOR_INIT` and `init_stub` each reference the same globals in the same order with
exactly that delta), while other blocks moved by different amounts. So the GSO pointer slot
is `0x140CFEEE0`, not `old + 0x11000`. `offsets.hpp` carries a 0.3 value per symbol, and you
should not apply one delta globally.

### Known-unresolved

`helper_reflection` (`0x14002E170`, 5,545 B in 0.2) could **not** be pinned down in 0.3. Its
only distinguishing features were its message strings, which 0.3 deleted, and its prologue is
shared with 43 other functions. The 0.2 address stays in `offsets.hpp` for reference and is
flagged invalid for 0.3.

---

## Target: LockDownBrowser.dll (hook module), unchanged

Byte-identical in 0.2 and 0.3 (sha256 `2a5c1090…5a4c9700`), so this whole section still
applies verbatim.

| Target | Type |
| :--- | :--- |
| `.cldb` flag slots (LOCKDOWN/PROCTORING/EXIT) | Static RVA plus verified x64 access sites. RVA `0x1C000` was confirmed live by walking the loaded module's section table. The file seeds all three qwords to `1`, but the DLL overwrites them once it initialises, so only read them before init if you want the pristine values |
| DLL exports (4 functions, ordinals 1-4) | Static RVA + sigscan |
| Keyboard hook callbacks (5 WH_KEYBOARD_LL + 2 message hooks) | Static RVA + decompiled logic |
| IAT entries for hook imports | Computed IAT base + slot offsets |
| Hook state variables (3 HHOOK handles, window handle, flags) | Static addresses in `.data` |
| Anti-debug canary generator (`FUN_180001F14`) | Static RVA + algorithm |

### Logic patterns

* **Find `.cldb`:** walk PE sections, match name `.cldb`, take `VirtualAddress` (expect
  `0x1C000` on x64). Don't hardcode it, an ASLR'd module base plus a stale offset is how the
  first live run read garbage.
* **Find flag sites:** scan `.text` for RIP-relative `48 89` / `48 8B` / `48 83 3D` / `48 39`,
  resolve disp32, keep the targets inside `.cldb`
* **Find exports:** parse the export directory, match the `?CLDBDo` prefix
* **Find hook call sites:** scan `.text` for `FF 15`, resolve the IAT, match
  `user32!SetWindowsHookExA`

---

## Target: LockDownService215.sys

| Target | Type |
| :--- | :--- |
| Filter communication port (`\ApDriverPort`) | Opcodes from dispatcher `FUN_1400015c0` + reply framing |
| Connection gate | Strict PID allowlist, forced disconnect on mismatch |
| Kernel notifications | `PsSetCreateProcessNotifyRoutineEx`, `PsSetCreateThreadNotifyRoutine`, `PsSetLoadImageNotifyRoutine` |
| Crypto subsystem | BCrypt AES-256-CBC + RSA-2048 |
| Code integrity | `CiValidateFileObject` |
| DWM tracking | slot at `ImageMonitor+0x318`, re-latchable via `0x14`, clearable via `0x16` |
| Whole-process fileless scan | Opcode `0x14`, bounds-checked thread verification |

Protocol details live in `ioctl.md`, and §4.1 covers the new opcode.

---

## Target: LockDownBrowser.exe (2.1.6.0.3)

| Target | 0.3 address |
| :--- | :--- |
| Entry point | `0x140007EE0` |
| GlobalSecurityObject slot | `0x140CFEEE0` (object 0x158 B) |
| `init_stub` / `step1` / `step2` | `0x14027A4F0` / `0x14003DB40` / `0x140023460` |
| AKD `parent` | `0x1402C6710` |
| `wrapper_reflection` / `wrapper_threadhacks` | `0x14027E880` / `0x140280070` |
| `helper_threadinfo` | `0x14002F230` |
| Detours parent / JumpDirect / KB32 | `0x140285A10` / `0x1402821B0` / `0x1402823F0` |
| Canvas hook | `0x14007AB00` |
| `rldbqn=1` / `rldbxb=1` (quiz active) handler | `0x1400670D0` (tests at `+0x20CD` / `+0x213B`) |
| `FilterSendMessage` wrapper / encrypt | `0x140034390` / `0x140034E90` |
| Opcode `0x16` builder | `0x140030950` |
| FLTLIB thunks | `0x140373448`…`0x14037345A` |
| BCrypt thunks | `0x140373460`…`0x1403734A8` |

The full list, signatures and 0.2 counterparts are in `offsets/offsets.hpp`.

---

## Verification status

Every address carries an `[S]` (static only) or `[V]` (seen in a live process) tag in
`offsets.hpp`. The runtime pass finished at **59/59**, and what came out of it:

* 16 function RVAs resolve to their expected prologues, the GSO slot and its 0x158 layout
  match field for field, and the AKD context shows up exactly where `init_stub` links it.
* The detours table is real: 26 entries of 40 bytes between `+0x4AC10` and `+0x4AC18`. An
  earlier note said 52-byte entries, which was a misaligned read, now corrected.
* The FLTLIB and BCrypt thunks land on the documented IAT slots and resolve into
  `fltlib.dll` and `bcrypt.dll`.
* `.cldb` really is at RVA `0x1C000`. Its contents are runtime state though, so the file's
  `1/1/1` seed is not what you'll see in a running process.
* The blacklist **cannot be read out of mem**. The heap mixes it with an inventory of every
  program installed on the box, so a heap scan tells you what's installed, not what's
  banned. It was tested behaviourally instead: decoys named after dump entries got closed by
  LDB (8 of 8) while heap-only names survived (0 of 41), which is what makes the 0.2 dump
  trustworthy for 0.3.

Full results, the corrections the live run forced and the remaining gaps are in
`offsets/verification.md`. Still not covered: the driver port (no minifilter was installed on
the analysis host, so `0x16` and the `0x14` path are static-only) and `helper_reflection`
(there is no 0.3 RVA to test).

---

## Credits

* **Website:** [arcticai.one](https://arcticai.one)
* **GitHub:** [arcticdev00](https://github.com/arcticdev00)
* **Discord:** [Join the server](https://discord.gg/GyBxnYZsXN)
