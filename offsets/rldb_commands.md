# RLDB Commands Reference

**Version:** 2.1.6.0.3 

---

## Overview

RLDB commands are tokens embedded in `LockDownBrowser.exe`'s `.rdata` and matched against navigation/parameter input. The 0.3 image holds **57** distinct `rldb*` strings, which fold down to 48 base tokens once the `=` and `=1` forms are merged.

The token set matches the 0.2 pass (nothing added, nothing removed), but `.rdata` moved by `+0x10000`, so every VA below is a 0.3 address. A 0.2 VA reads as a different string in 0.3. Every string VA in these tables was read back out of the 2.1.6.0.3 image and checked against the token in its row, so each one lands on the exact string.

The observed literals are plain parameter-ish tokens (`rldbsm`, `rldbsm=`, `rldbsm=1`, `rldbfocus=1`), consistent with plain substring/query matching on the navigation URL. No scheme string like `rldb://` was found in the binary.

### Command Format

```
rldbsm, bare token
rldbsm=, token with separator
rldbsm=1, token carrying an explicit value
```


---

## 1. Security & Detection Commands

| Command | VA | Purpose |
|---------|-----|---------|
| `rldbdetect` | `0x140b43050` | detection channel marker `[inferred]` |
| `rldbvm` | `0x140b43044` | VM detection |
| `rldbvcam` | `0x140b43070` | webcam |
| `rldbvcamH` | `0x14020A770` | same token + suffix, but it only appears inline in `.text` code in 0.3, there is no `.rdata` copy of it |
| `rldbmodified` | `0x140b46568` | browser/OS modification detection |
| `rldbkh=1` | `0x140b269d0` | keyboard hook |
| `rldbfocus=1` | `0x140b433e8` | focus/window switching |
| `rldbfocus=2` | `0x140b433f8` | second focus mode |

---

## 2. Screen & Input Control Commands

| Command | VA | Purpose |
|---------|-----|---------|
| `rldbsm` | `0x140b432c8` | screen monitor |
| `rldbsl` | `0x140b432c0` | screen lock |
| `rldbsp` | `0x140b432d0` | screenshot prevention |
| `rldbswipe` | `0x140b43010` | touchscreen swipe |
| `rldbsleep` | `0x140b43028` | sleep/hibernate |
| `rldbprt` | `0x140b43388` | print-screen |
| `rldbpl` | `0x140b43364` | paste lock |

Separator forms: `rldbtl=` `0x140B2DCE8`, `rldbsh=` `0x140B2BF48`, `rldbsl=` `0x140B2BF30`, `rldbsm=` `0x140B2BF38`, `rldbsp=` `0x140B2BF40`, `rldbsv=` `0x140B2BF50`.

---

## 3. Media & Bandwidth Commands

| Command | VA | Purpose |
|---------|-----|---------|
| `rldbbdw` | `0x140b263d8` | bandwidth |
| `rldbbt` | `0x140b43064` | Bluetooth |
| `rldbacv` | `0x140b413d0` | audio capture validation |
| `rldbarv` | `0x140b41410` | audio recording validation |
| `rldbcv` | `0x140b26334` | camera/video |
| `rldbrv` | `0x140b2633c` | recording verification |

---

## 4. Process Control & Misc Commands

| Command | VA | Purpose |
|---------|-----|---------|
| `rldbbl` | `0x140b4336c` | blocklist |
| `rldbwl` | `0x140b43374` | whitelist |
| `rldbtk1` | `0x140b432a8` | task killer |
| `rldbtx2` | `0x140b43190` | |
| `rldballow` | `0x140b43080` | |
| `rldbdata` | `0x140b43038` | |
| `rldbsh` | `0x140b432f0` | |
| `rldbsv` | `0x140b432f8` | |
| `rldbsi` | `0x140b26344` | |
| `rldbci` | `0x140b2634c` | |
| `rldbid` | `0x140b263e0` | |
| `rldbtxt` | `0x140b41480` | |
| `rldbwn` | `0x140b41488` | |
| `rldbxb` | `0x140b41478` | |
| `rldbep` | `0x140b43300` | |
| `rldber` | `0x140b43390` | |
| `rldbapw` | `0x140b43308` | |
| `rldbpwd` | `0x140b43310` | |
| `rldbclc` | `0x140b43380` | |
| `rldbrp` | `0x140b43398` | |

### Tokens Carrying an Explicit Value

| Command | VA | Notes |
|---------|-----|-------|
| `rldbqn=1` | `0x140b27710` | quiz notification active, see `quiz_active.md` |
| `rldbxb=1` | `0x140b27700` | adjacent to `rldbqn=1`, parsed by the same handler |
| `rldbsm=1` | `0x140b27fe0` | |
| `rldbsv=1` | `0x140b27fd0` | |
| `rldbet=1` | `0x140b43408` | |
| `rldbpt=1` | `0x140b43448` | |
| `rldbcancel=1` | `0x140b433d8` | |

### Non-Command Strings

| String | VA | Notes |
|--------|-----|-------|
| `rldb_prestart_finished` | `0x140B41B48` | state name |
| `rldb_prestart_finished();` | `0x140B41538` | the same name as a **call site in injected/inline JavaScript**, so at least part of this protocol is evaluated as script |
| `rldb:zz:manual-launch` | `0x140B41288` | `[inferred]` manual-launch escape hatch |

---

## 5. Resolved Handler Functions

Where a string was traced to its owning `.pdata` function (method: the same RIP-relative
reference recovery used elsewhere in this repo, which works even in regions Ghidra never
disassembled). All values below were re-derived from the **2.1.6.0.3** image.

| String | String VA (0.3) | Reference sites (0.3) | Owning function (0.3) |
|--------|------------------|------------------------|------------------------|
| `rldbqn=1` | `0x140B27710` | `0x14006920B` | `0x14000670D0`-`0x14000697A6` |
| `rldbxb=1` | `0x140B27700` | `0x14006919D` | `0x14000670D0`-`0x14000697A6` |
| | | `0x1401C5D71` | `0x1401C5C40`-`0x1401C5EC8` |
| | | `0x1401C6001` | `0x1401C5ED0`-`0x1401C6158` |
| | | `0x1401C7585`, `0x1401C78BC` | `0x1401C6160`-`0x1401C7B0D` |
| `rldbkh=1` | `0x140B269D0` | `0x14006D018` | `0x140006C770`-`0x140006E2D3` |
| `rldbsv=1` | `0x140B27FD0` | `0x14007B129` | `0x140007AB00`-`0x140007BAF8` (canvas hook) |
| `rldbsm=1` | `0x140B27FE0` | `0x14007B156` | `0x140007AB00`-`0x140007BAF8` (canvas hook) |
| | | `0x1401ED039` | `0x1401ECEE0`-`0x1401ED18E` |
| | | `0x1401ED327` | `0x1401ED190`-`0x1401ED832` |
| `rldbdetect` | `0x140B43050` | `0x14020A2F7` | `0x140209E00`-`0x14020AB40` |
| | | `0x14029020F`, `0x140290D9F` | `0x14002901B0`-`0x1400290E65` |
| `rldbmodified` | `0x140B46568` | `0x140290D11` | `0x14002901B0`-`0x1400290E65` |

The `rldbqn=1` / `rldbxb=1` handler is the function at `0x14000670D0` (9,942 bytes); the two
test sites are `0x14006919D` (`rldbxb`) and `0x14006920B` (`rldbqn`), i.e. `+0x20CD` and
`+0x213B` into it. This is the "quiz active" flag handler referenced from the main README.

> **Note (0.3):** the `rldbdetect` / `rldbmodified` handlers sit at `0x14002901B0`-`0x1400290E65`,
> inside the obfuscated Layer A security block, which is consistent with them being detection
> triggers rather than UI commands.
>
> **Correction:** the previous version of this table listed `rldbqn=1` at `0x140B27710` with the
> owning function `0x14006BCA0`-`0x14006E360`. Neither matches the shipped 2.1.6.0.2 image, where
> the string is at `0x140B17B20` and its reference is `0x14006F1FB` inside `0x140006D100`. Those
> values were wrong before 0.3 as well; everything above is re-derived. Note also that the 0.2 and
> 0.3 string VAs for `rldbqn=1` happen to coincide (`0x140B27710`), which is a coincidence of the
> `+0x10000` `.rdata` shift, not an unchanged address.

---

## 6. Blacklist Architecture

From `process_blacklist.hpp`, **3,020** entries, as heap-allocated UTF-16LE strings:

| Category | Count |
|----------|------:|
| Browsers | 10 |
| System Tools | 26 |
| Analysis & Debugging Tools | 6 |
| Screen Recorders | 10 |
| VPN & Proxy | 3 |
| Remote Access | 6 |
| Chat & Communication | 10 |
| Installers | 42 |
| Updaters | 38 |
| Services | 201 |
| Other | 2,668 |
| **total** | **3,020** |

Detection surfaces, as far as they are established:
- Process name match
- Window class match (`Chrome_WidgetWin_1`, `Chrome_WidgetWin_0`, `MozillaWindowClass`, `MozillaCompositorWindowClass` are the verified class strings)
- Kernel-side signature validation via `CodeIntegrity::validateSignature` → `CiValidateFileObject`

> **Note:** the EXE carries no local blocklist vocabulary strings (`AllowAutoTyping`, `AllowSpyrix`, `AllowVoiceTyping`, `BlockCitrix`, `BlockILPBrowsers` are absent), consistent with blocklists being server-delivered configuration rather than compiled in.

---

## 7. Driver-Level Commands

**Not documented here.** There is no established mapping from an `rldb*` string to a driver opcode. The opcode set read from the dispatcher (`FUN_1400015c0`), `0x00`-`0x04`, `0x06`, `0x08`, `0x0C`, `0x0D`, `0x0F`, `0x11`, `0x13`, `0x14`, is in **`ioctl.md`**.

---

## 8. Where the AKD Checks Sit Relative to This Protocol

The AKD detection subsystem talks to the driver over the **same filter port**, not through `rldb*` command strings. The recovered request paths:

| Path | Function (0.3) | Request |
|------|---------------|---------|
| reflection status | **not identified in 0.3**, 0.2 was `0x14002E170`-`0x14002F719`; 0.3 removed its strings and its prologue is shared by 43 other functions | reflection-status request → encrypted response |
| thread info | `helper_threadinfo` `0x14002F230` (0.2: `0x14002F720`-`0x140030A12`) | two thread-info requests, second is the DWM integrity check → driver opcode `0x14` |

Both paths **skip the whole check if the driver link (a global mediator pointer) is null**, i.e. if `akd_mediator.connect()` never succeeded, the checks silently do not run.
