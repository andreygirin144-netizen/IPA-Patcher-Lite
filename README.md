<div align="center">

# ⚙️ IPA Patcher Lite

### Standalone local patcher, reverse engineering suite & bundle signer for modifying `.ipa` and `.tipa` files in pure Python — no compiler, zero external dependencies

[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Pythonista 3](https://img.shields.io/badge/Pythonista-3.4+-FF6B35?style=flat-square)](http://omz-software.com/pythonista/)
[![a-Shell mini](https://img.shields.io/badge/a--Shell-mini-FF8C00?style=flat-square)](https://apps.apple.com/app/a-shell-mini/id1543537943)
[![Platform](https://img.shields.io/badge/Platform-iOS%2FiPadOS%20%7C%20macOS%20%7C%20Linux%20%7C%20Windows-lightgrey?style=flat-square)]()
[![No Dependencies](https://img.shields.io/badge/Dependencies-0%20(Zero--pip)-22C55E?style=flat-square)]()
[![Version](https://img.shields.io/badge/Version-1.2.6-blue?style=flat-square)]()
[![License GPLv3](https://img.shields.io/badge/License-GPLv3-red?style=flat-square)](LICENSE)

**Unpacking → Editing → Substrate Manager (custom substrate / ElleKit) → Multi-tweak injection (`.deb` / `.zst` / `.dylib`) → Deep tweak removal → Mach-O patches (ASLR 32-bit / Strip main + `.appex` + all Mach-O / Ad-Hoc / Full Bundle Ad-Hoc with `_CodeSignature/CodeResources`, Special Slots -1/-2/-3/-5/-7, Dual SHA-1/SHA-256, TeamID, dynamic `execSegFlags`, with XML+DER) → Advanced patches → Hex Patcher (Folder Browser & Search, VA/Offset, expanded ARM64 disassembler with FP & full/SIMD & `arm64e` PAC, upgraded C++/Swift 5 demangler, Recon with `__objc_methname` & Swift/ObjC, `@selector(...)` XREFs, ARM64 presets, `BinaryView` Python console, `.bndb` cache, CFG & tabbed `Graph`/`Pseudo-C` HTML viewer, SSA Micro-IL, ARM64 assembler, iterative Callgraph Type Analysis, IDA Pro / Binary Ninja / Ghidra script exporters, auto Frida hook generator & `.py` plugins) → SQLite database editor → Rebuilding `.ipa` / `.tipa` → Wi-Fi Web Transfer**

</div>

-----

## 📖 Table of Contents

- [What is this](#-what-is-this)
- [Features](#-features)
- [Internationalization (i18n) / Multi-language support](#-internationalization-i18n--multi-language-support)
- [TrollStore (.tipa) Support](#-trollstore-tipa-support)
- [How It Works](#-how-it-works)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [Usage](#-usage)
- [Edit Menu](#-edit-menu)
- [File Sharing: 3 Modes](#-file-sharing-3-modes)
- [Icon Replacement: 5 Methods](#-icon-replacement-5-methods)
- [Tweak Injection in Detail](#-tweak-injection-in-detail)
- [Deep Removal of Injected Tweaks](#-deep-removal-of-injected-tweaks)
- [Full Bundle Ad-Hoc Signing (mini-ldid) & Special Slots](#-full-bundle-ad-hoc-signing-mini-ldid--special-slots)
- [Desktop Reverse Engineering Interop: IDA, Binary Ninja, Ghidra & Frida](#-desktop-reverse-engineering-interop-ida-binary-ninja-ghidra--frida)
- [Mach-O Patches: ASLR, Strip & Ad-Hoc Signing (mini-ldid)](#-mach-o-patches-aslr-strip--ad-hoc-signing-mini-ldid)
- [Zstandard & Archive Extraction](#-zstandard--archive-extraction)
- [Substrate Manager: Custom Substrate & ElleKit](#-substrate-manager-custom-substrate--ellekit)
- [Entitlements](#-entitlements)
- [Advanced Patches](#-advanced-patches)
- [Deep Bundle ID / Version Replacement](#-deep-bundle-id--version-replacement)
- [Hex Patcher, ARM64 Disassembler, Recon & XREFs](#-hex-patcher-arm64-disassembler-recon--xrefs)
- [Python Console, BinaryView API, CFG, Pseudo-C & Plugins](#-python-console-binaryview-api-cfg-pseudo-c--plugins)
- [File Manager](#-file-manager)
- [SQLite Database Editor](#-sqlite-database-editor)
- [Binary Thinning](#-binary-thinning)
- [Backup Restoration](#-backup-restoration)
- [Web Transfer (Wi-Fi File Transfer)](#-web-transfer-wi-fi-file-transfer)
- [Security & Resilience](#-security--resilience)
- [Mach-O Internals](#-mach-o-internals)
- [Signature & Temp Files Cleanup](#-signature--temp-files-cleanup)
- [Installing via SideStore / AltStore / TrollStore](#-installing-via-sidestore--altstore--trollstore)
- [FAQ](#-faq)
- [Requirements](#-requirements)
- [Disclaimer](#-disclaimer)

-----

## 🧩 What is this

**IPA Patcher Lite** is a portable CLI tool for local analysis, modification, reverse engineering, and tweak injection into `.ipa` and `.tipa` (TrollStore) packages. It can change app identifiers and metadata (including **app name localization in `InfoPlist.strings`**), configure entitlements (**with extraction of base entitlements directly from the binary**), replace app icons (masking `Assets.car` instead of deleting it), enable file sharing, perform **multi-tweak injection** (`.dylib`, MobileSubstrate packages, `.deb`, `.zst`, frameworks) with selectable load command types (`LOAD` / `WEAK` / `REEXPORT` / `UPWARD`), **selective `.appex` injection**, and **any custom substrate (`sb.dylib`)**, **deeply scan and remove injected tweaks**, apply advanced patches (lowering minimum iOS version **in both `Info.plist` and Mach-O `LC_BUILD_VERSION`**, removing device restrictions, stripping plugins), **remove ASLR (`MH_PIE`, guarded for 32-bit only), strip code signatures (`strip`) across main executables, `.appex` extensions, and embedded Mach-O binaries, and apply Ad-Hoc signing (XML + ASN.1 DER)**, edit and analyze binaries via the built-in Hex Patcher (**with an interactive folder browser & recursive search, Pure-Python ARM64 disassembler covering FP/SIMD arithmetic, `CCMP`/`CCMN`, variable shifts, widening multiplies, bit ops, and `arm64e` PAC/TLS instructions, upgraded Itanium C++ & Swift 5 demangler, symbol/ObjC/`__objc_methname`/Swift-type/C-string `Recon`, `LC_DYLD_CHAINED_FIXUPS` and `LC_DYLD_INFO` support, cross-reference finder `XREFs` with native `@selector(...)` support, `VA ↔ Offset` calculator, ARM64 quick presets, plus an interactive Python console with `BinaryView` API, SQLite `.bndb` cache with persistent user renames & comments, `CFG` & interactive tabbed `Graph` / `Pseudo-C` HTML/SVG viewer with drag-to-pan and click-to-copy VA, SSA Micro-IL, structured `Pseudo-C` decompiler with loops, `switch`/jump-table recovery & FP struct return propagation, built-in ARM64 assembler, and `.py` plugin runner**), browse and edit files inside `.app` via an interactive file manager, **edit embedded SQLite databases (`.db`, `.sqlite`, `.sqlite3`, including `sqlite_master`)**, thin 32-bit architectures, receive files over Wi-Fi via **Web Transfer**, restore from backups, and prepare packages for **SideStore**, **AltStore**, or **TrollStore** — with no jailbreak, compiler, or third-party dependencies.

The built-in **mini-ldid engine** is written entirely in pure Python, generating `_CodeSignature/CodeResources` with SHA-1 and SHA-256 digests over all bundle resources, populating special slots in `CodeDirectory` (slot `-1` `Info.plist`, slot `-2` Requirements, slot `-3` `CodeResources`, slot `-5` XML entitlements, slot `-7` Apple CoreEntitlements v1 ASN.1 DER container), writing dual CodeDirectories (`CSSLOT_CODEDIRECTORY` slot 0 + `CSSLOT_ALTERNATE` slot `0x1000`), calculating dynamic `execSegFlags` based on capabilities (JIT, `AllowUnsigned`, debugger), and embedding native `TeamID` strings (`teamIDOffset`).

The reverse engineering environment also includes **full SIMD/NEON vector decoding**, iterative callgraph type analysis, and **desktop interoperability**: exporters of Python scripts for **IDA Pro (`export_ida_py`)**, **Binary Ninja (`export_binja_py`)** and **Ghidra (`export_ghidra_py`)**, plus **Frida hook generation (`gen_frida_hook`)**.

The project is built around the **Zero Dependencies** philosophy: no `pip install` required. All low-level operations — Mach-O and FAT/FAT64 parsing, `LC_LOAD_DYLIB` injection, Ad-Hoc signing (`CS_CodeDirectory` + SHA-256 + ASN.1 DER), in-memory byte-level string patching, Zstandard and `ar` archive decoding, ARM64 disassembly/assembly, C++/Swift 5 demangling, SSA decompilation, CFG construction & interactive HTML/SVG export, `LC_DYLD_CHAINED_FIXUPS` decoding and XREF scanning, `Assets.car` B-tree token masking, and built-in SQLite management — are implemented purely using the Python standard library and native iOS system APIs.

The script is optimized to run locally on iPhone and iPad (**Pythonista 3**, **a-Shell mini**), and also works natively on macOS, Linux, and Windows. The runtime environment is detected via `try/except import` and `sys.platform`, automatically adapting archive extraction, file pickers, and available system features (e.g., Share Sheet and `ui.WebView` are available in Pythonista on iOS). All filesystem and archive operations are protected against directory traversal and enforce size/structure limits so they will not crash or corrupt binaries on malformed or hostile inputs.

-----

## ✨ Features

| Category | Description |
| :--- | :--- |
| 🌍 **Multi-language (i18n)** | Supports English and Russian with automatic system language detection, live switching (menu option 18), and persistent config (`~/Documents/IPA_Workspace/config.json`) |
| 📦 **Streaming IPA & TIPA Unpack/Pack** | Extracts and repacks `.ipa` and `.tipa` (ZIP) in 1 MB chunks while preserving POSIX symlinks and Unix permissions (`chmod`); selectable compression (`Stored`, `Deflate 6`, `Deflate 9`); in `Deflate 6` mode, text files (`.json`, `.plist`, `.strings`, `.xml`, `.html`, `.css`, `.js`, `.txt`, `.nib`, `.xib`) are automatically compressed at level `9`; adaptive delay for packages >100 MB / >500 MB / >1 GB; `Temp_ipa/` (or `./tmp` outside Pythonista) is cleaned up on exit |
| 🏪 **TrollStore (.tipa) Support** | Automatically prepares `entitlements.plist` with TrollStore flags, configures `Info.plist`, packs uncompressed (`ZIP_STORED`), **auto-prompts for Ad-Hoc signing (XML + DER) of all Mach-O binaries before packing**; live IPA/TIPA format toggle (option 19) |
| ✏️ **Info.plist Editing** | App name (`CFBundleDisplayName` / `CFBundleName`) **with updates across all `*.lproj/InfoPlist.strings` localizations** (UTF-8, UTF-16, bplist, XML), version (`CFBundleShortVersionString`), build number (`CFBundleVersion`); safe plist loading/saving with recovery fallback |
| 📜 **Build Changelog (`changelog.json`)** | Automatically logs build metadata (app, version, list of changes, timestamp, filename) to `~/Documents/IPA_Workspace/Patched_ipa/changelog.json` whenever name, version, or Bundle ID changes |
| 🔑 **Bundle ID Changing** | Cascades the new identifier across the main `Info.plist`, all `PlugIns/*.appex`, `Watch/*.app`, and any nested `.appex` bundles inside `.app` |
| 🧬 **Deep Bundle ID & Version Patching** | Unified string patcher across all Mach-O binaries (with `\x00` padding) and plain text files (no null padding) up to 200 MB; exact match counter |
| 🔐 **Entitlements Configuration** | Generates `entitlements.plist` with auto-detected Team ID from `embedded.mobileprovision` **and extraction of existing entitlements from the binary (`LC_CODE_SIGNATURE`)**; Free & Paid Apple IDs; strips conflicting App Groups / iCloud keys; JIT and Extended Virtual Memory; TrollStore flags for `.tipa` |
| ✍️ **Ad-Hoc Signing (mini-ldid) + DER** | Built-in pure-Python `CS_SuperBlob` / `CS_CodeDirectory` v`0x20400` generator with 4 KB page SHA-256 hashes, embedding `entitlements.plist` into both **XML (slot `-5`) and ASN.1 DER (slot `-7`)**; supports thin and FAT/FAT64 binaries; symlink/`realpath` deduplication for batch signing · **Full bundle mode:** `_CodeSignature/CodeResources` (SHA-1 + SHA-256), Special Slots (-1, -2, -3, -5, -7), dual-hash `CSSLOT_ALTERNATE` (`0x1000`), embedded `TeamID`, dynamic `execSegFlags`, Apple CoreEntitlements v1 DER; single-binary and full-bundle modes |
| 🛡️ **ASLR Removal (32-bit Guard) & Batch Signature Strip** | **Menu 21 & Mach-O Tools (9, 10):** clears `MH_PIE` (**hard safety guard: blocked for 64-bit / universal binaries, 32-bit only**) and strips `LC_CODE_SIGNATURE` with safe tail truncation, `__LINKEDIT` recalculation, FAT/FAT64 repacking, **plus `.app`-wide scanning to strip `.appex` extensions or all embedded Mach-O files** |
| 📁 **File Sharing: 3 Modes** | Legacy (`UIFileSharingEnabled`), Modern iOS 14+ (`LSSupportsOpeningDocumentsInPlace`), or Hybrid (both keys); `UISupportsDocumentBrowser` is always enabled |
| 🖼️ **Hybrid Icon Replacement** | 5 methods: Hybrid (`Assets.car` masking + loose icons), Mask `Assets.car` only, Loose icons only, Standard replacement, Delete `Assets.car`. Masking (`AppIcon` → `XppIcon`) prevents crashes on iOS 15–17+ |
| 🎨 **Pillow Icon Optimization** | Resizes source PNG to target sizes (`@2x` / `@3x` / `~ipad`) and quantizes small icons; safe direct byte-copy fallback when Pillow is absent |
| 🔢 **CFBundleVersion Auto-Increment** | Automatically bumps the build number after icon replacement so SpringBoard invalidates its icon cache |
| 💉 **Multi-Tweak Injection** | Pick multiple `.dylib`, `.zip`, `.deb`, `.tar`, `.lzma`, `.xz`, `.gz`, `.tgz`, `.zst` files in one pass; deduplicates frameworks, bundles, and dylibs; auto-resolves `DEBIAN/control` dependencies; **selectable load command type** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`) |
| 🧹 **Deep Tweak Removal** | **Menu option 20:** deeply scans Mach-O binaries for hook signatures (`MSHookFunction`, `DobbyHook`, `EKHook`, `LHHookFunctions`, `rebind_symbols`), removes/weakens load commands without shifting `dyld` ordinals, cleans orphan substrates and associated files/bundles |
| 🧩 **Selective App Extension Injection** | Choose before injecting: main executable only (safer for widgets/notifications), all `PlugIns/*.appex`, or pick specific extensions manually |
| 🗜️ **Pure-Python Zstandard** | `zstd_lite.py` decompresses Rootless `.zst` tweaks (`data.tar.zst`, `control.tar.zst`) with zero external dependencies and no `subprocess`, bypassing iOS sandbox restrictions |
| 🛡️ **System libarchive (ctypes)** | Uses native `/usr/lib/libarchive.2.dylib` on iOS for LZMA/XZ archives when Pythonista lacks `_lzma` |
| 🌍 **Cross-Platform Extraction** | iOS — pure-Python `ar`/`zstd_lite` + `libarchive`; macOS/Linux — system `ar` and `tarfile`; Windows & others — built-in pure-Python `ar` container parser |
| 🧩 **Substrate Manager (Custom / ElleKit)** | Scans and selects substrates from `assets/`, imports **any custom substrate** (`.dylib`, `.deb`, `.zip`, `.zst`) with `.dylib` filtering and selection, includes overwrite guards for `sb.dylib`, and supports "NO substrate" mode |
| 🛡️ **Pre-Injection dylib Validation** | Validates Mach-O headers, rejects 32-bit files, scans for suspicious calls (`system`, `popen`, `exec*`, `fork`, `ptrace`, `task_for_pid`, `mach_vm_*`) |
| 🛣️ **@rpath / @executable_path / @loader_path** | Switchable load path prefix for injected libraries and internal tweak links, plus **WEAK/REEXPORT/UPWARD commands and `LC_RPATH` management** |
| 🔍 **Encryption Check** | Inspects `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` (`cryptid`) before injection; **blocks injection into FairPlay-encrypted IPAs** |
| 🩻 **Architecture Check & Thinning** | Validates ARM64/ARM64e and automatically thins FAT binaries to the arm64 slice prior to injection |
| 🩻 **Binary Thinning** | Menu option 16: strips 32-bit architectures (ARMv7/v7s) from FAT and FAT64 binaries to reclaim header space for load commands |
| 🧵 **Binary String Patching** | Byte-for-byte load path patching preserving length with `\x00` padding via `mmap` |
| 🛠️ **Advanced Patches** | Lowers `MinimumOSVersion` (**in both `Info.plist` and Mach-O `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS`**), removes `UISupportedDevices`, `PlugIns`, Apple Watch, `CFBundleURLTypes`, white icon fix |
| 📝 **Advanced JSON Editing** | Exports the entire `Info.plist` to a temporary JSON file for editing in any text editor |
| 🔧 **Hex Patcher, ARM64 Disassembler, Demangler, Recon & XREFs** | **Interactive folder browser & recursive search (`15 → 3`)**, HEX/string/mask search & replace, case-insensitive search, semantic string cards, `VA ↔ Offset` calculator, **ARM64 Quick Patcher** (`RET`, `NOP`, `BOOL`, `INT32/64`, `FLOAT32/64`, `B <VA>`), **expanded Pure-Python ARM64 Disassembler** (FP/SIMD `LDUR`/`STUR`, `LDNP`/`STNP`, FP math/conversions, `CCMP`/`CCMN`, variable shifts, `SMADDL`/`UMADDL`/`SMULH`/`UMULH`, `CLZ`/`REV*`/`RBIT`/`EXTR`, `arm64e` PAC, `DSB`/`DMB`/`ISB`, `MRS TPIDR*`), **upgraded C++ & Swift 5 Demangler** (fixed `std::`, template `self.subs`, RTTI/vtable, thunks, Swift 5 structural parser with generics & metadata tags), **Recon** (`LC_SYMTAB`, `__stubs`/`__got` + `LC_DYLD_CHAINED_FIXUPS` & `LC_DYLD_INFO`, ObjC, **`__objc_methname`**, `__cstring`), **XREFs scanner** (direct, indirect via `__objc_selrefs`/`__cfstring`/`__got`, and **`@selector(...)`**), undo log, and JSON patches (`JSON_Patches/`) · **Full SIMD/NEON vector decoding** |
| 🐍 **Python Console, BinaryView API, .bndb Cache, Micro-IL, CFG/HTML & Pseudo-C** | **Hex Editor options 9–10:** a Binary Ninja-style mini-engine — `BinaryView` / `Function` / `BasicBlock` / `AppBundle` object model, `LC_FUNCTION_STARTS` indexing, `__objc_classlist` parsing (classes, `-`/`+` methods, `IMP`, `ivars`, relative lists via `__objc_methname`) & **Swift metadata (`__swift5_types`)**, **native `@selector(...)` resolution**, **SQLite `.bndb` analysis cache** (`BNDB_Cache/`, `save_db()`, `rename()`, `comment()`, `analyze_types()`), **SSA Micro-IL (`fn.il()`)**, **structured `Pseudo-C / Pseudo-ObjC` decompiler (`fn.pseudo()`)** with internal-branch guard, FP struct return propagation (`CGRect`/`CGSize`/`CGPoint`), dominators, `while` loops & `switch`/jump-table recovery, **interactive tabbed `Graph` / `Pseudo-C` HTML/SVG viewer (`fn.graph_html()`)** with drag-to-pan, click-to-copy VA, syntax-highlighted code & `Copy` button, built-in **ARM64 assembler** (`bv.asm` / `bv.patch_asm`), and `.py` plugin runner from `Scripts/`, iterative callgraph type analysis, **IDA Pro / Binary Ninja / Ghidra exporters** and **Frida hook generator** |
| 📁 **File Manager** | Browse `.app` directories, wildcard file search, plist/JSON/text editing, advanced Mach-O Tools (1–11), change tracking, auto-rollback on invalid binary structure |
| 🗄️ **SQLite Database Editor** | Built-in editor for `.db`, `.sqlite`, `.sqlite3`: auto schema reading, hidden system tables, `sqlite_master` (`PRAGMA writable_schema = ON`), vertical/horizontal table views, cell-level editing, custom SQL queries, auto-backup, rollback, and WAL checkpointing |
| 🌐 **Wi-Fi Web Transfer** | Built-in secure HTTP/1.1 server (`web_transfer.py`) for uploading files up to 5 GB to iPhone via browser with PIN auth, brute-force protection, IP blacklist (`IPA_Patcher_Logs/`), and bilingual web UI |
| 🔄 **Backup Restoration** | Menu option 17: restore `Info.plist` and binaries from backups; local restoration of SQLite databases (cleaning `-wal`/`-shm`/`-journal`) and files directly inside File Manager |
| ✅ **Strict y/n Validation & Disk Check** | `ask_yes_no` strictly accepts `y`/`yes`/`д`/`да` or `n`/`no`/`н`/`нет`; `check_disk_space()` warns when free disk space is low |
| 🧹 **Signature & Junk Cleanup** | Removes `_CodeSignature/`, `SC_Info/`, `embedded.mobileprovision`, `CodeResources`, `PkgInfo`, `Library`/`Applications`/`DEBIAN`, and `SignedByEsign` artifact |
| 🗑️ **Auto-Cleanup After Run** | Deletes `Temp_ipa/` working folder and Hex Patcher `undo_log.json` on exit |
| 📲 **Export to SideStore / AltStore / TrollStore** | Opens system Share Sheet in Pythonista on iOS; prompts TrollStore installation for `.tipa` |
| 📱 **Smart File Picker** | Native file picker in Pythonista; numbered list from `~/Documents/tmp` / `IPA_Patcher_Files` / `Temp_ipa/` on other platforms supporting single numbers, ranges, and `all` |

-----

## 🌍 Internationalization (i18n) / Multi-language support

The project fully supports two languages: **English** and **Russian**.

- **Auto-detection:** on first launch, the UI language is automatically detected from system settings (including `NSLocale` in Pythonista on iOS and environment variables on desktop).
- **Live switching:** switch anytime via menu option **18** (and option **12** in `web_transfer.py`) or launch with CLI arguments: `python3 main.py --lang en` (or `--lang ru`).
- **Persistence:** selected language is saved in `~/Documents/IPA_Workspace/config.json`.
- **Modular architecture:** strings are organized into clean modular JSON dictionaries inside `locales/`, split by component (`_core.json`, `_explorer.json`, `_hex.json`, `_web.json`), making it easy to add more languages.

-----

## 🏪 TrollStore (.tipa) Support

The script fully supports `.tipa` packages for TrollStore, which require special bundle preparation.

**Automatic `.tipa` configurations:**

- **TrollStore Entitlements** — automatically merges these flags into `entitlements.plist` (preserving existing entitlements from `entitlements.plist` or embedded inside `LC_CODE_SIGNATURE`):
  - `com.apple.developer.kernel.extended-virtual-addressing: true` — lifts RAM limits
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`
- **`Info.plist` compatibility tweaks:**
  - `UIApplicationSupportsMultipleScenes: false` — disables multi-scene support
  - `UISupportsDocumentBrowser: true` — enables Document Browser
  - `UIFileSharingEnabled: true` — enables File Sharing
  - `LSSupportsOpeningDocumentsInPlace: true` — enables opening documents in place
- **Automatic Ad-Hoc Signing (XML + DER) before packing:** before packing `.tipa`, the script offers to run the built-in `adhoc_sign_binary()` on the main executable and all `.dylib` / `.framework` / `.appex` files inside `.app`, embedding the prepared `entitlements.plist` into both XML (`-5`) and ASN.1 DER (`-7`) slots (skipped if already signed via option `21 → 4`).
- **Full Bundle Ad-Hoc Signing (mini-ldid):** the engine also generates `_CodeSignature/CodeResources`, computes Special Slots (-1, -2, -3, -5, -7) and sets dynamic `execSegFlags`.
- **Uncompressed packing (`ZIP_STORED`)** — TrollStore requires uncompressed `.tipa` archives for fast installation. The script detects the format and applies the proper packaging method automatically.
- **Auto-detection & live format switching** — detects `.tipa` / `.ipa` by extension at every stage (unpack, edit, pack, install); switch between IPA and TIPA on the fly via menu option **19**.
- **TrollStore Installation** — after building `.tipa`, the script offers to open the Share Sheet; in Pythonista on iOS, select TrollStore from the system "Open In" sheet.

**Notes:**

- All patching features (name, version, Bundle ID, icon, tweaks, Mach-O patches, BinaryView, etc.) work identically for both `.ipa` and `.tipa`.
- The only differences are the packing compression (`ZIP_STORED` for `.tipa`, configurable `ZIP_DEFLATED` for `.ipa`) and automatic entitlement flags.
- Output files receive the `.tipa` extension and are saved to `Patched_ipa`.

-----

## 🔄 How It Works

```text
                     [ Pick .ipa or .tipa ]
                               │
                               ▼
              Extract ZIP → ~/Documents/IPA_Workspace/Temp_ipa/ (or ./tmp)
                               │
                               ▼
                 Locate Payload/*.app, read Info.plist
                               │
                               ▼
        ┌──────────────────────────────────────────────────────────────┐
        │                  Interactive Menu (1–21)                     │
        │  name (localized) · version · build · Bundle ID              │
        │  format (IPA/TIPA) · icon (5 methods) · multi-tweaks         │
        │  tweak removal · Mach-O (ASLR 32b / Strip+appex / Ad-Hoc)    │
        │  entitlements · advanced patches (Plist + LC_BUILD_VERSION)  │
        │  Hex/Browser/ARM64/Demangler/Recon/XREFs/BinaryView/CFG/HTML │
        │  FM + SQLite · binary thinning · substrate · backups         │
        └──────────────────────────────────────────────────────────────┘
                               │
        ┌───────────────┬──────────────┬───────────────┬────────────────┬──────────────┬──────────────┐
        ▼               ▼              ▼               ▼                ▼              ▼              ▼
  Bundle ID /      Multi-Injection  Icon Replace    Entitlements &   Advanced        ARM64 RE &     File Manager
  Version           · dylib header   (5 methods)     Mach-O Patches   Patches         Hex Patcher    & Databases
  · Info.plist        validation     · Assets.car    · Team ID / from · lower iOS    · Folder brws  · browse
  · appex/Watch     · cmd_type &       masking         binary         (+ Mach-O)     · HEX/masks    · plist/JSON
  · opt. deep         target .appex  · loose icons   · ASLR (32-bit) · remove       · VA/Offset    · SQLite
    binary patch    · LC_LOAD/WEAK/  · auto-bump     · Strip main,    PlugIns/Watch· ARM64 patch  · Mach-O Tools
  · localized         REEXPORT/UPWARD  CFBundleVer     .appex, all    URL/white      · Disasm/XREFs · (1–11)
    InfoPlist.strings                                · Ad-Hoc (SHA256 icon fix       · C++/Swift 5
                                                       XML + DER)                    · Micro-IL /
                                                                                       Pseudo-C /
                                                                                       Tabbed HTML
                               │
                               ▼
              Clean old signatures, junk & foreign artifacts
              _CodeSignature · SC_Info · embedded.mobileprovision
           CodeResources · Library · Applications · DEBIAN · SignedByEsign
                               │
                               ▼
       (Optional for .tipa) Ad-Hoc Sign (XML + DER) all Mach-Os in .app
                               │
                               ▼
       Final Bundle Ad-Hoc Signing (mini-ldid)
       · All nested Mach-O binaries (.dylib, .framework, .appex) signed
       · _CodeSignature/CodeResources generated (SHA-1 + SHA-256)
       · Main binary signed with Slots -1 (Info.plist), -3 (CodeResources),
         -2 (Reqs), -5 (XML), -7 (DER), TeamID, dynamic execSegFlags
                               │
                               ▼
              Repack → AppName_v1.0_tweaked_icon_patched.ipa/.tipa
                               │
                               ▼
     (Optional) Share Sheet → SideStore / AltStore / TrollStore
                               │
                               ▼
        Auto-cleanup: Temp_ipa/ (or ./tmp) and undo_log.json
```

-----

## 🗂 Project Structure

```text
ipa_patcher/
├── main.py                 # Main orchestrator & interactive menu (1–21, incl. batch .appex/Mach-O strip)
├── web_transfer.py         # Secure Wi-Fi HTTP file transfer server (PIN, blacklist)
├── utils.py                # Console helpers, colored output, logging, disk space checks
├── i18n.py                 # Internationalization manager (auto-detect locale, config, lookup)
├── assets/                 # Persistent substrate storage (libsubstrate.dylib, libellekit.dylib, custom .dylib)
├── locales/                # Localization bundles (modular JSON dictionaries for RU/EN)
│   ├── en.json             # Base shared strings (EN)
│   ├── ru.json             # Base shared strings (RU)
│   ├── en_core.json        # Core, entitlements, signing, icons (EN)
│   ├── ru_core.json        # Core, entitlements, signing, icons (RU)
│   ├── en_explorer.json    # File manager & SQLite editor (EN)
│   ├── ru_explorer.json    # File manager & SQLite editor (RU)
│   ├── en_hex.json         # Hex patcher, ARM64 disassembler, Recon, XREFs, IPA utils (EN)
│   ├── ru_hex.json         # Hex patcher, ARM64 disassembler, Recon, XREFs, IPA utils (RU)
│   ├── ru_web.json         # Web Transfer (RU)
│   └── en_web.json         # Web Transfer (EN)
│
├── core/                   # CORE — all IPA/TIPA patching logic
│   ├── __init__.py
│   ├── constants.py        # Mach-O constants (MH_PIE, DYLIB_CMD_TYPES, LC_*, FAT64), limits, VERSION, CSSLOT_*
│   ├── macho.py            # Mach-O/FAT64 parser, LOAD/WEAK/REEXPORT/UPWARD, RPATH, ASLR (32-bit guard), Strip,
│   │                       patch_min_os_version (LC_BUILD_VERSION), Ad-Hoc signing (XML + ASN.1 DER; Special Slots)
│   ├── substrate.py        # Relinks Substrate/ElleKit dependencies to sb.dylib, scans suspicious calls
│   ├── tweak_injector.py   # Multi-tweak injector, deb/ar/tar extractor, .appex selector, dependency resolver
│   ├── tweak_remover.py    # Deep analysis & removal of injected tweaks
│   ├── zstd_lite.py        # Standalone Pure-Python Zstandard decoder (FSE, Huffman, XXH64)
│   ├── plist_editor.py     # Safe bplist/XML plist I/O, localized InfoPlist.strings updater
│   ├── entitlements.py     # entitlements.plist generator (incl. TrollStore flags), mobileprovision & binary extractor
│   ├── advanced_patches.py # Lower iOS (Plist + Mach-O), remove plugins, Watch & URL schemes
│   ├── patch_strings.py    # In-place binary C-string patcher via mmap
│   ├── signature.py        # Signature & foreign artifact cleaner, Share Sheet integration,
│   │                       full bundle Ad-Hoc signer (sign_bundle_adhoc), CodeResources generator
│   └── ipa_utils.py        # Streaming IPA/TIPA pack/unpack, multi-tweak picker & mobile file selectors
│
├── file_explorer/          # FILE MANAGER & DATABASES
│   ├── __init__.py
│   ├── browser.py          # .app directory navigation, file search, change summary tracking
│   ├── file_actions.py     # Text/JSON editor, SQLite & Hex patcher launcher, Pythonista editor, backups
│   ├── sqlite_tools.py     # Interactive SQLite database editor (.db, .sqlite, .sqlite3, sqlite_master)
│   ├── macho_tools.py      # Mach-O Tools (1–11): dependencies, WEAK, LC_RPATH, ASLR (32-bit), Strip, Ad-Hoc, rollback
│   ├── plist_tools.py      # Interactive plist key-value editor
│   ├── text_viewer.py      # Text/binary detector & hex dump viewer
│   ├── backups.py          # Local backups with restoration & auto-rollback on corruption
│   ├── utils.py            # File manager helpers, size formatting
│   └── types.py            # Data classes (BackupInfo, FileInfo, ChangeSummary)
│
├── hex_patcher/            # HEX PATCHER, ARM64 REVERSE ENGINEERING & BINARYVIEW API
│   ├── __init__.py
│   ├── interactive.py      # Mobile CLI: folder browser & search (15 → 3), context, string replace,
│   │                       VA calculator, ARM64 patches, disassembler view, Recon, XREFs, REPL & plugins
│   ├── json_patcher.py     # JSON patch import/export
│   ├── JSON_Patches/       # Saved JSON patch sets directory
│   │
│   ├── core/               # Mask search engine, transaction log (undo)
│   │   ├── __init__.py
│   │   ├── engine.py       # Patching engine
│   │   ├── exceptions.py   # Custom exceptions
│   │   └── types.py        # Data classes (PatchType, SearchMode, MachOInfo)
│   │
│   ├── analyzers/          # Analyzers
│   │   ├── __init__.py
│   │   ├── macho.py        # Mach-O analyzer: VA ↔ Offset, LC_SYMTAB, __stubs/__got (Chained Fixups & dyld_info),
│   │   │                   __objc_classlist (classes/methods/ivars), __objc_methname, __swift5_types, CSTR, XREFs
│   │   ├── arm64_disasm.py # Pure-Python ARM64 (AArch64) & arm64e disassembler (FP/SIMD, CCMP, PAC, TLS, full NEON)
│   │   ├── demangler.py    # Upgraded Pure-Python C++ (_CppParser) & Swift 5 (_SwiftParser) demangler
│   │   └── search.py       # Wildcard/mask search (MaskSearcher)
│   │
│   ├── scripting/          # Scripting, Decompiler & Analysis Engine (Mini Binary Ninja)
│   │   ├── __init__.py
│   │   ├── binary_view.py  # BinaryView (.bndb cache, @selector(...) resolver), Function, BasicBlock,
│   │   │                   AppBundle, ARM64 assembler (asm/patch_asm), Python console & .py plugin runner,
│   │                   callgraph type analysis, IDA/Binja/Ghidra/Frida exporters
│   │   └── decompiler.py   # SSA MicroDecompiler (internal B guard, FP struct ret propagation, Micro-IL,
│   │                       Pseudo-C, tabbed Graph/Pseudo-C interactive HTML/SVG viewer)
│   │
│   ├── managers/           # Managers
│   │   ├── __init__.py
│   │   ├── backup.py       # Hex patcher backups
│   │   └── undo.py         # Undo manager (undo_log.json)
│   │
│   └── utils/              # Utilities
│       ├── __init__.py
│       └── hex_utils.py    # HEX parsing/conversion, nibble masks
│
└── icon_tools/             # ICON TOOLS
    ├── __init__.py
    ├── icon_manager.py     # Hybrid icon replacement pipeline
    ├── icon_analyzer.py    # Icon discovery & build version auto-increment
    ├── icon_generator.py   # iPhone & iPad icon resolution generator
    └── boms_editor.py      # In-place Assets.car B-tree token masking
```

Workspace directory `~/Documents/IPA_Workspace/`:
- `Patched_ipa/` — output `.ipa`/`.tipa` builds and `changelog.json`
- `Backups/` — binary backups and `Backups_info_plist/`
- `Logs_patcher/` — `patcher.log`
- `Scripts/` — custom `.py` plugins for `BinaryView`
- `BNDB_Cache/` — SQLite `.bndb` analysis cache (symbols, `METH` strings, types, user renames & comments), IDA Pro scripts (`*_ida.py`), Binary Ninja scripts (`*_binja.py`) and Ghidra scripts (`*_ghidra.py`)
- `Temp_ipa/` — temporary extraction folder in Pythonista (auto-deleted on exit; outside Pythonista `./tmp` is used)
- `config.json` — saved UI language

Additional `web_transfer.py` folders:
- `~/Documents/IPA_Patcher_Files/` — files uploaded over Wi-Fi
- `~/Documents/IPA_Patcher_Logs/` — `web_transfer.log`, `audit.log`, `blacklist.json`

-----

## 🚀 Installation

### 📱 iPhone / iPad — Pythonista 3

1. Install [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) from the App Store.
2. Copy all project files (including `core/`, `file_explorer/`, `hex_patcher/`, `icon_tools/`, `locales/`, and `assets/`) into **Pythonista → Documents**.
3. Open `main.py` and press ▶ **Run** (or run `web_transfer.py` for Wi-Fi file uploads). No external modules required.

### 📱 iPhone / iPad — a-Shell mini

1. Install [a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943) from the App Store.
2. Open a-Shell mini and navigate to Documents: `cd ~/Documents`.
3. Copy all project files into this folder.
4. Enter the project directory and run the script:

```bash
cd ipa_patcher
python3 main.py
```

### 🖥️ macOS / Linux / Windows — Python

```bash
git clone https://github.com/andreygirin144-netizen/IPA-Patcher-Lite.git
cd IPA-Patcher-Lite/ipa_patcher
pip install Pillow   # optional, for high-quality Lanczos icon resizing
python3 main.py
```

> If Pillow is not installed, the script automatically falls back to direct byte-copying for icons.
>
> Share Sheet (direct export to SideStore/AltStore/TrollStore) and built-in `ui.WebView` CFG display are only available in Pythonista on iOS/iPadOS. On other platforms, output files (`.ipa`, `.tipa`, `*_cfg.html`) are saved to disk.

-----

## 🕹 Usage

### Pythonista 3 (iOS/iPadOS)

1. Open `main.py` in Pythonista and tap **▶ Run**.
2. Pick an `.ipa` or `.tipa` via the native file picker.
3. Walk through the menu options (name, version, icon, file sharing, tweaks, tweak removal, Mach-O patches / Strip / Ad-Hoc, entitlements, advanced patches, Hex Patcher / ARM64 disassembler / `BinaryView`, file manager & databases, etc.).
4. Choose **9 — Apply changes and build IPA/TIPA** and confirm the summary.
5. The output file is saved in `~/Documents/IPA_Workspace/Patched_ipa/`.
6. For `.tipa`, the script offers to Ad-Hoc sign all binaries and then install via TrollStore; for `.ipa`, via SideStore/AltStore.

### a-Shell mini (iOS/iPadOS)

1. Open a-Shell mini, `cd` into the project directory, and run `python3 main.py`.
2. Place your `.ipa` / `.tipa` (and icons/tweaks) in `~/Documents/tmp` (in Files: **On My iPhone ▸ a-Shell ▸ tmp**), `~/Documents/IPA_Patcher_Files/` (from `web_transfer.py`), or `Temp_ipa/` / `./tmp` — the script will list them in a numbered menu. Alternatively, enter the full path manually.
3. Navigate the interactive menu using numbers and text prompts.
4. The output file is saved in `~/Documents/IPA_Workspace/Patched_ipa/`.

> Input package discovery prioritizes user-accessible `~/Documents/tmp` and `~/Documents/IPA_Patcher_Files`, avoiding sandbox permission errors on system `/tmp`.

### macOS / Linux / Windows

```bash
python3 main.py
# → enter path to .ipa or .tipa (or select from the detected list)
# → walk through the interactive menu
# → output is saved to ~/Documents/IPA_Workspace/Patched_ipa/
```

Logs of all operations are written to `~/Documents/IPA_Workspace/Logs_patcher/patcher.log`.

-----

## 📋 Edit Menu

```text
=================================================
      IPA PATCHER LITE - Interactive Menu
=================================================
1. Change app name
2. Change version
3. Change build number
4. Change Bundle ID
5. Enable file sharing
6. Replace icon
7. Inject tweaks (.dylib, .zip, .deb, .tar, .lzma, .xz, .zst)
8. File manager (browse/edit .app files)
9. Apply changes and build IPA/TIPA
10. Path type: @executable_path / @rpath / @loader_path
11. Substrate: [Auto / Pick from assets / No substrate]
12. Advanced Info.plist editing (JSON)
13. Configure entitlements
14. Advanced patches (lower iOS, remove plugins & limits)
15. Hex patcher (string/HEX replacement, ARM64 RE, BinaryView)
16. Thin binary (remove 32-bit architectures)
17. Restore from backups (Info.plist + binaries)
18. Language / Язык: [EN / RU]
19. Output format: [IPA / TIPA (TrollStore)]
20. Deep analyze & remove injected tweaks
21. Mach-O patches (remove ASLR / strip signature / Ad-Hoc)
0. Exit without saving
```

| # | Option | What It Does |
| :--- | :--- | :--- |
| 1 | Change app name | Updates `CFBundleDisplayName` & `CFBundleName` + optional update of localized names in `*.lproj/InfoPlist.strings` |
| 2 | Change version | Updates `CFBundleShortVersionString`; choose safe mode (`Info.plist` only) or deep mode (across all bundle files) |
| 3 | Change build number | Updates `CFBundleVersion` |
| 4 | Change Bundle ID | Cascades `CFBundleIdentifier` (`Info.plist`, `PlugIns/*.appex`, `Watch/*.app`); safe or deep mode |
| 5 | Enable file sharing | Choose from 3 modes: legacy, modern, hybrid |
| 6 | Replace icon | Submenu with 5 replacement methods |
| 7 | Inject tweaks | Checks encryption → **multi-file picker** (`.dylib`/`.deb`/`.zst`/archives) → select path prefix, **load command type** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`), and **target `.appex`** → inject |
| 8 | File manager | Interactive `.app` browser & editor, Mach-O Tools (1–11), plist/JSON, built-in SQLite database editor, backups |
| 9 | Apply changes and build IPA/TIPA | Shows full change summary (old → new) and current build version, packs in the chosen format (offers Ad-Hoc signing for `.tipa`) |
| 10 | Path type | Switches `@executable_path` / `@rpath` / `@loader_path` for injected libraries |
| 11 | Substrate | Substrate manager: **auto**, **pick from `assets/`**, **import custom substrate / ElleKit** (`i`), **no substrate** (`n`), **delete `sb.dylib`** (`d`) |
| 12 | Advanced Info.plist (JSON) | Exports full `Info.plist` to JSON, lets you edit it completely, and applies changes back (tracking Bundle ID, version, name, build, and `MinimumOSVersion`) |
| 13 | Configure entitlements | Generates `entitlements.plist` for Free/Paid Apple ID, JIT, TrollStore `.tipa` flags, and auto-extraction from `LC_CODE_SIGNATURE` |
| 14 | Advanced patches | Lower iOS (**Info.plist + Mach-O `LC_BUILD_VERSION`**), remove device limits, remove Plugins/Watch/URL schemes, white icon fix |
| 15 | Hex patcher | Built-in Hex Editor: **folder browser & search (`3`)**, HEX/string/mask search & replace, dump, semantic cards, `VA ↔ Offset`, ARM64 presets, **expanded ARM64 Disassembler**, **C++/Swift 5 Demangler**, **Recon**, **XREFs (`@selector(...)`)**, **Python Console `BinaryView` (`.bndb` cache / `Micro-IL` / tabbed `Graph`+`Pseudo-C` HTML viewer / ARM64 assembler)**, and **plugins** |
| 16 | Thin binary | Removes ARMv7/v7s from FAT/FAT64 binary, keeping ARM64/ARM64e |
| 17 | Restore from backups | Restores `Info.plist` and binaries from backups |
| 18 | Language / Язык | Instant UI language toggle between English and Russian |
| 19 | Output format | Switch between standard `.ipa` and `.tipa` (TrollStore) on the fly |
| 20 | Deep analyze & remove tweaks | Scans binaries for hooks, selectively removes injected tweaks, orphan substrates, and associated files |
| 21 | Mach-O patches | Shows main binary status **plus count of signed `.appex` and other Mach-O files**: **remove ASLR (`MH_PIE`, 32-bit only)**, **Strip signature (`LC_CODE_SIGNATURE`) on main binary, `.appex` only, or all Mach-O inside `.app`**, **Ad-Hoc sign (XML + DER entitlements)** on main binary or entire `.app` (`21 → 4`: single binary only, or full bundle with `CodeResources`) |
| 0 | Exit without saving | Exits without saving (displays summary and asks confirmation if changes were made) |

Before building, the script always prints a **full summary of changes** and asks for final confirmation.

-----

## 📁 File Sharing: 3 Modes

Option `5` offers three strategies:

| # | Mode | Keys Enabled |
| :--- | :--- | :--- |
| 1 | **Legacy** | `UIFileSharingEnabled` only — classic iTunes/Finder `Documents` access |
| 2 | **Modern (iOS 14+)** | `LSSupportsOpeningDocumentsInPlace` only — open documents in place via the iOS Files app |
| 3 | **Hybrid (recommended)** | Both keys enabled — maximum compatibility across older and newer iOS versions |

Regardless of the selected mode, `UISupportsDocumentBrowser` is always enabled so the app's folder shows up in the system Files browser — without it, iOS may hide the app folder under "On My iPhone" even when sharing is enabled.

When switching modes on an already-patched app, the redundant key from the other mode is removed from `Info.plist` to keep the configuration clean.

-----

## 🖼️ Icon Replacement: 5 Methods

Option `6` offers five strategies (`icon_tools/icon_manager.py`, `icon_generator.py`, `boms_editor.py`). Only PNG source files are supported.

| # | Method | What Happens |
| :--- | :--- | :--- |
| 1 | **Hybrid (recommended)** | Sequential pipeline: processes all bundles (main + `.appex` / `Watch` / widgets) → standard file replacement of existing icons → masks tokens in `Assets.car` → legacy loose-icon layout wiping modern `CFBundleIcons` keys. `Assets.car` stays intact so the app never crashes from missing resources |
| 2 | **Mask Assets.car only** | Patches only the binary BOM index (`patch_boms_icon`) without replacing icon files — safest, though less aggressive at forcing iOS to bypass cache |
| 3 | **Loose icons only** | Generates a full set of PNG sizes (`generate_loose_icons`) and rewrites `CFBundleIcons*` / `CFBundleIconFiles` in `Info.plist` so iOS loads loose files instead of `Assets.car` |
| 4 | **Standard replacement only** | Locates existing icon files referenced in `Info.plist` and replaces them directly (`replace_icon_standard`) |
| 5 | **Remove Assets.car** | ⚠️ Requires extra confirmation — iOS/iPadOS 15+ apps may crash on launch if `Assets.car` is missing |

**How analysis works (`icon_tools/icon_analyzer.py`):**

- Extracts icon names from `CFBundleIcons`, `CFBundleIcons~ipad`, legacy `CFBundleIconFiles`, and `CFBundleIconName`.
- Builds a comprehensive list of filename variants (`@2x` / `@3x`, `~iphone` / `~ipad`, standard `AppIcon*` / `Icon*`, `iTunesArtwork`) and regex-scans the `.app` directory.
- When **Pillow** is available — resizes the source PNG to exact dimensions (LANCZOS/ANTIALIAS depending on Pillow version) and quantizes small icons (≤40×40) to 128 colors; without Pillow — falls back cleanly to direct copying without errors.
- Automatically **increments `CFBundleVersion`** by 1 (`increment_bundle_version`) after replacement to force SpringBoard to flush its icon cache.

**Assets.car masking (`icon_tools/boms_editor.py`):**

`Assets.car` is a `BOMStore` (Bill of Materials) container storing index keys like `CFBundleIconFiles`, `AppIcon-`, etc. This module searches for these keys byte-for-byte (including custom names from `Info.plist`) and masks them with **equal-length** strings (`XFBundleIconFiles`, `XppIcon-`, `Jcon*`, etc.) without disturbing the rest of the archive. This breaks iOS's lookup into cached icons inside `Assets.car` while keeping fonts, UI assets, and other resources completely intact.

-----

## 💉 Tweak Injection in Detail

### Supported Formats & Multi-Injection

Option `7` uses `pick_tweak_files()`, letting you select **one or multiple tweak packages in a single pass** (e.g., main tweak `.deb` + dependency `.deb`/`.dylib`). In CLI mode, space-separated numbers (`1 3`), ranges (`1-3`), and `all` are supported; in Pythonista, a prompt allows adding more files sequentially.

| Format | Handling |
| :--- | :--- |
| `.dylib` | Validates Mach-O headers (`verify_dylib_headers`): magic bytes, bitness, ARM64/ARM64e slice presence; 32-bit files are rejected; asks "at your own risk" confirmation if invalid. Injected directly without extraction |
| `.zip` | Extracted with standard `zipfile`, path-traversal filtering, and safe symlink restoration; if a single directory is inside, it becomes the search root |
| `.deb` | Built-in `ar` parser (native `ar` CLI on macOS/Linux; pure Python on iOS/Windows). Recursively extracts `control.tar.*` and `data.tar.{gz,xz,lzma,zst}` |
| `.tar`, `.tgz`, `.gz`, `.xz`, `.lzma`, `.zst` | Extracted via `tarfile` with path checks and safe symlink resolution; `.zst` via `zstd_lite.py`; on iOS, `.xz`/`.lzma` automatically falls back to `libarchive.2.dylib` if `_lzma` is missing |

### Load Command Type & Selective `.appex` Targeting

* **Mach-O Load Command Type (`cmd_type`):** choose before injecting:
  1. `LC_LOAD_DYLIB` — standard required load (default).
  2. `LC_LOAD_WEAK_DYLIB` — weak load (won't crash on launch if the library is missing).
  3. `LC_REEXPORT_DYLIB` — re-export symbols.
  4. `LC_LOAD_UPWARD_DYLIB` — upward load dependency.
* **Selective App Extension Injection (`PlugIns/*.appex`):** if extensions exist, choose:
  1. Main executable only (safer for widgets and notification extensions with tight RAM limits).
  2. Main executable + all `.appex` extensions.
  3. Pick specific `.appex` extensions manually by number.

### What Gets Extracted & How

1. **`Library/MobileSubstrate/DynamicLibraries/`** (and `var/jb/Library/MobileSubstrate/DynamicLibraries/`) — primary search path for `.dylib` tweaks; resolves symlinks safely.
2. If absent — recursively searches the archive for `.dylib` files (including rootless paths `var/jb/usr/lib/`, `usr/lib/`, `opt/tweak/`, `Frameworks/`, and ElleKit).
3. **`Library/Frameworks/*.framework`** (and `var/jb/Library/Frameworks/`) are copied intact.
4. For `.deb`, parses `DEBIAN/control` (`Depends:`) and resolves bundled dependencies (`.dylib` and `.framework`) if present in the archive.
5. Any `*.bundle` directories from `Application Support`, `DynamicLibraries`, and `PreferenceBundles` are copied into `Frameworks/` intact (tweak resources).
6. Folders `Applications/`, `DEBIAN/`, and `var/jb/Applications/` are removed as irrelevant for jailed app bundles.
7. All discovered `.dylib` and `.framework` items across multiple selected packages are deduplicated by name and injected in one pass.

### Injection Pipeline

1. **Encryption check** — inspects `cryptid` in `LC_ENCRYPTION_INFO(_64)`; blocks injection if the IPA is FairPlay-encrypted.
2. Verifies the main executable (`CFBundleExecutable`) is a valid Mach-O with ARM64/ARM64e architecture (pure ARMv7/v7s is rejected).
3. If the binary is FAT — automatically thins it to the arm64 slice (`thin_binary_to_arm64`).
4. Creates `Frameworks/`, copies all `.dylib` / `.framework` / `.bundle` items; scans each binary for suspicious system calls and patches CydiaSubstrate references to `sb.dylib`.
5. Estimates total module count across all selected packages (`count_modules_in_tweak`) and checks Mach-O header space beforehand (`check_header_space`).
6. Injects `LC_RPATH` entries for `@executable_path/` and `@executable_path/Frameworks/` into the main binary.
7. If substrate is enabled — copies `libsubstrate.dylib` / `libellekit.dylib` (or your custom substrate) to `.app/sb.dylib` and injects a load command (`WEAK` if weak mode was selected, otherwise `LC_LOAD_DYLIB`).
8. Patches legacy substrate/tweak paths (`/Library/MobileSubstrate/DynamicLibraries/`, `/var/jb/Library/MobileSubstrate/DynamicLibraries/`, framework paths) in all copied Mach-O binaries to `@executable_path/...`, `@rpath/...`, or `@loader_path/...` while preserving 8-byte alignment.
9. Injects load commands of the chosen `cmd_type` for every `.dylib` and `.framework` into the main binary and selected `.appex` extensions (copying tweaks and `sb.dylib` into those `.appex` bundles too).
10. If zero injections succeed (e.g., insufficient header space) — aborts cleanly and reports the failure.

-----

## 🧹 Deep Removal of Injected Tweaks

Menu option `20` (`core/tweak_remover.py`) is the reverse of tweak injection: clean up previously tweaked IPAs or strip third-party dylibs.

- **Deep Scan** across all Mach-O binaries (`.app` and `.appex`) for linked third-party `.dylib`s, unreferenced orphan libraries, and hook symbols (`MSHookFunction`, `MSHookMessageEx`, `DobbyHook`, `substitute_hook_functions`, `EKHook`, `LHHookFunctions`, `rebind_symbols`).
- **Ordinal-Aware Load Command Removal:** commands at the tail of the dylib list are stripped completely, while commands in the middle are converted to `LC_LOAD_WEAK_DYLIB` so two-level namespace `dyld` ordinals do not shift and break bindings.
- **Orphan Substrate Cleanup:** removes `sb.dylib`, `libsubstrate.dylib`, `libellekit.dylib` if no remaining binary references them.
- **Resource Cleanup:** automatically removes associated `.bundle` and `.plist` files (creating backups before modifying any binary).

-----

## ✍️ Full Bundle Ad-Hoc Signing (mini-ldid) & Special Slots

The built-in pure-Python **mini-ldid** implementation (`core/macho.py` & `core/signature.py`) provides complete Apple-compliant Ad-Hoc code signing without requiring C++ binaries, OpenSSL CLI, or external tools.

### 1. Special Slots Architecture in `CodeDirectory`

The engine builds a compliant `CS_CodeDirectory` (version `0x20400`, `CS_ADHOC = 0x2`) with 4 KB page hashing and populates all standard negative special slots preceding the code slots:

$$\text{Offset in Memory} = \text{hashOffset} - (\text{Slot Number} \times \text{hashSize})$$

```text
[Slot -7]  0xFADE7172  DER Entitlements (Apple CoreEntitlements v1 ASN.1 DER container)
[Slot -6]  0x00000000  Reserved / DMG RepSpecific (Null)
[Slot -5]  0xFADE7171  XML Entitlements (Classic plist dictionary)
[Slot -4]  0x00000000  Application Specific (Null)
[Slot -3]  0x00000003  Resource Directory (SHA-256 digest of _CodeSignature/CodeResources)
[Slot -2]  0xFADE0C01  Requirements Blob (SHA-256 digest of Designated Requirements)
[Slot -1]  0x00000001  Info.plist Slot (SHA-256 digest of Info.plist)
───────────────────────────────────────────────────────────────────────────────────────
[Slot  0]  hashOffset  Page 0 Code Slot (SHA-256 digest of bytes 0x0000..0x0FFF)
[Slot +1]              Page 1 Code Slot (SHA-256 digest of bytes 0x1000..0x1FFF)
```

### 2. Dual CodeDirectory Support (`CSSLOT_ALTERNATE`)

When signing binaries, the engine can construct two complete CodeDirectories inside a single `CS_SuperBlob`:
- **Slot 0 (`CSSLOT_CODEDIRECTORY`):** Primary modern **SHA-256** CodeDirectory (`hashType = 2`, `hashSize = 32`).
- **Slot 0x1000 (`CSSLOT_ALTERNATE`):** Secondary legacy **SHA-1** CodeDirectory (`hashType = 1`, `hashSize = 20`) ensuring backward compatibility with older verification engines.

### 3. Dynamic `execSegFlags`, `execSegBase/Limit` & `TeamID`

- **Dynamic `execSegFlags`:** automatically scans the entitlements dictionary and applies kernel execution flags:
  - `get-task-allow` / `run-unsigned-code` $\rightarrow$ `0x010` (`kSecCodeExecSegAllowUnsigned`)
  - `com.apple.private.cs.debugger` $\rightarrow$ `0x020` (`kSecCodeExecSegDebugger`)
  - `dynamic-codesigning` $\rightarrow$ `0x040` (`kSecCodeExecSegJit`)
  - `com.apple.private.skip-library-validation` $\rightarrow$ `0x080` (`kSecCodeExecSegSkipLibraryVal`)
  - `com.apple.private.amfi.can-load-cdhash` $\rightarrow$ `0x100`
  - `com.apple.private.amfi.can-execute-cdhash` $\rightarrow$ `0x200`
- **Precise `execSegBase` / `execSegLimit`:** scans all Mach-O segments matching `(initprot & 4) != 0` to accurately bound all executable segments rather than guessing by segment name.
- **Embedded `TeamID`:** sets `teamIDOffset` and writes the null-terminated Team ID string into the header when present in provisioning profiles or entitlements.

### 4. Manifest Generation (`_CodeSignature/CodeResources`)

`generate_code_resources(app_dir)` builds an Apple-compliant XML plist manifest:
- Traverses all bundle files and computes both **SHA-1** (`files`) and **SHA-256** (`files2`).
- Handles symbolic links (`symlink` key).
- Evaluates evaluation rules: `rules` and `rules2` (including weights, omissions for `.DS_Store`, `PkgInfo`, and `dSYM` folders, and optional tags for `.lproj` localizations).
- Skips nested signed bundles (`.framework`, `.appex`) to preserve hierarchical integrity.

### 5. Signing Modes in Menu `21 → 4`

Menu option `21 → 4` offers two dedicated operational modes:
1. **Single binary only:** quickly signs only the target Mach-O file in 0.1 seconds without computing full bundle resources — ideal for iterative patch testing.
2. **Full bundle:** signs all 60+ embedded binaries, generates `_CodeSignature/CodeResources`, and signs the main executable with slots `-1` and `-3`.

**Clean Build Sequencing:** during package assembly (option **9**), old signature files are stripped *before* final modifications, while bundle signing occurs *immediately before archiving*, guaranteeing that `_CodeSignature/CodeResources` remains intact inside the final `.ipa` or `.tipa`.

-----

## 🔬 Mach-O Patches: ASLR, Strip & Ad-Hoc Signing (mini-ldid)

Menu option `21` (and options `9`, `10`, `11` inside File Manager's `Mach-O Tools`) brings `optool` and `ldid`-level operations directly on-device without a compiler:

1. **Remove ASLR (`remove_aslr`) with 32-bit Safety Guard:**
   * Clears the `MH_PIE` (`0x00200000`) flag in the Mach-O header, disabling ASLR for debugging/analyzing older apps.
   * **Safety Guard (`is_32bit_only`):** ASLR removal is strictly **blocked for 64-bit and universal (FAT 32+64) binaries** and only allowed on 32-bit-only binaries, because ARM64 `dyld` and the XNU kernel refuse to execute non-PIE binaries.
2. **Strip Code Signature (`strip_code_signature`) — Main, `.appex`, or Entire `.app`:**
   * Removes `LC_CODE_SIGNATURE` from load commands, verifies no `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_DYLD_INFO`, `LC_DYLD_CHAINED_FIXUPS`, or `LC_FUNCTION_STARTS` tables sit past `sig_dataoff`, safely truncates the trailing signature, recalculates `__LINKEDIT` `filesize` / `vmsize`, and repacks FAT/FAT64 headers with proper alignment.
   * **Embedded Mach-O / `.appex` Support:** menu option `21` scans the entire `.app` bundle (skipping symlinks and deduplicating via `os.path.realpath`), displays the count of signed `.appex` extensions and other Mach-O files, and in options **`2 (Strip)`** and **`3 (ASLR + Strip)`** — even if the main executable is already stripped — lets you choose:
     * `1)` `.appex` extensions only;
     * `2)` All Mach-O binaries inside `.app` (`.appex` + `.dylib` + `.framework` + bundled CLI tools);
     * `0)` Skip.
   * Creates individual backups in `BACKUP_DIR` before modifying and prints per-file warnings if any binary fails to strip.
3. **Built-in Ad-Hoc Signing (`adhoc_sign_binary`):**
   * A full **pure-Python mini-ldid**: strips any old signature, aligns the slice to 16 bytes, adds/updates `LC_CODE_SIGNATURE` and `__LINKEDIT` (16 KB / `0x4000` `vmsize` alignment on ARM64), computes 4 KB page **SHA-256** hashes, and packs a `CS_SuperBlob` with `CS_CodeDirectory` (v`0x20400`, `CS_ADHOC = 0x2`, `execSegBase`/`execSegLimit`/`execSegFlags`).
   * **Dual Entitlements (XML + ASN.1 DER):** if `.app/entitlements.plist` exists (or embedded entitlements are preserved via `preserve_entitlements=True`), they are written into both slots simultaneously:
     * Slot `-5` (`0xFADE7171`) — classic XML plist.
     * Slot `-7` (`0xFADE7172`) — binary **ASN.1 DER** container (`0x70` / `0xB0` with sorted keys) expected by modern iOS 15–18+.
   * Menu `21 → 4` supports batch Ad-Hoc signing of all `.dylib`, `.framework`, and `.appex` binaries inside `.app` with symlink skipping and `realpath` deduplication so framework binaries are never signed twice.
   * `21 → 4` also offers a **single binary** mode and a **full bundle** mode (see [Signing Modes](#-full-bundle-ad-hoc-signing-mini-ldid--special-slots)).

-----

## 🖥️ Desktop Reverse Engineering Interop: IDA, Binary Ninja, Ghidra & Frida

IPA Patcher Lite serves as a rapid on-device mobile triage scout. Annotations made on your iPhone can be exported directly into desktop reverse engineering suites:

```text
  [ iPhone / iPad: IPA Patcher Lite ]
                  │
  ├── bv.rename(va, "checkLicense")
  ├── bv.comment(va, "Lifting DRM check")
  ├── bv.analyze_types(1000)
  └── bv.save_db()  ──→  Saves to BNDB_Cache/
                  │
        ┌─────────┴─────────┐
        ▼                   ▼
 [ Desktop Exporters ]  [ Frida Hook Generator ]
  ├── export_ida_py()    └── gen_frida_hook(target)
  ├── export_binja_py()
  └── export_ghidra_py()
```

### 1. Exporters API

Run inside the Python Console (`15 → 7 → 9`):

- **`bv.export_ida_py()`** — generates an IDA Pro Python script applying all user renames via `idc.set_name()` and comments/inferred types via `idc.set_cmt()`. Run via **File → Script file...** (`Alt + F7`) in IDA.
- **`bv.export_binja_py()`** — generates a Binary Ninja Python script using `bv.define_user_symbol()` and `func.set_comment_at()` / `bv.set_comment_at()`, triggering `bv.update_analysis()`. Run via **File → Run Script...** or paste into the Binary Ninja console.
- **`bv.export_ghidra_py()`** — generates a Ghidra script mapping labels via `st.createLabel()` and comments via `listing.setComment()`. Run via the Ghidra Script Manager.
- **`bv.gen_frida_hook(target)`** — generates a ready-to-use Frida JavaScript snippet:
  - For Objective-C methods: attaches to `method.implementation` using `ObjC.classes[...]['...']`.
  - For native C/C++ functions: computes the relative offset from `__TEXT` and attaches via `Process.getModuleByName(...).base.add(...)`.

-----

## 🗜️ Zstandard & Archive Extraction

Ready for modern Rootless tweak packages:

- **`.deb` extraction** — built-in `ar` container parser opens packages without external binaries.
- **`.zst` support** — `core/zstd_lite.py` decompresses `data.tar.zst` and `control.tar.zst` in pure Python (full RFC 8878 implementation: FSE, Huffman, dictionaries, sliding window, and `XXH64` checksum verification) with no subprocesses, bypassing iOS sandbox restrictions.
- **System libarchive** — on iOS/iPadOS, native `/usr/lib/libarchive.2.dylib` via `ctypes` handles LZMA and XZ when `_lzma` is absent.
- **Zip Slip protection** — all archive paths are validated via `realpath` and `os.sep` boundary checks; symlinks are resolved safely.

-----

## 🧩 Substrate Manager: Custom Substrate & ElleKit

Since v1.1.6+, obsolete or sandbox-incompatible substrates (libhooker, roothide, TweakInject, pspawn) were removed to avoid broken dependencies, while keeping the architecture open to **ElleKit**, **Jailed Substrate**, and **any custom substrate you want to test**.

**Menu option 11 (Substrate Manager):**

- Scans `assets/` and lists all available `.dylib` substrates for numbered selection.
- **Option `i` (Import):** accepts any `.dylib`, `.deb`, `.zip`, or `.zst` (e.g., `ellekit.deb`, `libellekit.dylib`, or your own custom hooking library), extracts archives with symlink resolution, lets you pick the `.dylib` (if multiple exist), saves it into `assets/`, and installs it into `.app` as **`sb.dylib`**.
- **Option `n` (No substrate):** disables substrate injection — essential for standalone tweaks like YTLite or BHTwitter.
- **Option `d` (Delete):** removes an existing `sb.dylib` from `.app`.

**Auto-adaptation & safety guards:**

- During tweak injection (`core/substrate.py`), references to `CydiaSubstrate`, `libsubstrate.dylib`, and `libellekit.dylib` (both rootful and `/var/jb/...`) are automatically rewritten to `@executable_path/sb.dylib` so tweaks run on top of whichever substrate you selected.
- Prompts before overwriting an existing `sb.dylib` inside `.app`.
- When switching to "No substrate", offers to delete any leftover `sb.dylib` from the bundle.

-----

## 🔐 Entitlements

Menu option `13` generates `entitlements.plist` inside `.app`:

- **Team ID** is automatically extracted from `embedded.mobileprovision` (`ApplicationIdentifierPrefix`) or **extracted from the binary itself** (`LC_CODE_SIGNATURE` → `extract_entitlements_from_binary`). Falls back to `TEAMID12345` placeholder if neither is present (replaced upon signing).
- Always sets `application-identifier` and `com.apple.developer.team-identifier`.
- Strips potentially conflicting keys (`application-groups`, `associated-domains`, `ubiquity-kvstore-identifier`, `icloud-container-identifiers`) inherited from original bundles; updates `keychain-access-groups`.
- **Available for any Apple ID:**
  - `get-task-allow` — required for JIT / tweak debugging / emulators.
  - Extended Virtual Memory (`com.apple.developer.kernel.extended-virtual-addressing`) — lifts RAM limits for heavy games/mods.
- **Paid Apple ID ($99) only:**
  - Push Notifications (`aps-environment`).
  - Associated Domains (Universal Links).
  - iCloud (`icloud-container-identifiers`, `icloud-services`).
- **For `.tipa`**, TrollStore flags are merged automatically:
  - `com.apple.developer.kernel.extended-virtual-addressing: true`
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`

-----

## 🛠️ Advanced Patches

Menu option `14` (`advanced_patches.py`) inspects what patches apply to the current package (`check_patch_availability`):

| Patch | Availability Condition | Effect |
| :--- | :--- | :--- |
| Lower iOS version | `MinimumOSVersion` exists | Updates `MinimumOSVersion` in main `Info.plist`, all `PlugIns/*.appex`, **and updates `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS` inside all Mach-O binaries** |
| Remove device restrictions | `UISupportedDevices` exists | Removes `UISupportedDevices` key completely |
| Remove plugins | `PlugIns/` folder exists | Deletes `PlugIns/` completely (useful for free Apple IDs with the 3 App ID limit) |
| Remove Apple Watch | `Watch/` or `WatchPlugIns/` exists | Deletes Watch directories |
| Remove URL schemes | `CFBundleURLTypes` exists | Removes custom URL schemes — handy when cloning apps |
| White icon fix | `CFBundleIcons`, `CFBundleIcons~ipad`, or `CFBundleIconName` exists | Removes those keys so iOS loads loose icon files instead of `Assets.car` |

-----

## 🧬 Deep Bundle ID / Version Replacement

Beyond `Info.plist`, changing Bundle ID or version (options `2` and `4`, as well as JSON/plist editors) offers **deep replacement** via `deep_patch_string_in_bundle`:

- Walks all files in `.app`, skipping media, fonts, compiled storyboards (`.nib`, `.storyboardc`), `.car`, as well as `Info.plist`, `entitlements.plist`, and `embedded.mobileprovision`.
- Mach-O binaries are patched via `patch_strings.py` (safe in-place `\x00`-padded replacement via `mmap` without shifting offsets); exact replacement counts are logged per file.
- Plain text and engine files (`.json`, `.xml`, `.js`, `.txt`, `.html`, `.css`, `.yaml`, `.plist`, `.strings`, Unity `global-metadata.dat`, etc.) are patched directly (no null padding on plain text configs); file size cap is **200 MB**.
- **Limitation:** the new string must not exceed the old string's UTF-8 byte length, otherwise binaries and non-text files are skipped (plain text configs and `Info.plist` are still updated).
- Bundle ID is also cascaded into `Info.plist` of all `PlugIns/*.appex` and `Watch/*.app`.

-----

## 🔧 Hex Patcher, ARM64 Disassembler, Recon & XREFs

Menu option `15` launches the built-in interactive Hex Editor and ARM64 Reverse Engineering toolkit (`hex_patcher/`), allowing you to search, disassemble, and patch bytes, strings, and ARM64 instructions right on your phone without rebuilding or needing a PC.

All files inside `.app` (main executable, `Assets.car`, frameworks, etc.) are accessible. Features:

- **Interactive folder browser & search (`15 → 3. Other file`):** `_browse_app_files()` replaces the flat file dump with hierarchical directory navigation styled like `file_explorer`: shows `[DIR]` item counts, `[Mach-O]`, `[Text]`, and `[Database]` tags with sizes, supports recursive search (`s`) by substring or glob pattern (`*.dylib`, `*.plist`, `SwiftTerm`), result clearing (`c`), parent navigation (`..` / `0`), `is_safe_path` sandboxing, and broken-symlink guards (zero circular imports, reuses `fe_br_*` locale keys).
- **Mobile 16-byte grid** — addresses and hex columns fit cleanly on an iPhone screen in a-Shell mini without line wrapping.
- **Semantic card dump** — scans binaries for meaningful ASCII strings, renders them as neat cards showing available trailing `\x00` bytes, supports live text filtering (`s`), and lets you edit strings in place.
- **Match highlighting** — uses `console.set_color()` in Pythonista 3 and ANSI escape sequences in standard terminals; highlights matches in green in both HEX and ASCII columns.
- **File dump viewer** — paginated navigation with configurable step and row count, jump to offset (`o`), jump to HEX (`h`), jump to row (`g`), and in-dump HEX search & highlight (`f` / `c`); files >10 MB preview the first 10 MB for fast browsing.
- **Search** — strict HEX, exact text, case-insensitive text, and wildcard/nibble masks (`?`, `*`, `F?`, `?3` optimized by longest fixed sub-pattern in `MaskSearcher`); saved offsets can be reused directly for editing.
- **Full string context** — resolves C-string boundaries around matches and prints `[Text context]: "Full string"`.
- **Smart full-string editing** — when matching a substring of a longer phrase, offers to edit the entire string with automatic space calculation and `\x00` padding (including batch editing of each matched full string one by one).
- **Search & Replace** — HEX or text (case-sensitive and case-insensitive), replacing all or selected match numbers/ranges.
- **Edit at offset** — overwrite bytes at any hex/decimal offset with live HEX & ASCII preview.
- **`VA ↔ Offset` calculator** — converts Virtual Addresses to File Offsets and vice versa across Mach-O segments (`MachOAnalyzer`).
- **Extended ARM64 Quick Patcher** — ready-to-use ARM64 instruction presets and encoders (by `VA` or `Offset`):
  - `RET` (`C0 03 5F D6`), `NOP` (`1F 20 03 D5`)
  - `RETURN TRUE (1)`, `RETURN FALSE (0)`
  - `RETURN INT32` (`MOVZ/MOVN/MOVK W0 + RET`)
  - **`RETURN INT64`** (`MOVZ/MOVN/MOVK X0 + RET`)
  - **`RETURN FLOAT32`** / **`RETURN FLOAT64`** (`FMOV S0, W0 + RET` / `FMOV D0, X0 + RET`)
  - **`BRANCH B <target_VA>`** — encodes an unconditional relative `B imm26` branch to the target VA.
- **Expanded Pure-Python ARM64 Disassembler (`arm64_disasm.py`):**
  - Core AArch64 integer & control flow: `B`/`BL`/`B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ`/`BR`/`BLR`/`RET`/`RETAA`/`RETAB`, `ADRP`/`ADR`, `MOV`/`MOVZ`/`MOVN`/`MOVK`, logical bitmask immediates (`AND`/`ORR`/`EOR`/`TST`), bitfields (`SBFM`/`UBFM`/`BFM`, `LSL`/`LSR`/`ASR`, `UXTB`/`UXTH`/`SXTB`/`SXTH`/`SXTW`, `UBFX`/`SBFX`/`BFI`), `ADD`/`SUB`/`CMP`/`CMN`, `MUL`/`MNEG`/`MADD`/`MSUB`/`UDIV`/`SDIV`, `CSEL`/`CSINC`/`CSINV`/`CSNEG`/`CSET`/`CSETM`, `SVC`/`BRK`/`NOP`, `STP`/`LDP` pairs — all without `capstone` or external dependencies.
  - **FP/SIMD memory & non-temporal pairs:** `LDUR`/`STUR` and pre/post-index `LDR`/`STR` for `B`/`H`/`S`/`D`/`Q` (`0x3B200000`), register-offset & literal loads, plus `LDNP`/`STNP` (GPR & FP).
  - **Scalar FP arithmetic & conversions:** `FMOV`, `FCMP`, `FADD`, `FSUB`, `FMUL`, `FDIV`, `FMAX`/`FMIN`, `FMAXNM`/`FMINNM`, `FNMUL`, `FABS`, `FNEG`, `FSQRT`, `FCVT`, `FRINTN`/`P`/`M`/`Z`/`A`/`X`/`I`, `FMADD`/`FMSUB`/`FNMADD`/`FNMSUB`, `FCSEL`, and FP↔Int conversions (`SCVTF`/`UCVTF`, `FCVTZS`/`FCVTZU`, `FCVTNS`/`NU`, `FCVTPS`/`PU`, `FCVTMS`/`MU`, `FCVTAS`/`AU`).
  - **Full SIMD / NEON vector decoding:**
      - Vector arithmetic: `FADD`, `FSUB`, `FMUL`, `FDIV`, `FMLA`, `FMLS`, `FCMEQ`, `FCMGE`, `FCMGT`.
      - Vector integer & logic: `ADD`, `SUB`, `MUL`, `AND`, `ORR`, `EOR`, `BIC`, `ORN`, `BSL`, `BIT`, `BIF`.
      - Vector structural manipulation: `DUP` (element/general), `INS`, `UMOV`, `SMOV`, `MOVI`, vector `FMOV`.
      - Two-register vector operations: `CNT`, `NOT`, `ABS`, `NEG`, `FABS`, `FNEG`, `FSQRT`, `REV64`, `REV32`, `REV16`.
  - **Conditional compare:** `CCMP` / `CCMN` (immediate & register).
  - **Variable shifts & 64-bit widening/high multiply:** `LSL`/`LSR`/`ASR`/`ROR` (register shifts), `SMADDL`/`SMSUBL`/`SMULL`/`SMNEGL`, `UMADDL`/`UMSUBL`/`UMULL`/`UMNEGL`, `SMULH`/`UMULH`.
  - **Bit manipulation & extract:** `CLZ`, `CLS`, `RBIT`, `REV`, `REV16`, `REV32`, `EXTR`, `ROR` (immediate).
  - **`arm64e` PAC, barriers & TLS:** `PACIBSP`/`PACIASP`/`AUTIBSP`/`AUTIASP`/`BTI`, `BRAA`/`BRAB`/`BLRAA`/`BLRAB`, `BRAAZ`/`BRABZ`/`BLRAAZ`/`BLRABZ`, `PACIA`/`IB`/`DA`/`DB`, `AUTIA`/`IB`/`DA`/`DB`, `PACIZA`/`IZB`/`DZA`/`DZB`, `AUTIZA`/`IZB`/`DZA`/`DZB`, `XPACI`/`XPACD`, `DSB`/`DMB`/`ISB`, and `MRS TPIDRRO_EL0` / `TPIDR_EL0`.
  - Tracks `ADRP + ADD` and `ADRP + LDR` pairs automatically, annotating strings (`__cstring`, `__objc_classname`, **`__objc_methname`**), `@selector(...)`, `class:...`, `__cfstring`, `ivar:Class->name`, `got:...`, and demangled symbol names (`LC_SYMTAB`, `__stubs`, `__got`).
  - Supports jumping to any `VA`/`Offset` (`g`) and applying ARM64 patches directly from the disassembly view (`a [VA/Off]`).
- **Upgraded Pure-Python C++ & Swift 5 Demangler (`demangler.py`):**
  - Automatically demangles C++ (`_Z...`, `__Z...`) and Swift (`_$s...`, `$s...`, `_$S...`) symbols into human-readable signatures without `c++filt` or a compiler.
  - **Itanium C++ ABI (`_CppParser`):** properly demangles top-level `std::...` (`_ZSt9terminatev` → `std::terminate()`), maintains accurate `self.subs` substitution indexing for template instantiations (`I...E`) and compound types (`P`/`R`/`O`/`K`/`V`/`r`/`A`/`F`) so `libc++` symbols (`std::__1::basic_string<...>`, `std::__1::vector<...>`) resolve cleanly, supports `vtable for` (`_ZTV`), `VTT for` (`_ZTT`), `typeinfo for` (`_ZTI`), `typeinfo name for` (`_ZTS`), `guard variable for` (`_ZGV`), non-virtual thunks (`Th..._`), function pointers (`PF...E`), arrays (`A..._`), template params (`T_`/`T0_`), return types on function templates, and extended builtins (`__int128`, `char16_t`, `char32_t`, `char8_t`, `_Float16`).
  - **Swift 5 (`_SwiftParser`):** separates entity path, parameter labels, and recursive type parsing (so types like `Foundation.URL` never leak into method names); supports Swift 5 numeric substitutions (`S_`, `S0_`, `S1_`), `So`/`s` prefixes, generic wrappers (`[T]`, `[K: V]`, `Set<T>`, `UnsafePointer<T>`, `Optional` `?`, `Type<T>`), metadata tags (`Ma`, `Mn`, `Mm`, `Mc`, `Mp`, `WV`, `WZ`, `au`), plus `throws` (`K`) and `async` (`Ya`/`Tu`).
- **Symbol & String Recon (`Recon`):**
  - Extracts and filters entries from `LC_SYMTAB`, `__stubs`/`__got` (including `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY` bind opcodes, and `ADRP+LDR` stub trampoline decoding), `__objc_classname`, **`__objc_methname`** (fixed from `__objc_methnames` with backward compatibility), and `__cstring`.
  - Direct commands in results: **`x <num>`** (find XREFs), **`d <num>`** (open in ARM64 disassembler), and **`p <num>`** (quick ARM64 patch).
- **Cross-Reference Scanner (`XREFs` — `find_xrefs_to_va`):**
  - Accessible from `Recon` (`x <num>`) or directly by arbitrary `VA` in submenu `8 → 6`.
  - Finds direct `__text` references (`ADRP+ADD`, `ADRP+LDR`, `ADR`, `B`, `BL`, `B.cond`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, `LDR literal`) and **indirect 2-hop references** through `__objc_selrefs`, `__objc_classrefs`, `__objc_superrefs`, `__cfstring`, `__got`, `__auth_got`, `__la_symbol_ptr`, and `__nl_symbol_ptr` (including `LC_DYLD_CHAINED_FIXUPS` on iOS 15+).
  - Resolves the enclosing function from `LC_SYMTAB` and lets you jump straight into disassembler (`d <num>`) or patch (`p <num>`).
- **Offset list** — all found matches are numbered for quick jumping.
- **Transaction Undo Log (`undo_log.json`)** — step-by-step rollback (safe verified or forced, up to 100 transactions).
- **JSON Patch Import/Export** — save and reapply patch sets across different app versions (`hex_patcher/JSON_Patches/`).

**`hex_patcher/` module layout:**

- `core/` — wildcard patching engine, transaction log (undo), exceptions, data types.
- `analyzers/` — Mach-O analyzer (`MachOAnalyzer`: VA↔Offset, symbols, `__stubs`/`__got` with Chained Fixups & dyld bind opcodes, `__objc_classlist` + ivars, **`__objc_methname`**, `__swift5_types`, ObjC/CSTR, XREFs), expanded Pure-Python ARM64/`arm64e` disassembler (`Arm64Disassembler`), upgraded C++/Swift 5 demangler (`demangler.py`), and search algorithms (`MaskSearcher`).
- `scripting/` — scripting engine & analysis API (`BinaryView` with `.bndb` cache & `@selector(...)` resolver, `Function`, `BasicBlock`, `AppBundle`, `MicroDecompiler` for `Micro-IL`/`Pseudo-C` & tabbed `Graph`/`Pseudo-C` `render_cfg_html`, ARM64 assembler, REPL, and `.py` plugin runner).
- `managers/` — backup management and undo history (`undo_log.json`).
- `utils/` — hex dump and conversion utilities.
- `interactive.py` — interactive console UI (folder browser & search, VA helper, ARM64 patches, disassembler, Recon, XREFs, Python console, and plugins).
- `json_patcher.py` & `JSON_Patches/` — JSON patch set serialization and storage.

All edits apply directly inside the temporary build workspace. Using the Hex Patcher (or `BinaryView` REPL/plugins) sets `hex_patcher_used`, appending `_patched` to the final IPA/TIPA filename even if nothing else was changed. On exit, `undo_log.json` and `Temp_ipa/` are automatically removed.

-----

## 🐍 Python Console, BinaryView API, CFG, Pseudo-C & Plugins

Inside the Hex Editor (`15 → 7`), options **9 (`Python Console`)** and **10 (`Run Python Script`)** provide a built-in scripting engine and decompiler inspired by **Binary Ninja** (`hex_patcher/scripting/binary_view.py` and `decompiler.py`).

### Object Model & API

- **`bv` (`BinaryView`):**
  - `bv.functions()` — indexes all function start addresses from `LC_FUNCTION_STARTS` (ULEB128).
  - `bv.func_at(target)` — returns a `Function` object by `VA`, user rename, symbol name, ObjC method (`'-[Class method]'`), selector, or string.
  - `bv.classes(filter)` / `bv.methods(filter)` — parses `__objc_classlist`: classes, superclasses, `ivars` (names, types, offset VAs), instance (`-`) and class (`+`) methods, supporting modern relative method lists (`0x80000000` with fixed `__objc_methname` matching) and `IMP` addresses.
  - `bv.swift_types(filter)` — parses `__swift5_types`: extracts Swift types (`class`, `struct`, `enum`) and their field names (zero external dependencies).
  - `bv.symbols(filter)` / `bv.strings(filter)` (including `METH` from `__objc_methname`, `CLASS`, `CSTR`) / `bv.find(hex_or_mask)`.
  - **`bv.xrefs(target)`** — natively supports **`@selector("...")` / `@selector(...)`** (resolves through `__objc_methname` with fallback to `__objc_selrefs` in `_va_comments`), as well as numeric `VA`, symbols, strings, and method implementation addresses.
  - `bv.disasm(target, count=20)` — quick disassembly with annotations and labels.
  - `bv.read(va, size)` / `bv.write(va, data)` / `bv.undo()`.
  - `bv.va_to_offset(va)` / `bv.offset_to_va(offset)`.
  - **`bv.asm(va, code_str)` and `bv.patch_asm(va, code_str)`** — built-in ARM64 assembler (supports `NOP`, `RET`, `BRK`, `BR`/`BLR`, `B`/`BL`/`B.<cond>` with absolute or `+`/`-` relative targets, `CBZ`/`CBNZ`, `MOV`, `ADD`/`ADDS`/`SUB`/`SUBS`, `CMP`/`CMN`, `FMOV`, `LDR`/`STR`/`LDRB`/`STRB`/`LDRH`/`STRH`; multiple statements separated by `;` or newlines).
  - **SQLite `.bndb` Analysis Cache (`BNDB_Cache/`):**
    - `bv.save_db()` / `bv.clear_db()` — saves/clears cached symbols, strings, ObjC classes, Swift types, inferred return types, and user edits on disk for instant reloading.
    - `bv.rename(target, new_name)` / `bv.comment(target, text)` — persistently renames functions/addresses and attaches comments stored in `.bndb`.
    - `bv.analyze_types(limit=300)` — runs interprocedural return-type propagation across indexed functions to enrich call-site typing during decompilation.
    - `bv.analyze_types(limit, rounds)` — iterative callgraph-driven type analysis.
  - **Desktop exporters & Frida:** `bv.export_ida_py()`, `bv.export_binja_py()`, `bv.export_ghidra_py()`, `bv.gen_frida_hook(target)`.
- **`Function` & `BasicBlock` (`decompiler.py`):**
  - `fn.cfg()` — builds the Control Flow Graph (including conditional branches and `switch`/jump-tables), splits the function into `BasicBlock` nodes with `preds` and `succs` edges, and prints the graph to console.
  - `fn.il(hide_arc=True)` — prints **SSA Micro-IL**: Static Single Assignment intermediate representation with `phi` nodes, liveness analysis, expression folding, and optional ARC noise suppression (`_objc_retain*`, `_objc_release`, `_objc_autorelease*`).
  - `fn.pseudo(structured=True, hide_arc=True)` — **structured SSA decompiler to Pseudo-C / Pseudo-ObjC**: computes RPO, dominators, post-dominators (`ipdom`), and natural loops; structures control flow into `if / else`, `while`, `continue` / `break`, and `switch / case` (via recovered jump-tables), protects internal `B` jumps from being misclassified as `tailcall` when blocks have user comments/renames, propagates FP struct/scalar return values (`CGRect`, `CGSize`, `CGPoint`, `UIEdgeInsets`, `double`, `float`) via `D0–D3`/`S0` across `BL` calls (fixing empty slots like `setContentSize:{d0, d1}` and `initWithFrame:{d0, d1, d2, d3}`), uses word-boundary (`\b`) checks in `_emit_parallel_copies()`, recovers stack variables (`var_X`, `fp_var_X`), collapses `objc_msgSend` / `objc_msgSend$` calls into `[receiver sel:arg]`, propagates ObjC `ivar` & return types, and folds 64-bit `MOVZ+MOVK` constants (detecting inline ASCII strings). Setting `structured=False` outputs linear code with `goto loc_...`.
  - `fn.graph_html(out_path=None, structured=True, hide_arc=True)` — exports a standalone **interactive HTML/SVG viewer** in dark mode with:
    - **`[ Graph ]` / `[ Pseudo-C ]` tab switcher** in the top bar (also toggled via **`Tab`**, **`Space`**, or **`F5`**);
    - layered SVG CFG with color-coded Bezier edges (green/red branches, orange loop back-edges, blue fallthrough), touch-friendly zoom controls (`-`, `Fit`, `+`, `100%`), and **mouse drag-to-pan**;
    - **click-to-copy VA** on any instruction line or `loc_0x...` block header with toast feedback;
    - syntax-highlighted **Pseudo-C view** (via shared `get_pseudo_lines()`) with line numbers and a **`Copy`** button (with `file://` WebView fallback);
    - automatic fullscreen `ui.WebView` presentation in Pythonista.
- **`app` (`AppBundle`):**
  - `app.plist`, `app.save_plist(data)`, `app.adhoc_sign()` (batch Ad-Hoc signing of all Mach-Os inside `.app`).

### Python Console Examples (Option `9`)

```python
>>> bv.classes('MWPhotoBrowser')
>>> bv.swift_types('User')
>>> bv.methods('viewDidLoad')[:10]
>>> bv.strings('actionButtonPressed:')
>>> bv.xrefs('@selector("actionButtonPressed:")')
>>> bv.xrefs('@selector(setBackgroundColor:)')
>>> [s for s in bv.symbols() if s['name'].startswith(('__Z', '_Z'))][:10]
>>> [s for s in bv.symbols() if s['name'].startswith(('_$s', '$s', '_$S', '$S'))][:10]
>>> bv.analyze_types(300)
>>> bv.analyze_types(1000)
>>> bv.export_ida_py()
>>> bv.export_binja_py()
>>> bv.export_ghidra_py()
>>> bv.gen_frida_hook('-[MWPhotoBrowser viewDidLoad]')
>>> bv.func_at('-[MWPhotoBrowser frameForPagingScrollView]').cfg()
>>> bv.func_at('-[MWPhotoBrowser viewDidLoad]').il()
>>> bv.func_at('-[MWPhotoBrowser viewDidLoad]').pseudo()
>>> bv.func_at('-[MWPhotoBrowser viewDidLoad]').graph_html()
>>> bv.rename(0x100005740, 'myPhotoBrowserInit'); bv.comment(0x100005798, 'delegate check')
>>> bv.save_db()
>>> bv.xrefs('objc_msgSend')[:5]
>>> bv.patch_asm(0x100400000, 'MOV W0, #1; RET')
>>> bv.undo()
```

> **Note:** After upgrading from an older version with an existing `.bndb` cache, refresh the cache once so `METH` strings from `__objc_methname` and updated C++/Swift demangled names are indexed. To preserve your `rename()` and `comment()` annotations, run:
> ```python
> bv._strings_cache = None; bv._classes_cache = None; bv._symbols_cache = None; bv._va_comments = {}; bv._va_labels = {}; bv.save_db()
> ```
> Or call `bv.clear_db()` for a full reset.

Built-in REPL helpers include `scripts()` (list plugins), `run_script('name.py')`, and `reload()` (clear module cache during plugin development in Pythonista).

### Plugins (`.py` Scripts — Option `10`)

Custom automation and analysis scripts can be placed in `~/Documents/IPA_Workspace/Scripts/*.py` (or picked from anywhere via the file dialog). When executed, plugins automatically receive `bv`, `app`, `BinaryView`, and `color_print` in their namespace.

-----

## 📁 File Manager

Menu option `8` opens an interactive file manager (`file_explorer/`) for the unpacked `.app` bundle:

- **Sandbox guard** — prevents navigating outside the `.app` directory.
- **Directory browsing** — shows item counts for subdirectories.
- **Wildcard search** — find files anywhere in `.app` (e.g., `*.plist`, `*.dylib`, `*.sqlite`, `*.json`, `Info`).
- **File type detection** — folders (`[DIR]`), Mach-O binaries (`[Mach-O]`), text/configs (`[Text]`), SQLite databases (`[Database]`), binary files.
- **Mach-O Binary Tools (`Mach-O Tools`, options 1–11):**
  - List dependencies (`LC_LOAD_DYLIB`).
  - Batch/single dependency path editing (`@executable_path/`, `@loader_path/`, `@rpath/`).
  - Add new dependencies with selectable command type (`LOAD`, `WEAK`, `REEXPORT`, `UPWARD`).
  - **Weaken dependencies (WEAK, `LC_LOAD_WEAK_DYLIB`).**
  - **Manage `LC_RPATH` (view & add).**
  - **Remove ASLR (`MH_PIE`, 32-bit guard), Strip signature (`LC_CODE_SIGNATURE`), and Ad-Hoc sign (SHA-256).**
  - Restore from backups.
  - **Auto-rollback** — immediately restores the backup if a binary fails Mach-O validation after patching.
  - File summary (size, architectures, dependency count, `LC_RPATH`, ASLR & signature status).
- **File Editing:**
  - `Info.plist` & other plists — interactive key-value editor (strings, ints, floats, bools, arrays, dicts) or raw XML text mode.
  - JSON — auto-detects encoding (`utf-8`, `cp1251`, `latin-1`, `cp866`), validates syntax before saving, auto-formats.
  - Text files — edit via temp file or Pythonista's built-in editor.
  - SQLite databases (`.db`, `.sqlite`, `.sqlite3`).
  - Any binary file — open in Hex Editor.
- **Backups** — created automatically before edits with local restoration for databases (automatically removing `-wal`/`-shm`/`-journal`), configs, and files (retains last 5 versions).
- **Content Viewer** — auto-detects text encodings or renders a clean HEX dump for binaries.

-----

## 🗄️ SQLite Database Editor

Interactive management of SQLite database files (`.db`, `.sqlite`, `.sqlite3`) right inside the `.app` bundle (`file_explorer/sqlite_tools.py`). Built on Python's standard `sqlite3` module with zero external dependencies — ideal for tweaking local settings, game save/config data, and caches.

**Capabilities:**

- **Automatic schema inspection** — lists tables (including `sqlite_sequence` and hidden system tables via `s`) with row counts; detects `VIEW`s and `WITHOUT ROWID` tables.
- **Edit `sqlite_master` (`m`)** — enables `PRAGMA writable_schema = ON` to inspect/modify schemas, DDL, and triggers.
- **Paginated table viewer** — toggle between vertical record cards and horizontal ASCII grids (`v`).
- **Cell-level editing** by record number with automatic type inference (`NULL`, `int`, `float`, strings).
- **Custom SQL execution** — run `SELECT`, `UPDATE`, `DELETE`, or any SQL query.
- **Auto-backup** before any database modification.
- **Built-in rollback (`r`)** — restore a backup directly from the database menu (cleaning `-wal`, `-shm`, `-journal`).
- **Auto WAL checkpoint** — flushes changes into the main file on exit (`PRAGMA wal_checkpoint(TRUNCATE)`).

**How to use:**

1. Select option `8` (File Manager) from the main menu.
2. Navigate to a `.db` / `.sqlite` / `.sqlite3` file (or search `*.sqlite`).
3. Choose the SQLite database editor option.
4. Pick a table, edit cells or execute SQL queries.
5. If anything goes wrong — restore from backup and keep going.

> Modified databases are packed into the final `.ipa` / `.tipa` during build (option `9`).

-----

## 🩻 Binary Thinning

Menu option `16` inspects FAT and FAT64 binaries and strips legacy 32-bit architectures (ARMv7, ARMv7s), leaving only 64-bit slices (ARM64/ARM64e). This shrinks binary size and frees Mach-O header space for tweak injection.

**How it works:**

1. Checks whether the binary is FAT (universal); properly reads FAT64 (`FAT_MAGIC_64`).
2. Lists all architectures (`cputype_12` = ARMv7, `arm64` = ARM64).
3. If 32-bit slices are present — offers to strip them.
4. Creates a backup (`.bak_thin`) before modifying.
5. Thins the binary via `thin_binary_to_arm64`.
6. Displays freed disk space and remaining architectures.

**Note:** thinned binaries will no longer run on 32-bit devices (iPhone 5 and older).

-----

## 🔄 Backup Restoration

The script automatically backs up modified files to `~/Documents/IPA_Workspace/Backups/` and trims older copies to save space. Restoration is available in three places:

**In the Main Menu (option 17):**

1. **Restore `Info.plist`** — from the backup taken upon entering the edit menu (`Backups_info_plist/`).
2. **Restore binaries** — from `.bak` and `.bak_thin` / `.bak_macho` / `.bak_tweakrm` backups created during Mach-O edits, tweak removal, or thinning.
3. **Pick a specific backup** — choose an individual backup to restore.
4. **Restore all backups** — batch-restore all detected binary backups.

**In File Manager:** local restoration of databases, configs, and files, plus quick rollback inside the SQLite editor.

**In Hex Patcher:** step-by-step byte-level rollback via the transaction log (`undo_log.json`).

-----

## 🌐 Web Transfer (Wi-Fi File Transfer)

`web_transfer.py` is a built-in secure multi-threaded HTTP/1.1 server for transferring large files (`.ipa`, `.tipa`, `.zip`, `.deb`, `.dylib`) from PC to iPhone/iPad over local Wi-Fi without cables or AirDrop:

- **Up to 5 GB file uploads** using buffered streaming I/O (`memoryview` + `readinto1`, 4 MB write buffer) and smoothed MB/s speed reporting.
- **Seamless patcher integration:** uploaded files land in `~/Documents/IPA_Patcher_Files/`, where the file picker in `main.py` detects them immediately (includes list & wipe options in the menu).
- **Security hardening:** 6-digit rotating PIN verified with `secrets.compare_digest` (timing-attack safe), brute-force protection with IP banning (10-minute ban after 5 failed attempts saved to `~/Documents/IPA_Patcher_Logs/blacklist.json`), connection limit (`MAX_CONNECTIONS = 10`), rate limiting (`60 req/min`), Directory Traversal protection, and CSP / XSS headers.
- **Background keep-alive & logging:** Pythonista background retention (`background.keep_alive()`, `idle_timer` disable), custom port selection, separate upload logs (`web_transfer.log`) and security audit logs (`audit.log` with IP masking) in `~/Documents/IPA_Patcher_Logs/`.
- **Bilingual Web UI (EN/RU)** with an instant switcher right on the login and upload pages.

-----

## 🛡️ Security & Resilience

- **Path traversal / Zip Slip protection** — all archive extraction paths (`.ipa`, `.tipa`, `.zip`, `.tar`, `.deb`, etc.) are verified against the destination via `realpath` and `os.sep` boundary checks.
- **Strict Mach-O parsing** — caps `ncmds` (≤1000), `cmdsize` (≤4096 bytes), and FAT slice count (1–20) to avoid hangs/crashes on corrupted binaries.
- **Header space verification** — calculates available padding before the first section (`min_section_offset`) to prevent overwriting code when injecting load commands.
- **ASLR removal safety guard** — `MH_PIE` stripping is strictly blocked on 64-bit and universal (32+64) binaries.
- **FAT64 support** — full parsing, thinning, signature stripping, and Ad-Hoc signing for 64-bit universal binaries.
- **Symlink safety & deduplication** — batch Strip/Ad-Hoc operations and Hex Patcher file browsing skip symlinks and deduplicate by `os.path.realpath`.
- **Alignment preservation** — maintains 8-byte Mach-O load command alignment during path patching and 16 KB `__LINKEDIT` alignment for ARM64.
- **iOS Jetsam (OOM) protection** — 1 MB streaming ZIP reads/writes, adaptive delays for large IPAs (>100 MB / >500 MB / >1 GB), and `mmap` searching/patching without loading entire binaries into RAM.
- **Safe `mmap` handling** — context managers ensure file descriptors and mappings are properly released.
- **Encrypted IPA guard** — inspects `cryptid` and blocks tweak injection on FairPlay-encrypted binaries.
- **Suspicious dylib call scanner** — checks tweaks for `system`, `popen`, `exec*`, `fork`, `ptrace`, `task_for_pid`, `mach_vm_allocate`.
- **False-positive filtering** — `_is_ascii_context` heuristic prevents false alarms on random ARM64 instruction bytes.
- **Pre-injection dylib header check** — rejects 32-bit dylibs and files without a valid ARM64/ARM64e slice.
- **Safe plist recovery** — `save_plist_safe` & `load_plist_safe` handle malformed XML/bplist files gracefully.
- **JSON validation** — checks JSON syntax before writing edits back to disk.
- **Auto-backup for SQLite & files** — backups are always created before modifications.
- **Filename sanitization** — prevents path escapes via `../` or absolute paths.
- **Strict y/n input & disk check** — accepts only explicit yes/no inputs; `check_disk_space()` verifies sufficient free space.
- **200 MB deep-patch cap** — avoids memory exhaustion on giant asset files.
- **Backups, undo & auto-rollback** — across Hex Patcher, File Manager, and SQLite Editor.
- **Substrate overwrite guards** — asks confirmation before replacing an existing `sb.dylib`.
- **Automatic temp cleanup** — `Temp_ipa/` (or `./tmp`) and `undo_log.json` are cleaned up in `finally` blocks even on error or interrupt.
- **Smart file discovery** — prioritizes `~/Documents/tmp` and `~/Documents/IPA_Patcher_Files` to avoid system `/tmp` permission errors.

-----

## 🔬 Mach-O Internals

All binary parsing and patching is implemented manually via `struct` with zero third-party dependencies:

- **`is_macho_binary`** — identifies Mach-O/FAT files by magic bytes (`MH_MAGIC_64`, `MH_CIGAM_64`, `MH_MAGIC_32`, `MH_CIGAM_32`, `FAT_MAGIC`, `FAT_CIGAM`, `FAT_MAGIC_64`, `FAT_CIGAM_64`).
- **`get_binary_bitness` / `list_all_archs` / `get_macho_summary`** — inspects bitness (32-bit, 64-bit, FAT), architectures, `LC_RPATH`, dependency count, ASLR flag, and code signature presence.
- **`inject_lc_load_dylib`** — appends load commands (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`, `LC_LOAD_UPWARD_DYLIB`) with proper padding/alignment and updates existing command types; aborts cleanly if header space is insufficient.
- **`weaken_load_dylib`** — converts an existing `LC_LOAD_DYLIB` into `LC_LOAD_WEAK_DYLIB`.
- **`inject_rpath` / `has_rpath` / `get_rpaths`** — reads, checks, and injects `LC_RPATH` entries.
- **`remove_aslr` / `is_aslr_enabled`** — checks and clears `MH_PIE` (blocked on 64-bit/universal binaries).
- **`strip_code_signature` / `has_code_signature`** — strips `LC_CODE_SIGNATURE`, safely truncates the binary tail, updates `__LINKEDIT`, and repacks FAT/FAT64.
- **`adhoc_sign_binary`** — pure-Python Ad-Hoc signer (`CS_CodeDirectory` v`0x20400`, SHA-256, XML slot `-5` & ASN.1 DER slot `-7`). Supports special slots -1/-2/-3, an alternate CodeDirectory, `TeamID` and dynamic `execSegFlags`.
- **`patch_min_os_version`** — updates minimum iOS deployment target inside `LC_BUILD_VERSION` and `LC_VERSION_MIN_IPHONEOS`.
- **`inject_code_signature`** — low-level `LC_CODE_SIGNATURE` writer.
- **`extract_entitlements_from_binary`** — extracts embedded entitlements and Team ID from `LC_CODE_SIGNATURE`.
- **`is_ipa_encrypted`** — reads `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` `cryptid` field to detect FairPlay encryption.
- **`thin_binary_to_arm64`** — extracts the arm64/arm64e slice from FAT/FAT64 binaries.
- **`verify_binary_architecture`** — rejects 32-bit-only (ARMv7/v7s) binaries without an ARM64 slice.

-----

## 🧹 Signature & Temp Files Cleanup

| File / Folder | Purpose |
| :--- | :--- |
| `_CodeSignature/` | CodeResources hashes for bundle signature validation |
| `SC_Info/` | App Store FairPlay DRM/signing metadata |
| `embedded.mobileprovision` | Original developer provisioning profile |
| `CodeResources`, `PkgInfo` | Bundle resource metadata & protected file list |
| `SignedByEsign` | Signing artifact left by third-party signers |
| `__MACOSX`, `DEBIAN`, `Applications`, `Library` | Metadata/jailbreak folders not needed inside jailed apps |
| `~/Documents/IPA_Workspace/Temp_ipa/` | Temporary extraction workspace in Pythonista — wiped on exit (outside Pythonista `./tmp` is used) |
| `undo_log.json` | Hex Patcher undo transaction log — wiped on exit |

Signature files are stripped recursively across `.app`, nested `.appex` plugins, and frameworks. Temp cleanup executes in `finally`.

**Build order:** during packaging (option **9**) old signature files are stripped first, and bundle signing runs immediately before archiving, so the new `_CodeSignature/CodeResources` stays inside the final `.ipa` / `.tipa`.

-----

## 📲 Installing via SideStore / AltStore / TrollStore

After a successful build, the script offers direct installation options:

- **For `.ipa` in Pythonista on iOS/iPadOS** — opens the native **Share Sheet** (`console.open_in`); pick **SideStore** or **AltStore** to re-sign and install.
- **For `.tipa`** — offers built-in Ad-Hoc signing (XML + DER) of all Mach-Os before packing, then opens the Share Sheet to install via **TrollStore**. The signer also creates `_CodeSignature/CodeResources`.
- No custom certificates or provisioning profiles are needed — signing is handled either by your sideloading app or by the built-in Ad-Hoc signer for TrollStore.
- On other platforms (a-Shell mini, macOS, Linux, Windows), the script saves the output to `~/Documents/IPA_Workspace/Patched_ipa/` for manual installation.

-----

## ❓ FAQ

**Do I need a jailbreak?**
No. All modifications happen at the package level, and builds install via AltStore, SideStore, or TrollStore on stock iOS.

**Which platforms are supported?**
Pythonista 3 and a-Shell mini on iOS/iPadOS, as well as standard Python 3 on macOS, Linux, and Windows.

**Where are patched files and build logs saved?**
Inside `~/Documents/IPA_Workspace/Patched_ipa/` (along with `changelog.json`).

**Can I revert changes?**
The original IPA/TIPA is never overwritten — output is always written to a new file (`_tweaked`, `_icon`, `_patched`). Granular edits can be reverted via Hex Patcher undo, File Manager auto-rollback and local backups, SQLite backup restore, and menu option `17`.

**Can I edit app databases?**
Yes. File Manager (option `8`) includes a built-in SQLite editor: browse tables (including system tables and `sqlite_master`), edit `.db`/`.sqlite`/`.sqlite3` cells, execute custom SQL, auto-backup with rollback, and auto-checkpoint WAL.

**Can I inject multiple tweaks at once?**
Yes. Option `7` features a multi-file picker: enter space-separated numbers (`1 3`), ranges (`1-3`), `all`, or pick sequentially in Pythonista — all modules are validated and injected in one pass while embedding substrate only once.

**How do I remove previously injected tweaks?**
Use option `20` (Deep analyze & remove injected tweaks): it detects hooks and load commands, removes/weakens selected tweaks without breaking `dyld` ordinals, and cleans up orphan substrates and associated files.

**How can I strip signatures from `.appex` extensions too?**
Use option `21` → `2 (Strip)` or `3 (ASLR + Strip)`: the tool scans the whole `.app` and lets you strip `LC_CODE_SIGNATURE` from `.appex` extensions only or from all embedded Mach-O files (even if the main executable is already stripped).

**How can I find and patch a function without a PC (IDA/Hopper/Binary Ninja)?**
In Hex Patcher (option `15`), open `Hex Editor (7)` (pick another binary/framework via the folder browser & search in `3`):
* Go to `VA <-> Offset, ARM64 & Recon (8)` → `Symbol & ObjC Recon (4)` to search class names, ObjC methods (`__objc_methname`), `LC_SYMTAB`/`__stubs` symbols (with C++/Swift 5 demangling), or C-strings; type **`x <num>`** to find `XREFs`, **`d <num>`** to view annotated ARM64 disassembly, and **`a`** (or **`p <num>`**) to patch. You can also search XREFs directly by `VA` via `8 → 6`.
* Or open **`Python Console (9)`** to use the `BinaryView` API (`bv.classes()`, `bv.swift_types()`, `bv.xrefs('@selector(...)')`, `bv.func_at(...).cfg()`, `.il()`, `.pseudo()`, `.graph_html()` with `Graph`/`Pseudo-C` tabs, `bv.patch_asm(...)`, `.bndb` cache via `bv.save_db()`), or run a `.py` plugin via option **`10`**.

**Why did `bv.xrefs("-[Class method]")` return `[]` while `bv.xrefs('@selector(method)')` found results?**
In Objective-C, methods are dispatched dynamically via `objc_msgSend` / selector references rather than direct `BL` jumps to the method implementation (`IMP`). Search for the selector (`bv.xrefs('@selector(method)')`) to find all call sites and target-action registrations.

**Why can't I disable ASLR in a modern 64-bit app?**
A built-in safety guard blocks `MH_PIE` removal on 64-bit and universal binaries because ARM64 `dyld` and the XNU kernel refuse to launch non-PIE binaries. ASLR removal is intended strictly for legacy 32-bit apps.

**Does Ad-Hoc signing work without `ldid`?**
Yes. Built into option `21` (and `Mach-O Tools` #`11`), `adhoc_sign_binary()` is written in pure Python and generates a complete `CS_CodeDirectory` (SHA-256) with both XML (`-5`) and ASN.1 DER (`-7`) entitlements. When packing `.tipa`, the script also offers to Ad-Hoc sign all Mach-O binaries automatically. Full bundle mode also writes `_CodeSignature/CodeResources` (SHA-1 and SHA-256), special slots (-1, -2, -3, -5, -7) and dynamic execution flags.

**How do I export annotations to desktop disassemblers?**
Inside the Python Console (`15 → 7 → 9`), call `bv.export_ida_py()`, `bv.export_binja_py()`, or `bv.export_ghidra_py()`. The generated scripts are stored in `BNDB_Cache/` and can be loaded directly into IDA Pro, Binary Ninja, or Ghidra.

**Why did tweak injection fail?**
Likely reasons: insufficient Mach-O header space, unsupported 32-bit-only architecture, or a FairPlay-encrypted App Store binary. Try option `16` (Thin binary) to strip 32-bit slices and free up header space.

**Which file sharing mode should I choose?**
Hybrid (`3`) — compatible with both older and newer iOS versions.

**Which icon replacement method should I choose?**
Hybrid (`1`) — safe and reliable; preserves `Assets.car` and avoids iOS 15+ launch crashes.

**Is Pillow required?**
No. Without Pillow, icons are copied directly without resizing and still work properly.

**Are Zstandard (`.zst`) and `.deb` tweaks supported?**
Yes: recursively extracts `data.tar.*` and `control.tar.*` (including `.zst` via the built-in `zstd_lite.py` decoder with zero external packages) and resolves `DEBIAN/control` dependencies.

**What if the new Bundle ID or version is longer than the original?**
Deep replacement skips binaries and non-text files, while plain text configs and `Info.plist` are still updated.

**Is a substrate mandatory, and can I use my own?**
No — for standalone tweaks, choose "No substrate" (`n` in option `11`). If you need a substrate (including a custom one for testing), import it via `i` in option `11`: it is saved in `assets/` and embedded into `.app` as `sb.dylib`.

**What is the difference between `.tipa` and `.ipa`?**
`.tipa` is the TrollStore format: packed uncompressed (`ZIP_STORED`), gets TrollStore entitlement flags, and can be automatically Ad-Hoc signed (XML + DER) before packing. The format is auto-detected and can be toggled anytime via option `19`.

**Can I patch `.tipa` files the same way as `.ipa`?**
Yes, all patching features work identically for both formats; only packing compression and automatic entitlements differ.

-----

## 📦 Requirements

- Python 3.8+
- Supported platforms:
  - **iOS / iPadOS:** [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) or [a-Shell / a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943)
  - **macOS / Linux / Windows:** standard Python 3
- Python standard library only (`sqlite3`, `zipfile`, `plistlib`, `struct`, `shutil`, `tempfile`, `ctypes`, `mmap`, `tarfile`, `hashlib`, `http.server`, `code`, `dataclasses`, `bisect`, `array`, `html`, `json`, `math`, `fnmatch`); archive, Mach-O, Ad-Hoc signing, ARM64/`arm64e` disassembler & assembler, C++/Swift 5 demangler, `BinaryView` (`.bndb` / `Micro-IL` / tabbed `Graph`+`Pseudo-C` HTML viewer), IDA/Binary Ninja/Ghidra exporters, Frida hook generator, XREFs, plist, SQLite editor, and Zstandard modules are built-in (Zero-pip)
- **Pillow** (optional) — for high-quality icon resizing and optimization
- On macOS/Linux: system `ar` utility for `.deb` (usually pre-installed; falls back to the built-in parser if absent)
- For tweak injection: decrypted IPA/TIPA; `libsubstrate.dylib` / `libellekit.dylib` / custom substrate — optional

-----

## ⚠️ Disclaimer

This tool is created for educational and research purposes to modify **your own** software and packages to which you hold legal rights (personal customization, development, debugging and testing software/substrates in isolated environments, studying Mach-O/IPA internals). Ensure your usage complies with applicable laws and software license agreements. The author assumes no responsibility for misuse of this script.

-----

<div align="center">

Built for iOS/iPadOS, macOS, Linux, Windows · GPLv3 License

</div>
