<div align="center">

# ⚙️ IPA Patcher Lite

### Standalone Local Patcher & Reverse Engineering Workbench for `.ipa` and `.tipa` Files in Pure Python — No Compiler, No External Dependencies

[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Pythonista 3](https://img.shields.io/badge/Pythonista-3.4+-FF6B35?style=flat-square)](http://omz-software.com/pythonista/)
[![a-Shell mini](https://img.shields.io/badge/a--Shell-mini-FF8C00?style=flat-square)](https://apps.apple.com/app/a-shell-mini/id1543537943)
[![Platform](https://img.shields.io/badge/Platform-iOS%2FiPadOS%20%7C%20macOS%20%7C%20Linux%20%7C%20Windows-lightgrey?style=flat-square)]()
[![No Dependencies](https://img.shields.io/badge/Dependencies-0%20(Zero--pip)-22C55E?style=flat-square)]()
[![Version](https://img.shields.io/badge/Version-1.2.2-blue?style=flat-square)]()
[![License GPLv3](https://img.shields.io/badge/License-GPLv3-red?style=flat-square)](LICENSE)

**Unpack → edit metadata & localizations → substrate manager (custom substrate / ElleKit) → multi-tweak injection (`.deb` / `.zst` / `.dylib`) → deep tweak removal → Mach-O patches (32-bit ASLR / Strip / Ad-Hoc with XML+DER) → advanced patches → Hex Patcher (VA/Offset, ARM64 disassembler, Recon, XREFs, ARM64 presets, Python Console `BinaryView`, CFG, Pseudo-C, ARM64 assembler & `.py` plugins) → SQLite database editor → repack `.ipa` / `.tipa` → Wi-Fi Web Transfer**

</div>

-----

## 📖 Table of Contents

- [What Is It](#-what-is-it)
- [Features](#-features)
- [Internationalization (i18n) / Multi-language Support](#-internationalization-i18n--multi-language-support)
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
- [Mach-O Patches: ASLR, Strip, and Ad-Hoc Signing (mini-ldid)](#-mach-o-patches-aslr-strip-and-ad-hoc-signing-mini-ldid)
- [Zstandard and Archive Extraction](#-zstandard-and-archive-extraction)
- [Substrate Manager: Custom Substrates & ElleKit](#-substrate-manager-custom-substrates--ellekit)
- [Entitlements](#-entitlements)
- [Advanced Patches](#-advanced-patches)
- [Deep Bundle ID / Version Replacement](#-deep-bundle-id--version-replacement)
- [Hex Patcher, ARM64 Disassembler, Recon & XREFs](#-hex-patcher-arm64-disassembler-recon--xrefs)
- [Python Console, BinaryView API, CFG, Pseudo-C & Plugins](#-python-console-binaryview-api-cfg-pseudo-c--plugins)
- [File Manager](#-file-manager)
- [SQLite Database Editor](#-sqlite-database-editor)
- [Binary Thinning](#-binary-thinning)
- [Backup Restoration](#-backup-restoration)
- [Web Transfer (Wi-Fi File Upload)](#-web-transfer-wi-fi-file-upload)
- [Security and Reliability](#-security-and-reliability)
- [Mach-O Internals](#-mach-o-internals)
- [Signature & Temporary File Cleanup](#-signature--temporary-file-cleanup)
- [Installing via SideStore / AltStore / TrollStore](#-installing-via-sidestore--altstore--trollstore)
- [FAQ](#-faq)
- [Requirements](#-requirements)
- [Disclaimer](#-disclaimer)

-----

## 🧩 What Is It

**IPA Patcher Lite** is a portable console tool for local inspection, modification, reverse engineering, and tweak injection for `.ipa` and `.tipa` (TrollStore) packages. It can modify app identifiers and metadata (including **app name localization in `InfoPlist.strings`**), configure entitlements (**with extraction of existing entitlements directly from the binary**), replace app icons (masking `Assets.car` instead of deleting it), enable file sharing, perform **multi-tweak injection** (`.dylib`, MobileSubstrate packages, `.deb`, `.zst`, frameworks) with load command type selection (`LOAD` / `WEAK` / `REEXPORT` / `UPWARD`), **selective `.appex` injection**, and support for **any custom substrate (`sb.dylib`)**, **perform deep scanning and removal of injected tweaks**, apply advanced patches (lowering iOS version **both in `Info.plist` and in `LC_BUILD_VERSION` inside Mach-O**, removing device restrictions, stripping plugins), **remove ASLR (`MH_PIE`, with a 32-bit-only safety guard), strip code signatures (`strip`), and perform Ad-Hoc signing (XML + ASN.1 DER)**, inspect and patch binaries in the built-in Hex Patcher (**with a Pure-Python ARM64 disassembler, `Recon` for symbols/ObjC/C-strings, `LC_DYLD_CHAINED_FIXUPS` resolution, `XREFs` search, `VA ↔ Offset` calculator, ARM64 quick presets, as well as an interactive Python Console with `BinaryView` API, `CFG` construction, heuristic `Pseudo-C` decompiler, built-in ARM64 assembler, and `.py` plugin system**), browse and edit files inside `.app` via the interactive file manager, **edit embedded SQLite databases (`.db`, `.sqlite`, `.sqlite3`, including `sqlite_master`)**, thin 32-bit architectures, receive files over Wi-Fi via **Web Transfer**, restore files from backups, and prepare the package for installation via **SideStore**, **AltStore**, or **TrollStore** — without jailbreak, compiler, or third-party libraries.

The project is built around the **Zero Dependencies** philosophy: no `pip install` required. All low-level operations — Mach-O and FAT/FAT64 parsing, `LC_LOAD_DYLIB` injection, Ad-Hoc signing (`CS_CodeDirectory` + SHA-256 + ASN.1 DER), in-memory byte-level string patching, Zstandard and `ar` archive decoding, ARM64 disassembly and assembly, control flow graph (CFG) generation, `LC_DYLD_CHAINED_FIXUPS` decoding and XREF discovery, `Assets.car` BOMStore B-tree token masking, and embedded SQLite database editing — are implemented exclusively using Python's standard library and iOS system APIs.

The script is optimized for local execution on iPhone and iPad (**Pythonista 3**, **a-Shell mini**), and also runs natively on macOS, Linux, and Windows. The runtime environment is detected via `try/except import` and `sys.platform`, automatically adapting archive extraction, file pickers, and available system features (for instance, the iOS Share Sheet is available in Pythonista). All filesystem and archive operations are protected against directory traversal and enforce size and structural sanity bounds to avoid crashing or corrupting binaries on malformed or hostile inputs.

-----

## ✨ Features

| Category | Description |
| :--- | :--- |
| 🌍 **Multi-language Support (i18n)** | English and Russian UI with automatic system locale detection, on-the-fly switching (menu option 18), and persistence in `~/Documents/IPA_Workspace/config.json` |
| 📦 **Streaming IPA & TIPA Unpack / Pack** | Extracts and packs `.ipa` and `.tipa` (ZIP) in 1 MB chunks while preserving POSIX symlinks and Unix permissions (`chmod`); selectable compression (`Stored`, `Deflate 6`, `Deflate 9`); under `Deflate 6`, text files (`.json`, `.plist`, `.strings`, `.xml`, `.html`, `.css`, `.js`, `.txt`, `.nib`, `.xib`) automatically use level `9`; adaptive delays for >100 MB / >500 MB / >1 GB packages; `Temp_ipa/` is cleaned up on exit |
| 🏪 **TrollStore (.tipa) Support** | Automatic `entitlements.plist` setup with TrollStore flags, `Info.plist` tweaks, uncompressed packing (`ZIP_STORED`), **auto-prompt for Ad-Hoc signing (XML + DER) of all Mach-O binaries before packing**, and on-the-fly IPA/TIPA switching (option 19) |
| ✏️ **Info.plist Editing** | App name (`CFBundleDisplayName` / `CFBundleName`) **with updates across all `*.lproj/InfoPlist.strings` localizations** (UTF-8, UTF-16, bplist, XML), version (`CFBundleShortVersionString`), build number (`CFBundleVersion`); safe plist loading/saving with fallback recovery |
| 📜 **Build Changelog (`changelog.json`)** | Automatically logs build history (app, version, changes, timestamp, output filename) to `~/Documents/IPA_Workspace/Patched_ipa/changelog.json` when name, version, or Bundle ID changes |
| 🔑 **Bundle ID Changing** | Cascade-updates the identifier in the main `Info.plist`, all `PlugIns/*.appex`, `Watch/*.app`, and any nested `.appex` bundles across `.app` |
| 🧬 **Deep ID & Version Replacement** | Unified bundle patching of Bundle ID and version across all Mach-O binaries (with `\x00` padding) and plain-text/data files up to 200 MB; exact match counter |
| 🔐 **Entitlements Setup** | Generates `entitlements.plist` with Team ID auto-detection from `embedded.mobileprovision` **and extraction of existing entitlements from the binary (`LC_CODE_SIGNATURE`)**; Free & Paid Apple ID profiles; strips conflicting App Groups / iCloud; JIT & Extended Virtual Memory; TrollStore flags for `.tipa` |
| ✍️ **Ad-Hoc Signing (mini-ldid) + DER** | Built-in pure-Python `CS_SuperBlob` / `CS_CodeDirectory` v`0x20400` generator with 4 KB page SHA-256 hashes and embedding of `entitlements.plist` into both **XML (slot `-5`) and ASN.1 DER (slot `-7`)**; supports thin and FAT/FAT64 binaries |
| 🛡️ **ASLR Removal (32-bit Guard) & Signature Strip** | **Menu 21 & Mach-O Tools (9, 10):** clears `MH_PIE` (**strict safety guard: blocked for 64-bit / universal binaries, works on 32-bit only**) and strips `LC_CODE_SIGNATURE` with safe tail truncation, `__LINKEDIT` recalculation, and FAT/FAT64 repacking |
| 📁 **File Sharing: 3 Modes** | Legacy (`UIFileSharingEnabled`), Modern (`LSSupportsOpeningDocumentsInPlace`), or Hybrid (both keys); `UISupportsDocumentBrowser` is enabled in all modes |
| 🖼️ **Hybrid Icon Replacement** | 5 methods: Hybrid (`Assets.car` masking + loose icons), BOM index masking only, loose icons only, standard replacement, or removing `Assets.car`. Masking (`AppIcon` → `XppIcon`) prevents iOS 15–17+ launch crashes |
| 🎨 **Pillow Icon Optimization** | Resizes to required dimensions (`@2x` / `@3x` / `~ipad`) and quantizes small icons; without Pillow, safely falls back to direct binary copying |
| 🔢 **Auto-Increment CFBundleVersion** | Automatically bumps build number on icon replacement so iOS flushes SpringBoard's icon cache |
| 💉 **Multi-Tweak Injection** | Select multiple `.dylib`, `.zip`, `.deb`, `.tar`, `.lzma`, `.xz`, `.gz`, `.tgz`, `.zst` packages in one pass; frameworks, bundles, and dylibs are copied with deduplication; `DEBIAN/control` dependencies are resolved automatically; **load command type selection** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`) |
| 🧹 **Deep Removal of Injected Tweaks** | **Menu option 20:** deep scans Mach-O binaries for hook signatures (`MSHookFunction`, `DobbyHook`, `EKHook`, `LHHookFunctions`, `rebind_symbols`), removes/weakens load commands without shifting `dyld` ordinals, and cleans up orphan substrates and associated files/bundles |
| 🧩 **Selective App Extensions Injection** | Before injection, choose whether to inject into main executable only (safer for widgets/notifications), all `PlugIns/*.appex`, or manually selected `.appex` bundles |
| 🗜️ **Pure-Python Zstandard** | `zstd_lite.py` decompresses rootless `.zst` tweaks (`data.tar.zst`, `control.tar.zst`) without external modules or `subprocess`, bypassing iOS sandbox restrictions |
| 🛡️ **System libarchive (ctypes)** | On iOS, uses native `/usr/lib/libarchive.2.dylib` for LZMA/XZ even when `_lzma` is missing in Pythonista |
| 🌍 **Cross-Platform Extraction** | iOS — pure-Python `ar`/`zstd_lite` + `libarchive`; macOS/Linux — system `ar` & `tarfile`; Windows & others — built-in Pure-Python `ar` container parser |
| 🧩 **Substrate Manager (Custom / ElleKit)** | Scans and selects substrates from `assets/`, imports **any custom substrate** (`.dylib`, `.deb`, `.zip`, `.zst`) with filtering and selection, guards against accidental `sb.dylib` overwrites, and supports "NO substrate" mode |
| 🛡️ **Pre-Injection dylib Validation** | Validates Mach-O headers, rejects 32-bit files, scans for suspicious calls (`system`, `popen`, `exec*`, `fork`, `ptrace`, `task_for_pid`, `mach_vm_*`) |
| 🛣️ **@rpath / @executable_path / @loader_path** | Switchable dynamic library load path prefixes with internal tweak link patching, **WEAK/REEXPORT/UPWARD commands, and `LC_RPATH` management** |
| 🔍 **Encryption Check** | Inspects `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` (`cryptid`) before injection; **blocks injection into FairPlay-encrypted IPAs** |
| 🩻 **Architecture Check & Thinning** | Validates ARM64/ARM64e and automatically thins FAT binaries down to the arm64 slice before injection |
| 🩻 **Binary Thinning** | Menu option 16: strips 32-bit architectures (ARMv7/v7s) from FAT and FAT64 binaries, freeing header space for load commands |
| 🧵 **Binary String Patching** | Byte-exact load path replacement with length preservation and `\x00` padding via `mmap` |
| 🛠️ **Advanced Patches** | Lowers `MinimumOSVersion` (**in `Info.plist` and Mach-O `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS`**), removes `UISupportedDevices`, `PlugIns`, Apple Watch, `CFBundleURLTypes`, and applies white icon fix |
| 📝 **Advanced JSON Editing** | Exports the entire `Info.plist` to a temporary JSON file for editing in any text editor |
| 🔧 **Hex Patcher, ARM64 Disassembler, Recon & XREFs** | Search/replace HEX/strings/masks, semantic cards, `VA ↔ Offset`, **ARM64 Quick Patcher** (`RET`, `NOP`, `BOOL`, `INT32/64`, `FLOAT32/64`, `B <VA>`), **Pure-Python ARM64 Disassembler** with `ADRP+ADD`/`LDR` annotations, **Recon** (`LC_SYMTAB`, `__stubs`/`__got` + `LC_DYLD_CHAINED_FIXUPS`, ObjC, `__cstring`), **XREFs finder** (direct & via `__objc_selrefs`/`__cfstring`/`__got`), undo, and JSON patches |
| 🐍 **Python Console, BinaryView API, CFG & Pseudo-C** | **Hex Editor options 9–10:** Binary Ninja-inspired scripting engine — `BinaryView` / `Function` / `BasicBlock` / `AppBundle` object model, `LC_FUNCTION_STARTS` indexing, `__objc_classlist` parsing (classes, `-`/`+` methods, IMPs), control flow graph (`cfg()`), heuristic **Pseudo-C / Pseudo-ObjC** decompiler (`pseudo()`), built-in **ARM64 assembler** (`bv.asm` / `bv.patch_asm`), and `.py` plugin runner from `Scripts/` |
| 📁 **File Manager** | Navigate `.app`, wildcard file search, view/edit plist/JSON/text, advanced Mach-O Tools (1–11), change tracking, and auto-rollback on invalid binary structure |
| 🗄️ **SQLite Database Editor** | Built-in editor for `.db`, `.sqlite`, `.sqlite3`: auto schema reading, hidden system tables, `sqlite_master` (`PRAGMA writable_schema = ON`), vertical/horizontal table views, cell editing, custom SQL queries, auto-backup, rollback, and automatic WAL checkpointing |
| 🌐 **Wi-Fi Web Transfer** | Built-in secure HTTP/1.1 server (`web_transfer.py`) for uploading files up to 5 GB to iPhone via browser with PIN protection, anti-brute-force, IP blacklist, and bilingual web UI |
| 🔄 **Backup Restoration** | Menu option 17: restores `Info.plist` and binaries from backups; local restoration of databases (cleaning `-wal`/`-shm`/`-journal`) and files directly inside File Manager |
| ✅ **Strict y/n Validation & Disk Space Check** | `ask_yes_no` only accepts `y`/`yes`/`д`/`да` or `n`/`no`/`н`/`нет` and re-prompts on invalid input; `check_disk_space()` warns on low storage |
| 🧹 **Signature & Junk Cleanup** | Cleans `_CodeSignature/`, `SC_Info/`, `embedded.mobileprovision`, `CodeResources`, `PkgInfo`, `Library`/`Applications`/`DEBIAN`, and `SignedByEsign` artifacts |
| 🗑️ **Auto-Cleanup on Exit** | Removes temporary `Temp_ipa/` folder and Hex Patcher `undo_log.json` upon completion |
| 📲 **Send to SideStore / AltStore / TrollStore** | Opens the iOS Share Sheet in Pythonista; offers direct TrollStore installation for `.tipa` |
| 📱 **Smart File Picker** | System document picker in Pythonista; numbered file list from `~/Documents/tmp` / `IPA_Patcher_Files` / `Temp_ipa/` on other platforms with single, range, and `all` selection |

-----

## 🌍 Internationalization (i18n) / Multi-language Support

The project natively supports **English** and **Russian**.

- **Auto-detection:** On first launch, the interface language is automatically detected from system settings (including `NSLocale` in Pythonista on iOS and environment variables on desktop).
- **On-the-fly switching:** Available anytime via menu option **18** (and option **12** in `web_transfer.py`) or CLI argument: `python3 main.py --lang en` (or `--lang ru`).
- **Persistence:** Selected language is automatically saved to `~/Documents/IPA_Workspace/config.json`.
- **Modular architecture:** Translations live in clean modular JSON bundles inside `locales/` split by component (`_core.json`, `_explorer.json`, `_hex.json`, `_web.json`), making it easy to add new languages.

-----

## 🏪 TrollStore (.tipa) Support

The script fully supports `.tipa` for TrollStore — a format requiring specialized bundle preparation.

**Automatic `.tipa` configuration:**

- **TrollStore Entitlements** — automatically merges the following flags into `entitlements.plist`:
  - `com.apple.developer.kernel.extended-virtual-addressing: true` — extended RAM limit
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`
- **Info.plist compatibility keys:**
  - `UIApplicationSupportsMultipleScenes: false` — disables multi-scene support
  - `UISupportsDocumentBrowser: true` — enables document browser
  - `UIFileSharingEnabled: true` — enables file sharing
  - `LSSupportsOpeningDocumentsInPlace: true` — supports opening documents in place
- **Automatic Ad-Hoc Signing (XML + DER) before packing:** Before packing `.tipa`, the script prompts to run `adhoc_sign_binary()` across the main executable and all `.dylib` / `.framework` / `.appex` binaries inside `.app`, embedding `entitlements.plist` into both XML (`-5`) and ASN.1 DER (`-7`) slots (if already signed via option `21 → 4`, the redundant prompt is skipped).
- **Uncompressed packing (`ZIP_STORED`)** — TrollStore requires uncompressed `.tipa` archives for fast installation. Format is detected and handled automatically.
- **Auto-detection & format switching** — determined by extension (`.tipa` / `.ipa`) across unpacking, editing, packing, and installation; on-the-fly IPA/TIPA switching is available via menu option **19**.
- **TrollStore installation** — after building `.tipa`, the script offers to open the Share Sheet; in Pythonista on iOS, the system "Open In" sheet lets you pick TrollStore directly.

**Notes:**

- All patching features (name, version, Bundle ID, icon, tweaks, Mach-O patches, BinaryView, etc.) work identically for `.ipa` and `.tipa`.
- Only the compression method (`ZIP_STORED` for `.tipa`, configurable `ZIP_DEFLATED` for `.ipa`) and automatic entitlements differ.
- Output files receive the `.tipa` extension and are saved to `Patched_ipa`.

-----

## 🔄 How It Works

```text
                         [ Pick .ipa or .tipa ]
                               │
                               ▼
                Unpack ZIP → ~/Documents/IPA_Workspace/Temp_ipa/
                               │
                               ▼
                 Find Payload/*.app, read Info.plist
                               │
                               ▼
        ┌──────────────────────────────────────────────────────────────┐
        │                 Interactive Menu (1–21)                      │
        │  name (with l10n) · version · build · Bundle ID              │
        │  format (IPA/TIPA) · icon (5 methods) · multi-tweak inject   │
        │  tweak remover · Mach-O (32b ASLR / Strip / Ad-Hoc XML+DER)  │
        │  entitlements · advanced patches (Plist + LC_BUILD_VERSION)  │
        │  Hex/ARM64/Disasm/Recon/XREFs/BinaryView · FM + SQLite       │
        │  binary thinning · substrate manager · backups · language    │
        └──────────────────────────────────────────────────────────────┘
                               │
        ┌───────────────┬──────────────┬───────────────┬────────────────┬──────────────┬──────────────┐
        ▼               ▼              ▼               ▼                ▼              ▼              ▼
  Bundle ID /      Multi-Injection  Icon Replace    Entitlements &   Advanced       ARM64 RE &     File Manager
  Version           · dylib header   (5 methods)     Mach-O Patches   Patches        Hex Patcher    & Databases
  · Info.plist        validation     · Assets.car    · Team ID / from · lower iOS    · HEX/masks    · navigation
  · appex/Watch     · choose cmd_type  masking         binary           (+ Mach-O)   · VA/Offset    · plist/JSON
  · opt. deep         & target         (BOM index)   · ASLR (32-bit)  · remove       · ARM64 patches· SQLite
    binary patch      .appex         · loose icons   · Strip sig        PlugIns/Watch· Disasm/XREFs · Mach-O Tools
  · localized       · LOAD/WEAK/     · auto-bump     · Ad-Hoc (SHA256 · URL/white    · BinaryView /   (1–11)
    InfoPlist.strings REEXPORT/UPWARD  CFBundleVer     XML + DER)       icon fix       CFG/Pseudo-C
                               │
                               ▼
                Clean Signatures, Junk & Foreign Artifacts
              _CodeSignature · SC_Info · embedded.mobileprovision
           CodeResources · Library · Applications · DEBIAN · SignedByEsign
                               │
                               ▼
       (For .tipa optionally) Ad-Hoc sign (XML + DER) all Mach-O in .app
                               │
                               ▼
              Pack → Name_v1.0_tweaked_icon_patched.ipa/.tipa
                               │
                               ▼
     (optionally) Share Sheet → SideStore / AltStore / TrollStore
                               │
                               ▼
        Auto-cleanup: ~/Documents/IPA_Workspace/Temp_ipa/ & undo_log.json
```

-----

## 🗂 Project Structure

```text
ipa_patcher/
├── main.py                 # Main orchestrator and interactive menu (1–21)
├── web_transfer.py         # Secure Wi-Fi HTTP file transfer server (PIN, blacklist)
├── utils.py                # Console helpers, colored output, logging, disk space check
├── i18n.py                 # Internationalization manager (auto-detect locale, config, translations)
├── assets/                 # Persistent substrate storage (libsubstrate.dylib, libellekit.dylib, custom .dylib)
├── locales/                # Localization bundles (modular JSON dictionaries for RU/EN)
│   ├── en.json             # Core UI strings (EN)
│   ├── ru.json             # Core UI strings (RU)
│   ├── en_core.json        # Core, entitlements, signing, icons (EN)
│   ├── ru_core.json        # Core, entitlements, signing, icons (RU)
│   ├── en_explorer.json    # File manager & SQLite editor (EN)
│   ├── ru_explorer.json    # File manager & SQLite editor (RU)
│   ├── en_hex.json         # Hex patcher, ARM64 disasm, Recon, XREFs, IPA utils (EN)
│   ├── ru_hex.json         # Hex patcher, ARM64 disasm, Recon, XREFs, IPA utils (RU)
│   ├── ru_web.json         # Web Transfer (RU)
│   └── en_web.json         # Web Transfer (EN)
│
├── core/                   # CORE — all IPA/TIPA modification logic
│   ├── __init__.py
│   ├── constants.py        # Mach-O constants (MH_PIE, DYLIB_CMD_TYPES, LC_*, FAT64), limits, VERSION (1.2.2)
│   ├── macho.py            # Mach-O/FAT64 parser, LOAD/WEAK/REEXPORT/UPWARD, RPATH, ASLR (32-bit guard), Strip,
│   │                       # patch_min_os_version (LC_BUILD_VERSION), Ad-Hoc signing (XML + ASN.1 DER)
│   ├── substrate.py        # Substrate/ElleKit dependency relinking to sb.dylib, dangerous call scanner
│   ├── tweak_injector.py   # Multi-tweak injector, deb/ar/tar extractor, .appex selector, dependency resolver
│   ├── tweak_remover.py    # Deep analysis and removal of injected tweaks
│   ├── zstd_lite.py        # Standalone Pure-Python Zstandard decompressor (FSE, Huffman, XXH64)
│   ├── plist_editor.py     # Safe bplist & xml-plist reader/writer, localized InfoPlist.strings updater
│   ├── entitlements.py     # entitlements.plist generator (incl. TrollStore flags), mobileprovision parser, binary extractor
│   ├── advanced_patches.py # Lower iOS (Plist + Mach-O), remove plugins, Watch, and URL schemes
│   ├── patch_strings.py    # In-place binary C-string patcher via mmap
│   ├── signature.py        # Signature/artifact cleanup and Share Sheet launcher
│   └── ipa_utils.py        # Streaming IPA/TIPA unpack/pack, multi-tweak picker, mobile file selectors
│
├── file_explorer/          # FILE MANAGER & DATABASES
│   ├── __init__.py
│   ├── browser.py          # .app directory navigation, wildcard search, change tracking
│   ├── file_actions.py     # Text/JSON/plist editor, SQLite & Hex launcher, Pythonista editor, backups
│   ├── sqlite_tools.py     # Interactive SQLite database editor (.db, .sqlite, .sqlite3, sqlite_master)
│   ├── macho_tools.py      # Mach-O Tools (1–11): deps, WEAK, LC_RPATH, ASLR (32-bit), Strip, Ad-Hoc, auto-rollback
│   ├── plist_tools.py      # Interactive plist key-value editor
│   ├── text_viewer.py      # Text/binary detector and Hex viewer
│   ├── backups.py          # Local backups with restore and corrupted-file auto-rollback
│   ├── utils.py            # File manager helpers, size formatting
│   └── types.py            # Data types (BackupInfo, FileInfo, ChangeSummary)
│
├── hex_patcher/            # HEX PATCHER, ARM64 REVERSE ENGINEERING & BINARYVIEW API
│   ├── __init__.py
│   ├── interactive.py      # Mobile CLI: search, context, string replace, VA calculator,
│   │                       # ARM64 patches, disassembler view, Recon, XREFs, REPL & plugin launcher
│   ├── json_patcher.py     # Export and import JSON patches
│   │
│   ├── core/               # Masked search engine, transaction undo log
│   │   ├── __init__.py
│   │   ├── engine.py       # PatchEngine (hex, string, offset, va, JSON patches)
│   │   ├── exceptions.py   # Custom exceptions
│   │   └── types.py        # Data types (PatchType, SearchMode, MachOInfo)
│   │
│   ├── analyzers/          # Binary analyzers
│   │   ├── __init__.py
│   │   ├── macho.py        # MachOAnalyzer: VA ↔ Offset, LC_SYMTAB, __stubs/__got (Chained Fixups),
│   │   │                   # __objc_classlist (classes/methods), ObjC/CSTR strings, XREFs
│   │   ├── arm64_disasm.py # Pure-Python ARM64 (AArch64) disassembler with ADRP+ADD/LDR annotations
│   │   └── search.py       # Masked byte search (MaskSearcher)
│   │
│   ├── scripting/          # Scripting Engine (Mini Binary Ninja)
│   │   ├── __init__.py
│   │   └── binary_view.py  # BinaryView, Function (CFG + Pseudo-C), BasicBlock, AppBundle,
│   │                       # ARM64 assembler (asm/patch_asm), Python Console & .py plugin runner
│   │
│   ├── managers/           # Managers
│   │   ├── __init__.py
│   │   ├── backup.py       # Hex patcher backups
│   │   └── undo.py         # Change rollback (undo_log.json)
│   │
│   └── utils/              # Utilities
│       ├── __init__.py
│       └── hex_utils.py    # HEX parsing/conversion, nibble wildcards
│
└── icon_tools/             # ICON TOOLS
    ├── __init__.py
    ├── icon_manager.py     # Hybrid icon replacement pipeline
    ├── icon_analyzer.py    # Icon analysis, auto-increment build version
    ├── icon_generator.py   # iPhone & iPad icon size grid generator
    └── boms_editor.py      # In-place BOMStore B-tree token masking for Assets.car
```

Default workspace in `~/Documents/IPA_Workspace/`:
- `Patched_ipa/` — output `.ipa`/`.tipa` builds and `changelog.json`
- `Backups/` — binary backups and `Backups_info_plist/`
- `Logs_patcher/` — `patcher.log`
- `Scripts/` — custom `.py` plugins for `BinaryView`
- `Temp_ipa/` — temporary extraction directory (cleaned up on exit)
- `config.json` — persisted UI language

-----

## 🚀 Installation

### 📱 iPhone / iPad — Pythonista 3

1. Install [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) from the App Store.
2. Copy all project files (including `core/`, `file_explorer/`, `hex_patcher/`, `icon_tools/`, `locales/`, and `assets/`) into **Pythonista → Documents**.
3. Open `main.py` and tap ▶ **Run** (to transfer files over Wi-Fi, run `web_transfer.py`). No external modules required.

### 📱 iPhone / iPad — a-Shell mini

1. Install [a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943) from the App Store.
2. Open a-Shell mini and navigate to Documents: `cd ~/Documents`.
3. Copy all project files into this folder.
4. Enter the project folder and launch the script:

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

> If Pillow is not installed, the script automatically falls back to direct byte copying for icons.
>
> The iOS Share Sheet (direct installation via SideStore/AltStore/TrollStore) is only available in Pythonista on iOS/iPadOS. On other platforms, the script informs you where the output file was saved on disk.

-----

## 🕹 Usage

### Pythonista 3 (iOS/iPadOS)

1. Open `main.py` in Pythonista and tap **▶ Run**.
2. Pick an `.ipa` or `.tipa` via the system document picker.
3. Step through the menu options (name, version, icon, file sharing, tweaks, tweak removal, Mach-O patches / Ad-Hoc, entitlements, advanced patches, Hex Patcher / ARM64 Disassembler / `BinaryView`, file manager & databases, etc.).
4. Select **9 — Apply changes and build IPA/TIPA** and confirm the change summary.
5. The output file will be saved to `~/Documents/IPA_Workspace/Patched_ipa/`.
6. For `.tipa`, the script offers to Ad-Hoc sign all binaries and then install via TrollStore; for `.ipa`, via SideStore/AltStore.

### a-Shell mini (iOS/iPadOS)

1. Open a-Shell mini, `cd` into the project directory, and run `python3 main.py`.
2. Place your `.ipa` / `.tipa` (and any icons or tweaks) into `~/Documents/tmp` (in Files: **On My iPhone ▸ a-Shell ▸ tmp**), `~/Documents/IPA_Patcher_Files/` (used by `web_transfer.py`), or `~/Documents/IPA_Workspace/Temp_ipa/` — the script will list them with numbers, or you can enter a path manually.
3. Navigate the menu using numeric inputs.
4. The output file is saved in `~/Documents/IPA_Workspace/Patched_ipa/`.

> Input package discovery prioritizes user-accessible folders `~/Documents/tmp` and `~/Documents/IPA_Patcher_Files`, avoiding permission errors with system `/tmp`.

### macOS / Linux / Windows

```bash
python3 main.py
# → enter path to .ipa or .tipa file (or select from detected files)
# → walk through the interactive menu
# → result is saved to ~/Documents/IPA_Workspace/Patched_ipa/
```

All operation logs are written to `~/Documents/IPA_Workspace/Logs_patcher/patcher.log`.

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
| 1 | Change app name | Updates `CFBundleDisplayName` and `CFBundleName` + optional update across all localized `*.lproj/InfoPlist.strings` |
| 2 | Change version | Updates `CFBundleShortVersionString`; choose safe mode (`Info.plist` only) or deep replacement across all files |
| 3 | Change build number | Updates `CFBundleVersion` |
| 4 | Change Bundle ID | Updates `CFBundleIdentifier` cascadingly (main `Info.plist`, `PlugIns/*.appex`, `Watch/*.app`); safe or deep mode |
| 5 | Enable file sharing | Choose from 3 modes: Legacy, Modern, or Hybrid |
| 6 | Replace icon | Submenu with 5 replacement methods |
| 7 | Inject tweaks | Verifies decryption → **multi-file picker** (`.dylib`/`.deb`/`.zst`/archives) → choose path prefix, **load command type** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`), and **target `.appex` extensions** → inject |
| 8 | File manager | Interactive browser & editor for `.app` files, Mach-O Tools (1–11), plist/JSON editor, built-in SQLite database editor, backups |
| 9 | Apply changes and build IPA/TIPA | Displays full change summary (old → new) and current build version, then packs into the target format (prompts for Ad-Hoc signing on `.tipa`) |
| 10 | Path type | Switches `@executable_path` / `@rpath` / `@loader_path` for injected libraries |
| 11 | Substrate | Substrate manager: **auto**, **pick from `assets/`**, **import custom substrate / ElleKit** (`i`), **no substrate** (`n`), **delete `sb.dylib`** (`d`) |
| 12 | Advanced Info.plist editing (JSON) | Exports full `Info.plist` to JSON for bulk editing and re-imports it (detecting Bundle ID, version, name, build, and `MinimumOSVersion` changes) |
| 13 | Configure entitlements | Generates `entitlements.plist` for Free/Paid Apple ID, JIT, TrollStore `.tipa` flags, and extracts existing entitlements from `LC_CODE_SIGNATURE` |
| 14 | Advanced patches | Lower iOS (**Info.plist + Mach-O `LC_BUILD_VERSION`**), remove device restrictions, delete Plugins/Watch/URL schemes, white icon fix |
| 15 | Hex patcher | Built-in Hex editor: search/replace HEX/strings/masks, dump, semantic cards, `VA ↔ Offset` calculator, ARM64 presets, **ARM64 Disassembler**, **Recon**, **XREFs**, **Python Console `BinaryView` (CFG / Pseudo-C / ARM64 Assembler)** & **plugins** |
| 16 | Thin binary | Removes ARMv7/v7s from FAT/FAT64 binaries, keeping ARM64/ARM64e |
| 17 | Restore from backups | Restores `Info.plist` and binaries from backups |
| 18 | Language / Язык | Instant switching between English and Russian UI |
| 19 | Output format | Switch between standard `.ipa` and `.tipa` (TrollStore) on the fly |
| 20 | Deep analyze & remove tweaks | Scans binaries for hooks and selectively removes injected tweaks, orphan substrates, and associated resources |
| 21 | Mach-O patches | Quick main-binary patches: **remove ASLR (`MH_PIE`, 32-bit only)**, **strip signature (`LC_CODE_SIGNATURE`)**, **Ad-Hoc signing (XML + DER entitlements)** on main binary and entire `.app` |
| 0 | Exit without saving | Exits without saving (prints summary and asks for confirmation if modified) |

Before building, the script always prints a **full summary of changes** and requests final confirmation.

-----

## 📁 File Sharing: 3 Modes

Option `5` offers three strategies:

| # | Mode | Keys Enabled |
| :--- | :--- | :--- |
| 1 | **Legacy** | `UIFileSharingEnabled` only — classic access to the app's `Documents` folder via iTunes/Finder |
| 2 | **Modern (iOS 14+)** | `LSSupportsOpeningDocumentsInPlace` only — open documents in place directly from the iOS Files app |
| 3 | **Hybrid (recommended)** | Both keys enabled simultaneously — maximum compatibility across older and newer iOS versions |

Regardless of the chosen mode, `UISupportsDocumentBrowser` is always enabled so the app folder appears in the system document browser — without this key, the app may remain hidden under "On My iPhone" even when sharing is enabled.

When switching modes on a subsequent patch, the unused key from the other mode is removed from `Info.plist` to keep configuration clean.

-----

## 🖼️ Icon Replacement: 5 Methods

Option `6` opens five strategies (`icon_tools/icon_manager.py`, `icon_generator.py`, `boms_editor.py`). Only PNG source images are supported.

| # | Method | Behavior |
| :--- | :--- | :--- |
| 1 | **Hybrid (recommended)** | Sequential pipeline: process all sub-bundles (`.appex` / `Watch` / widgets) → standard file replacement of existing icons → mask icon tokens in `Assets.car` → legacy loose-icon method clearing modern `CFBundleIcons` keys. `Assets.car` stays intact so the app never crashes due to missing UI assets |
| 2 | **Mask Assets.car only** | Patches only the binary BOM index (`patch_boms_icon`) without replacing PNG files — safest, though less reliable at forcing cache invalidation |
| 3 | **Loose icons only** | Generates a full set of PNG sizes (`generate_loose_icons`) and rewrites `CFBundleIcons*` / `CFBundleIconFiles` in `Info.plist` so iOS loads loose files instead of `Assets.car` |
| 4 | **Standard replacement only** | Finds existing icon files matching `Info.plist` names and overwrites them directly (`replace_icon_standard`) |
| 5 | **Remove Assets.car** | ⚠️ Requires explicit confirmation — apps on iOS/iPadOS 15+ may crash on launch if `Assets.car` is deleted |

**How analysis works (`icon_tools/icon_analyzer.py`):**

- Extracts icon names from `CFBundleIcons`, `CFBundleIcons~ipad`, legacy `CFBundleIconFiles`, and `CFBundleIconName`.
- Builds a complete list of filename variants (`@2x` / `@3x`, `~iphone` / `~ipad`, standard `AppIcon*` / `Icon*`, `iTunesArtwork`) and regex-scans `.app` for matches.
- When **Pillow** is available — resizes the source PNG to each target size (`LANCZOS`/`ANTIALIAS`) and quantizes small icons (≤40×40) to 128 colors; without Pillow — copies the source PNG directly without error.
- Automatically **increments `CFBundleVersion` by 1** (`increment_bundle_version`) after successful replacement so SpringBoard invalidates its icon cache.

**Masking `Assets.car` (`icon_tools/boms_editor.py`):**

`Assets.car` is a `BOMStore` (Bill of Materials) archive containing index keys like `CFBundleIconFiles`, `AppIcon-`, etc. The module locates these keys byte-for-byte (including names extracted from `Info.plist`) and replaces them with **equal-length** tokens (`XFBundleIconFiles`, `XppIcon-`, `Jcon*`, etc.), leaving the rest of the file untouched. This breaks the system lookup for cached icons inside `Assets.car` without deleting the file or breaking other UI assets (fonts, images, colors).

-----

## 💉 Tweak Injection in Detail

### Supported Formats & Multi-Injection

Option `7` uses `pick_tweak_files()`, allowing you to pick **either a single file or multiple tweak packages in one pass** (e.g., main tweak `.deb` + dependency `.deb`/`.dylib`). Console supports space-separated numbers (`1 3`), ranges (`1-3`), and `all`; Pythonista provides a multi-pick prompt.

| Format | Processing |
| :--- | :--- |
| `.dylib` | Validates Mach-O headers (`verify_dylib_headers`): magic bytes, bitness, ARM64/ARM64e slice presence; rejects 32-bit files; prompts for "at your own risk" confirmation if invalid. Injected directly without extraction |
| `.zip` | Extracted with standard `zipfile` with traversal filtering and safe symlink restoration; if a single directory is inside, it becomes the search root |
| `.deb` | Built-in `ar` parser (uses `ar` CLI on macOS/Linux; pure Python on iOS/Windows). Recursively extracts nested `control.tar.*` and `data.tar.{gz,xz,lzma,zst}` |
| `.tar`, `.tgz`, `.gz`, `.xz`, `.lzma`, `.zst` | Uses `tarfile` with safe path validation and symlink resolution; `.zst` uses `zstd_lite.py`; on iOS without `_lzma`, `.xz`/`.lzma` falls back to native `libarchive.2.dylib` |

### Choosing Load Command Type & Target `.appex` Extensions

* **Mach-O Load Command Type (`cmd_type`):** selectable right before injection:
  1. `LC_LOAD_DYLIB` — standard required load (default).
  2. `LC_LOAD_WEAK_DYLIB` — weak load (app won't crash on launch if library is absent).
  3. `LC_REEXPORT_DYLIB` — symbol re-export.
  4. `LC_LOAD_UPWARD_DYLIB` — upward load dependency.
* **Selective Injection into Extensions (`PlugIns/*.appex`):** if the app has extensions (widgets, NotificationService, etc.), the script asks:
  1. Main executable only (recommended for stability so heavy tweaks don't hit extension RAM limits).
  2. Main executable + all `.appex` extensions.
  3. Pick specific `.appex` extensions manually by number.

### What Is Searched Inside Archives

1. **`Library/MobileSubstrate/DynamicLibraries/`** (and `var/jb/Library/MobileSubstrate/DynamicLibraries/`) — primary search path for `.dylib`; properly resolves symlinks if encountered.
2. If absent — searches `.dylib` recursively across the archive (including rootless paths `var/jb/usr/lib/`, `usr/lib/`, `opt/tweak/`, `Frameworks/`, and ElleKit).
3. **`Library/Frameworks/*.framework`** (and `var/jb/Library/Frameworks/`) are copied intact (with tree-wide fallback).
4. For `.deb` files, `DEBIAN/control` is parsed — dependencies listed in `Depends:` are resolved (first as `.dylib`, then as `.framework`) and pulled in if present in the archive.
5. Any `*.bundle` directories (from `Application Support`, `DynamicLibraries`, `PreferenceBundles`) are copied into `Frameworks/` as tweak resources.
6. `Applications/`, `DEBIAN/`, and `var/jb/Applications/` are removed as irrelevant for user apps.
7. All `.dylib` and `.framework` items collected from multiple packages are deduplicated by name and injected in one unified pass.

### Injection Pipeline

1. **Encryption check** — inspects `cryptid` in `LC_ENCRYPTION_INFO(_64)`; blocks injection if encrypted (FairPlay).
2. Verifies that the main executable (`CFBundleExecutable`) is a valid Mach-O with a supported architecture (ARM64/ARM64e; pure ARMv7/v7s is rejected).
3. If the binary is FAT — automatically thins it to the arm64 slice (`thin_binary_to_arm64`).
4. Creates `Frameworks/`, copies all collected `.dylib` / `.framework` / `.bundle` files; scans each binary for suspicious system calls and patches CydiaSubstrate paths to `sb.dylib`.
5. Estimates total modules across all selected packages (`count_modules_in_tweak`) and checks Mach-O header space beforehand (`check_header_space`).
6. Adds `LC_RPATH` entries for `@executable_path/` and `@executable_path/Frameworks/` to the main binary.
7. If substrate is enabled — copies `libsubstrate.dylib` / `libellekit.dylib` (or custom selected file) as `sb.dylib` to `.app` root and injects a load command (`LC_LOAD_WEAK_DYLIB` if weak mode selected, otherwise `LC_LOAD_DYLIB`).
8. Byte-patches internal load paths inside all copied Mach-O binaries (`/Library/MobileSubstrate/DynamicLibraries/`, `/var/jb/Library/MobileSubstrate/DynamicLibraries/`, framework paths) to the active prefix (`@executable_path/...`, `@rpath/...`, or `@loader_path/...`) preserving 8-byte alignment.
9. Injects a load command of the chosen type (`cmd_type`) for every `.dylib` and `.framework` into the main binary and selected `PlugIns/*.appex` (also copying tweak files and `sb.dylib` into those `.appex` bundles).
10. If zero injections succeed (e.g., insufficient header space), reports failure cleanly.

-----

## 🧹 Deep Removal of Injected Tweaks

Menu option `20` (`core/tweak_remover.py`) is the inverse of tweak injection: clean up a previously patched package or strip third-party tweaks.

- **Scanning** across all Mach-O binaries (`.app` and `.appex`) for loaded non-system `.dylib`s, unreferenced orphan `.dylib`s, and hook signatures (`MSHookFunction`, `MSHookMessageEx`, `DobbyHook`, `substitute_hook_functions`, `EKHook`, `LHHookFunctions`, `rebind_symbols`).
- **Ordinal-aware load command removal:** commands at the tail of the load table are physically removed, while commands in the middle are downgraded to `LC_LOAD_WEAK_DYLIB` so `dyld` library ordinals of subsequent entries do not shift.
- **Orphan substrate cleanup:** removes `sb.dylib`, `libsubstrate.dylib`, or `libellekit.dylib` if no remaining binary references them.
- **Automatic cleanup** of associated `.bundle` and `.plist` resources (creating backups before modifying binaries).

-----

## 🔬 Mach-O Patches: ASLR, Strip, and Ad-Hoc Signing (mini-ldid)

Menu option `21` (and options `9`, `10`, `11` inside `Mach-O Tools` in File Manager) provides `optool` and `ldid`-level operations directly on-device without a compiler:

1. **ASLR Removal (`remove_aslr`) with 32-bit Safety Guard:**
   * Clears the `MH_PIE` (`0x00200000`) flag in the Mach-O header, disabling address space layout randomization for legacy debugging and static analysis.
   * **Safety Guard (`is_32bit_only`):** ASLR removal is strictly **blocked for 64-bit and universal (FAT 32+64) binaries** and is permitted only on 32-bit-only binaries, because `dyld` and the XNU kernel refuse to execute non-PIE ARM64 binaries.
2. **Code Signature Stripping (`strip_code_signature`):**
   * Strips the `LC_CODE_SIGNATURE` load command.
   * Verifies that no `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_DYLD_INFO`, `LC_DYLD_CHAINED_FIXUPS`, `LC_FUNCTION_STARTS`, or other tables follow the signature offset; when safe, truncates the file at `sig_dataoff`, updates `__LINKEDIT` `filesize`/`vmsize`, and repacks FAT/FAT64 headers with proper alignment.
3. **Built-in Ad-Hoc Signing (`adhoc_sign_binary`):**
   * A full **Pure-Python mini-ldid**: cleanly strips any existing signature, aligns the slice to 16 bytes, adds/updates `LC_CODE_SIGNATURE` and `__LINKEDIT` (`vmsize` aligned to 16 KB / `0x4000` for ARM64), computes 4 KB page **SHA-256** hashes, and packs a `CS_SuperBlob` with `CS_CodeDirectory` (v`0x20400`, `CS_ADHOC = 0x2`, `execSegBase`/`execSegLimit`/`execSegFlags`).
   * **Dual Entitlements (XML + ASN.1 DER):** if `entitlements.plist` exists in `.app` (or entitlements are preserved from the binary via `preserve_entitlements=True`), they are embedded into both slots simultaneously:
     * Slot `-5` (`0xFADE7171`) — classic XML plist.
     * Slot `-7` (`0xFADE7172`) — binary **ASN.1 DER** payload (`0x70` / `0xB0` with sorted keys) expected by iOS 15–18 and TrollStore.
   * Menu `21` also supports batch Ad-Hoc signing of every `.dylib`, `.framework`, and `.appex` inside `.app`.

-----

## 🗜️ Zstandard and Archive Extraction

Ready for modern Rootless tweak packages:

- **`.deb` extraction** — built-in `ar` format parser opens `.deb` containers without external binaries.
- **`.zst` support** — `core/zstd_lite.py` decompresses `data.tar.zst` and `control.tar.zst` in pure Python (full RFC 8878 implementation: FSE, Huffman, dictionaries, sliding memory window, and `XXH64` checksum verification) with zero subprocesses, bypassing iOS sandbox restrictions.
- **System `libarchive`** — on iOS/iPadOS, native `/usr/lib/libarchive.2.dylib` is used via `ctypes` for LZMA and XZ when `_lzma` is absent in Pythonista.
- **Zip Slip protection** — all extracted paths and symlinks are validated via `realpath` and `os.sep` boundary checks.

-----

## 🧩 Substrate Manager: Custom Substrates & ElleKit

Since v1.1.6+, legacy jailbreak-only substrates incompatible with the sandbox (libhooker, roothide, TweakInject, pspawn) were dropped in favor of **ElleKit**, **Jailed Substrate**, and **testing any custom/proprietary substrates**.

**Menu Option 11 (Substrate Manager):**

- Automatically scans `assets/` and lists all stored `.dylib` libraries by number.
- **Option `i` (Import):** accepts any `.dylib`, `.deb`, `.zip`, or `.zst` (such as `ellekit.deb`, `libellekit.dylib`, or your own custom hooking engine), extracts archives with symlink resolution, lets you pick the desired `.dylib` if multiple exist, saves it to `assets/`, and installs it into `.app` as **`sb.dylib`**.
- **Option `n` (No substrate):** disables substrate embedding — required for standalone tweaks like YTLite or BHTwitter.
- **Option `d` (Delete):** removes installed `sb.dylib` from `.app`.

**Auto-adaptation & Safety Guards:**

- During tweak injection (`core/substrate.py`), paths to `CydiaSubstrate`, `libsubstrate.dylib`, and `libellekit.dylib` (both rootful and `/var/jb/...`) are automatically rewritten to `@executable_path/sb.dylib`, making tweaks run against whichever substrate you placed in `sb.dylib`.
- Warns and asks confirmation before overwriting an existing `sb.dylib` in `.app`.
- Offers to remove any existing `sb.dylib` when switching to "NO substrate" mode.

-----

## 🔐 Entitlements

Menu option `13` generates `entitlements.plist` inside `.app`:

- **Team ID** is extracted automatically from `embedded.mobileprovision` (`ApplicationIdentifierPrefix`) or **extracted directly from the binary** (`LC_CODE_SIGNATURE` → `extract_entitlements_from_binary`). Falls back to `TEAMID12345` placeholder (replaced during signing).
- Always sets `application-identifier` and `com.apple.developer.team-identifier`.
- Removes problematic keys (`application-groups`, `associated-domains`, `ubiquity-kvstore-identifier`, `icloud-container-identifiers`) if inherited from the original app, and updates `keychain-access-groups`.
- **Available for any account:**
  - `get-task-allow` — required for JIT / tweak debugging / emulators.
  - Extended Virtual Memory (`com.apple.developer.kernel.extended-virtual-addressing`) — removes RAM limits for heavy mods/games.
- **Paid Apple ID ($99) only:**
  - Push Notifications (`aps-environment`).
  - Associated Domains (Universal Links).
  - iCloud (`icloud-container-identifiers`, `icloud-services`).
- **For `.tipa`:** automatically merges TrollStore flags:
  - `com.apple.developer.kernel.extended-virtual-addressing: true`
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`

-----

## 🛠️ Advanced Patches

Menu option `14` is implemented in `advanced_patches.py`. Before prompting, the script checks which patches apply to the current package (`check_patch_availability`):

| Patch | Availability Condition | Effect |
| :--- | :--- | :--- |
| Lower iOS version | `MinimumOSVersion` exists | Updates `MinimumOSVersion` in main `Info.plist`, all `PlugIns/*.appex`, **and patches `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS` inside all Mach-O binaries** |
| Remove device restrictions | `UISupportedDevices` exists | Removes `UISupportedDevices` key completely |
| Remove plugins | `PlugIns/` folder exists | Deletes `PlugIns/` completely (useful for free accounts with a 3 App ID limit) |
| Remove Apple Watch | `Watch/` or `WatchPlugIns/` exists | Deletes corresponding directories |
| Remove URL schemes | `CFBundleURLTypes` exists | Deletes the key completely — useful when cloning apps |
| White icon fix | `CFBundleIcons`, `CFBundleIcons~ipad`, or `CFBundleIconName` exists | Removes these keys so iOS loads loose icon files instead of `Assets.car` |

-----

## 🧬 Deep Bundle ID / Version Replacement

When changing Bundle ID or version (options `2` and `4`, as well as via JSON or Quick Plist editor), you can choose **Deep replacement**, powered by `deep_patch_string_in_bundle`:

- Walks all files in `.app`, skipping media, fonts, compiled storyboards (`.nib`, `.storyboardc`), `.car`, `Info.plist`, `entitlements.plist`, and `embedded.mobileprovision`.
- Mach-O binaries are patched via `patch_strings.py` (safe byte-exact replacement with `\x00` padding via `mmap`, no file shifting); logs the **exact match count** per binary.
- Regular files (`.json`, `.xml`, `.js`, `.txt`, `.html`, `.css`, `.yaml`, `.plist`, `.strings`, engine files like Unity `global-metadata.dat`) are patched directly (without null padding for plain text configs); file size limit is **200 MB**.
- **Limitation:** the new string must not exceed the old string's UTF-8 byte length, otherwise binary/non-text files are skipped (plain text configs and `Info.plist` are still updated).
- Bundle ID is additionally cascade-updated across `Info.plist` of all `PlugIns/*.appex` and `Watch/*.app`.

-----

## 🔧 Hex Patcher, ARM64 Disassembler, Recon & XREFs

Menu option `15` launches the built-in interactive Hex Editor and ARM64 Reverse Engineering toolkit (`hex_patcher/`), allowing you to search, disassemble, and patch bytes, strings, and ARM64 instructions directly on-device without rebuilding the IPA or using a PC.

After selecting `.app`, all files inside it (main binary, `Assets.car`, and any other asset) are accessible:

- **Mobile 16-byte grid** — addresses and hex columns fit cleanly on an iPhone screen in a-Shell mini without line wrapping.
- **Semantic card dump** — scans files for meaningful ASCII strings, renders them as cards showing available trailing `\x00` padding bytes, and lets you edit strings in place.
- **Match highlighting** — uses `console.set_color()` in Pythonista 3 and ANSI escape codes in terminals, highlighting matches in green across both HEX and ASCII columns.
- **Paged dump viewer** — configurable step, rows per page, and block separators; jump by row (`g`), offset (`o`), or HEX (`h`), and highlight searches (`f`); files >10 MB preview the first 10 MB for responsiveness.
- **Search** — HEX, exact text, case-insensitive text, and wildcard masks (`?`, `*`, `F?`, `?3` optimized via longest fixed sub-pattern in `MaskSearcher`); offsets are saved for reuse.
- **Full string context** — resolves the full C-string boundaries around matches and prints `[Text context]: "Full string"`.
- **Smart full-string replacement** — when matching a short substring inside a longer phrase, offers to edit the entire string with automatic available-byte calculation and `\x00` padding.
- **Search and replace** — batch-replace all matches or interactively pick match indices/ranges.
- **Edit at offset** — overwrite bytes at any hex/decimal offset with live HEX and ASCII preview.
- **`VA ↔ Offset` calculator** — translates between Mach-O Virtual Addresses and File Offsets (`MachOAnalyzer`).
- **Extended ARM64 Quick Patcher** — fast presets and opcode generator (by `VA` or `Offset`):
  - `RET` (`C0 03 5F D6`), `NOP` (`1F 20 03 D5`)
  - `RETURN TRUE (1)`, `RETURN FALSE (0)`
  - `RETURN INT32` (`MOVZ/MOVN/MOVK W0 + RET`)
  - **`RETURN INT64`** (`MOVZ/MOVN/MOVK X0 + RET`)
  - **`RETURN FLOAT32`** / **`RETURN FLOAT64`** (`FMOV S0, W0 + RET` / `FMOV D0, X0 + RET`)
  - **`BRANCH B <target_VA>`** — computes relative unconditional branch `B imm26` to target `VA`.
- **Pure-Python ARM64 Disassembler (`arm64_disasm.py`):**
  - Decodes core AArch64 instructions (`STP`/`LDP` for GPR & SIMD/FP, `LDR`/`STR`/`LDUR`/`STUR`/`LDR literal` with register & pre/post-indexed addressing, `B`/`BL`/`B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ`/`BR`/`BLR`/`RET`/`RETAA`/`RETAB`, `ADRP`/`ADR`, `MOV`/`MOVZ`/`MOVN`/`MOVK`, logical bitmasks `AND`/`ORR`/`EOR`/`TST`, bitfields `SBFM`/`UBFM`/`BFM`/`LSL`/`LSR`/`ASR`/`UXTB`/`UXTH`/`SXTB`/`SXTH`/`SXTW`/`UBFX`/`SBFX`/`BFI`, `ADD`/`SUB`/`CMP`/`CMN`, `MUL`/`MADD`/`MSUB`/`UDIV`/`SDIV`, `CSEL`/`CSET`/`CSETM`, `FMOV`/`FCMP`, `PACIBSP`/`AUTIBSP`/`BTI`/`NOP`/`SVC`/`BRK`) without `capstone`.
  - Tracks `ADRP + ADD` and `ADRP + LDR` pairs in real time to annotate instructions with `__cstring`, `__objc_classname`, `__objc_methnames`, `@selector(...)`, `class:...`, `__cfstring`, and symbol names (`LC_SYMTAB`, `__stubs`, `__got`).
  - Jump to any `VA`/`Offset` (`g`) and apply ARM64 patches directly from the disassembly view (`a [VA/Off]`).
- **Symbol & String Recon (`Recon`):**
  - Extracts and filters `LC_SYMTAB`, `__stubs`/`__got` (with `LC_DYLD_CHAINED_FIXUPS`), `__objc_classname`, `__objc_methnames`, and `__cstring`.
  - Direct commands in results: **`x <num>`** (find XREFs), **`d <num>`** (open in ARM64 disassembler), and **`p <num>`** (instant ARM64 patch).
- **Cross-Reference Scanner (`XREFs` — `find_xrefs_to_va`):**
  - Finds direct references in `__text` (`ADRP+ADD`, `ADRP+LDR`, `ADR`, `B`, `BL`, `B.cond`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, `LDR literal`) and **indirect 2-hop references** through `__objc_selrefs`, `__objc_classrefs`, `__objc_superrefs`, `__cfstring`, `__got`, `__auth_got`, `__la_symbol_ptr`, `__nl_symbol_ptr` (including `LC_DYLD_CHAINED_FIXUPS` on iOS 15+).
  - Resolves enclosing function names from `LC_SYMTAB` and lets you jump straight into disassembly (`d <num>`) or patching (`p <num>`).
- **Found offsets list** — numbered match list for fast jumping.
- **Transaction undo log (`undo_log.json`)** — step-by-step rollback (safe & forced, up to 100 transactions).
- **JSON patch import/export** — reuse patches across app versions.

**`hex_patcher/` module structure:**

- `core/` — masked search engine, undo transactions, exceptions, data types.
- `analyzers/` — Mach-O analyzer (`MachOAnalyzer`: VA↔Offset, symbols, `__stubs`/`__got` with Chained Fixups, `__objc_classlist`, ObjC/CSTR, XREFs), Pure-Python ARM64 Disassembler (`Arm64Disassembler`), and `MaskSearcher`.
- `scripting/` — scripting & analysis engine (`BinaryView`, `Function`, `BasicBlock`, `AppBundle`, `CFG`, `Pseudo-C`, ARM64 assembler, REPL, and `.py` plugin runner).
- `managers/` — backup and undo history management (`undo_log.json`).
- `utils/` — hex/ASCII conversion and context helpers.
- `interactive.py` — interactive console UI.
- `json_patcher.py` — load and save JSON patch sets.

All edits are applied directly to files in the temporary build directory. Using the Hex Patcher (or `BinaryView` console/plugins) sets `hex_patcher_used`, appending `_patched` to the output filename automatically. On exit, `undo_log.json` is deleted alongside `Temp_ipa/`.

-----

## 🐍 Python Console, BinaryView API, CFG, Pseudo-C & Plugins

Inside the Hex Editor (`15 → 7`), options **9 (`Python Console`)** and **10 (`Run Python Script`)** provide a Binary Ninja-inspired scripting engine (`hex_patcher/scripting/binary_view.py`).

### Object Model & API

- **`bv` (`BinaryView`):**
  - `bv.functions()` — indexes all function start addresses from `LC_FUNCTION_STARTS` (ULEB128).
  - `bv.func_at(target)` — returns a `Function` object by `VA`, symbol name, ObjC method (`'-[Class method]'`), selector, or string.
  - `bv.classes(filter)` / `bv.methods(filter)` — parses `__objc_classlist`: classes, superclasses, instance (`-`) and class (`+`) methods, including relative method lists (`0x80000000`) and IMP addresses.
  - `bv.symbols(filter)` / `bv.strings(filter)` / `bv.find(hex_or_mask)` / `bv.xrefs(target)`.
  - `bv.disasm(target, count=20)` — quick annotated disassembly with function labels.
  - `bv.read(va, size)` / `bv.write(va, data)` / `bv.undo()`.
  - `bv.va_to_offset(va)` / `bv.offset_to_va(offset)`.
  - **`bv.asm(va, code_str)` & `bv.patch_asm(va, code_str)`** — built-in ARM64 assembler (supports `NOP`, `RET`, `BRK`, `BR`/`BLR`, `B`/`BL`/`B.<cond>` with absolute VAs or `+`/`-` relative offsets, `CBZ`/`CBNZ`, `MOV`, `ADD`/`ADDS`/`SUB`/`SUBS`, `CMP`/`CMN`, `FMOV`, `LDR`/`STR`/`LDRB`/`STRB`/`LDRH`/`STRH`; chain multiple instructions using `;` or newlines).
- **`Function` & `BasicBlock`:**
  - `fn.cfg()` — builds the Control Flow Graph, splitting the function into `BasicBlock`s with `preds` and `succs` edges and printing the structured blocks.
  - `fn.pseudo()` — heuristic decompiler into **Pseudo-C / Pseudo-ObjC**: tracks `X0–X3` registers, folds `objc_msgSend` / `objc_msgSend$` calls into `[receiver selector]` syntax, and reconstructs 64-bit `MOVZ+MOVK` constants (detecting inline ASCII strings).
- **`app` (`AppBundle`):**
  - `app.plist`, `app.save_plist(data)`, `app.adhoc_sign()` (batch Ad-Hoc signing of all Mach-O binaries in `.app`).

### Python Console Examples (Option `9`)

```python
>>> bv.classes('Premium')
>>> bv.methods('isSubscribed')
>>> bv.func_at('-[UserModel isSubscribed]').cfg()
>>> bv.func_at('-[UserModel isSubscribed]').pseudo()
>>> bv.xrefs('objc_msgSend')[:5]
>>> bv.patch_asm(0x100400000, 'MOV W0, #1; RET')
>>> bv.undo()
```

The interactive REPL also provides helper functions: `scripts()`, `run_script('name.py')`, and `reload()` (clears cached modules when developing plugins in Pythonista).

### Plugins (`.py` Scripts — Option `10`)

Place custom automation scripts inside `~/Documents/IPA_Workspace/Scripts/*.py` (or pick any `.py` file via the file picker). When executed, scripts automatically receive `bv`, `app`, `BinaryView`, and `color_print` in their global namespace.

-----

## 📁 File Manager

Menu option `8` launches the interactive file manager (`file_explorer/`) inside the unpacked `.app`:

- **Sandbox guard** — blocks navigation outside the `.app` bundle.
- **Directory navigation** with item counts per folder.
- **Wildcard file search** (e.g., `*.plist`, `*.dylib`, `*.sqlite`, `*.json`, `Info`) across `.app`.
- **File type tagging:** folders (`[DIR]`), Mach-O binaries (`[Mach-O]`), text/config files (`[Text]`), SQLite databases (`[Database]`), and regular files.
- **Mach-O Tools (options 1–11):**
  - List dependencies (`LC_LOAD_DYLIB`).
  - Modify dependency paths with prefixes (`@executable_path/`, `@loader_path/`, `@rpath/`), including batch mode.
  - Add new dependencies (`LOAD`, `WEAK`, `REEXPORT`, `UPWARD`).
  - **Weaken dependencies (`LC_LOAD_DYLIB` → `LC_LOAD_WEAK_DYLIB`).**
  - **Manage `LC_RPATH` (view and add).**
  - **Remove ASLR (`MH_PIE`, 32-bit guard), Strip signature (`LC_CODE_SIGNATURE`), and Ad-Hoc Sign (SHA-256).**
  - Restore from backup.
  - **Auto-rollback** — immediately restores from backup if the binary structure fails validation after editing.
  - File summary (size, architectures, dependency count, `LC_RPATH`, ASLR and signature statuses).
- **File editing:**
  - `Info.plist` and other plists — interactive key/type editor (strings, ints, floats, bools, arrays, dicts) or XML text mode.
  - JSON — encoding auto-detection (`utf-8`, `cp1251`, `latin-1`, `cp866`), syntax validation before saving, pretty formatting.
  - Text files — edit via temporary file or built-in Pythonista editor.
  - SQLite databases (`.db`, `.sqlite`, `.sqlite3`).
  - Binary files — open directly in Hex Editor.
- **Backups** created before edits with local restoration (including automatic `-wal`/`-shm`/`-journal` cleanup for SQLite) and auto-pruning (retains latest 5 backups).
- **Content viewer** for text and binary files with encoding auto-detection and HEX preview.

-----

## 🗄️ SQLite Database Editor

Interactive management of database files (`.db`, `.sqlite`, `.sqlite3`) inside the app bundle (`file_explorer/sqlite_tools.py`). Built on Python's standard `sqlite3` with zero external dependencies. Useful for modifying local settings, game data, caches, and configs stored inside `.app`.

**Capabilities:**

- **Automatic schema reading** — lists tables (including `sqlite_sequence` and hidden system tables via `s`) with row counts; detects VIEW and `WITHOUT ROWID` tables.
- **Edit `sqlite_master` (`m`)** — enables `PRAGMA writable_schema = ON` to inspect/modify schemas, DDL, and triggers.
- **Paged table viewer** with vertical card and horizontal grid toggle (`v`).
- **Cell-level editing** by record number with automatic type inference (`NULL`, `int`, `float`, string).
- **Custom SQL queries** — execute `SELECT`, `UPDATE`, `DELETE`, and other statements.
- **Automatic backup** created before any modification.
- **Built-in rollback (`r`)** — restore directly from the table or DB menu (cleaning up `-wal`, `-shm`, `-journal`).
- **Automatic WAL flush** — executes `PRAGMA wal_checkpoint(TRUNCATE)` on exit.

**How to use:**

1. Select option `8` (File Manager) from the main menu.
2. Navigate to the desired `.db` / `.sqlite` / `.sqlite3` file (or search `*.sqlite`).
3. Choose the SQLite database editor action.
4. Pick a table, edit records, or run an SQL query.
5. If anything goes wrong, restore from backup right inside the menu.

> Modified databases are packed into the final `.ipa` / `.tipa` when building (option `9`).

-----

## 🩻 Binary Thinning

Menu option `16` analyzes FAT and FAT64 binaries and strips legacy 32-bit architectures (ARMv7, ARMv7s), keeping 64-bit slices (ARM64/ARM64e). This reduces binary size and frees Mach-O header space for tweak injection.

**How it works:**

1. Checks whether the binary is FAT/FAT64.
2. Lists all architectures (`cputype_12` = ARMv7, `arm64`, `arm64e`).
3. If 32-bit slices are present, prompts to remove them.
4. Creates a backup of the original binary (`.bak_thin`).
5. Performs thinning via `thin_binary_to_arm64`.
6. Displays freed megabytes and remaining architectures.

**Important:** after thinning, the app will no longer run on 32-bit devices (iPhone 5 and older).

-----

## 🔄 Backup Restoration

Backups are created automatically before file modifications and stored in `~/Documents/IPA_Workspace/Backups/`. Old backups are pruned automatically. Restoration is available in three places:

**Main Menu (option 17):**

1. **Restore `Info.plist`** — from the snapshot taken when entering the edit menu (`Backups_info_plist/`).
2. **Restore binaries** — from `.bak`, `.bak_thin`, `.bak_macho`, or `.bak_tweakrm` backups created during Mach-O edits, tweak removal, or thinning.
3. **Pick a specific backup** — restore one chosen backup.
4. **Restore all backups** — restore every binary backup found.

**File Manager:** local restoration of databases, configs, and files from `.bak.<timestamp>` snapshots, plus quick rollback inside the SQLite editor.

**Hex Patcher:** step-by-step byte-level rollback via `undo_log.json`.

-----

## 🌐 Web Transfer (Wi-Fi File Upload)

`web_transfer.py` is a built-in, secure multi-threaded HTTP/1.1 server for uploading large files (`.ipa`, `.tipa`, `.zip`, `.deb`, `.dylib`) from a PC to iPhone/iPad over local Wi-Fi without cables or AirDrop:

- **Files up to 5 GB** with streaming buffered writes (`memoryview` + `readinto1`, 4 MB buffer) and smoothed transfer speed in MB/s.
- **Seamless integration:** uploaded files are saved to `~/Documents/IPA_Patcher_Files/`, immediately visible to `main.py` pickers.
- **Access security:** rotating 6-digit PIN verified via `secrets.compare_digest` (timing-attack safe), anti-brute-force IP banning (5 failed attempts → 10 min ban stored in `blacklist.json`), connection cap (`MAX_CONNECTIONS = 10`), rate limiting (`60 req/min`), Directory Traversal protection, and CSP / XSS security headers.
- **Background mode & logging:** Pythonista keep-alive (`background.keep_alive()`, `set_idle_timer_disabled`), port customization, separate upload and masked security audit logs.
- **Bilingual web UI (RU/EN)** with an instant switcher on both login and upload pages.

-----

## 🛡️ Security and Reliability

- **Path traversal / Zip Slip protection** — all archive paths and symlinks in `.ipa`, `.tipa`, `.zip`, `.tar.*`, `.deb`, and File Manager are verified via `os.path.realpath` and `os.sep` boundary checks.
- **Strict Mach-O parsing** — enforces bounds on `ncmds` (≤1000), `cmdsize` (≤4096 bytes), and FAT slice count (1–20).
- **Header space verification** — calculates free padding between load commands and the first section (`min_section_offset`) to prevent corrupting executable code.
- **ASLR 32-bit safety guard** — blocks `MH_PIE` removal on 64-bit and universal (32+64) binaries.
- **FAT64 support** — full parsing, thinning, signature stripping, and Ad-Hoc signing on 64-bit universal binaries.
- **Alignment compliance** — preserves 8-byte alignment when patching Mach-O load paths and 16 KB (`0x4000`) `__LINKEDIT` page alignment for ARM64.
- **iOS Jetsam (OOM) protection** — 1 MB streaming ZIP writes, adaptive delays for large IPAs (>100 MB / >500 MB / >1 GB), and `mmap` for low-memory binary searching/patching.
- **Safe `mmap` handling** — context managers guarantee descriptor release and prevent file locks.
- **Encrypted IPA blocking** — checks `cryptid` before modifying binaries.
- **Suspicious call scanning** — scans dylibs for `system`, `popen`, `exec*`, `fork`, `ptrace`, `task_for_pid`, and `mach_vm_*`.
- **False-positive filtering** — `_is_ascii_context` heuristic prevents false alerts on random ARM64 instruction bytes.
- **Pre-injection dylib header validation** — rejects 32-bit dylibs and binaries lacking an ARM64/ARM64e slice.
- **Safe plist recovery** — `save_plist_safe` and `load_plist_safe` recover damaged XML/binary plists.
- **JSON validation** — checks syntax before overwriting files.
- **Automatic SQLite & file backups** — created before any change with instant rollback.
- **Filename sanitization** — prevents directory escape via `../` or absolute paths.
- **Strict y/n input & disk checks** — accepts only explicit `y`/`yes`/`д`/`да` or `n`/`no`/`н`/`нет`; `check_disk_space()` warns when storage is low.
- **200 MB deep-patch cap** — enforces memory-safe limits during deep bundle patching.
- **Backups, undo & auto-rollback** — across Hex Patcher, File Manager, and SQLite Editor.
- **Substrate safeguards** — confirmation prompt before overwriting an existing `sb.dylib`.
- **Automatic artifact cleanup** — `Temp_ipa/` and `undo_log.json` are deleted in `finally`, even on errors or Ctrl+C.
- **Smart file discovery** — prioritizes `~/Documents/tmp` and `~/Documents/IPA_Patcher_Files`, avoiding system `/tmp` permission issues.

-----

## 🔬 Mach-O Internals

All binary parsing and modification is implemented manually using `struct`, with zero third-party dependencies:

- **`is_macho_binary`** — detects file type via magic bytes (`MH_MAGIC_64`, `MH_CIGAM_64`, `MH_MAGIC_32`, `MH_CIGAM_32`, `FAT_MAGIC`, `FAT_CIGAM`, `FAT_MAGIC_64`, `FAT_CIGAM_64`).
- **`get_binary_bitness` / `list_all_archs` / `get_macho_summary`** — inspects bitness (32-bit, 64-bit, FAT), architectures, `LC_RPATH`, dependency counts, ASLR, and code signature presence.
- **`inject_lc_load_dylib`** — inserts a load command of the selected type (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`, `LC_LOAD_UPWARD_DYLIB`) with 8-byte alignment or updates an existing entry's type; aborts if header padding is insufficient.
- **`weaken_load_dylib`** — converts an existing `LC_LOAD_DYLIB` into `LC_LOAD_WEAK_DYLIB`.
- **`inject_rpath` / `has_rpath` / `get_rpaths`** — adds, inspects, and checks `LC_RPATH` entries.
- **`remove_aslr` / `is_aslr_enabled`** — checks and clears `MH_PIE` (blocked on 64-bit / universal binaries).
- **`strip_code_signature` / `has_code_signature`** — removes `LC_CODE_SIGNATURE`, truncates the binary safely with `__LINKEDIT` recalculation, and repacks FAT/FAT64.
- **`adhoc_sign_binary`** — signs Mach-O binaries Ad-Hoc in pure Python (`CS_CodeDirectory` v`0x20400`, SHA-256, XML slot `-5`, and ASN.1 DER slot `-7`).
- **`patch_min_os_version`** — updates minimum iOS version inside `LC_BUILD_VERSION` and `LC_VERSION_MIN_IPHONEOS`.
- **`inject_code_signature`** — low-level `LC_CODE_SIGNATURE` writer.
- **`extract_entitlements_from_binary`** — extracts existing entitlements and Team ID from `LC_CODE_SIGNATURE`.
- **`is_ipa_encrypted`** — reads `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` `cryptid` flag to detect FairPlay DRM.
- **`thin_binary_to_arm64`** — extracts the arm64/arm64e slice from FAT/FAT64 binaries.
- **`verify_binary_architecture`** — rejects 32-bit (ARMv7/v7s) binaries lacking a 64-bit slice.

-----

## 🧹 Signature & Temporary File Cleanup

| File / Folder | Purpose |
| :--- | :--- |
| `_CodeSignature/` | File hashes used by iOS signature verification |
| `SC_Info/` | App Store FairPlay SuperCert metadata |
| `embedded.mobileprovision` | Original developer provisioning profile |
| `CodeResources`, `PkgInfo` | Signed resource manifest and package metadata |
| `SignedByEsign` | Signing artifact left by third-party ESign tool |
| `__MACOSX`, `DEBIAN`, `Applications`, `Library` | Auxiliary directories unneeded in user app bundles |
| `~/Documents/IPA_Workspace/Temp_ipa/` | Temporary extraction workspace — deleted on exit |
| `undo_log.json` | Hex Patcher undo journal — deleted on exit |

Signature cleanup walks `.app` recursively, including nested `.appex` extensions and frameworks. Temporary files are removed in a `finally` block.

-----

## 📲 Installing via SideStore / AltStore / TrollStore

- **For `.ipa` in Pythonista (iOS/iPadOS):** opens the iOS **Share Sheet** (`console.open_in`) so you can send the build straight to **SideStore** or **AltStore** for signing.
- **For `.tipa`:** offers built-in Ad-Hoc signing (XML + DER) of all Mach-O binaries before packing, then opens the Share Sheet for **TrollStore**.
- No custom certificates or provisioning profiles are needed — the store signs on install (or uses the built-in Ad-Hoc signature for TrollStore).
- On a-Shell mini and desktop platforms, the output `.ipa`/`.tipa` and `changelog.json` are saved in `~/Documents/IPA_Workspace/Patched_ipa/` for manual installation.

-----

## ❓ FAQ

**Do I need a jailbreak?**
No. All modifications operate at the package level, and output files install via AltStore, SideStore, or TrollStore on stock iOS.

**Which platforms are supported?**
Pythonista 3 and a-Shell mini on iOS/iPadOS, as well as native Python on macOS, Linux, and Windows.

**Where are output files and build history saved?**
Inside `~/Documents/IPA_Workspace/Patched_ipa/` (alongside `changelog.json`).

**Can I revert changes?**
The original file is never modified — outputs are saved as new files with suffixes (`_tweaked`, `_icon`, `_patched`). Individual edits can be reverted via Hex Patcher undo, File Manager auto-rollback & local backups, SQLite rollback, and main menu option `17`.

**Can I edit app databases?**
Yes. File Manager (option `8`) includes a built-in SQLite editor: browse tables (including system tables and `sqlite_master`), edit `.db`/`.sqlite`/`.sqlite3` cells, run custom SQL, auto-backup with rollback, and automatic WAL checkpointing.

**Can I inject multiple tweaks at once?**
Yes. Option `7` includes a multi-picker: select multiple `.deb`/`.dylib`/archive files via space-separated numbers (`1 3`), ranges (`1-3`), `all`, or multiple prompts in Pythonista — all modules are validated and injected in one pass with substrate linked once.

**How do I remove previously injected tweaks?**
Use menu option `20` (Deep analyze & remove injected tweaks): it detects hooks and load commands, safely removes or weakens selected tweaks without breaking `dyld` ordinals, and cleans up orphan substrates and associated files.

**How do I find a function and patch it without a PC (IDA/Hopper/Binary Ninja)?**
In Hex Patcher (option `15`), open `Hex Editor (7)`:
* Under `VA <-> Offset, ARM64 & Recon (8)` → `Symbol & ObjC Recon (4)`, search for a class, ObjC method, `LC_SYMTAB`/`__stubs` symbol, or C-string; type **`x <num>`** for XREFs, **`d <num>`** for annotated ARM64 disassembly, and **`a`** (or **`p <num>`**) to patch.
* Or open **`Python Console (9)`** to use the `BinaryView` API (`bv.classes()`, `bv.func_at(...).cfg()`, `.pseudo()`, `bv.patch_asm(...)`) or run `.py` plugins via option **`10`**.

**Why is disabling ASLR blocked on modern 64-bit apps?**
A built-in safety guard restricts `MH_PIE` removal to 32-bit-only binaries: on ARM64, `dyld` and the XNU kernel refuse to run non-PIE executables. This option is intended strictly for legacy 32-bit apps/games.

**Does Ad-Hoc signing work without `ldid`?**
Yes. `adhoc_sign_binary()` in menu `21` (and `Mach-O Tools` option `11`) is pure Python and generates full SHA-256 `CS_CodeDirectory` signatures with XML (`-5`) and ASN.1 DER (`-7`) entitlements. `.tipa` builds also offer automatic batch signing before packing.

**Why did tweak injection fail?**
Likely insufficient Mach-O header space, unsupported 32-bit architecture, or a FairPlay-encrypted App Store binary. Try menu option `16` (Thin binary) to strip 32-bit slices and free header space.

**Which file sharing mode should I choose?**
Hybrid (`3`) — compatible with both legacy and modern iOS versions.

**Which icon replacement method should I choose?**
Hybrid (`1`) — safe and effective; keeps `Assets.car` intact and prevents iOS 15+ crashes.

**Is Pillow required?**
No. Without Pillow, icons are copied without resizing and still function.

**Are `.deb` and Zstandard (`.zst`) tweaks supported?**
Yes: recursive extraction of `data.tar.*` and `control.tar.*` (including `.zst` via built-in pure-Python `zstd_lite.py`) and dependency resolution from `DEBIAN/control`.

**What if the new Bundle ID or version is longer than the original?**
Deep replacement is skipped for binaries, while text configs and `Info.plist` are still updated.

**Is a substrate required, and can I use my own?**
No, for standalone mods pick "NO substrate" (`n` in option 11). If you need a substrate — including your own custom hook engine for testing — import it via `i` in option `11`: it is stored in `assets/` and embedded into `.app` as `sb.dylib`.

**How does `.tipa` differ from `.ipa`?**
`.tipa` is TrollStore's format: packed uncompressed (`ZIP_STORED`), receives special entitlement flags, and can be automatically Ad-Hoc signed (XML + DER) before packing. Format is auto-detected and switchable anytime via option `19`.

**Can I patch `.tipa` the same way as `.ipa`?**
Yes, all patching features work identically for both formats; only packing compression and automatic entitlements differ.

-----

## 📦 Requirements

- **Python 3.8+**
- **Supported platforms:**
  - **iOS / iPadOS:** [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) or [a-Shell / a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943)
  - **macOS / Linux / Windows:** standard Python 3
- Python standard library only (`sqlite3`, `zipfile`, `plistlib`, `struct`, `shutil`, `tempfile`, `ctypes`, `mmap`, `tarfile`, `hashlib`, `http.server`, `code`, `dataclasses`, `bisect`, `array`); components for archives, Mach-O, Ad-Hoc signing, ARM64 disassembler/assembler, `BinaryView` (CFG/Pseudo-C), XREFs, plist, SQLite editor, and Zstandard are built in (Zero-pip)
- **Pillow** (optional) — for Lanczos icon resizing and optimization
- On macOS/Linux: system `ar` utility for `.deb` (usually pre-installed; falls back to built-in pure-Python parser if absent)
- For tweak injection: decrypted IPA/TIPA; `libsubstrate.dylib` / `libellekit.dylib` / custom substrate optional

-----

## ⚠️ Disclaimer

This tool is created for educational and research purposes to modify **your own** software and packages to which you hold legal rights (personal customization, software development, debugging, testing custom substrates in isolated environments, and studying the Mach-O/IPA format). Before use, ensure your actions comply with the applicable software licenses and local laws. The author assumes no responsibility for any misuse of this software.

-----

<div align="center">

Built for iOS/iPadOS, macOS, Linux, Windows · GPLv3 License

</div>
