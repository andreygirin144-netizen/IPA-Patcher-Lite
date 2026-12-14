<div align="center">

# ⚙️ IPA Patcher Lite

### A standalone local patcher for modifying `.ipa` and `.tipa` files in pure Python — no compiler, no external dependencies

[![Python 3.6+](https://img.shields.io/badge/Python-3.6+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Pythonista 3](https://img.shields.io/badge/Pythonista-3.4+-FF6B35?style=flat-square)](http://omz-software.com/pythonista/)
[![a-Shell mini](https://img.shields.io/badge/a--Shell-mini-FF8C00?style=flat-square)](https://apps.apple.com/app/a-shell-mini/id1543537943)
[![Platform](https://img.shields.io/badge/Platform-iOS%2FiPadOS%20%7C%20macOS%20%7C%20Linux%20%7C%20Windows-lightgrey?style=flat-square)]()
[![No Dependencies](https://img.shields.io/badge/Dependencies-0%20(Zero--pip)-22C55E?style=flat-square)]()
[![Version](https://img.shields.io/badge/Version-1.2.1-blue?style=flat-square)]()
[![License GPLv3](https://img.shields.io/badge/License-GPLv3-red?style=flat-square)](LICENSE)

**Unpack → edit → smart ElleKit manager → multi-tweak injection (`.deb` / `.zst` / `.dylib`) → deep tweak removal → Mach-O patches (ASLR / Strip / Ad-Hoc with XML+DER) → advanced patches → Hex patcher (VA/Offset, ARM64 disassembler, Recon, XREFs and ARM64 presets) → SQLite database editor → rebuild `.ipa` / `.tipa` → Wi-Fi Web Transfer**

</div>

-----

## 📖 Table of Contents

- [What is this](#-what-is-this)
- [Features](#-features)
- [Internationalization (i18n) / Multi-language support](#-internationalization-i18n--multi-language-support)
- [TrollStore (.tipa) support](#-trollstore-tipa-support)
- [How it works](#-how-it-works)
- [Project structure](#-project-structure)
- [Installation](#-installation)
- [Usage](#-usage)
- [Editing menu](#-editing-menu)
- [File sharing: 3 modes](#-file-sharing-3-modes)
- [Icon replacement: 5 methods](#-icon-replacement-5-methods)
- [Tweak injection in detail](#-tweak-injection-in-detail)
- [Deep removal of injected tweaks](#-deep-removal-of-injected-tweaks)
- [Mach-O patches: ASLR, Strip and Ad-Hoc signing (mini-ldid)](#-mach-o-patches-aslr-strip-and-ad-hoc-signing-mini-ldid)
- [Zstandard and archive extraction](#-zstandard-and-archive-extraction)
- [Substrate manager and ElleKit](#-substrate-manager-and-ellekit)
- [Entitlements](#-entitlements)
- [Advanced patches](#-advanced-patches)
- [Deep Bundle ID / version replacement](#-deep-bundle-id--version-replacement)
- [Hex patcher, ARM64 disassembler, Recon and XREFs](#-hex-patcher-arm64-disassembler-recon-and-xrefs)
- [File manager](#-file-manager)
- [SQLite database editor](#-sqlite-database-editor)
- [Binary thinning](#-binary-thinning)
- [Restoring from backups](#-restoring-from-backups)
- [Web Transfer (file transfer over Wi-Fi)](#-web-transfer-file-transfer-over-wi-fi)
- [Security and fault tolerance](#-security-and-fault-tolerance)
- [Working with Mach-O](#-working-with-mach-o)
- [Cleaning up signatures and temporary files](#-cleaning-up-signatures-and-temporary-files)
- [Installing via SideStore / AltStore / TrollStore](#-installing-via-sidestore--altstore--trollstore)
- [FAQ](#-faq)
- [Requirements](#-requirements)
- [Disclaimer](#-disclaimer)

-----

## 🧩 What is this

**IPA Patcher Lite** is a portable console tool for local analysis, modification, reverse engineering and tweak injection into `.ipa` and `.tipa` (TrollStore) packages. It can change app identifiers and metadata (including **name localization in `InfoPlist.strings`**), configure entitlements (**with extraction of the base entitlements from the binary**), replace the icon (masking `Assets.car` instead of deleting it), configure file sharing, perform **multi-tweak injection** (`.dylib`, MobileSubstrate packages, `.deb`, `.zst`, frameworks) with a choice of load command type (`LOAD` / `WEAK` / `REEXPORT` / `UPWARD`) and **selective injection into `.appex`**, **deeply scan and remove injected tweaks**, apply advanced patches (lowering the minimum iOS version **both in `Info.plist` and in `LC_BUILD_VERSION` inside the Mach-O**, removing device restrictions, removing plugins), **strip ASLR (`MH_PIE`), strip the signature (`strip`) and perform Ad-Hoc signing (XML + ASN.1 DER)**, edit and analyze binaries in the built-in Hex patcher (**with a Pure-Python ARM64 disassembler, `Recon` for symbols/ObjC/C-strings, `XREFs` cross-reference search, a `VA ↔ Offset` calculator and ARM64 patches**), browse and edit files inside `.app` via an interactive file manager, **edit embedded SQLite databases (`.db`, `.sqlite`, `.sqlite3`)**, remove 32-bit architectures, receive files over Wi-Fi via **Web Transfer**, restore files from backups, and prepare the package for installation via **SideStore**, **AltStore** or **TrollStore** — with no jailbreak, no compiler and no third-party libraries.

The project follows the **Zero Dependencies** concept: no `pip install` required. All low-level operations — Mach-O and FAT/FAT64 parsing, `LC_LOAD_DYLIB` injection, Ad-Hoc signing (`CS_CodeDirectory` + SHA-256 + ASN.1 DER), in-memory byte-level string replacement, Zstandard and `ar` archive decoding, ARM64 disassembly and XREFs search, masking of the `Assets.car` asset catalog B-tree, and working with the embedded SQLite engine — are implemented exclusively with the Python standard library and system iOS APIs.

The script is optimized for running locally on iPhone and iPad (**Pythonista 3**, **a-Shell mini**), and also works natively on macOS, Linux and Windows. The environment is detected via `try/except import` and `sys.platform`, and archive extraction, file dialogs and available system functions (for example, the Share Sheet only works in Pythonista on iOS) adapt to it automatically. All file system and archive operations are protected against directory traversal and have limits on data size and structure, so the tool doesn't crash or corrupt binaries on damaged or hostile input files.

-----

## ✨ Features

|Category                                          |Description                                                                                                                                                                                                                                                       |
|--------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
|🌍 **Multi-language (i18n)**                       |English and Russian support with auto-detection from the system, on-the-fly switching (item 18) and saving to the config                                                                                                                                         |
|📦 **Unpack / pack IPA and TIPA**                  |Extracts and builds `.ipa` and `.tipa` (ZIP) while preserving Unix permissions (`chmod`); format is determined by extension; choice of compression level (`Stored`, `Deflate 6`, `Deflate 9`); the temp folder `~/Documents/IPA_Workspace/Temp_ipa/` is cleaned up on completion|
|🏪 **TrollStore (.tipa) support**                  |Automatic preparation of `entitlements.plist` with TrollStore flags, `Info.plist` configuration, uncompressed packing (`ZIP_STORED`), **auto-offer of Ad-Hoc signing (XML + DER) of all Mach-O files before building**; on-the-fly IPA/TIPA format switching (item 19)|
|✏️ **Info.plist editing**                          |Name (`CFBundleDisplayName` / `CFBundleName`) **with update of all `*.lproj/InfoPlist.strings` localizations**, version (`CFBundleShortVersionString`), build number (`CFBundleVersion`); safe plist reading and writing with fallback recovery              |
|🔑 **Bundle ID change**                            |Cascades the identifier update through the main `Info.plist`, all `PlugIns/*.appex`, `Watch/*.app` and any nested `.appex` in the `.app` tree                                                                                                                    |
|🧬 **Deep ID and version replacement**            |A single function patches the Bundle ID and version in all Mach-O files (with `\x00` padding) and text files (without nulls) of a package up to 200 MB; exact occurrence counting                                                                               |
|🔐 **Entitlements configuration**                  |Generates `entitlements.plist` with Team ID auto-detection from `embedded.mobileprovision` **and extraction of existing entitlements from the binary (`LC_CODE_SIGNATURE`)**; free and paid Apple IDs; stripping of conflicting App Groups / iCloud; JIT and Extended Memory; TrollStore flags for `.tipa`|
|✍️ **Ad-Hoc signing (mini-ldid) + DER**            |Built-in `CS_SuperBlob` / `CS_CodeDirectory` v`0x20400` generator in pure Python with per-page SHA-256 hashes and embedding of `entitlements.plist` as both **XML (slot `-5`) and ASN.1 DER (slot `-7`)**; supports thin and FAT/FAT64 binaries               |
|🛡️ **ASLR removal and signature Strip**           |**Item 21 and Mach-O Tools (9, 10):** clearing the `MH_PIE` (ASLR) flag and cutting out `LC_CODE_SIGNATURE` with safe tail truncation, `__LINKEDIT` recalculation and FAT/FAT64 repacking                                                                          |
|📁 **File sharing: 3 modes**                       |Legacy (`UIFileSharingEnabled`), modern (`LSSupportsOpeningDocumentsInPlace`) or hybrid (both keys); `UISupportsDocumentBrowser` is enabled in all modes                                                                                                          |
|🖼️ **Hybrid icon replacement**                     |5 methods: hybrid (`Assets.car` masking + loose icons), BOM-index masking only, loose icons only, standard replacement, `Assets.car` deletion. Masking (`AppIcon` → `XppIcon`) prevents crashes on iOS 15–17+                                                    |
|🎨 **Icon optimization via Pillow**               |Resizing to the required size (`@2x` / `@3x` / `~ipad`), quantization of small icons; without Pillow — a safe fallback to direct copying                                                                                                                          |
|🔢 **CFBundleVersion auto-increment**             |When the icon is replaced, the build number is incremented so iOS resets the icon cache in SpringBoard                                                                                                                                                           |
|💉 **Multi-tweak injection**                       |Select several `.dylib`, `.zip`, `.deb`, `.tar`, `.lzma`, `.xz`, `.gz`, `.tgz`, `.zst` in one pass; frameworks, bundles and libraries are copied with deduplication; dependencies from `DEBIAN/control` are resolved automatically; **choice of load command type** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`)|
|🧹 **Deep removal of injected tweaks**            |**Menu item 20:** deep scan of Mach-O binaries for hooks (`MSHookFunction`, `DobbyHook`, `EKHook`, `rebind_symbols`), removal/weakening of load commands without shifting `dyld` indices, cleanup of orphan substrates and related files/bundles                |
|🧩 **Selective injection into App Extensions**    |Before injection you can choose: inject only into the main binary (safer for widgets/notifications), into all `PlugIns/*.appex`, or select specific extensions manually                                                                                           |
|🗜️ **Pure-Python Zstandard**                       |The `zstd_lite.py` module extracts Rootless `.zst` tweaks (`data.tar.zst`, `control.tar.zst`) without external modules and without `subprocess` — this bypasses iOS sandbox restrictions                                                                         |
|🛡️ **System libarchive (ctypes)**                  |On iOS the native `/usr/lib/libarchive.2.dylib` is used for LZMA/XZ even when the `_lzma` module is missing in Pythonista                                                                                                                                         |
|🌍 **Cross-platform extraction**                   |iOS — `libarchive`; macOS/Linux — system `ar` and `tarfile`; Windows and others — built-in Pure-Python `ar` container parser                                                                                                                                      |
|🧩 **Substrate manager (ElleKit)**                 |Scanning and selecting substrates from `assets/`, import from `ellekit.deb` / `libellekit.dylib` with filtering of system junk, safeguards against accidental overwriting of `sb.dylib`, "no substrate" mode                                                      |
|🛡️ **Dylib validation before injection**           |Mach-O header validation, rejection of 32-bit files, scanning for suspicious calls (`system`, `popen`, `exec*`, `fork`, `ptrace`, IOKit)                                                                                                                          |
|🛣️ **@rpath / @executable_path / @loader_path**    |Switchable dynamic library load path mode with support for internal tweak links, **WEAK/REEXPORT/UPWARD commands and `LC_RPATH` management**                                                                                                                      |
|🔍 **Encryption check**                            |Detects `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` (`cryptid`) before injection; **blocks injection into encrypted (FairPlay) IPAs**                                                                                                                          |
|🩻 **Architecture check and thinning**             |Validates ARM64/ARM64e and automatically thins a FAT binary to the arm64 slice before injection                                                                                                                                                                  |
|🩻 **Binary thinning**                             |Menu item 16: removal of 32-bit architectures (ARMv7/v7s) from FAT and FAT64 binaries, freeing space for load commands                                                                                                                                            |
|🧵 **String patching in binaries**                 |Byte-level replacement of load paths preserving length with `\x00` padding via `mmap`                                                                                                                                                                             |
|🛠️ **Advanced patches**                            |Lowering `MinimumOSVersion` (**in Info.plist and in Mach-O `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS`**), removing `UISupportedDevices`, `PlugIns`, Apple Watch, `CFBundleURLTypes`, white icon fix                                                           |
|📝 **Advanced JSON editing**                       |The full `Info.plist` is exported to a temporary JSON file for editing in any text editor                                                                                                                                                                         |
|🔧 **Hex patcher, ARM64 disassembler, Recon and XREFs**|Search/replace HEX/strings/masks, semantic cards, `VA ↔ Offset`, **ARM64 Quick Patcher** (`RET`, `NOP`, `BOOL`, `INT32/64`, `FLOAT32/64`, `B <VA>`), **Pure-Python ARM64 disassembler** with `ADRP+ADD`/`LDR` annotations, **Recon** (`LC_SYMTAB`, ObjC, `__cstring`), **`XREFs` cross-reference search** (direct and via `__objc_selrefs`/`__cfstring`/`__got`), undo and JSON patches|
|📁 **File manager**                                |Navigation inside `.app`, mask-based file search, viewing and editing plist/JSON/text, advanced Mach-O tools (1–11), committing changes, auto-rollback on invalid structure                                                                                       |
|🗄️ **SQLite database editor**                      |Built-in editing of `.db`, `.sqlite`, `.sqlite3` files: automatic schema reading, vertical/horizontal table views, targeted cell editing, `sqlite_master`, arbitrary SQL queries, auto-backup, rollback and automatic WAL flush                                  |
|🌐 **Wi-Fi Web Transfer**                          |Built-in secure HTTP server (`web_transfer.py`) for uploading files up to 5 GB to an iPhone via a browser, with PIN code, anti-brute-force protection and a bilingual web interface                                                                              |
|🔄 **Restoring from backups**                      |Menu item 17: restoring `Info.plist` and binaries from backups; local restoration of databases and files directly in the file manager                                                                                                                              |
|✅ **Strict y/n validation**                       |`ask_yes_no` accepts only `y`/`yes`/`д`/`да` or `n`/`no`/`н`/`нет` and re-asks on any other input                                                                                                                                                                 |
|🧹 **Removal of signatures and junk**              |Cleans `_CodeSignature/`, `SC_Info/`, `embedded.mobileprovision`, `CodeResources`, `Library`/`Applications`/`DEBIAN`, the `SignedByEsign` artifact                                                                                                                |
|🗑️ **Auto-cleanup after run**                      |On completion, the temporary working folder `Temp_ipa/` and the Hex patcher's rollback journal `undo_log.json` are deleted                                                                                                                                        |
|📲 **Send to SideStore / AltStore / TrollStore**   |In Pythonista on iOS the system Share Sheet opens; for `.tipa`, installation via TrollStore is offered                                                                                                                                                            |
|📱 **Smart file selection**                        |In Pythonista — system dialogs; on other platforms — a list of files from `~/Documents/tmp` / `IPA_Patcher_Files` / `Temp_ipa/` with selection by number, ranges and `all`                                                                                       |

-----

## 🌍 Internationalization (i18n) / Multi-language support

The project fully supports two languages: **Russian** and **English**.

- **Auto-detection:** On first launch, the interface language is automatically determined from the device's system settings (including `NSLocale` in Pythonista on iOS and environment variables on PC).
- **On-the-fly switching:** Available at any time via menu item **18** (and item **12** in `web_transfer.py`) or at launch via a command-line argument: `python3 main.py --lang en` (or `--lang ru`).
- **Persistence:** The selected language is automatically saved in the config file `~/Documents/IPA_Workspace/config.json`.
- **Modular architecture:** Texts are moved into clean modular JSON dictionaries in the `locales/` folder, split by component (`_core.json`, `_explorer.json`, `_hex.json`, `_web.json`), making it easy to add new languages.

-----

## 🏪 TrollStore (.tipa) support

The script fully supports `.tipa` for TrollStore — a special format that requires specific package preparation.

**Automatic settings for `.tipa`:**

- **Entitlements for TrollStore** — the following flags are automatically added to `entitlements.plist`:
  - `com.apple.developer.kernel.extended-virtual-addressing: true` — lifts RAM limits
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`
- **Info.plist configuration for compatibility:**
  - `UIApplicationSupportsMultipleScenes: false` — disables multi-scene support
  - `UISupportsDocumentBrowser: true` — enables the document browser
  - `UIFileSharingEnabled: true` — enables file sharing
  - `LSSupportsOpeningDocumentsInPlace: true` — support for opening documents in place
- **Automatic Ad-Hoc signing (XML + DER) before packing:** before building the `.tipa`, the script offers to run the built-in `adhoc_sign_binary()` over the main binary and all `.dylib` / `.framework` / `.appex` inside the `.app`, automatically embedding the prepared `entitlements.plist` into both the XML (`-5`) and ASN.1 DER (`-7`) slots.
- **Packing without compression (`ZIP_STORED`)** — TrollStore requires uncompressed `.tipa` files for fast installation. The script determines the format itself and applies the right packing method.
- **Format auto-detection and switching** — by extension (`.tipa` / `.ipa`) at all stages: unpacking, editing, packing and installation; switching between IPA and TIPA is available on the fly via menu item **19**.
- **Installation via TrollStore** — after building the `.tipa`, the script offers to open the Share Sheet; in Pythonista on iOS the system "Open in" menu appears, where you can choose TrollStore.

**Notes:**

- All patching functionality (name, version, Bundle ID, icon, tweaks, Mach-O patches, etc.) works identically for `.ipa` and `.tipa`.
- Only the packing method (`ZIP_STORED` for `.tipa`, configurable `ZIP_DEFLATED` compression for `.ipa`) and the automatic entitlements settings differ.
- The resulting file gets the `.tipa` extension and is saved to `Patched_ipa`.

-----

## 🔄 How it works

```text
                         [ Select .ipa or .tipa ]
                               │
                               ▼
                Unzip → ~/Documents/IPA_Workspace/Temp_ipa/
                               │
                               ▼
                  Find Payload/*.app, read Info.plist
                               │
                               ▼
        ┌──────────────────────────────────────────────────────────────┐
        │                 Interactive menu (1–21)                      │
        │  name (localized) · version · build · Bundle ID              │
        │  format (IPA/TIPA) · icon (5 methods) · multi-tweak          │
        │  tweak removal · Mach-O (ASLR / Strip / Ad-Hoc XML+DER)      │
        │  entitlements · advanced patches (Plist + LC_BUILD_VERSION)  │
        │  Hex/ARM64/Disasm/Recon/XREFs · file manager + SQLite        │
        │  binary thinning · substrate · backups · language            │
        └──────────────────────────────────────────────────────────────┘
                               │
        ┌───────────────┬──────────────┬───────────────┬────────────────┬──────────────┬──────────────┐
        ▼               ▼              ▼               ▼                ▼              ▼              ▼
  Bundle ID /      Multi-injection  Icon replace-   Entitlements &   Advanced       ARM64 RE &     File manager
  version          · dylib header   ment            Mach-O patches   patches        Hex patcher    & databases
  · Info.plist       check          (5 methods)     · Team ID / from · lower iOS    · HEX/masks    · navigation
  · appex/Watch    · cmd_type &     · Assets.car      binary           (+ Mach-O)   · VA/Offset    · plist/JSON
  · opt. deep        target .appex    masking       · ASLR (MH_PIE)  · remove       · ARM64 patches· SQLite
    binary patch   · LC_LOAD/WEAK/    (BOM index)   · Strip signature  PlugIns/Watch· Disassembler · Mach-O Tools
  · Mach-O edit      REEXPORT/UPWARD· loose icons   · Ad-Hoc (SHA256  · URL/white    · Recon+XREFs    (1–11)
                                    · CFBundleVersion  XML + DER)      icon fix       undo/backup
                                      auto-increment
                               │
                               ▼
                Cleanup of signatures, junk and foreign signing artifacts
              _CodeSignature · SC_Info · embedded.mobileprovision
           CodeResources · Library · Applications · DEBIAN · SignedByEsign
                               │
                               ▼
       (For .tipa, optional) Ad-Hoc signing (XML + DER) of all Mach-O in .app
                               │
                               ▼
              Packing → Name_v1.0_tweaked_icon_patched.ipa/.tipa
                               │
                               ▼
     (optional) Share Sheet → SideStore / AltStore / TrollStore
                               │
                               ▼
        Auto-cleanup: ~/Documents/IPA_Workspace/Temp_ipa/ and undo_log.json
```

-----

## 🗂 Project structure

```text
ipa_patcher/
├── main.py                 # Main orchestrator and interactive menu (1–21)
├── web_transfer.py         # Secure Wi-Fi web file transfer server (PIN, ban list)
├── utils.py                # Console utilities, colored output, logging, free-space check
├── i18n.py                 # Internationalization manager (locale auto-detection, config, translations)
├── assets/                 # Persistent substrate storage (libsubstrate.dylib, libellekit.dylib)
├── locales/                # Localization files (modular JSON dictionaries for RU/EN)
│   ├── en.json             # Base common strings (EN)
│   ├── ru.json             # Base common strings (RU)
│   ├── en_core.json        # Core, entitlements, signing, icons (EN)
│   ├── ru_core.json        # Core, entitlements, signing, icons (RU)
│   ├── en_explorer.json    # File manager and SQLite databases (EN)
│   ├── ru_explorer.json    # File manager and SQLite databases (RU)
│   ├── en_hex.json         # Hex patcher, ARM64 disassembler, Recon, XREFs, IPA utilities (EN)
│   ├── ru_hex.json         # Hex patcher, ARM64 disassembler, Recon, XREFs, IPA utilities (RU)
│   ├── ru_web.json         # Web Transfer (RU)
│   └── en_web.json         # Web Transfer (EN)
│
├── core/                   # CORE — all IPA/TIPA modification logic
│   ├── __init__.py
│   ├── constants.py        # Mach-O constants (MH_PIE, DYLIB_CMD_TYPES, LC_*, FAT64), limits, VERSION (1.2.0)
│   ├── macho.py            # Mach-O/FAT64 parser, LOAD/WEAK/REEXPORT/UPWARD, RPATH, ASLR, Strip,
│   │                       # patch_min_os_version (LC_BUILD_VERSION), Ad-Hoc signing (XML + ASN.1 DER)
│   ├── substrate.py        # Relinking Substrate/ElleKit dependencies to sb.dylib
│   ├── tweak_injector.py   # Multi-tweak injector, deb/ar/tar extractor, .appex selection, dependency resolver
│   ├── tweak_remover.py    # Deep analysis and removal of injected tweaks
│   ├── zstd_lite.py        # Standalone Pure-Python Zstandard decoder
│   ├── plist_editor.py     # Safe reading/writing of bplist and xml-plist, updating localized InfoPlist.strings
│   ├── entitlements.py     # entitlements.plist generator (incl. TrollStore flags), mobileprovision parser, extraction of entitlements from binary
│   ├── advanced_patches.py # iOS downgrade (Plist + Mach-O), removal of plugins, Watch and URL schemes
│   ├── patch_strings.py    # In-place patcher of binary C strings via mmap
│   ├── signature.py        # Removal of old signatures and foreign artifacts
│   └── ipa_utils.py        # IPA/TIPA unpack/pack, multi-tweak picker and mobile selectors
│
├── file_explorer/          # FILE MANAGER AND DATABASES
│   ├── __init__.py
│   ├── browser.py          # Navigation through .app folders, file search, committing changes
│   ├── file_actions.py     # Text/JSON editor, SQLite editor and Hex patcher launch, Pythonista editor
│   ├── sqlite_tools.py     # Interactive SQLite database editor (.db, .sqlite, .sqlite3)
│   ├── macho_tools.py      # Mach-O Tools (1–11): dependencies, WEAK, LC_RPATH, ASLR, Strip, Ad-Hoc, auto-rollback
│   ├── plist_tools.py      # Interactive plist key editor
│   ├── text_viewer.py      # Text/binary detector and Hex viewer
│   ├── backups.py          # Local backups with rollback and auto-rollback of corrupted files
│   ├── utils.py            # File manager utilities, size formatting
│   └── types.py            # Data types (BackupInfo, FileInfo, ChangeSummary)
│
├── hex_patcher/            # HEX PATCHER AND ARM64 REVERSE ENGINEERING
│   ├── __init__.py
│   ├── interactive.py      # Mobile CLI: search, context, string replacement, VA calculator,
│   │                       # ARM64 patches, disassembler view, Recon and XREFs
│   ├── json_patcher.py     # Export and import of patches to JSON
│   │
│   ├── core/               # Mask search engine, transaction journal (undo)
│   │   ├── __init__.py
│   │   ├── engine.py       # Patching engine
│   │   ├── exceptions.py   # Exceptions
│   │   └── types.py        # Data types (PatchType, SearchMode, MachOInfo)
│   │
│   ├── analyzers/          # Analyzers
│   │   ├── __init__.py
│   │   ├── macho.py        # Mach-O analysis: VA ↔ Offset, LC_SYMTAB, ObjC/CSTR strings, XREFs
│   │   ├── arm64_disasm.py # Pure-Python ARM64 (AArch64) disassembler with ADRP+ADD/LDR annotations
│   │   └── search.py       # Mask search (MaskSearcher)
│   │
│   ├── managers/           # Managers
│   │   ├── __init__.py
│   │   ├── backup.py       # Hex patcher backups
│   │   └── undo.py         # Change rollback
│   │
│   └── utils/              # Utilities
│       ├── __init__.py
│       └── hex_utils.py    # HEX parsing and conversion, masks
│
└── icon_tools/             # WORKING WITH ICONS
    ├── __init__.py
    ├── icon_manager.py     # Hybrid icon replacement pipeline
    ├── icon_analyzer.py    # Icon analysis, build auto-increment
    ├── icon_generator.py   # Resolution grid generator for iPhone and iPad
    └── boms_editor.py      # In-place masking of Assets.car B-tree tokens
```

-----

## 🚀 Installation

### 📱 iPhone / iPad — Pythonista 3

1. Install [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) from the App Store.
1. Copy all project files (including the `core/`, `file_explorer/`, `hex_patcher/`, `icon_tools/`, `locales/` and `assets/` folders) to **Pythonista → Documents**.
1. Open `main.py` and tap ▶ **Run** (to transfer files over Wi-Fi you can run `web_transfer.py`). No external modules required.

### 📱 iPhone / iPad — a-Shell mini

1. Install [a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943) from the App Store.
1. Open a-Shell mini and go to the Documents folder: `cd ~/Documents`.
1. Copy all project files into this folder.
1. Go to the project folder and run the script:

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

> If Pillow isn't installed, the script automatically falls back to direct byte copying of icons.
>
> The Share Sheet (direct installation via SideStore/AltStore/TrollStore) is only available in Pythonista on iOS/iPadOS. On other platforms the script reports that the finished file has been saved to disk.

-----

## 🕹 Usage

### Pythonista 3 (iOS/iPadOS)

1. Open `main.py` in Pythonista and tap **▶ Run**.
1. Select an `.ipa` or `.tipa` via the system file picker.
1. Go through the menu items (name, version, icon, file sharing, tweaks, tweak removal, Mach-O patches / Ad-Hoc, entitlements, advanced patches, Hex patcher / ARM64 disassembler, file manager and databases, etc.).
1. Choose **9 — Apply changes and build IPA/TIPA**, and confirm the change summary.
1. The finished file will appear in `~/Documents/IPA_Workspace/Patched_ipa/`.
1. For `.tipa`, the script will offer to Ad-Hoc sign all binaries and then install via TrollStore; for `.ipa` — via SideStore/AltStore.

### a-Shell mini (iOS/iPadOS)

1. Open a-Shell mini, go to the project folder and run `python3 main.py`.
1. Copy the `.ipa` / `.tipa` (and other needed files — icons, tweaks) in advance to `~/Documents/tmp` (in Files: **On My iPhone ▸ a-Shell ▸ tmp**), `~/Documents/IPA_Patcher_Files/` (from `web_transfer.py`) or `~/Documents/IPA_Workspace/Temp_ipa/` — the script will show them as a numbered list. Alternatively, enter the full path manually.
1. Go through the menu items using number keys and text input.
1. The finished file will be saved to `~/Documents/IPA_Workspace/Patched_ipa/`.

> The search for input packages prioritizes the user-accessible folders `~/Documents/tmp` and `~/Documents/IPA_Patcher_Files`, which avoids access errors on the system `/tmp`.

### macOS / Linux / Windows

```bash
python3 main.py
# → enter the path to an .ipa or .tipa file (or pick from the list of found files)
# → go through the interactive menu
# → the result is saved to ~/Documents/IPA_Workspace/Patched_ipa/
```

Logs of all operations are written to `~/Documents/IPA_Workspace/Logs_patcher/patcher.log`.

-----

## 📋 Editing menu

```text
==================================================
  IPA PATCHER LITE - Interactive menu v1.2.1
==================================================
1. Change app name (with option to update localizations in InfoPlist.strings)
2. Change version (safe mode / deep patch)
3. Change build number
4. Change Bundle ID (cascading through all .appex / deep patch)
5. Enable file sharing (legacy, modern or hybrid)
6. Replace icon (5 methods, including Assets.car masking)
7. Tweak injection (.dylib, .zip, .deb, .tar, .lzma, .xz, .zst)
8. File manager (navigation, editing .app files, SQLite, Mach-O)
9. Apply changes and build IPA/TIPA
10. Path type: @executable_path / @rpath / @loader_path
11. Substrate: [Auto / Select from assets / No substrate]
12. Advanced Info.plist editing (JSON)
13. Configure entitlements (Entitlements: Free / Paid / extract from binary)
14. Advanced patches (iOS downgrade, removing restrictions, removing plugins)
15. Hex patcher (strings/HEX, VA<->Offset, ARM64 patches, Disassembler, Recon, XREFs)
16. Binary thinning (removing 32-bit architectures)
17. Restore from backups
18. Language / Язык: [RU / EN]
19. Build format: [IPA / TIPA (TrollStore)]
20. Deep analysis and removal of injected tweaks
21. Mach-O patches (ASLR removal / signature strip / Ad-Hoc signing)
0. Exit without saving
```

|# |Item                                  |What it does                                                                                                                                                                 |
|--|--------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
|1 |App name                              |Changes `CFBundleDisplayName` and `CFBundleName` + optional update of localized names in `*.lproj/InfoPlist.strings`                                                         |
|2 |Version                               |Changes `CFBundleShortVersionString`; choose between safe replacement (`Info.plist` only) or deep replacement (in all package files)                                         |
|3 |Build number                          |Changes `CFBundleVersion`                                                                                                                                                    |
|4 |Bundle ID                             |Changes `CFBundleIdentifier` cascadingly (main `Info.plist`, `PlugIns/*.appex`, `Watch/*.app`); like the version — safe or deep mode                                         |
|5 |File sharing                          |Choice of 3 modes: legacy, modern, hybrid                                                                                                                                    |
|6 |Icon replacement                      |Submenu of 5 replacement methods                                                                                                                                             |
|7 |Tweak injection                       |Checks encryption → **multi-select of files** (`.dylib`/`.deb`/`.zst`/archives) → choice of path, **command type** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`) and **`.appex` targets** → injection|
|8 |File manager                          |Interactive viewing and editing of `.app` files, Mach-O work (including ASLR/Strip/Ad-Hoc), plist/JSON, built-in SQLite database editor, backups                             |
|9 |Apply changes and build IPA/TIPA      |Shows the full summary (old → new) and current build version, starts packing in the chosen format (for `.tipa` offers Ad-Hoc signing)                                        |
|10|Path type                             |Switches `@executable_path` / `@rpath` / `@loader_path` for injected libraries                                                                                               |
|11|Substrate                             |Substrate manager: **auto**, **select from `assets/`**, **ElleKit import** (`i`), **no substrate** (`n`), **delete `sb.dylib`** (`d`)                                         |
|12|Advanced editing (JSON)               |Exports the whole `Info.plist` to JSON, lets you edit it entirely and applies it back                                                                                        |
|13|Configure entitlements                |Generates `entitlements.plist` considering Apple ID type (Free / Paid), JIT, TrollStore flags for `.tipa` and automatic extraction of entitlements from `LC_CODE_SIGNATURE`   |
|14|Advanced patches                      |iOS downgrade (**Info.plist + Mach-O `LC_BUILD_VERSION`**), removing device restrictions, removing Plugins/Watch/URL schemes, white icon fix                                  |
|15|Hex patcher                           |Built-in Hex editor: HEX/string search/replace, dump, semantic cards, `VA ↔ Offset` calculator, ARM64 presets, **ARM64 disassembler**, **Recon** and **XREFs**                 |
|16|Binary thinning                       |Removes ARMv7/v7s from a FAT/FAT64 binary, leaving ARM64/ARM64e                                                                                                             |
|17|Restore from backups                  |Restores `Info.plist` and binaries from backups                                                                                                                              |
|18|Language / Язык                       |Instant switching of the interface between Russian and English                                                                                                               |
|19|Build format                          |On-the-fly switching between a regular `.ipa` and a `.tipa` (TrollStore) package                                                                                             |
|20|Deep analysis and tweak removal       |Scans binaries for hooks, lets you selectively remove injected tweaks, orphan substrates and related files                                                                   |
|21|Mach-O patches                        |Quick patches of the main binary: **ASLR removal (`MH_PIE`)**, **signature Strip (`LC_CODE_SIGNATURE`)**, **Ad-Hoc signing (XML + DER entitlements)** of the main binary and the whole `.app`|
|0 |Exit without saving                   |Exits without applying changes                                                                                                                                               |

Before building, the script always shows a **full summary of changes** and asks for final confirmation.

-----

## 📁 File sharing: 3 modes

Item `5` opens a choice of three strategies:

|#|Mode                         |What gets enabled                                                                                     |
|-|-----------------------------|------------------------------------------------------------------------------------------------------|
|1|**Legacy**                   |Only `UIFileSharingEnabled` — classic access to the app's `Documents` folder via iTunes/Finder        |
|2|**Modern (iOS 14+)**         |Only `LSSupportsOpeningDocumentsInPlace` — opening documents in place via the Files app               |
|3|**Hybrid (recommended)**     |Both keys at once — maximum compatibility with older and newer iOS versions                           |

Regardless of the mode, `UISupportsDocumentBrowser` is always additionally enabled; it makes the app folder visible in the system file browser — without this key the app may not appear in the "On My iPhone" list even with sharing enabled.

When a specific mode is chosen, the "extra" key from the other mode is removed from `Info.plist` if it was there — switching between modes on repeated patching is clean, without accumulating unused keys.

-----

## 🖼️ Icon replacement: 5 methods

Item `6` opens a choice of five strategies (`icon_tools/icon_manager.py`, `icon_generator.py`, `boms_editor.py`). Only PNG files are supported as the source.

|#|Method                          |What happens                                                                                                                                                                                                                                                                                                                 |
|-|--------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
|1|**Hybrid (recommended)**        |In order: processing all bundles (main + `.appex` / `Watch` / widgets) → standard file replacement of existing icons → token masking in `Assets.car` → legacy loose method with cleanup of modern `CFBundleIcons` keys. `Assets.car` stays in place — the app doesn't crash due to missing resources                           |
|2|**Assets.car masking only**     |Patches only the binary BOM index (`patch_boms_icon`), without replacing icon files — the safest, but a less reliable way to make iOS skip the cache                                                                                                                                                                          |
|3|**Loose icons only**            |Generates a full set of PNGs of the required sizes (`generate_loose_icons`) and rewrites `CFBundleIcons*` / `CFBundleIconFiles` in `Info.plist` so iOS takes icons from files rather than from `Assets.car`                                                                                                                  |
|4|**Standard replacement only**   |Looks for existing icon files by the names from `Info.plist` and replaces them directly (`replace_icon_standard`)                                                                                                                                                                                                            |
|5|**Delete Assets.car**           |⚠️ Requires separate confirmation — on iOS/iPadOS 15+ the app may crash on launch without `Assets.car`                                                                                                                                                                                                                         |

**How the analysis works (`icon_tools/icon_analyzer.py`):**

- Extracts icon names from `CFBundleIcons`, `CFBundleIcons~ipad`, legacy `CFBundleIconFiles` and `CFBundleIconName`.
- Builds a full list of possible name variants (`@2x` / `@3x`, `~iphone` / `~ipad`, standard `AppIcon*` / `Icon*`, `iTunesArtwork`) and scans the `.app` directory for matches using a regex pattern.
- With **Pillow** — resizes the source to the required size (LANCZOS/ANTIALIAS depending on version) and quantizes small icons (≤40×40) to 128 colors; without Pillow — direct copying of the original without resizing and without error.
- After a successful replacement, **automatically increments `CFBundleVersion`** by 1 (`increment_bundle_version`) so SpringBoard resets the icon cache.

**Assets.car masking (`icon_tools/boms_editor.py`):**

The `Assets.car` file is a `BOMStore` container (Bill of Materials) that holds index keys like `CFBundleIconFiles`, `AppIcon-`, etc. The module finds these keys byte by byte and replaces them with strings of the **same length** (`XFBundleIconFiles`, `XppIcon-`, etc.), without touching the rest of the file structure. This "disconnects" the system from the icons cached inside `Assets.car` without deleting the file itself or breaking other resources (fonts, interface images, etc.).

-----

## 💉 Tweak injection in detail

### Supported formats and multi-injection

In item `7` the `pick_tweak_files()` function lets you select **either one file or several packages** in a single pass (for example, the main `.deb` tweak + a dependency library `.deb`/`.dylib`). In the console, space-separated numbers (`1 3`), ranges (`1-3`) and `all` are supported; in Pythonista — a dialog with the option to add further files.

|Format                                       |Handling                                                                                                                                                                                                                                              |
|---------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
|`.dylib`                                     |Mach-O headers are verified (`verify_dylib_headers`): magic number, bitness, presence of an ARM64/ARM64e slice; 32-bit files are rejected; if verification fails, "at your own risk" confirmation is requested. Injection is performed immediately, without archiving|
|`.zip`                                       |Extracted with standard `zipfile` with path traversal filtering; if there is a single folder inside, it becomes the search root                                                                                                                      |
|`.deb`                                       |Built-in `ar` parser (on iOS — via the system `libarchive.2.dylib`, on macOS/Linux — via the `ar` utility, otherwise — pure Python). Then a nested `data.tar.{gz,xz,lzma,zst}` is recursively found and extracted                                    |
|`.tar`, `.lzma`, `.xz`, `.gz`, `.tgz`, `.zst`|On iOS — via `libarchive.2.dylib`; on other platforms — via `tarfile` with path checking and correct symlink resolution; `.zst` — via `zstd_lite.py`                                                                                                 |

### Choosing the command type and targets among `.appex`

* **Mach-O command type (`cmd_type`):** right before injection you can choose the type:
  1. `LC_LOAD_DYLIB` — standard mandatory load (default).
  2. `LC_LOAD_WEAK_DYLIB` — weak load (the app won't crash at startup if the library isn't found).
  3. `LC_REEXPORT_DYLIB` — symbol re-export.
  4. `LC_LOAD_UPWARD_DYLIB` — upward dependency.
* **Selective injection into extensions (`PlugIns/*.appex`):** if the app has extensions (widgets, NotificationService, etc.), the script asks:
  1. Main binary only (recommended for stability, so heavy tweaks don't crash under the memory limits of widgets/notifications).
  2. Main binary + all `.appex`.
  3. Select specific `.appex` manually by number.

### What is searched for inside archives and how

1. **`Library/MobileSubstrate/DynamicLibraries/`** — the main search path for `.dylib`; correctly resolves symlinks (`os.readlink`) if a link is found instead of a file.
1. If no such folder exists, `.dylib` files are searched recursively across the whole archive (including rootless paths `var/jb/...` and ElleKit).
1. **`Library/Frameworks/*.framework`** are copied whole (with a fallback search across the whole tree if there is no `Library/Frameworks` structure).
1. For `.deb`, `DEBIAN/control` is additionally parsed — dependencies from the `Depends:` field are resolved (first as `.dylib`, then as `.framework`) and pulled in if found in the archive.
1. Any `*.bundle` directories are copied into `Frameworks/` as is (tweak resources).
1. The `Applications/` and `DEBIAN/` folders are removed as unsuitable for a user app.
1. All `.dylib` and `.framework` found across multiple selected archives are deduplicated by name and embedded in one common pass.

### Injection pipeline

1. **Encryption check** — `cryptid` in `LC_ENCRYPTION_INFO` is read; if the app is encrypted (FairPlay), injection is blocked.
1. Verification that the main executable (`CFBundleExecutable`) is a valid Mach-O with a supported architecture (ARM64/ARM64e; pure ARMv7/v7s is rejected).
1. If the binary is FAT, it is automatically thinned to the arm64 slice (`thin_binary_to_arm64`).
1. `Frameworks/` is created, and the found `.dylib` / `.framework` / `.bundle` files from all selected tweaks are copied there; each file is checked for suspicious system calls and its CydiaSubstrate paths are patched to `sb.dylib`.
1. The total number of modules across all packages is estimated (`count_modules_in_tweak`), and it is checked in advance whether the Mach-O header has enough room for the required load commands (`check_header_space`).
1. `LC_RPATH` entries for `@executable_path/` and `@executable_path/Frameworks` are added to the main binary.
1. If the substrate is enabled, `libsubstrate.dylib` / `libellekit.dylib` (or a manually selected file) is copied as `sb.dylib` to the `.app` root, and a load command is added to the binary (`WEAK` if weak mode is chosen, otherwise `LC_LOAD_DYLIB`).
1. In all copied Mach-O files, old paths (`/Library/MobileSubstrate/DynamicLibraries/`, framework paths) are patched byte by byte to the new ones (`@executable_path/...`, `@rpath/...` or `@loader_path/...`, depending on the mode) while preserving 8-byte alignment of structures.
1. For each `.dylib` and `.framework`, a load command of the chosen type (`cmd_type`) is added to the main binary and the selected `PlugIns/*.appex`.
1. If no injection succeeded (not enough room in the header), the operation is considered failed and the user is informed.

-----

## 🧹 Deep removal of injected tweaks

Menu item `20` (`core/tweak_remover.py`) is the reverse of injection: it lets you "clean" a previously patched package or remove third-party tweaks.

- **Scanning** of all Mach-O binaries (`.app` and `.appex`) for loaded `.dylib` files and hook signatures (`MSHookFunction`, `DobbyHook`, `EKHook`, `LHHookFunctions`, `rebind_symbols`).
- **Safe load-command removal (Ordinal-aware):** commands at the end of the list are cut out completely, while commands in the middle are converted to `LC_LOAD_WEAK_DYLIB` so the ordinal indices of the remaining libraries in `dyld` don't shift.
- **Cleanup of orphan substrates** (`sb.dylib`, `libsubstrate.dylib`, `libellekit.dylib`) if they are no longer used by any binary.
- **Automatic removal** of related bundles and `.plist` resources.

-----

## 🔬 Mach-O patches: ASLR, Strip and Ad-Hoc signing (mini-ldid)

Menu item `21` (as well as items `9`, `10`, `11` inside `Mach-O Tools` in the file manager) covers `optool`- and `ldid`-level low-level operations right on the device without compilation:

1. **ASLR removal (`remove_aslr`):**
   * Clears the `MH_PIE` bit (`0x00200000`) in the Mach-O header, disabling address space randomization for convenient debugging and analysis.
2. **Signature Strip (`strip_code_signature`):**
   * Removes the `LC_CODE_SIGNATURE` command from the load commands.
   * Verifies that no `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_DYLD_INFO`, `LC_DYLD_CHAINED_FIXUPS`, `LC_FUNCTION_STARTS` or other tables lie beyond the signature offset; when the condition is met, it safely truncates the file at the `sig_dataoff` boundary, updates `filesize` / `vmsize` of the `__LINKEDIT` segment and rebuilds the `FAT`/`FAT64` headers with the proper alignment.
3. **Built-in Ad-Hoc signing (`adhoc_sign_binary`):**
   * A full **mini-ldid in pure Python**: first carefully resets the old signature, aligns the slice to 16 bytes, adds/updates `LC_CODE_SIGNATURE` and `__LINKEDIT`, then computes per-page **SHA-256** hashes (4 KB pages) and packs a `CS_SuperBlob` with a `CS_CodeDirectory` (version `0x20400`, flag `CS_ADHOC = 0x2`, `execSegBase`/`execSegLimit`/`execSegFlags`).
   * **Dual entitlements (XML + ASN.1 DER):** if the `.app` contains `entitlements.plist` (or the entitlements are already embedded in the binary with `preserve_entitlements=True`), they are automatically written into two slots at once:
     * Slot `-5` (`0xFADE7171`) — classic XML plist.
     * Slot `-7` (`0xFADE7172`) — a binary **ASN.1 DER** container (`0x70` / `0xB0` with key sorting) expected by modern iOS 15–18 versions.
   * Item `21` offers batch Ad-Hoc signing of all `.dylib`, `.framework` and `.appex` inside the `.app` at once.

-----

## 🗜️ Zstandard and archive extraction

The script is ready for modern Rootless packages:

- **`.deb` extraction** — the built-in `ar` format parser opens the package without third-party utilities.
- **`.zst` support** — `core/zstd_lite.py` extracts `data.tar.zst` and `control.tar.zst` in pure Python (a full RFC 8878 implementation: FSE, Huffman, dictionaries and `XXH64` verification with a sliding memory window), without external processes. This solves the problem of `subprocess` being blocked in iOS sandboxes.
- **System libarchive** — on iOS/iPadOS the native `/usr/lib/libarchive.2.dylib` is used via `ctypes` for LZMA and XZ formats (bypassing the missing `_lzma` module in Pythonista).
- **Zip Slip protection** — all paths are checked for escaping the target directory (via `realpath` and boundary checks by `os.sep`), and symbolic links are resolved safely.

-----

## 🧩 Substrate manager and ElleKit

Version 1.1.6 completely removed obsolete substrates incompatible with the sandbox (libhooker, roothide, TweakInject, pspawn) that created junk dependencies in binaries. The architecture is focused on **ElleKit** and a standalone **Jailed Substrate**.

**Menu item 11 (Substrate management):**

- Automatically scans the `assets/` folder and displays a list of all saved libraries with selection by number.
- **Option `i` (Import):** accepts `ellekit.deb` or `libellekit.dylib`, filters out jailbreak system junk, saves the core `libellekit.dylib` to `assets/` and activates it immediately.
- **Option `n` (No substrate):** disables the substrate — required for modern standalone mods such as YTLite or BHTwitter.
- **Option `d` (Delete):** removes the installed `sb.dylib` from the `.app`.

**Built-in safeguards:**

- If the app already has `sb.dylib`, the script warns about it before replacement and asks for confirmation.
- When switching to "No substrate" mode, the script offers to remove the old `sb.dylib` from the app, ensuring a clean binary.

-----

## 🔐 Entitlements

Menu item `13` generates `entitlements.plist` in the `.app` directory:

- **Team ID** is automatically extracted from `embedded.mobileprovision` (the `ApplicationIdentifierPrefix` field) or **pulled from the binary itself** (`LC_CODE_SIGNATURE` → `extract_entitlements_from_binary`). If neither the provisioning profile nor the binary yields a result, the placeholder `TEAMID12345` is used (it will be replaced during re-signing).
- `application-identifier` and `com.apple.developer.team-identifier` are always written.
- Potentially problematic keys (`application-groups`, `associated-domains`, `ubiquity-kvstore-identifier`, `icloud-container-identifiers`) are removed if they came from the original package.
- **For any account** you can enable:
  - `get-task-allow` — needed for JIT / debugging tweaks / emulators.
  - Extended Virtual Memory (`com.apple.developer.kernel.extended-virtual-addressing`) — lifts RAM limits for heavy mods and games.
- **Only for a paid Apple ID ($99)**, additionally available:
  - Push notifications (`aps-environment`).
  - Associated Domains (universal links).
  - iCloud (`icloud-container-identifiers`, `icloud-services`).
- **For `.tipa`**, TrollStore flags are added automatically:
  - `com.apple.developer.kernel.extended-virtual-addressing: true`
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`

-----

## 🛠️ Advanced patches

Menu item `14` is implemented in `advanced_patches.py`. Before applying, the script itself determines which patches make sense for the specific package (`check_patch_availability`):

|Patch                          |Availability condition                                           |Effect                                                                               |
|-------------------------------|-----------------------------------------------------------------|-------------------------------------------------------------------------------------|
|iOS downgrade                  |`MinimumOSVersion` exists                                        |Changes `MinimumOSVersion` in the main `Info.plist`, in all `PlugIns/*.appex` **and updates `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS` in all Mach-O binaries of the package**|
|Removing device model restrictions|`UISupportedDevices` exists                                   |Removes the `UISupportedDevices` key entirely                                        |
|Removing plugins               |The `PlugIns` folder exists                                      |Completely removes `PlugIns/` (useful for free accounts with a 3 App ID limit)       |
|Removing Apple Watch           |`Watch` or `WatchPlugIns` exists                                 |Removes the corresponding directories                                                |
|Removing URL schemes           |`CFBundleURLTypes` exists                                        |Removes the key entirely — useful when creating app clones                           |
|White icon fix                 |`CFBundleIcons`, `CFBundleIcons~ipad` or `CFBundleIconName` exist|Removes these keys so iOS picks up the icon from files instead of `Assets.car`       |

-----

## 🧬 Deep Bundle ID / version replacement

Besides editing `Info.plist`, when changing the Bundle ID or version (items `2` and `4`, and also when editing via the JSON editor) you can choose **deep replacement**. It is implemented by a single function, `deep_patch_string_in_bundle`:

- The script walks through all `.app` files, skipping media, fonts, compiled storyboards, `.car`, as well as `Info.plist`, `entitlements.plist` and `embedded.mobileprovision`.
- Mach-O binaries are patched via `patch_strings.py` (safe byte-level replacement with `\x00` padding via `mmap`, without shifting the file); the **exact number of replacements** in each file is printed to the log.
- Regular files (json, configs, engine files like Unity's `global-metadata.dat`) are patched by direct byte-string replacement (without nulls for text); the file size limit is **200 MB**.
- **Limitation:** the new value must not be longer than the old one in UTF-8 bytes, otherwise deep replacement is skipped for that file (the replacement in `Info.plist` is still applied).
- The Bundle ID is additionally updated cascadingly in the `Info.plist` of all `PlugIns/*.appex` and `Watch/*.app`.

-----

## 🔧 Hex patcher, ARM64 disassembler, Recon and XREFs

Menu item `15` opens the built-in interactive Hex editor and ARM64 RE toolkit (`hex_patcher/`). It lets you search, disassemble and patch bytes, strings and ARM64 instructions right on the phone — without rebuilding the IPA and without an external computer.

After selecting the `.app`, all of its files are available (the main binary, `Assets.car` and any others). Features:

- **Mobile 16-byte grid** — addresses and hex columns are optimized for the iPhone screen width in a-Shell mini and don't wrap to a new line.
- **Semantic card dump** — scans a file for meaningful ASCII strings, displays them as cards with the calculation of free zero bytes (`\x00`) at the end of the string, and lets you edit strings in place.
- **Match highlighting** — in Pythonista 3, `console.set_color()` is used instead of terminal ANSI codes; in ANSI terminals — standard escape sequences. Matches are highlighted in green in both HEX and the character column.
- **File dump viewing** — paged navigation with a configurable interval and number of lines, jump by offset (`o`), by HEX (`h`) and by strings (`g`); large files (>10 MB) are truncated to the first 10 MB for fast navigation.
- **Search** for HEX sequences, exact strings and case-insensitive strings, with mask support (`?`, `*`, `F?`, `?3`, optimized via the longest fixed fragment in `MaskSearcher`); found offsets are saved and can be used for replacement.
- **Full context display** — the parser determines the boundaries of the whole C string around the found fragment and prints `[Text context]: "Full phrase"`.
- **Smart whole-string replacement** — if a short fragment of a long phrase is found, the patcher offers to edit the whole string with automatic calculation of available space and `\x00` padding.
- **Search and replace** of HEX or text — batch replacement of all matches or only selected numbers.
- **Editing by offset** — replacing bytes starting at a specific address (hex or decimal) with a preview of the current bytes and their ASCII representation.
- **VA ↔ Offset calculator** — conversion of a virtual address (Virtual Address) to a file offset (File Offset) and back, taking Mach-O segments into account (`MachOAnalyzer`).
- **Extended ARM64 Quick Patcher** — quick presets and an ARM64 machine code generator (by `VA` or `Offset`):
  - `RET` (`C0 03 5F D6`), `NOP` (`1F 20 03 D5`)
  - `RETURN TRUE (1)`, `RETURN FALSE (0)`
  - `RETURN INT32` (`MOVZ/MOVN/MOVK W0 + RET`)
  - **`RETURN INT64`** (`MOVZ/MOVN/MOVK X0 + RET`)
  - **`RETURN FLOAT32`** / **`RETURN FLOAT64`** (`FMOV S0, W0 + RET` / `FMOV D0, X0 + RET`)
  - **`BRANCH B <target_VA>`** — automatic calculation of a relative unconditional jump `B imm26` to the target `VA`.
- **Pure-Python ARM64 disassembler (`arm64_disasm.py`):**
  - Decodes the main AArch64 instructions (`STP`/`LDP`, `LDR`/`STR`/`LDUR`/`STUR`, `B`/`BL`/`B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ`/`BR`/`BLR`/`RET`/`RETAB`, `ADRP`/`ADR`, `MOV`/`MOVZ`/`MOVN`/`MOVK`, `ADD`/`SUB`/`CMP`/`CMN`, `ORR`/`AND`/`EOR`/`TST`, `CSEL`/`CSET`, `PACIBSP`/`NOP`/`SVC`/`BRK`) without `capstone` or any external libraries.
  - Automatically merges `ADRP + ADD` and `ADRP + LDR` pairs and annotates lines with strings (`__cstring`, `__objc_classname`, `__objc_methnames`) and symbol names (`LC_SYMTAB`).
  - Lets you jump to any `VA`/`Offset` (`g`) and apply ARM64 patches right from the listing (`a [VA/Off]`).
- **Symbol and string reconnaissance (`Recon`):**
  - Extracts and filters entries from `LC_SYMTAB`, `__objc_classname`, `__objc_methnames` and `__cstring`.
  - Direct commands in the results list: **`x <number>`** (cross-reference search), **`d <number>`** (open the function in the ARM64 disassembler) and **`p <number>`** (instant ARM64 patch of the function).
- **Cross-reference scanner (`XREFs` — `find_xrefs_to_va`):**
  - Finds direct references in `__text` (`ADRP+ADD`, `ADRP+LDR`, `ADR`, `B`, `BL`, `B.cond`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, `LDR literal`) and **indirect 2-hop references** via `__objc_selrefs`, `__objc_classrefs`, `__objc_superrefs`, `__cfstring`, `__got` (including `LC_DYLD_CHAINED_FIXUPS` on iOS 15+).
  - Determines the function from `LC_SYMTAB` that contains the reference and lets you immediately open it in the disassembler (`d <number>`) or patch it (`p <number>`).
- **List of found offsets** — all matches are numbered, so you can quickly switch between them.
- **Transaction journal (`undo_log.json`)** — step-by-step rollback of changes.
- **Import and export of patches to JSON** — reapply identical edits to different builds.

**`hex_patcher/` module structure:**

- `core/` — patching engine with masks, transaction journal (undo), exceptions, data types.
- `analyzers/` — Mach-O structure analysis (`MachOAnalyzer`: VA↔Offset, symbols, ObjC/CSTR, XREFs), the Pure-Python ARM64 disassembler (`Arm64Disassembler`) and search algorithms (`MaskSearcher`).
- `managers/` — management of backups and change history (`undo_log.json`).
- `utils/` — helper functions for dump and hex/ASCII conversion.
- `interactive.py` — interactive console interface (search, VA calculator, ARM64 patches, disassembler, Recon and XREFs).
- `json_patcher.py` — loading and saving patch sets in JSON.

All changes are applied directly to files in the temporary build directory. When the Hex patcher is used, the `hex_patcher_used` flag is set, and the final IPA/TIPA automatically gets the `_patched` suffix even if nothing else was changed. On completion, `undo_log.json` is deleted along with the contents of `Temp_ipa/`.

-----

## 📁 File manager

Menu item `8` opens an interactive file manager (`file_explorer/`) over the unpacked `.app` folder:

- **Sandbox protection** — leaving the `.app` bundle is forbidden.
- **Folder navigation** inside the `.app` with the number of items shown in directories.
- **File search** by mask or pattern (for example, `*.plist`, `*.dylib`, `*.sqlite`, `*.json`, `Info`) across the whole `.app`.
- **File type detection**: folders (`[DIR]`), Mach-O binaries (`[Mach-O]`), text files and configs (`[Text]`), SQLite databases (`[Database]`), regular files.
- **Tools for Mach-O binaries (`Mach-O Tools`, items 1–11):**
  - Viewing the list of dependencies (`LC_LOAD_DYLIB`).
  - Changing dependency paths with prefixes (`@executable_path/`, `@loader_path/`, `@rpath/`), including in batch.
  - Adding new dependencies with a choice of command type (`LOAD`, `WEAK`, `REEXPORT`, `UPWARD`).
  - **Weakening dependencies (WEAK, `LC_LOAD_WEAK_DYLIB`).**
  - **`LC_RPATH` management (viewing and adding).**
  - **ASLR removal (`MH_PIE`), signature Strip (`LC_CODE_SIGNATURE`) and Ad-Hoc signing (SHA-256).**
  - Restoring from a backup.
  - **Auto-rollback** — instant restoration from the backup if the binary structure turns out invalid after a change.
  - File information (size, architectures, number of dependencies, ASLR and signature statuses).
- **File editing:**
  - `Info.plist` and other plists — an interactive editor of keys and data types (strings, numbers, bool, arrays, dictionaries) or an XML text mode.
  - JSON — encoding auto-detection, structure validation before writing, formatting.
  - Text files — direct editing via a temporary file or in the built-in Pythonista editor.
  - SQLite databases (`.db`, `.sqlite`, `.sqlite3`)
  - Binary files — opening in the Hex editor.
- **Backups** before editing, with local restoration of databases, configs and files and automatic cleanup of old copies.
- **Content viewing** of text and binary files with encoding auto-detection and a HEX dump for binary data.

-----

## 🗄️ SQLite database editor

Interactive management of database files (`.db`, `.sqlite`, `.sqlite3`) right inside the app bundle (`file_explorer/sqlite_tools.py`). The module is built on the built-in `sqlite3` from the Python standard library and needs no external dependencies. It is useful for editing local settings, game data, caches and configurations that an app stores in databases inside the package.

**Features:**

- **Automatic schema reading** — a list of tables (including system ones and `sqlite_master`) with a row count for each.
- **Table content viewing** with paged navigation and view switching (vertical cards / horizontal grid).
- **Targeted cell value editing** by record number with automatic data type conversion (numbers, strings, `NULL`).
- **Arbitrary SQL queries** — running `SELECT`, `UPDATE`, `DELETE` and other commands.
- **Automatic backup** — a copy of the database is created before any changes are made.
- **Built-in rollback** — quick restoration of the database from the backup right from the editing menu.
- **Automatic WAL flush** — on exit, changes are automatically merged into the main file (`PRAGMA wal_checkpoint(TRUNCATE)`).

**How to use:**

1. In the main menu, choose item `8` (File manager).
1. Navigate to the needed `.db` / `.sqlite` / `.sqlite3` file (or find it by searching with the `*.sqlite` mask).
1. Choose the action that opens the database editor.
1. Select a table, edit the needed records or run an SQL query.
1. If something goes wrong, restore the database from the backup and continue working.

> Modified databases are packed into the final `.ipa` / `.tipa` together with the other files during the build (item `9`).

-----

## 🩻 Binary thinning

Menu item `16` analyzes FAT and FAT64 binaries and removes obsolete 32-bit architectures (ARMv7, ARMv7s), leaving the modern 64-bit slices (ARM64/ARM64e). This reduces the executable's size and frees header space for tweak injection.

**How it works:**

1. Checks whether the binary is FAT (universal); correctly reads FAT64 (`FAT_MAGIC_64`).
1. Determines the list of architectures (`cputype_12` = ARMv7, `arm64` = ARM64).
1. If 32-bit architectures are detected, offers to remove them.
1. Creates a backup of the original binary (`.bak_thin`).
1. Performs thinning via `thin_binary_to_arm64`.
1. Shows the freed size and the new architecture.

**Important:** after thinning, the app becomes incompatible with 32-bit devices (iPhone 5 and older).

-----

## 🔄 Restoring from backups

The script creates backups automatically on any file change and stores them in `~/Documents/IPA_Workspace/Backups/`. Old copies are deleted automatically so they don't take up space. Restoration is available in three places:

**In the main menu (item 17):**

1. **Restoring Info.plist** — from the copy created when entering the editing menu.
1. **Restoring binaries** — from copies (`.bak` and `.bak_thin` / `.bak_macho` / `.bak_tweakrm`) created when changing Mach-O or thinning.
1. **Choosing a specific copy** — you can pick the desired backup.
1. **Restoring all copies** — you can restore all found copies at once.

**In the file manager:** local restoration of databases, configs and files from created backups, as well as a quick SQLite database rollback right from the editing menu.

**In the Hex patcher:** rollback of targeted byte-level changes via the transaction journal (`undo_log.json`).

-----

## 🌐 Web Transfer (file transfer over Wi-Fi)

The `web_transfer.py` module is a built-in secure multithreaded HTTP/1.1 server for transferring heavy files (`.ipa`, `.tipa`, `.zip`, `.deb`, `.dylib`) from a PC to an iPhone/iPad over the local network without a cable or AirDrop:

- **File sizes up to 5 GB** with streaming write buffering (`memoryview` + `readinto1`) and speed display in MB/s.
- **Automatic integration with the patcher:** uploaded files are saved to `~/Documents/IPA_Patcher_Files/`, where the picker in `main.py` sees them immediately.
- **Access protection:** a rotating 6-digit PIN verified via `secrets.compare_digest` (timing-attack protection), anti-brute-force with IP banning and saving to `blacklist.json`, a limit on simultaneous connections, Directory Traversal protection and CSP / XSS headers.
- **Background mode and logging:** support for staying active in Pythonista (`background`, idle timer disabled), separate upload and security audit logs.
- **Bilingual web interface (RU/EN)** with a switcher right on the login and upload page.

-----

## 🛡️ Security and fault tolerance

- **Path traversal / Zip Slip protection** — when extracting `.ipa`, `.tipa`, `.zip` tweaks and any archives, paths are checked for escaping the target directory (via `realpath` and boundary checks by `os.sep`).
- **Strict Mach-O parsing** — load command parsing functions limit `ncmds` (max 1000), `cmdsize` (max 4096 bytes) and the number of architectures in a FAT binary (1–20).
- **Mach-O header control** — calculation of free space between the headers and the first section (`min_section_offset`) prevents code corruption when adding load commands.
- **FAT64 support** — correct reading, thinning, ASLR removal, Strip and Ad-Hoc signing of 64-bit universal binaries.
- **Alignment compliance** — 8-byte alignment of Mach-O structures is preserved when patching paths.
- **Safe `mmap` handling** — guaranteed release of descriptors and closing of files via context managers prevents file system locks.
- **Blocking injection into encrypted IPAs** — `cryptid` check before any binary modification.
- **Scanning dylibs for suspicious calls** — before adding a dependency, the presence of `system`, `popen`, `exec*`, `fork`, `ptrace` and IOKit functions is checked.
- **False-positive filtering** — the `_is_ascii_context` heuristic prevents false alarms on random bytes in ARM64 instructions.
- **Dylib header verification before injection** — rejects 32-bit dylibs and files without a valid ARM64/ARM64e slice.
- **Safe plist writing** — `save_plist_safe` can recover damaged XML/bplist files.
- **JSON validation** — the structure is checked before the file is written.
- **Auto-backup of SQLite databases and files** — a backup is created before any changes, with instant rollback available.
- **Filename sanitization** — prevents escaping the directory via `../` or absolute paths.
- **Strict y/n input validation** — only explicit `y`/`yes`/`д`/`да` or `n`/`no`/`н`/`нет`.
- **Size limits during deep patching** — a single 200 MB limit per file.
- **Backups, undo and auto-rollback** — for the Hex patcher, the file manager and the database editor.
- **Substrate safeguards** — confirmation before overwriting an existing `sb.dylib`.
- **Auto-cleanup of temporary artifacts** — `Temp_ipa/` and `undo_log.json` are deleted in a `finally` block, even on error or interruption.
- **Smart file search** — priority to `~/Documents/tmp` and `~/Documents/IPA_Patcher_Files`, which avoids access errors on the system `/tmp`.

-----

## 🔬 Working with Mach-O

All parsing and modification of binaries is implemented manually via `struct`, without third-party libraries:

- **`is_macho_binary`** — determines the file type by magic number (`MH_MAGIC_64`, `MH_CIGAM_64`, `MH_MAGIC_32`, `MH_CIGAM_32`, `FAT_MAGIC`, `FAT_CIGAM`, `FAT_MAGIC_64`).
- **`inject_lc_load_dylib`** — adds a load command of the chosen type (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`, `LC_LOAD_UPWARD_DYLIB`) with alignment calculation and updating the type of an existing command; before insertion it looks for free space and refuses to work if there isn't enough.
- **`weaken_load_dylib`** — converts an existing `LC_LOAD_DYLIB` command into `LC_LOAD_WEAK_DYLIB`.
- **`inject_rpath`** / **`has_rpath`** — adds and checks for `LC_RPATH`, manages runtime search paths.
- **`remove_aslr`** / **`is_aslr_enabled`** — checks and clears the `MH_PIE` flag in the Mach-O header.
- **`strip_code_signature`** / **`has_code_signature`** — removes `LC_CODE_SIGNATURE`, safely truncates the binary tail with `__LINKEDIT` recalculation and rebuilds FAT/FAT64.
- **`adhoc_sign_binary`** — signs a binary Ad-Hoc in pure Python (`CS_CodeDirectory` v`0x20400`, SHA-256, XML slot `-5` and ASN.1 DER slot `-7`).
- **`patch_min_os_version`** — updates the minimum iOS version inside the `LC_BUILD_VERSION` and `LC_VERSION_MIN_IPHONEOS` commands.
- **`inject_code_signature`** — low-level writing of `LC_CODE_SIGNATURE`.
- **`extract_entitlements_from_binary`** — extracts existing entitlements and Team ID from `LC_CODE_SIGNATURE`.
- **`is_ipa_encrypted`** — reads `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` and the `cryptid` field (FairPlay encryption flag check).
- **`thin_binary_to_arm64`** — cuts the arm64/arm64e slice out of a FAT/FAT64 binary.
- **`verify_binary_architecture`** — rejects 32-bit (ARMv7/v7s) binaries and FAT files without a modern 64-bit slice.

-----

## 🧹 Cleaning up signatures and temporary files

|File / Folder                        |Purpose                                                             |
|-------------------------------------|--------------------------------------------------------------------|
|`_CodeSignature/`                    |Hashes of all app files used for signature verification             |
|`SC_Info/`                           |SuperCert signing data (App Store FairPlay)                         |
|`embedded.mobileprovision`           |Distribution profile of the original developer                      |
|`CodeResources`                      |List of resources protected by the signature                        |
|`SignedByEsign`                      |Artifact of re-signing the original IPA with a third-party tool     |
|`__MACOSX`, `DEBIAN`, `Applications` |Service directories not needed in a user app                        |
|`~/Documents/IPA_Workspace/Temp_ipa/`|Temporary unpacking working folder — deleted entirely on completion |
|`undo_log.json`                      |Hex patcher rollback journal — deleted on completion                |

Signature files are removed recursively across the whole `.app` tree, including nested `.appex` and frameworks. Temporary artifacts are cleaned up in a `finally` block.

-----

## 📲 Installing via SideStore / AltStore / TrollStore

After a successful build, the script can immediately offer installation:

- **For `.ipa` in Pythonista on iOS/iPadOS** — the system **Share Sheet** (`console.open_in`) opens; choose **SideStore** or **AltStore** for re-signing.
- **For `.tipa`** — before packing, built-in Ad-Hoc signing of all binaries (XML + DER) is offered, and after the build, installation via **TrollStore** (Share Sheet) is offered automatically.
- Your own certificates and provisioning profiles are **not required** — re-signing is performed by the store itself during installation (or the built-in Ad-Hoc signature is used for TrollStore).
- On other platforms (a-Shell mini, macOS, Linux, Windows) the step reports that the file has been saved to disk at `~/Documents/IPA_Workspace/Patched_ipa/`, and installation must be done manually.

-----

## ❓ FAQ

**Is a jailbreak needed?**
No. All operations are performed at the package structure level, and the finished files are installed via AltStore, SideStore or TrollStore on stock iOS.

**Which platforms are supported?**
Pythonista 3 and a-Shell mini on iOS/iPadOS, as well as native Python on macOS, Linux and Windows.

**Where is the finished file saved?**
In the `~/Documents/IPA_Workspace/Patched_ipa/` directory.

**Can changes be rolled back?**
The script never modifies the source file — the result is always saved to a new file with suffixes (`_tweaked`, `_icon`, `_patched`). Targeted edits can be rolled back via the Hex patcher's undo, auto-rollback and local file manager backups, SQLite database rollback and menu item `17`.

**Can I edit app databases?**
Yes. The file manager (item `8`) includes a built-in SQLite editor: table viewing, cell editing of `.db`, `.sqlite` and `.sqlite3` files, arbitrary SQL queries, automatic backup with rollback and automatic WAL flush.

**Can I inject several tweaks at once?**
Yes. Item `7` has a multi-picker: you can select several `.deb`/`.dylib`/archives separated by spaces (`1 3`), as a range (`1-3`), `all`, or sequentially in Pythonista — all modules will be verified and embedded in one pass, and the substrate will be written only once.

**How do I remove previously injected tweaks?**
Use item `20` (Deep analysis and removal of injected tweaks): it will find hooks and load commands, remove/weaken the selected tweaks without shifting `dyld` indices, and clean up orphan substrates and related files.

**How do I find the function I need and patch it without a computer (IDA/Hopper)?**
In the Hex patcher (item `15`) open `Hex editor (7)` → `VA <-> Offset, ARM64 & Recon (8)` → `Symbol reconnaissance (4)`. Find the needed class name, ObjC method, `LC_SYMTAB` symbol or C string, enter **`x <number>`** to search for cross-references (`XREFs`) in the code, **`d <number>`** to view the ARM64 listing with annotations, and **`a`** (or **`p <number>`**) for a quick patch to `RETURN TRUE / FALSE / INT32 / INT64 / FLOAT / RET / NOP / B <VA>`.

**Does Ad-Hoc signing work without `ldid`?**
Yes. The `adhoc_sign_binary()` function built into item `21` (and `Mach-O Tools` item `11`) is written in pure Python and generates a full `CS_CodeDirectory` (SHA-256) with XML (`-5`) and ASN.1 DER (`-7`) entitlements. When building a `.tipa`, the script also offers to automatically sign all Mach-O binaries before packing.

**Why did tweak injection fail?**
Not enough room in the Mach-O header, an unsupported architecture (32-bit), or an encrypted source file (an App Store binary without decryption). Use item `16` (Binary thinning) to remove 32-bit architectures and free up header space.

**Which file sharing mode should I choose?**
Hybrid (`3`) — compatible with older and newer iOS versions.

**Which icon replacement method should I choose?**
Hybrid (`1`) — safe and effective; it doesn't delete `Assets.car` and doesn't cause crashes on iOS 15+.

**Is Pillow required?**
No. Without Pillow, icons are copied without resizing, but they work functionally.

**Are tweaks with Zstandard compression (`.zst`) and `.deb` supported?**
Yes: recursive extraction of `data.tar.*` (including `.zst` via the built-in `zstd_lite.py` decoder without external libraries) and dependency resolution from `DEBIAN/control`.

**What if the new Bundle ID or version is longer than the old one?**
Deep replacement is skipped for such a file, but `Info.plist` is updated.

**Is a substrate required?**
No. It is only needed for tweaks that require Substrate/ElleKit. For standalone mods choose "No substrate" (`n` in item 11). You can import your own substrate with the `i` option.

**How does `.tipa` differ from `.ipa`?**
`.tipa` is the TrollStore format: it is packed without compression (`ZIP_STORED`), gets special entitlements flags and, optionally, is automatically Ad-Hoc signed (XML + DER) before packing. The script detects the format automatically, and you can switch it at any time with item `19`.

**Can I patch `.tipa` the same way as `.ipa`?**
Yes, all functionality is the same for both formats; only packing and the automatic entitlements differ.

-----

## 📦 Requirements

- Python 3.6+
- Supported platforms:
  - **iOS / iPadOS:** [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) or [a-Shell / a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943)
  - **macOS / Linux / Windows:** standard Python 3
- Only the Python standard library (`sqlite3`, `zipfile`, `plistlib`, `struct`, `shutil`, `tempfile`, `ctypes`, `mmap`, `tarfile`, `hashlib`, `http.server`); components for archives, Mach-O, Ad-Hoc signing, the ARM64 disassembler, XREFs, plist, the SQLite editor and Zstandard are included in the project (Zero-pip)
- **Pillow** (optional) — for high-quality icon resizing and optimization
- For macOS/Linux: the system `ar` utility for `.deb` (usually already installed; if absent, the built-in parser is used)
- For tweak injection: a decrypted IPA/TIPA; `libsubstrate.dylib` / `libellekit.dylib` — optional

-----

## ⚠️ Disclaimer

This tool is created for educational and research purposes, for modifying **your own** software and packages to which you have legal rights (personal customization, development, debugging and testing software in isolated environments, studying the Mach-O/IPA format). Before use, make sure your actions do not violate the terms of use of the relevant software or applicable law. The author is not responsible for misuse of the script.

-----

<div align="center">

Made for iOS/iPadOS, macOS, Linux, Windows · GPLv3 License

</div>