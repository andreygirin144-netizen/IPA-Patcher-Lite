<div align="center">

# ⚙️ IPA Patcher Lite

### Автономный локальный патчер, набор для реверс-инжиниринга и подписи бандлов для файлов `.ipa` и `.tipa` на чистом Python — без компилятора и внешних зависимостей

[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Pythonista 3](https://img.shields.io/badge/Pythonista-3.4+-FF6B35?style=flat-square)](http://omz-software.com/pythonista/)
[![a-Shell mini](https://img.shields.io/badge/a--Shell-mini-FF8C00?style=flat-square)](https://apps.apple.com/app/a-shell-mini/id1543537943)
[![Platform](https://img.shields.io/badge/Platform-iOS%2FiPadOS%20%7C%20macOS%20%7C%20Linux%20%7C%20Windows-lightgrey?style=flat-square)]()
[![No Dependencies](https://img.shields.io/badge/Dependencies-0%20(Zero--pip)-22C55E?style=flat-square)]()
[![Version](https://img.shields.io/badge/Version-1.2.6-blue?style=flat-square)]()
[![License GPLv3](https://img.shields.io/badge/License-GPLv3-red?style=flat-square)](LICENSE)

**Распаковка → Редактирование → Менеджер субстратов (свой субстрат / ElleKit) → Инъекция нескольких твиков (`.deb` / `.zst` / `.dylib`) → Глубокое удаление твиков → Патчи Mach-O (ASLR 32-бит / Strip основного бинарника + `.appex` + всех Mach-O / Ad-Hoc / полная Ad-Hoc подпись бандла с `_CodeSignature/CodeResources`, специальными слотами -1/-2/-3/-5/-7, двойными SHA-1/SHA-256, TeamID, динамическими `execSegFlags`, XML+DER) → Расширенные патчи → Hex-патчер (браузер папок и поиск, VA/Offset, расширенный ARM64-дизассемблер с FP, полным SIMD/NEON и `arm64e` PAC, улучшенный деманглер C++/Swift 5, Recon с `__objc_methname` и Swift/ObjC, XREFs по `@selector(...)`, пресеты ARM64, Python-консоль `BinaryView`, кеш `.bndb`, CFG и HTML-просмотрщик с вкладками `Graph`/`Pseudo-C`, SSA Micro-IL, ARM64-ассемблер, итеративный анализ типов по графу вызовов, экспорт скриптов для IDA Pro / Binary Ninja / Ghidra, автогенератор хуков Frida и `.py`-плагины) → Редактор баз SQLite → Сборка `.ipa` / `.tipa` → Передача файлов по Wi-Fi**

</div>

-----

## 📖 Содержание

- [Что это такое](#-что-это-такое)
- [Возможности](#-возможности)
- [Интернационализация (i18n) / Поддержка языков](#-интернационализация-i18n--поддержка-языков)
- [Поддержка TrollStore (.tipa)](#-поддержка-trollstore-tipa)
- [Как это работает](#-как-это-работает)
- [Структура проекта](#-структура-проекта)
- [Установка](#-установка)
- [Использование](#-использование)
- [Меню редактирования](#-меню-редактирования)
- [Общий доступ к файлам: 3 режима](#-общий-доступ-к-файлам-3-режима)
- [Замена иконок: 5 методов](#-замена-иконок-5-методов)
- [Инъекция твиков подробно](#-инъекция-твиков-подробно)
- [Глубокое удаление внедрённых твиков](#-глубокое-удаление-внедрённых-твиков)
- [Полная Ad-Hoc подпись бандла (mini-ldid) и специальные слоты](#-полная-ad-hoc-подпись-бандла-mini-ldid-и-специальные-слоты)
- [Патчи Mach-O: ASLR, Strip и Ad-Hoc подпись (mini-ldid)](#-патчи-mach-o-aslr-strip-и-ad-hoc-подпись-mini-ldid)
- [Взаимодействие с десктопным реверсом: IDA, Binary Ninja, Ghidra и Frida](#-взаимодействие-с-десктопным-реверсом-ida-binary-ninja-ghidra-и-frida)
- [Zstandard и распаковка архивов](#-zstandard-и-распаковка-архивов)
- [Менеджер субстратов: свой субстрат и ElleKit](#-менеджер-субстратов-свой-субстрат-и-ellekit)
- [Entitlements](#-entitlements)
- [Расширенные патчи](#-расширенные-патчи)
- [Глубокая замена Bundle ID и версии](#-глубокая-замена-bundle-id-и-версии)
- [Hex-патчер, ARM64-дизассемблер, Recon и XREFs](#-hex-патчер-arm64-дизассемблер-recon-и-xrefs)
- [Python-консоль, API BinaryView, CFG, Pseudo-C и плагины](#-python-консоль-api-binaryview-cfg-pseudo-c-и-плагины)
- [Файловый менеджер](#-файловый-менеджер)
- [Редактор баз SQLite](#-редактор-баз-sqlite)
- [Утоньшение бинарника](#-утоньшение-бинарника)
- [Восстановление из резервных копий](#-восстановление-из-резервных-копий)
- [Web Transfer (передача файлов по Wi-Fi)](#-web-transfer-передача-файлов-по-wi-fi)
- [Безопасность и устойчивость](#-безопасность-и-устойчивость)
- [Внутреннее устройство Mach-O](#-внутреннее-устройство-mach-o)
- [Очистка подписей и временных файлов](#-очистка-подписей-и-временных-файлов)
- [Установка через SideStore / AltStore / TrollStore](#-установка-через-sidestore--altstore--trollstore)
- [Частые вопросы](#-частые-вопросы)
- [Требования](#-требования)
- [Отказ от ответственности](#-отказ-от-ответственности)

-----

## 🧩 Что это такое

**IPA Patcher Lite** — портативная CLI-утилита для локального анализа, модификации, реверс-инжиниринга и инъекции твиков в пакеты `.ipa` и `.tipa` (TrollStore). Она умеет менять идентификаторы и метаданные приложения (включая **локализованные названия в `InfoPlist.strings`**), настраивать entitlements (**с извлечением базовых прав прямо из бинарника**), заменять иконки (маскируя `Assets.car`, а не удаляя его), включать общий доступ к файлам, выполнять **инъекцию нескольких твиков** (`.dylib`, пакеты MobileSubstrate, `.deb`, `.zst`, фреймворки) с выбором типа load-команды (`LOAD` / `WEAK` / `REEXPORT` / `UPWARD`), **выборочную инъекцию в `.appex`** и использование **любого своего субстрата (`sb.dylib`)**, **глубоко сканировать и удалять внедрённые твики**, применять расширенные патчи (понижение минимальной версии iOS **и в `Info.plist`, и в `LC_BUILD_VERSION` Mach-O**, снятие ограничений по устройствам, удаление плагинов), **убирать ASLR (`MH_PIE`, только для 32-бит), удалять подписи кода (`strip`) в основном исполняемом файле, расширениях `.appex` и встроенных Mach-O и подписывать Ad-Hoc (XML + ASN.1 DER)**, редактировать и анализировать бинарники встроенным Hex-патчером (**интерактивный браузер папок и рекурсивный поиск; ARM64-дизассемблер на чистом Python с FP/SIMD-арифметикой, `CCMP`/`CCMN`, переменными сдвигами, расширяющими умножениями, битовыми операциями и инструкциями PAC/TLS для `arm64e`; улучшенный деманглер Itanium C++ и Swift 5; `Recon` по символам, ObjC, `__objc_methname`, Swift-типам и C-строкам; поддержка `LC_DYLD_CHAINED_FIXUPS` и `LC_DYLD_INFO`; поиск перекрёстных ссылок `XREFs` с поддержкой `@selector(...)`; калькулятор `VA ↔ Offset`; быстрые ARM64-пресеты; интерактивная Python-консоль с API `BinaryView`; SQLite-кеш `.bndb` с сохранением переименований и комментариев; `CFG` и HTML/SVG-просмотрщик с вкладками `Graph` / `Pseudo-C`, перетаскиванием и копированием VA по клику; SSA Micro-IL; структурированный декомпилятор `Pseudo-C` с циклами, восстановлением `switch`/таблиц переходов и распространением FP-структур, возвращаемых функциями; встроенный ARM64-ассемблер и запуск `.py`-плагинов**), просматривать и редактировать файлы внутри `.app` через файловый менеджер, **редактировать встроенные базы SQLite (`.db`, `.sqlite`, `.sqlite3`, включая `sqlite_master`)**, удалять 32-битные архитектуры, принимать файлы по Wi-Fi через **Web Transfer**, восстанавливаться из резервных копий и готовить пакеты для **SideStore**, **AltStore** или **TrollStore** — без джейлбрейка, компилятора и сторонних зависимостей.

Встроенный **движок mini-ldid** написан целиком на чистом Python: он создаёт `_CodeSignature/CodeResources` с хешами SHA-1 и SHA-256 всех ресурсов бандла, заполняет специальные слоты `CodeDirectory` (слот `-1` — `Info.plist`, `-2` — Requirements, `-3` — `CodeResources`, `-5` — XML-entitlements, `-7` — DER-контейнер Apple CoreEntitlements v1 ASN.1), записывает два CodeDirectory (`CSSLOT_CODEDIRECTORY`, слот 0, и `CSSLOT_ALTERNATE`, слот `0x1000`), вычисляет динамические `execSegFlags` по возможностям приложения (JIT, `AllowUnsigned`, отладчик) и встраивает строку `TeamID` (`teamIDOffset`).

Среда реверс-инжиниринга также включает **полное декодирование векторных инструкций SIMD/NEON**, итеративный анализ типов по графу вызовов и **взаимодействие с десктопными инструментами**: экспорт Python-скриптов для **IDA Pro (`export_ida_py`)**, **Binary Ninja (`export_binja_py`)** и **Ghidra (`export_ghidra_py`)**, а также **генерацию хуков Frida (`gen_frida_hook`)**.

Проект построен на принципе **нулевых зависимостей**: `pip install` не нужен. Все низкоуровневые операции — разбор Mach-O и FAT/FAT64, инъекция `LC_LOAD_DYLIB`, Ad-Hoc подпись (`CS_CodeDirectory` + SHA-256 + ASN.1 DER), побайтовый патчинг строк в памяти, декодирование Zstandard и архивов `ar`, дизассемблирование и ассемблирование ARM64, деманглинг C++/Swift 5, SSA-декомпиляция, построение CFG и экспорт в интерактивный HTML/SVG, декодирование `LC_DYLD_CHAINED_FIXUPS` и поиск XREF, маскировка токенов B-дерева `Assets.car` и управление SQLite — реализованы только средствами стандартной библиотеки Python и нативных системных API iOS.

Скрипт оптимизирован для локального запуска на iPhone и iPad (**Pythonista 3**, **a-Shell mini**), а также работает на macOS, Linux и Windows. Среда выполнения определяется через `try/except import` и `sys.platform`, после чего автоматически подстраиваются распаковка архивов, выбор файлов и доступные системные функции (например, Share Sheet и `ui.WebView` есть в Pythonista на iOS). Все операции с файлами и архивами защищены от обхода каталогов и ограничены по размеру и структуре, чтобы не падать и не портить бинарники на повреждённых или враждебных данных.

-----

## ✨ Возможности

| Категория | Описание |
| :--- | :--- |
| 🌍 **Многоязычность (i18n)** | Английский и русский с автоопределением языка системы, переключением на лету (пункт меню 18) и сохранением настройки (`~/Documents/IPA_Workspace/config.json`) |
| 📦 **Потоковая распаковка и упаковка IPA и TIPA** | Распаковывает и переупаковывает `.ipa` и `.tipa` (ZIP) блоками по 1 МБ с сохранением POSIX-симлинков и прав Unix (`chmod`); выбор сжатия (`Stored`, `Deflate 6`, `Deflate 9`); в режиме `Deflate 6` текстовые файлы (`.json`, `.plist`, `.strings`, `.xml`, `.html`, `.css`, `.js`, `.txt`, `.nib`, `.xib`) автоматически сжимаются с уровнем `9`; адаптивная задержка для пакетов >100 МБ / >500 МБ / >1 ГБ; `Temp_ipa/` (или `./tmp` вне Pythonista) очищается при выходе |
| 🏪 **Поддержка TrollStore (.tipa)** | Автоматически готовит `entitlements.plist` с флагами TrollStore, настраивает `Info.plist`, пакует без сжатия (`ZIP_STORED`), **предлагает Ad-Hoc подпись (XML + DER) всех Mach-O перед упаковкой**; переключение формата IPA/TIPA на лету (пункт 19) |
| ✏️ **Редактирование Info.plist** | Название приложения (`CFBundleDisplayName` / `CFBundleName`) **с обновлением всех локализаций `*.lproj/InfoPlist.strings`** (UTF-8, UTF-16, bplist, XML), версия (`CFBundleShortVersionString`), номер сборки (`CFBundleVersion`); безопасные чтение и запись plist с восстановлением при ошибках |
| 📜 **Журнал сборок (`changelog.json`)** | Автоматически записывает метаданные сборки (приложение, версия, список изменений, время, имя файла) в `~/Documents/IPA_Workspace/Patched_ipa/changelog.json` при изменении названия, версии или Bundle ID |
| 🔑 **Смена Bundle ID** | Каскадно применяет новый идентификатор к основному `Info.plist`, всем `PlugIns/*.appex`, `Watch/*.app` и любым вложенным `.appex` внутри `.app` |
| 🧬 **Глубокая замена Bundle ID и версии** | Единый патчер строк по всем Mach-O (с дополнением `\x00`) и текстовым файлам (без нулевого дополнения) размером до 200 МБ; точный счётчик совпадений |
| 🔐 **Настройка Entitlements** | Создаёт `entitlements.plist` с автоопределением Team ID из `embedded.mobileprovision` **и извлечением имеющихся прав из бинарника (`LC_CODE_SIGNATURE`)**; бесплатные и платные Apple ID; удаляет конфликтующие ключи App Groups / iCloud; JIT и расширенная виртуальная память; флаги TrollStore для `.tipa` |
| ✍️ **Ad-Hoc подпись (mini-ldid) + DER** | Встроенный генератор `CS_SuperBlob` / `CS_CodeDirectory` v`0x20400` на чистом Python с SHA-256 хешами страниц по 4 КБ; встраивает `entitlements.plist` и в **XML (слот `-5`), и в ASN.1 DER (слот `-7`)**; тонкие и FAT/FAT64 бинарники; дедупликация по симлинкам и `realpath` при пакетной подписи · **Режим полного бандла:** `_CodeSignature/CodeResources` (SHA-1 + SHA-256), специальные слоты (-1, -2, -3, -5, -7), двойное хеширование `CSSLOT_ALTERNATE` (`0x1000`), встроенный `TeamID`, динамические `execSegFlags`, DER формата Apple CoreEntitlements v1; режимы одиночного бинарника и полного бандла |
| 🛡️ **Удаление ASLR (защита 32-бит) и пакетный Strip подписей** | **Меню 21 и Mach-O Tools (9, 10):** снимает `MH_PIE` (**жёсткая защита: заблокировано для 64-битных и универсальных бинарников, только 32-бит**) и удаляет `LC_CODE_SIGNATURE` с безопасной обрезкой хвоста, пересчётом `__LINKEDIT`, переупаковкой FAT/FAT64, **а также сканирует весь `.app` для strip расширений `.appex` или всех встроенных Mach-O** |
| 📁 **Общий доступ к файлам: 3 режима** | Классический (`UIFileSharingEnabled`), современный iOS 14+ (`LSSupportsOpeningDocumentsInPlace`) или гибридный (оба ключа); `UISupportsDocumentBrowser` включён всегда |
| 🖼️ **Гибридная замена иконок** | 5 методов: гибридный (маскировка `Assets.car` + отдельные иконки), только маскировка `Assets.car`, только отдельные иконки, стандартная замена, удаление `Assets.car`. Маскировка (`AppIcon` → `XppIcon`) предотвращает вылеты на iOS 15–17+ |
| 🎨 **Оптимизация иконок через Pillow** | Масштабирует исходный PNG до нужных размеров (`@2x` / `@3x` / `~ipad`) и квантует мелкие иконки; без Pillow безопасно копирует байты напрямую |
| 🔢 **Автоинкремент CFBundleVersion** | Увеличивает номер сборки после замены иконки, чтобы SpringBoard сбросил кеш иконок |
| 💉 **Инъекция нескольких твиков** | Выбор нескольких файлов `.dylib`, `.zip`, `.deb`, `.tar`, `.lzma`, `.xz`, `.gz`, `.tgz`, `.zst` за один проход; дедупликация фреймворков, бандлов и dylib; автоматическое разрешение зависимостей из `DEBIAN/control`; **выбор типа load-команды** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`) |
| 🧹 **Глубокое удаление твиков** | **Пункт меню 20:** ищет в Mach-O сигнатуры хуков (`MSHookFunction`, `DobbyHook`, `EKHook`, `LHHookFunctions`, `rebind_symbols`), удаляет или ослабляет load-команды без сдвига ординалов `dyld`, чистит осиротевшие субстраты и связанные файлы и бандлы |
| 🧩 **Выборочная инъекция в расширения** | Перед инъекцией выберите: только основной исполняемый файл (безопаснее для виджетов и уведомлений), все `PlugIns/*.appex` или конкретные расширения вручную |
| 🗜️ **Zstandard на чистом Python** | `zstd_lite.py` распаковывает Rootless-твики `.zst` (`data.tar.zst`, `control.tar.zst`) без внешних зависимостей и `subprocess`, обходя ограничения песочницы iOS |
| 🛡️ **Системный libarchive (ctypes)** | Использует нативный `/usr/lib/libarchive.2.dylib` на iOS для архивов LZMA/XZ, когда в Pythonista нет `_lzma` |
| 🌍 **Кроссплатформенная распаковка** | iOS — `ar`/`zstd_lite` на чистом Python + `libarchive`; macOS/Linux — системные `ar` и `tarfile`; Windows и другие — встроенный парсер контейнера `ar` |
| 🧩 **Менеджер субстратов (свой / ElleKit)** | Сканирует и выбирает субстраты из `assets/`, импортирует **любой свой субстрат** (`.dylib`, `.deb`, `.zip`, `.zst`) с фильтрацией и выбором `.dylib`, защищает от перезаписи `sb.dylib`, поддерживает режим «БЕЗ субстрата» |
| 🛡️ **Проверка dylib перед инъекцией** | Проверяет заголовки Mach-O, отклоняет 32-битные файлы, ищет подозрительные вызовы (`system`, `popen`, `exec*`, `fork`, `ptrace`, `task_for_pid`, `mach_vm_*`) |
| 🛣️ **@rpath / @executable_path / @loader_path** | Переключаемый префикс пути загрузки для внедряемых библиотек и внутренних ссылок твиков, а также **команды WEAK/REEXPORT/UPWARD и управление `LC_RPATH`** |
| 🔍 **Проверка шифрования** | Проверяет `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` (`cryptid`) перед инъекцией; **блокирует инъекцию в IPA, зашифрованные FairPlay** |
| 🩻 **Проверка архитектуры и утоньшение** | Проверяет ARM64/ARM64e и перед инъекцией автоматически оставляет в FAT-бинарнике только срез arm64 |
| 🩻 **Утоньшение бинарника** | Пункт меню 16: удаляет 32-битные архитектуры (ARMv7/v7s) из FAT и FAT64, освобождая место в заголовке под load-команды |
| 🧵 **Патчинг строк в бинарниках** | Побайтовый патчинг путей загрузки с сохранением длины и дополнением `\x00` через `mmap` |
| 🛠️ **Расширенные патчи** | Понижает `MinimumOSVersion` (**и в `Info.plist`, и в `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS`**), удаляет `UISupportedDevices`, `PlugIns`, Apple Watch, `CFBundleURLTypes`, исправляет белую иконку |
| 📝 **Расширенное редактирование JSON** | Экспортирует весь `Info.plist` во временный JSON для правки в любом текстовом редакторе |
| 🔧 **Hex-патчер, ARM64-дизассемблер, деманглер, Recon и XREFs** | **Браузер папок и рекурсивный поиск (`15 → 3`)**, поиск и замена HEX/строк/масок, поиск без учёта регистра, карточки строк, калькулятор `VA ↔ Offset`, **быстрый ARM64-патчер** (`RET`, `NOP`, `BOOL`, `INT32/64`, `FLOAT32/64`, `B <VA>`), **расширенный ARM64-дизассемблер на чистом Python** (FP/SIMD `LDUR`/`STUR`, `LDNP`/`STNP`, FP-математика и преобразования, `CCMP`/`CCMN`, переменные сдвиги, `SMADDL`/`UMADDL`/`SMULH`/`UMULH`, `CLZ`/`REV*`/`RBIT`/`EXTR`, `arm64e` PAC, `DSB`/`DMB`/`ISB`, `MRS TPIDR*`), **улучшенный деманглер C++ и Swift 5** (исправлены `std::`, шаблонные `self.subs`, RTTI/vtable, thunks, структурный парсер Swift 5 с дженериками и тегами метаданных), **Recon** (`LC_SYMTAB`, `__stubs`/`__got` + `LC_DYLD_CHAINED_FIXUPS` и `LC_DYLD_INFO`, ObjC, **`__objc_methname`**, `__cstring`), **сканер XREFs** (прямые, косвенные через `__objc_selrefs`/`__cfstring`/`__got` и **`@selector(...)`**), журнал отмены и JSON-патчи (`JSON_Patches/`) · **Полное декодирование векторных инструкций SIMD/NEON** |
| 🐍 **Python-консоль, API BinaryView, кеш .bndb, Micro-IL, CFG/HTML и Pseudo-C** | **Пункты 9–10 Hex-редактора:** мини-движок в стиле Binary Ninja — объектная модель `BinaryView` / `Function` / `BasicBlock` / `AppBundle`, индексация `LC_FUNCTION_STARTS`, разбор `__objc_classlist` (классы, методы `-`/`+`, `IMP`, `ivars`, относительные списки через `__objc_methname`) и **метаданных Swift (`__swift5_types`)**, **разрешение `@selector(...)`**, **SQLite-кеш анализа `.bndb`** (`BNDB_Cache/`, `save_db()`, `rename()`, `comment()`, `analyze_types()`), **SSA Micro-IL (`fn.il()`)**, **структурированный декомпилятор `Pseudo-C / Pseudo-ObjC` (`fn.pseudo()`)** с защитой внутренних переходов, распространением FP-структур (`CGRect`/`CGSize`/`CGPoint`), доминаторами, циклами `while` и восстановлением `switch`/таблиц переходов, **интерактивный HTML/SVG-просмотрщик с вкладками `Graph` / `Pseudo-C` (`fn.graph_html()`)** с перетаскиванием, копированием VA по клику, подсветкой синтаксиса и кнопкой `Copy`, встроенный **ARM64-ассемблер** (`bv.asm` / `bv.patch_asm`) и запуск `.py`-плагинов из `Scripts/`, итеративный анализ типов по графу вызовов, **экспорт для IDA Pro / Binary Ninja / Ghidra** и **генератор хуков Frida** |
| 📁 **Файловый менеджер** | Просмотр каталогов `.app`, поиск файлов по маске, редактирование plist/JSON/текста, расширенные Mach-O Tools (1–11), отслеживание изменений, автооткат при повреждении структуры бинарника |
| 🗄️ **Редактор баз SQLite** | Редактор `.db`, `.sqlite`, `.sqlite3`: автоматическое чтение схемы, скрытые системные таблицы, `sqlite_master` (`PRAGMA writable_schema = ON`), вертикальный и горизонтальный вид таблиц, правка ячеек, свои SQL-запросы, автобэкап, откат и WAL checkpoint |
| 🌐 **Web Transfer по Wi-Fi** | Встроенный защищённый HTTP/1.1-сервер (`web_transfer.py`) для загрузки файлов до 5 ГБ на iPhone через браузер с PIN-кодом, защитой от перебора, чёрным списком IP (`IPA_Patcher_Logs/`) и двуязычным веб-интерфейсом |
| 🔄 **Восстановление из копий** | Пункт меню 17: восстановление `Info.plist` и бинарников; локальное восстановление баз SQLite (с очисткой `-wal`/`-shm`/`-journal`) и файлов прямо в файловом менеджере |
| ✅ **Строгая проверка y/n и места на диске** | `ask_yes_no` принимает только `y`/`yes`/`д`/`да` или `n`/`no`/`н`/`нет`; `check_disk_space()` предупреждает о нехватке места |
| 🧹 **Очистка подписей и мусора** | Удаляет `_CodeSignature/`, `SC_Info/`, `embedded.mobileprovision`, `CodeResources`, `PkgInfo`, `Library`/`Applications`/`DEBIAN` и артефакт `SignedByEsign` |
| 🗑️ **Автоочистка после работы** | Удаляет рабочую папку `Temp_ipa/` и `undo_log.json` Hex-патчера при выходе |
| 📲 **Экспорт в SideStore / AltStore / TrollStore** | Открывает системный Share Sheet в Pythonista на iOS; предлагает установку `.tipa` через TrollStore |
| 📱 **Умный выбор файлов** | Нативный выбор файлов в Pythonista; на других платформах нумерованный список из `~/Documents/tmp` / `IPA_Patcher_Files` / `Temp_ipa/` с поддержкой номеров, диапазонов и `all` |

-----

## 🌍 Интернационализация (i18n) / Поддержка языков

Проект полностью поддерживает два языка: **английский** и **русский**.

- **Автоопределение:** при первом запуске язык интерфейса берётся из настроек системы (включая `NSLocale` в Pythonista на iOS и переменные окружения на десктопе).
- **Переключение на лету:** в любой момент через пункт меню **18** (и пункт **12** в `web_transfer.py`) или запуском с аргументом: `python3 main.py --lang en` (или `--lang ru`).
- **Сохранение:** выбранный язык хранится в `~/Documents/IPA_Workspace/config.json`.
- **Модульная архитектура:** строки разложены по модульным JSON-словарям в `locales/` по компонентам (`_core.json`, `_explorer.json`, `_hex.json`, `_web.json`), поэтому добавить новые языки легко.

-----

## 🏪 Поддержка TrollStore (.tipa)

Скрипт полностью поддерживает пакеты `.tipa` для TrollStore, которым нужна особая подготовка бандла.

**Автоматические настройки `.tipa`:**

- **Entitlements для TrollStore** — автоматически добавляет эти флаги в `entitlements.plist` (сохраняя права из `entitlements.plist` или встроенные в `LC_CODE_SIGNATURE`):
  - `com.apple.developer.kernel.extended-virtual-addressing: true` — снимает ограничения по ОЗУ
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`
- **Правки совместимости в `Info.plist`:**
  - `UIApplicationSupportsMultipleScenes: false` — отключает многооконность
  - `UISupportsDocumentBrowser: true` — включает Document Browser
  - `UIFileSharingEnabled: true` — включает общий доступ к файлам
  - `LSSupportsOpeningDocumentsInPlace: true` — включает открытие документов на месте
- **Автоматическая Ad-Hoc подпись (XML + DER) перед упаковкой:** перед упаковкой `.tipa` скрипт предлагает запустить встроенный `adhoc_sign_binary()` для основного исполняемого файла и всех `.dylib` / `.framework` / `.appex` внутри `.app`, встраивая подготовленный `entitlements.plist` в слоты XML (`-5`) и ASN.1 DER (`-7`) (пропускается, если уже подписано через `21 → 4`).
- **Полная Ad-Hoc подпись бандла (mini-ldid):** движок также создаёт `_CodeSignature/CodeResources`, вычисляет специальные слоты (-1, -2, -3, -5, -7) и задаёт динамические `execSegFlags`.
- **Упаковка без сжатия (`ZIP_STORED`)** — TrollStore требует несжатые архивы `.tipa` для быстрой установки. Скрипт сам определяет формат и применяет нужный способ упаковки.
- **Автоопределение и переключение формата** — `.tipa` / `.ipa` определяется по расширению на всех этапах (распаковка, правка, упаковка, установка); переключить формат можно пунктом меню **19**.
- **Установка в TrollStore** — после сборки `.tipa` скрипт предлагает открыть Share Sheet; в Pythonista на iOS выберите TrollStore в системном меню «Открыть в».

**Примечания:**

- Все функции патчинга (название, версия, Bundle ID, иконка, твики, патчи Mach-O, BinaryView и т. д.) одинаково работают для `.ipa` и `.tipa`.
- Отличаются только сжатие при упаковке (`ZIP_STORED` для `.tipa`, настраиваемый `ZIP_DEFLATED` для `.ipa`) и автоматические флаги entitlements.
- Готовые файлы получают расширение `.tipa` и сохраняются в `Patched_ipa`.

-----

## 🔄 Как это работает

```text
                     [ Выбор .ipa или .tipa ]
                               │
                               ▼
     Распаковка ZIP → ~/Documents/IPA_Workspace/Temp_ipa/ (или ./tmp)
                               │
                               ▼
                 Поиск Payload/*.app, чтение Info.plist
                               │
                               ▼
        ┌──────────────────────────────────────────────────────────────┐
        │                 Интерактивное меню (1–21)                    │
        │  название (локализованное) · версия · сборка · Bundle ID     │
        │  формат (IPA/TIPA) · иконка (5 методов) · мультитвики        │
        │  удаление твиков · Mach-O (ASLR 32б / Strip+appex / Ad-Hoc)  │
        │  entitlements · расш. патчи (Plist + LC_BUILD_VERSION)       │
        │  Hex/Браузер/ARM64/Деманглер/Recon/XREFs/BinaryView/CFG/HTML │
        │  ФМ + SQLite · утоньшение · субстрат · резервные копии       │
        └──────────────────────────────────────────────────────────────┘
                               │
        ┌───────────────┬──────────────┬───────────────┬────────────────┬──────────────┬──────────────┐
        ▼               ▼              ▼               ▼                ▼              ▼              ▼
  Bundle ID /      Мультиинъекция   Замена иконки   Entitlements и   Расширенные     ARM64 RE и     Файловый
  Версия            · проверка       (5 методов)     патчи Mach-O     патчи          Hex-патчер     менеджер и БД
  · Info.plist        заголовка dylib · маскировка    · Team ID / из  · понижение     · браузер      · просмотр
  · appex/Watch     · cmd_type и       Assets.car     бинарника        iOS (+Mach-O)  · HEX/маски    · plist/JSON
  · опц. глубокий     целевые .appex · отдельные     · ASLR (32-бит)  · удаление     · VA/Offset    · SQLite
    бинарный патч   · LC_LOAD/WEAK/    иконки        · Strip main,     PlugIns/Watch · ARM64-патч   · Mach-O Tools
  · локализованные    REEXPORT/UPWARD · автоинкремент  .appex, все     URL/белая     · дизасм/XREFs · (1–11)
    InfoPlist.strings                  CFBundleVer   · Ad-Hoc (SHA256  иконка        · C++/Swift 5
                                                       XML + DER)                    · Micro-IL /
                                                                                       Pseudo-C /
                                                                                       HTML с вкладками
                               │
                               ▼
              Очистка старых подписей, мусора и чужих артефактов
              _CodeSignature · SC_Info · embedded.mobileprovision
           CodeResources · Library · Applications · DEBIAN · SignedByEsign
                               │
                               ▼
       (Опционально для .tipa) Ad-Hoc подпись (XML + DER) всех Mach-O в .app
                               │
                               ▼
       Финальная Ad-Hoc подпись бандла (mini-ldid)
       · Подписаны все вложенные Mach-O (.dylib, .framework, .appex)
       · Создан _CodeSignature/CodeResources (SHA-1 + SHA-256)
       · Основной бинарник подписан со слотами -1 (Info.plist), -3 (CodeResources),
         -2 (Reqs), -5 (XML), -7 (DER), TeamID, динамическими execSegFlags
                               │
                               ▼
           Переупаковка → AppName_v1.0_tweaked_icon_patched.ipa/.tipa
                               │
                               ▼
     (Опционально) Share Sheet → SideStore / AltStore / TrollStore
                               │
                               ▼
        Автоочистка: Temp_ipa/ (или ./tmp) и undo_log.json
```

-----

## 🗂 Структура проекта

```text
ipa_patcher/
├── main.py                 # Главный оркестратор и интерактивное меню (1–21, вкл. пакетный strip .appex/Mach-O)
├── web_transfer.py         # Защищённый HTTP-сервер передачи файлов по Wi-Fi (PIN, чёрный список)
├── utils.py                # Консольные помощники, цветной вывод, логи, проверка места на диске
├── i18n.py                 # Менеджер локализации (определение локали, конфиг, поиск строк)
├── assets/                 # Постоянное хранилище субстратов (libsubstrate.dylib, libellekit.dylib, свои .dylib)
├── locales/                # Пакеты локализации (модульные JSON-словари RU/EN)
│   ├── en.json             # Базовые общие строки (EN)
│   ├── ru.json             # Базовые общие строки (RU)
│   ├── en_core.json        # Ядро, entitlements, подпись, иконки (EN)
│   ├── ru_core.json        # Ядро, entitlements, подпись, иконки (RU)
│   ├── en_explorer.json    # Файловый менеджер и редактор SQLite (EN)
│   ├── ru_explorer.json    # Файловый менеджер и редактор SQLite (RU)
│   ├── en_hex.json         # Hex-патчер, ARM64-дизассемблер, Recon, XREFs, IPA-утилиты (EN)
│   ├── ru_hex.json         # Hex-патчер, ARM64-дизассемблер, Recon, XREFs, IPA-утилиты (RU)
│   ├── ru_web.json         # Web Transfer (RU)
│   └── en_web.json         # Web Transfer (EN)
│
├── core/                   # ЯДРО — вся логика патчинга IPA/TIPA
│   ├── __init__.py
│   ├── constants.py        # Константы Mach-O (MH_PIE, DYLIB_CMD_TYPES, LC_*, FAT64), лимиты, VERSION, CSSLOT_*
│   ├── macho.py            # Парсер Mach-O/FAT64, LOAD/WEAK/REEXPORT/UPWARD, RPATH, ASLR (защита 32-бит), Strip,
│   │                       patch_min_os_version (LC_BUILD_VERSION), Ad-Hoc подпись (XML + ASN.1 DER; спецслоты)
│   ├── substrate.py        # Перенаправляет зависимости Substrate/ElleKit на sb.dylib, ищет подозрительные вызовы
│   ├── tweak_injector.py   # Инжектор нескольких твиков, распаковщик deb/ar/tar, выбор .appex, зависимости
│   ├── tweak_remover.py    # Глубокий анализ и удаление внедрённых твиков
│   ├── zstd_lite.py        # Автономный декодер Zstandard на чистом Python (FSE, Huffman, XXH64)
│   ├── plist_editor.py     # Безопасный ввод-вывод bplist/XML, обновление локализованных InfoPlist.strings
│   ├── entitlements.py     # Генератор entitlements.plist (вкл. флаги TrollStore), извлечение из профиля и бинарника
│   ├── advanced_patches.py # Понижение iOS (Plist + Mach-O), удаление плагинов, Watch и URL-схем
│   ├── patch_strings.py    # Патчер C-строк в бинарниках на месте через mmap
│   ├── signature.py        # Очистка подписей и чужих артефактов, интеграция с Share Sheet,
│   │                       полная Ad-Hoc подпись бандла (sign_bundle_adhoc), генератор CodeResources
│   └── ipa_utils.py        # Потоковая упаковка/распаковка IPA/TIPA, выбор твиков и файлов на мобильных
│
├── file_explorer/          # ФАЙЛОВЫЙ МЕНЕДЖЕР И БАЗЫ ДАННЫХ
│   ├── __init__.py
│   ├── browser.py          # Навигация по .app, поиск файлов, сводка изменений
│   ├── file_actions.py     # Редактор текста/JSON, запуск SQLite и Hex-патчера, редактор Pythonista, бэкапы
│   ├── sqlite_tools.py     # Интерактивный редактор SQLite (.db, .sqlite, .sqlite3, sqlite_master)
│   ├── macho_tools.py      # Mach-O Tools (1–11): зависимости, WEAK, LC_RPATH, ASLR (32-бит), Strip, Ad-Hoc, откат
│   ├── plist_tools.py      # Интерактивный редактор ключей plist
│   ├── text_viewer.py      # Определение текст/бинарник и просмотр HEX-дампа
│   ├── backups.py          # Локальные копии с восстановлением и автооткатом при повреждении
│   ├── utils.py            # Помощники файлового менеджера, форматирование размеров
│   └── types.py            # Классы данных (BackupInfo, FileInfo, ChangeSummary)
│
├── hex_patcher/            # HEX-ПАТЧЕР, РЕВЕРС ARM64 И API BINARYVIEW
│   ├── __init__.py
│   ├── interactive.py      # Мобильный CLI: браузер и поиск (15 → 3), контекст, замена строк,
│   │                       VA-калькулятор, ARM64-патчи, дизассемблер, Recon, XREFs, REPL и плагины
│   ├── json_patcher.py     # Импорт и экспорт JSON-патчей
│   ├── JSON_Patches/       # Папка сохранённых наборов JSON-патчей
│   │
│   ├── core/               # Поиск по маскам, журнал транзакций (undo)
│   │   ├── __init__.py
│   │   ├── engine.py       # Движок патчинга
│   │   ├── exceptions.py   # Свои исключения
│   │   └── types.py        # Классы данных (PatchType, SearchMode, MachOInfo)
│   │
│   ├── analyzers/          # Анализаторы
│   │   ├── __init__.py
│   │   ├── macho.py        # Анализатор Mach-O: VA ↔ Offset, LC_SYMTAB, __stubs/__got (Chained Fixups и dyld_info),
│   │   │                   __objc_classlist (классы/методы/ivars), __objc_methname, __swift5_types, CSTR, XREFs
│   │   ├── arm64_disasm.py # Дизассемблер ARM64 (AArch64) и arm64e (FP/SIMD, CCMP, PAC, TLS, полный NEON)
│   │   ├── demangler.py    # Улучшенный деманглер C++ (_CppParser) и Swift 5 (_SwiftParser)
│   │   └── search.py       # Поиск по маскам (MaskSearcher)
│   │
│   ├── scripting/          # Скрипты, декомпилятор и движок анализа (мини Binary Ninja)
│   │   ├── __init__.py
│   │   ├── binary_view.py  # BinaryView (кеш .bndb, резолвер @selector(...)), Function, BasicBlock,
│   │   │                   AppBundle, ARM64-ассемблер (asm/patch_asm), Python-консоль и запуск .py-плагинов,
│   │   │                   анализ типов по графу вызовов, экспорт IDA/Binja/Ghidra/Frida
│   │   └── decompiler.py   # SSA MicroDecompiler (защита внутренних B, возврат FP-структур, Micro-IL,
│   │                       Pseudo-C, интерактивный HTML/SVG-просмотрщик Graph/Pseudo-C)
│   │
│   ├── managers/           # Менеджеры
│   │   ├── __init__.py
│   │   ├── backup.py       # Резервные копии Hex-патчера
│   │   └── undo.py         # Менеджер отмены (undo_log.json)
│   │
│   └── utils/              # Утилиты
│       ├── __init__.py
│       └── hex_utils.py    # Разбор и преобразование HEX, ниббл-маски
│
└── icon_tools/             # ИНСТРУМЕНТЫ ИКОНОК
    ├── __init__.py
    ├── icon_manager.py     # Конвейер гибридной замены иконок
    ├── icon_analyzer.py    # Поиск иконок и автоинкремент версии сборки
    ├── icon_generator.py   # Генератор размеров иконок для iPhone и iPad
    └── boms_editor.py      # Маскировка токенов B-дерева Assets.car на месте
```

Рабочая папка `~/Documents/IPA_Workspace/`:
- `Patched_ipa/` — готовые сборки `.ipa`/`.tipa` и `changelog.json`
- `Backups/` — копии бинарников и `Backups_info_plist/`
- `Logs_patcher/` — `patcher.log`
- `Scripts/` — свои `.py`-плагины для `BinaryView`
- `BNDB_Cache/` — SQLite-кеш анализа `.bndb` (символы, строки `METH`, типы, переименования и комментарии), скрипты IDA Pro (`*_ida.py`), Binary Ninja (`*_binja.py`) и Ghidra (`*_ghidra.py`)
- `Temp_ipa/` — временная папка распаковки в Pythonista (удаляется при выходе; вне Pythonista используется `./tmp`)
- `config.json` — сохранённый язык интерфейса

Дополнительные папки `web_transfer.py`:
- `~/Documents/IPA_Patcher_Files/` — файлы, загруженные по Wi-Fi
- `~/Documents/IPA_Patcher_Logs/` — `web_transfer.log`, `audit.log`, `blacklist.json`

-----

## 🚀 Установка

### 📱 iPhone / iPad — Pythonista 3

1. Установите [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) из App Store.
2. Скопируйте все файлы проекта (включая `core/`, `file_explorer/`, `hex_patcher/`, `icon_tools/`, `locales/` и `assets/`) в **Pythonista → Documents**.
3. Откройте `main.py` и нажмите ▶ **Run** (или запустите `web_transfer.py` для загрузки файлов по Wi-Fi). Внешние модули не нужны.

### 📱 iPhone / iPad — a-Shell mini

1. Установите [a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943) из App Store.
2. Откройте a-Shell mini и перейдите в Documents: `cd ~/Documents`.
3. Скопируйте все файлы проекта в эту папку.
4. Зайдите в каталог проекта и запустите скрипт:

```bash
cd ipa_patcher
python3 main.py
```

### 🖥️ macOS / Linux / Windows — Python

```bash
git clone https://github.com/andreygirin144-netizen/IPA-Patcher-Lite.git
cd IPA-Patcher-Lite/ipa_patcher
pip install Pillow   # опционально, для качественного масштабирования иконок (Lanczos)
python3 main.py
```

> Если Pillow не установлен, скрипт автоматически копирует иконки побайтно.
>
> Share Sheet (прямой экспорт в SideStore/AltStore/TrollStore) и встроенный показ CFG в `ui.WebView` доступны только в Pythonista на iOS/iPadOS. На других платформах готовые файлы (`.ipa`, `.tipa`, `*_cfg.html`) сохраняются на диск.

-----

## 🕹 Использование

### Pythonista 3 (iOS/iPadOS)

1. Откройте `main.py` в Pythonista и нажмите **▶ Run**.
2. Выберите `.ipa` или `.tipa` в системном окне выбора файлов.
3. Пройдите по нужным пунктам меню (название, версия, иконка, общий доступ, твики, удаление твиков, патчи Mach-O / Strip / Ad-Hoc, entitlements, расширенные патчи, Hex-патчер / ARM64-дизассемблер / `BinaryView`, файловый менеджер и базы данных и т. д.).
4. Выберите **9 — Применить изменения и собрать IPA/TIPA** и подтвердите сводку.
5. Готовый файл сохраняется в `~/Documents/IPA_Workspace/Patched_ipa/`.
6. Для `.tipa` скрипт предлагает подписать Ad-Hoc все бинарники и установить через TrollStore; для `.ipa` — через SideStore/AltStore.

### a-Shell mini (iOS/iPadOS)

1. Откройте a-Shell mini, перейдите в каталог проекта и запустите `python3 main.py`.
2. Положите `.ipa` / `.tipa` (а также иконки и твики) в `~/Documents/tmp` (в «Файлах»: **На iPhone ▸ a-Shell ▸ tmp**), `~/Documents/IPA_Patcher_Files/` (из `web_transfer.py`) или `Temp_ipa/` / `./tmp` — скрипт покажет их нумерованным списком. Можно ввести полный путь вручную.
3. Перемещайтесь по меню с помощью цифр и текстовых запросов.
4. Готовый файл сохраняется в `~/Documents/IPA_Workspace/Patched_ipa/`.

> Поиск входных пакетов в первую очередь смотрит в доступные пользователю `~/Documents/tmp` и `~/Documents/IPA_Patcher_Files`, избегая ошибок доступа к системному `/tmp`.

### macOS / Linux / Windows

```bash
python3 main.py
# → введите путь к .ipa или .tipa (или выберите из найденного списка)
# → пройдите по интерактивному меню
# → результат сохраняется в ~/Documents/IPA_Workspace/Patched_ipa/
```

Логи всех операций пишутся в `~/Documents/IPA_Workspace/Logs_patcher/patcher.log`.

-----

## 📋 Меню редактирования

```text
=================================================
      IPA PATCHER LITE - Интерактивное меню
=================================================
1. Изменить название приложения
2. Изменить версию
3. Изменить номер сборки
4. Изменить Bundle ID
5. Включить общий доступ к файлам
6. Заменить иконку
7. Внедрить твики (.dylib, .zip, .deb, .tar, .lzma, .xz, .zst)
8. Файловый менеджер (просмотр и правка файлов .app)
9. Применить изменения и собрать IPA/TIPA
10. Тип пути: @executable_path / @rpath / @loader_path
11. Субстрат: [Авто / Из assets / Без субстрата]
12. Расширенное редактирование Info.plist (JSON)
13. Настроить entitlements
14. Расширенные патчи (понизить iOS, убрать плагины и лимиты)
15. Hex-патчер (замена строк/HEX, ARM64 RE, BinaryView)
16. Утоньшить бинарник (удалить 32-битные архитектуры)
17. Восстановить из копий (Info.plist + бинарники)
18. Language / Язык: [EN / RU]
19. Формат вывода: [IPA / TIPA (TrollStore)]
20. Глубокий анализ и удаление внедрённых твиков
21. Патчи Mach-O (убрать ASLR / удалить подпись / Ad-Hoc)
0. Выйти без сохранения
```

| # | Пункт | Что делает |
| :--- | :--- | :--- |
| 1 | Изменить название | Обновляет `CFBundleDisplayName` и `CFBundleName` + по желанию локализованные названия в `*.lproj/InfoPlist.strings` |
| 2 | Изменить версию | Обновляет `CFBundleShortVersionString`; безопасный режим (только `Info.plist`) или глубокий (по всем файлам бандла) |
| 3 | Изменить номер сборки | Обновляет `CFBundleVersion` |
| 4 | Изменить Bundle ID | Каскадно меняет `CFBundleIdentifier` (`Info.plist`, `PlugIns/*.appex`, `Watch/*.app`); безопасный или глубокий режим |
| 5 | Общий доступ к файлам | Выбор из 3 режимов: классический, современный, гибридный |
| 6 | Заменить иконку | Подменю с 5 методами замены |
| 7 | Внедрить твики | Проверяет шифрование → **выбор нескольких файлов** (`.dylib`/`.deb`/`.zst`/архивы) → префикс пути, **тип load-команды** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`) и **целевые `.appex`** → инъекция |
| 8 | Файловый менеджер | Браузер и редактор `.app`, Mach-O Tools (1–11), plist/JSON, редактор SQLite, резервные копии |
| 9 | Применить и собрать | Показывает полную сводку изменений (было → стало) и текущую версию сборки, упаковывает в выбранный формат (для `.tipa` предлагает Ad-Hoc подпись) |
| 10 | Тип пути | Переключает `@executable_path` / `@rpath` / `@loader_path` для внедряемых библиотек |
| 11 | Субстрат | Менеджер субстратов: **авто**, **выбор из `assets/`**, **импорт своего субстрата / ElleKit** (`i`), **без субстрата** (`n`), **удалить `sb.dylib`** (`d`) |
| 12 | Расширенный Info.plist (JSON) | Экспортирует весь `Info.plist` в JSON, позволяет отредактировать и применяет обратно (отслеживая Bundle ID, версию, название, сборку и `MinimumOSVersion`) |
| 13 | Настроить entitlements | Создаёт `entitlements.plist` для бесплатного/платного Apple ID, JIT, флагов TrollStore `.tipa` и автоизвлечения из `LC_CODE_SIGNATURE` |
| 14 | Расширенные патчи | Понижение iOS (**Info.plist + `LC_BUILD_VERSION`**), снятие ограничений по устройствам, удаление Plugins/Watch/URL-схем, исправление белой иконки |
| 15 | Hex-патчер | Hex-редактор: **браузер папок и поиск (`3`)**, поиск и замена HEX/строк/масок, дамп, карточки строк, `VA ↔ Offset`, ARM64-пресеты, **расширенный ARM64-дизассемблер**, **деманглер C++/Swift 5**, **Recon**, **XREFs (`@selector(...)`)**, **Python-консоль `BinaryView` (кеш `.bndb` / `Micro-IL` / HTML с вкладками `Graph`+`Pseudo-C` / ARM64-ассемблер)** и **плагины** |
| 16 | Утоньшить бинарник | Удаляет ARMv7/v7s из FAT/FAT64, оставляя ARM64/ARM64e |
| 17 | Восстановить из копий | Восстанавливает `Info.plist` и бинарники |
| 18 | Language / Язык | Мгновенное переключение между английским и русским |
| 19 | Формат вывода | Переключение между `.ipa` и `.tipa` (TrollStore) |
| 20 | Анализ и удаление твиков | Ищет хуки в бинарниках, выборочно удаляет внедрённые твики, осиротевшие субстраты и связанные файлы |
| 21 | Патчи Mach-O | Показывает статус основного бинарника **и число подписанных `.appex` и других Mach-O**: **удаление ASLR (`MH_PIE`, только 32-бит)**, **Strip подписи (`LC_CODE_SIGNATURE`) в основном бинарнике, только в `.appex` или во всех Mach-O внутри `.app`**, **Ad-Hoc подпись (XML + DER)** основного бинарника или всего `.app` (`21 → 4`: только один бинарник или полный бандл с `CodeResources`) |
| 0 | Выйти без сохранения | Выход без сохранения (если были изменения, показывает сводку и просит подтверждение) |

Перед сборкой скрипт всегда выводит **полную сводку изменений** и просит окончательного подтверждения.

-----

## 📁 Общий доступ к файлам: 3 режима

Пункт `5` предлагает три стратегии:

| # | Режим | Включаемые ключи |
| :--- | :--- | :--- |
| 1 | **Классический** | Только `UIFileSharingEnabled` — обычный доступ к `Documents` через iTunes/Finder |
| 2 | **Современный (iOS 14+)** | Только `LSSupportsOpeningDocumentsInPlace` — открытие документов на месте через приложение «Файлы» |
| 3 | **Гибридный (рекомендуется)** | Оба ключа — максимальная совместимость со старыми и новыми версиями iOS |

Независимо от режима всегда включается `UISupportsDocumentBrowser`, чтобы папка приложения была видна в «Файлах»: без него iOS может скрывать её в разделе «На iPhone», даже если общий доступ включён.

При смене режима у уже пропатченного приложения лишний ключ другого режима удаляется из `Info.plist`, чтобы конфигурация оставалась чистой.

-----

## 🖼️ Замена иконок: 5 методов

Пункт `6` предлагает пять стратегий (`icon_tools/icon_manager.py`, `icon_generator.py`, `boms_editor.py`). Поддерживаются только исходники в PNG.

| # | Метод | Что происходит |
| :--- | :--- | :--- |
| 1 | **Гибридный (рекомендуется)** | Последовательный конвейер: обрабатывает все бандлы (основной + `.appex` / `Watch` / виджеты) → стандартная замена файлов имеющихся иконок → маскировка токенов в `Assets.car` → классическая схема отдельных иконок с удалением современных ключей `CFBundleIcons`. `Assets.car` остаётся целым, поэтому приложение не падает из-за отсутствующих ресурсов |
| 2 | **Только маскировка Assets.car** | Патчит только бинарный BOM-индекс (`patch_boms_icon`) без замены файлов — самый безопасный, но слабее заставляет iOS обойти кеш |
| 3 | **Только отдельные иконки** | Генерирует полный набор PNG (`generate_loose_icons`) и переписывает `CFBundleIcons*` / `CFBundleIconFiles` в `Info.plist`, чтобы iOS брала отдельные файлы вместо `Assets.car` |
| 4 | **Только стандартная замена** | Находит иконки, указанные в `Info.plist`, и заменяет их напрямую (`replace_icon_standard`) |
| 5 | **Удалить Assets.car** | ⚠️ Требует дополнительного подтверждения — приложения на iOS/iPadOS 15+ могут вылетать при запуске без `Assets.car` |

**Как работает анализ (`icon_tools/icon_analyzer.py`):**

- Извлекает имена иконок из `CFBundleIcons`, `CFBundleIcons~ipad`, классического `CFBundleIconFiles` и `CFBundleIconName`.
- Строит полный список вариантов имён (`@2x` / `@3x`, `~iphone` / `~ipad`, стандартные `AppIcon*` / `Icon*`, `iTunesArtwork`) и сканирует `.app` регулярными выражениями.
- Если есть **Pillow** — масштабирует исходный PNG до точных размеров (LANCZOS/ANTIALIAS в зависимости от версии Pillow) и квантует мелкие иконки (≤40×40) до 128 цветов; без Pillow просто копирует файл без ошибок.
- После замены автоматически **увеличивает `CFBundleVersion`** на 1 (`increment_bundle_version`), чтобы SpringBoard сбросил кеш иконок.

**Маскировка Assets.car (`icon_tools/boms_editor.py`):**

`Assets.car` — это контейнер `BOMStore` (Bill of Materials) с ключами индекса вроде `CFBundleIconFiles`, `AppIcon-` и т. п. Модуль побайтово ищет эти ключи (включая свои имена из `Info.plist`) и маскирует их строками **той же длины** (`XFBundleIconFiles`, `XppIcon-`, `Jcon*` и т. д.), не затрагивая остальной архив. Так iOS перестаёт находить кешированные иконки внутри `Assets.car`, а шрифты, элементы интерфейса и другие ресурсы остаются целыми.

-----

## 💉 Инъекция твиков подробно

### Поддерживаемые форматы и мультиинъекция

Пункт `7` использует `pick_tweak_files()` и позволяет выбрать **один или несколько пакетов твиков за один проход** (например, основной `.deb` + зависимость `.deb`/`.dylib`). В CLI поддерживаются номера через пробел (`1 3`), диапазоны (`1-3`) и `all`; в Pythonista запрос позволяет добавлять файлы по одному.

| Формат | Обработка |
| :--- | :--- |
| `.dylib` | Проверка заголовков Mach-O (`verify_dylib_headers`): магические байты, разрядность, наличие среза ARM64/ARM64e; 32-битные отклоняются; при некорректном файле запрашивается подтверждение «на свой риск». Внедряется без распаковки |
| `.zip` | Распаковка через `zipfile` с фильтрацией обхода путей и безопасным восстановлением симлинков; если внутри одна папка, она становится корнем поиска |
| `.deb` | Встроенный парсер `ar` (системный `ar` на macOS/Linux; чистый Python на iOS/Windows). Рекурсивно распаковывает `control.tar.*` и `data.tar.{gz,xz,lzma,zst}` |
| `.tar`, `.tgz`, `.gz`, `.xz`, `.lzma`, `.zst` | Распаковка через `tarfile` с проверкой путей и симлинков; `.zst` через `zstd_lite.py`; на iOS для `.xz`/`.lzma` без `_lzma` используется `libarchive.2.dylib` |

### Тип load-команды и выборочные `.appex`

* **Тип load-команды Mach-O (`cmd_type`):** выбирается перед инъекцией:
  1. `LC_LOAD_DYLIB` — обычная обязательная загрузка (по умолчанию).
  2. `LC_LOAD_WEAK_DYLIB` — слабая загрузка (нет вылета при запуске, если библиотека отсутствует).
  3. `LC_REEXPORT_DYLIB` — реэкспорт символов.
  4. `LC_LOAD_UPWARD_DYLIB` — восходящая зависимость.
* **Выборочная инъекция в расширения (`PlugIns/*.appex`):** если расширения есть, выберите:
  1. Только основной исполняемый файл (безопаснее для виджетов и расширений уведомлений с жёсткими лимитами памяти).
  2. Основной файл + все `.appex`.
  3. Конкретные `.appex` по номерам.

### Что и как извлекается

1. **`Library/MobileSubstrate/DynamicLibraries/`** (и `var/jb/Library/MobileSubstrate/DynamicLibraries/`) — основной путь поиска `.dylib`; симлинки разрешаются безопасно.
2. Если его нет — `.dylib` ищутся по всему архиву рекурсивно (включая rootless-пути `var/jb/usr/lib/`, `usr/lib/`, `opt/tweak/`, `Frameworks/` и ElleKit).
3. **`Library/Frameworks/*.framework`** (и `var/jb/Library/Frameworks/`) копируются целиком.
4. Для `.deb` разбирается `DEBIAN/control` (`Depends:`) и разрешаются вложенные зависимости (`.dylib` и `.framework`), если они есть в архиве.
5. Все папки `*.bundle` из `Application Support`, `DynamicLibraries` и `PreferenceBundles` копируются в `Frameworks/` целиком (ресурсы твиков).
6. Папки `Applications/`, `DEBIAN/` и `var/jb/Applications/` удаляются как ненужные в приложении без джейлбрейка.
7. Все найденные `.dylib` и `.framework` из всех пакетов дедуплицируются по имени и внедряются за один проход.

### Конвейер инъекции

1. **Проверка шифрования** — `cryptid` в `LC_ENCRYPTION_INFO(_64)`; инъекция блокируется, если IPA зашифрован FairPlay.
2. Проверяется, что основной файл (`CFBundleExecutable`) — корректный Mach-O ARM64/ARM64e (чистый ARMv7/v7s отклоняется).
3. Если бинарник FAT — автоматически остаётся срез arm64 (`thin_binary_to_arm64`).
4. Создаётся `Frameworks/`, копируются все `.dylib` / `.framework` / `.bundle`; каждый бинарник проверяется на подозрительные вызовы, ссылки на CydiaSubstrate перенаправляются на `sb.dylib`.
5. Оценивается общее число модулей во всех пакетах (`count_modules_in_tweak`) и заранее проверяется место в заголовке Mach-O (`check_header_space`).
6. В основной бинарник добавляются `LC_RPATH` для `@executable_path/` и `@executable_path/Frameworks/`.
7. Если субстрат включён — `libsubstrate.dylib` / `libellekit.dylib` (или ваш) копируется в `.app/sb.dylib` и добавляется load-команда (`WEAK` в слабом режиме, иначе `LC_LOAD_DYLIB`).
8. Старые пути субстрата и твиков (`/Library/MobileSubstrate/DynamicLibraries/`, `/var/jb/Library/MobileSubstrate/DynamicLibraries/`, пути фреймворков) во всех скопированных Mach-O заменяются на `@executable_path/...`, `@rpath/...` или `@loader_path/...` с сохранением выравнивания по 8 байт.
9. Load-команды выбранного `cmd_type` для каждой `.dylib` и `.framework` добавляются в основной бинарник и выбранные `.appex` (твики и `sb.dylib` копируются и в эти бандлы).
10. Если не прошла ни одна инъекция (например, не хватило места в заголовке) — операция корректно прерывается с сообщением об ошибке.

-----

## 🧹 Глубокое удаление внедрённых твиков

Пункт меню `20` (`core/tweak_remover.py`) — обратная инъекции операция: очистка ранее модифицированных IPA и удаление сторонних dylib.

- **Глубокое сканирование** всех Mach-O (`.app` и `.appex`) на подключённые сторонние `.dylib`, неиспользуемые библиотеки и символы хуков (`MSHookFunction`, `MSHookMessageEx`, `DobbyHook`, `substitute_hook_functions`, `EKHook`, `LHHookFunctions`, `rebind_symbols`).
- **Удаление команд с учётом ординалов:** команды в конце списка dylib удаляются полностью, команды в середине превращаются в `LC_LOAD_WEAK_DYLIB`, чтобы не сдвинуть ординалы `dyld` двухуровневого пространства имён и не сломать привязки.
- **Очистка осиротевших субстратов:** удаляет `sb.dylib`, `libsubstrate.dylib`, `libellekit.dylib`, если на них больше никто не ссылается.
- **Очистка ресурсов:** удаляет связанные `.bundle` и `.plist` (перед изменением бинарников создаются копии).

-----

## ✍️ Полная Ad-Hoc подпись бандла (mini-ldid) и специальные слоты

Встроенная реализация **mini-ldid** на чистом Python (`core/macho.py` и `core/signature.py`) выполняет полную Ad-Hoc подпись в формате Apple без бинарников на C++, OpenSSL CLI и внешних инструментов.

### 1. Специальные слоты в `CodeDirectory`

Движок строит `CS_CodeDirectory` (версия `0x20400`, `CS_ADHOC = 0x2`) с хешированием страниц по 4 КБ и заполняет стандартные отрицательные специальные слоты, расположенные перед слотами кода:

$$\text{Offset in Memory} = \text{hashOffset} - (\text{Slot Number} \times \text{hashSize})$$

```text
[Slot -7]  0xFADE7172  DER Entitlements (контейнер Apple CoreEntitlements v1 ASN.1 DER)
[Slot -6]  0x00000000  Зарезервирован / DMG RepSpecific (Null)
[Slot -5]  0xFADE7171  XML Entitlements (классический plist-словарь)
[Slot -4]  0x00000000  Специфичный для приложения (Null)
[Slot -3]  0x00000003  Resource Directory (SHA-256 от _CodeSignature/CodeResources)
[Slot -2]  0xFADE0C01  Requirements Blob (SHA-256 от Designated Requirements)
[Slot -1]  0x00000001  Слот Info.plist (SHA-256 от Info.plist)
───────────────────────────────────────────────────────────────────────────────────────
[Slot  0]  hashOffset  Слот кода страницы 0 (SHA-256 байтов 0x0000..0x0FFF)
[Slot +1]              Слот кода страницы 1 (SHA-256 байтов 0x1000..0x1FFF)
```

### 2. Два CodeDirectory (`CSSLOT_ALTERNATE`)

При подписи движок может построить два полных CodeDirectory внутри одного `CS_SuperBlob`:
- **Слот 0 (`CSSLOT_CODEDIRECTORY`):** основной современный CodeDirectory с **SHA-256** (`hashType = 2`, `hashSize = 32`).
- **Слот 0x1000 (`CSSLOT_ALTERNATE`):** дополнительный CodeDirectory с **SHA-1** (`hashType = 1`, `hashSize = 20`) для совместимости со старыми механизмами проверки.

### 3. Динамические `execSegFlags`, `execSegBase/Limit` и `TeamID`

- **Динамические `execSegFlags`:** словарь entitlements сканируется, и выставляются флаги исполнения ядра:
  - `get-task-allow` / `run-unsigned-code` $\rightarrow$ `0x010` (`kSecCodeExecSegAllowUnsigned`)
  - `com.apple.private.cs.debugger` $\rightarrow$ `0x020` (`kSecCodeExecSegDebugger`)
  - `dynamic-codesigning` $\rightarrow$ `0x040` (`kSecCodeExecSegJit`)
  - `com.apple.private.skip-library-validation` $\rightarrow$ `0x080` (`kSecCodeExecSegSkipLibraryVal`)
  - `com.apple.private.amfi.can-load-cdhash` $\rightarrow$ `0x100`
  - `com.apple.private.amfi.can-execute-cdhash` $\rightarrow$ `0x200`
- **Точные `execSegBase` / `execSegLimit`:** сканируются все сегменты Mach-O с `(initprot & 4) != 0`, чтобы точно ограничить все исполняемые сегменты, а не угадывать по имени.
- **Встроенный `TeamID`:** задаётся `teamIDOffset` и записывается Team ID с нулевым окончанием, если он есть в профиле или entitlements.

### 4. Генерация манифеста (`_CodeSignature/CodeResources`)

`generate_code_resources(app_dir)` строит XML plist-манифест в формате Apple:
- Обходит все файлы бандла и вычисляет **SHA-1** (`files`) и **SHA-256** (`files2`).
- Обрабатывает символические ссылки (ключ `symlink`).
- Применяет правила `rules` и `rules2` (включая веса, исключения для `.DS_Store`, `PkgInfo` и папок `dSYM`, необязательные метки для локализаций `.lproj`).
- Пропускает вложенные подписанные бандлы (`.framework`, `.appex`), сохраняя иерархию.

### 5. Режимы подписи в `21 → 4`

Пункт `21 → 4` предлагает два режима:
1. **Только один бинарник:** быстро подписывает лишь целевой Mach-O за 0,1 секунды без расчёта ресурсов бандла — удобно для итеративной проверки патчей.
2. **Полный бандл:** подписывает все 60+ встроенных бинарников, создаёт `_CodeSignature/CodeResources` и подписывает основной файл со слотами `-1` и `-3`.

**Чистый порядок сборки:** при сборке пакета (пункт **9**) старые файлы подписи удаляются *до* финальных изменений, а подпись бандла выполняется *непосредственно перед архивацией*, поэтому `_CodeSignature/CodeResources` остаётся в готовом `.ipa` или `.tipa`.

-----

## 🔬 Патчи Mach-O: ASLR, Strip и Ad-Hoc подпись (mini-ldid)

Пункт меню `21` (и пункты `9`, `10`, `11` в `Mach-O Tools` файлового менеджера) даёт операции уровня `optool` и `ldid` прямо на устройстве без компилятора:

1. **Удаление ASLR (`remove_aslr`) с защитой 32-бит:**
   * Снимает флаг `MH_PIE` (`0x00200000`) в заголовке Mach-O, отключая ASLR для отладки и анализа старых приложений.
   * **Защита (`is_32bit_only`):** удаление ASLR строго **заблокировано для 64-битных и универсальных (FAT 32+64) бинарников** и разрешено только для чисто 32-битных, потому что ARM64 `dyld` и ядро XNU отказываются запускать не-PIE бинарники.
2. **Удаление подписи (`strip_code_signature`) — основной файл, `.appex` или весь `.app`:**
   * Удаляет `LC_CODE_SIGNATURE` из load-команд, проверяет, что таблицы `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_DYLD_INFO`, `LC_DYLD_CHAINED_FIXUPS` и `LC_FUNCTION_STARTS` не лежат после `sig_dataoff`, безопасно обрезает хвостовую подпись, пересчитывает `filesize` / `vmsize` сегмента `__LINKEDIT` и переупаковывает заголовки FAT/FAT64 с нужным выравниванием.
   * **Встроенные Mach-O и `.appex`:** пункт `21` сканирует весь `.app` (пропуская симлинки и дедуплицируя через `os.path.realpath`), показывает число подписанных `.appex` и других Mach-O и в пунктах **`2 (Strip)`** и **`3 (ASLR + Strip)`** — даже если с основного файла подпись уже снята — предлагает:
     * `1)` только расширения `.appex`;
     * `2)` все Mach-O внутри `.app` (`.appex` + `.dylib` + `.framework` + встроенные CLI-утилиты);
     * `0)` пропустить.
   * Перед изменением создаёт отдельные копии в `BACKUP_DIR` и выводит предупреждение по каждому файлу, который не удалось обработать.
3. **Встроенная Ad-Hoc подпись (`adhoc_sign_binary`):**
   * Полноценный **mini-ldid на чистом Python**: удаляет старую подпись, выравнивает срез по 16 байт, добавляет или обновляет `LC_CODE_SIGNATURE` и `__LINKEDIT` (выравнивание `vmsize` 16 КБ / `0x4000` на ARM64), вычисляет **SHA-256** хеши страниц по 4 КБ и упаковывает `CS_SuperBlob` с `CS_CodeDirectory` (v`0x20400`, `CS_ADHOC = 0x2`, `execSegBase`/`execSegLimit`/`execSegFlags`).
   * **Двойные entitlements (XML + ASN.1 DER):** если есть `.app/entitlements.plist` (или встроенные права сохраняются через `preserve_entitlements=True`), они записываются сразу в оба слота:
     * Слот `-5` (`0xFADE7171`) — классический XML plist.
     * Слот `-7` (`0xFADE7172`) — бинарный контейнер **ASN.1 DER** (`0x70` / `0xB0` с отсортированными ключами), ожидаемый современными iOS 15–18+.
   * Пункт `21 → 4` поддерживает пакетную Ad-Hoc подпись всех `.dylib`, `.framework` и `.appex` внутри `.app` с пропуском симлинков и дедупликацией по `realpath`, чтобы бинарники фреймворков не подписывались дважды.
   * В `21 → 4` есть также режимы **одиночного бинарника** и **полного бандла** (см. раздел о режимах подписи выше).

-----

## 🖥️ Взаимодействие с десктопным реверсом: IDA, Binary Ninja, Ghidra и Frida

IPA Patcher Lite служит быстрым мобильным разведчиком прямо на устройстве. Пометки, сделанные на iPhone, можно экспортировать в десктопные инструменты реверс-инжиниринга:

```text
  [ iPhone / iPad: IPA Patcher Lite ]
                  │
  ├── bv.rename(va, "checkLicense")
  ├── bv.comment(va, "Lifting DRM check")
  ├── bv.analyze_types(1000)
  └── bv.save_db()  ──→  Сохранение в BNDB_Cache/
                  │
        ┌─────────┴─────────┐
        ▼                   ▼
 [ Десктоп-экспорт ]    [ Генератор хуков Frida ]
  ├── export_ida_py()    └── gen_frida_hook(target)
  ├── export_binja_py()
  └── export_ghidra_py()
```

### 1. API экспорта

Выполняется в Python-консоли (`15 → 7 → 9`):

- **`bv.export_ida_py()`** — создаёт Python-скрипт для IDA Pro, применяющий все переименования через `idc.set_name()`, а комментарии и выведенные типы через `idc.set_cmt()`. Запуск в IDA: **File → Script file...** (`Alt + F7`).
- **`bv.export_binja_py()`** — создаёт скрипт для Binary Ninja с `bv.define_user_symbol()` и `func.set_comment_at()` / `bv.set_comment_at()` и вызовом `bv.update_analysis()`. Запуск: **File → Run Script...** или вставка в консоль Binary Ninja.
- **`bv.export_ghidra_py()`** — создаёт скрипт для Ghidra, расставляющий метки через `st.createLabel()` и комментарии через `listing.setComment()`. Запуск через Ghidra Script Manager.
- **`bv.gen_frida_hook(target)`** — создаёт готовый JavaScript-фрагмент для Frida:
  - Для методов Objective-C: подключается к `method.implementation` через `ObjC.classes[...]['...']`.
  - Для нативных функций C/C++: вычисляет смещение относительно `__TEXT` и подключается через `Process.getModuleByName(...).base.add(...)`.

-----

## 🗜️ Zstandard и распаковка архивов

Готово к современным Rootless-пакетам твиков:

- **Распаковка `.deb`** — встроенный парсер контейнера `ar` открывает пакеты без внешних программ.
- **Поддержка `.zst`** — `core/zstd_lite.py` распаковывает `data.tar.zst` и `control.tar.zst` на чистом Python (полная реализация RFC 8878: FSE, Huffman, словари, скользящее окно и проверка контрольной суммы `XXH64`) без подпроцессов, обходя ограничения песочницы iOS.
- **Системный libarchive** — на iOS/iPadOS нативный `/usr/lib/libarchive.2.dylib` через `ctypes` обрабатывает LZMA и XZ, когда нет `_lzma`.
- **Защита от Zip Slip** — все пути в архивах проверяются через `realpath` и границы `os.sep`; симлинки разрешаются безопасно.

-----

## 🧩 Менеджер субстратов: свой субстрат и ElleKit

Начиная с v1.1.6+ устаревшие и несовместимые с песочницей субстраты (libhooker, roothide, TweakInject, pspawn) удалены, чтобы избежать сломанных зависимостей, а архитектура осталась открытой для **ElleKit**, **Jailed Substrate** и **любого своего субстрата, который вы хотите проверить**.

**Пункт меню 11 (менеджер субстратов):**

- Сканирует `assets/` и выводит все доступные `.dylib`-субстраты для выбора по номеру.
- **Опция `i` (импорт):** принимает любой `.dylib`, `.deb`, `.zip` или `.zst` (например, `ellekit.deb`, `libellekit.dylib` или свою библиотеку хуков), распаковывает архивы с разрешением симлинков, даёт выбрать `.dylib` (если их несколько), сохраняет в `assets/` и устанавливает в `.app` как **`sb.dylib`**.
- **Опция `n` (без субстрата):** отключает внедрение субстрата — необходимо для самостоятельных твиков вроде YTLite или BHTwitter.
- **Опция `d` (удалить):** удаляет имеющийся `sb.dylib` из `.app`.

**Автоадаптация и защиты:**

- При инъекции (`core/substrate.py`) ссылки на `CydiaSubstrate`, `libsubstrate.dylib` и `libellekit.dylib` (rootful и `/var/jb/...`) автоматически переписываются на `@executable_path/sb.dylib`, чтобы твики работали поверх выбранного субстрата.
- Перед перезаписью имеющегося `sb.dylib` запрашивается подтверждение.
- При переходе в режим «Без субстрата» предлагается удалить оставшийся `sb.dylib`.

-----

## 🔐 Entitlements

Пункт меню `13` создаёт `entitlements.plist` внутри `.app`:

- **Team ID** автоматически извлекается из `embedded.mobileprovision` (`ApplicationIdentifierPrefix`) или **из самого бинарника** (`LC_CODE_SIGNATURE` → `extract_entitlements_from_binary`). Если нет ни того ни другого, ставится заглушка `TEAMID12345` (заменяется при подписи).
- Всегда задаются `application-identifier` и `com.apple.developer.team-identifier`.
- Удаляются потенциально конфликтующие ключи (`application-groups`, `associated-domains`, `ubiquity-kvstore-identifier`, `icloud-container-identifiers`), унаследованные от исходного бандла; обновляется `keychain-access-groups`.
- **Доступно для любого Apple ID:**
  - `get-task-allow` — нужно для JIT, отладки твиков и эмуляторов.
  - Расширенная виртуальная память (`com.apple.developer.kernel.extended-virtual-addressing`) — снимает лимиты ОЗУ для тяжёлых игр и модов.
- **Только платный Apple ID ($99):**
  - Push-уведомления (`aps-environment`).
  - Associated Domains (универсальные ссылки).
  - iCloud (`icloud-container-identifiers`, `icloud-services`).
- **Для `.tipa`** автоматически добавляются флаги TrollStore:
  - `com.apple.developer.kernel.extended-virtual-addressing: true`
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`

-----

## 🛠️ Расширенные патчи

Пункт меню `14` (`advanced_patches.py`) проверяет, какие патчи применимы к текущему пакету (`check_patch_availability`):

| Патч | Условие доступности | Действие |
| :--- | :--- | :--- |
| Понизить версию iOS | Есть `MinimumOSVersion` | Обновляет `MinimumOSVersion` в основном `Info.plist`, всех `PlugIns/*.appex` **и `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS` во всех Mach-O** |
| Снять ограничения устройств | Есть `UISupportedDevices` | Полностью удаляет ключ `UISupportedDevices` |
| Удалить плагины | Есть папка `PlugIns/` | Удаляет `PlugIns/` целиком (полезно для бесплатных Apple ID с лимитом в 3 App ID) |
| Удалить Apple Watch | Есть `Watch/` или `WatchPlugIns/` | Удаляет папки Watch |
| Удалить URL-схемы | Есть `CFBundleURLTypes` | Удаляет свои URL-схемы — удобно при клонировании приложений |
| Исправить белую иконку | Есть `CFBundleIcons`, `CFBundleIcons~ipad` или `CFBundleIconName` | Удаляет эти ключи, чтобы iOS брала отдельные файлы иконок вместо `Assets.car` |

-----

## 🧬 Глубокая замена Bundle ID и версии

Помимо `Info.plist`, смена Bundle ID или версии (пункты `2` и `4`, а также редакторы JSON/plist) предлагает **глубокую замену** через `deep_patch_string_in_bundle`:

- Обходит все файлы `.app`, пропуская медиа, шрифты, скомпилированные сториборды (`.nib`, `.storyboardc`), `.car`, а также `Info.plist`, `entitlements.plist` и `embedded.mobileprovision`.
- Mach-O патчатся через `patch_strings.py` (безопасная замена на месте с дополнением `\x00` через `mmap` без сдвига смещений); точное число замен логируется по каждому файлу.
- Текстовые файлы и файлы движков (`.json`, `.xml`, `.js`, `.txt`, `.html`, `.css`, `.yaml`, `.plist`, `.strings`, Unity `global-metadata.dat` и др.) патчатся напрямую (без нулевого дополнения в текстовых конфигах); лимит размера файла — **200 МБ**.
- **Ограничение:** новая строка не должна быть длиннее старой в байтах UTF-8, иначе бинарники и нетекстовые файлы пропускаются (текстовые конфиги и `Info.plist` всё равно обновляются).
- Bundle ID также каскадно записывается в `Info.plist` всех `PlugIns/*.appex` и `Watch/*.app`.

-----

## 🔧 Hex-патчер, ARM64-дизассемблер, Recon и XREFs

Пункт меню `15` запускает встроенный интерактивный Hex-редактор и набор реверс-инжиниринга ARM64 (`hex_patcher/`): искать, дизассемблировать и патчить байты, строки и инструкции можно прямо на телефоне без пересборки и компьютера.

Доступны все файлы внутри `.app` (основной исполняемый файл, `Assets.car`, фреймворки и т. д.). Возможности:

- **Браузер папок и поиск (`15 → 3. Другой файл`):** `_browse_app_files()` заменяет плоский список иерархической навигацией в стиле `file_explorer`: счётчики элементов `[DIR]`, метки `[Mach-O]`, `[Text]`, `[Database]` с размерами, рекурсивный поиск (`s`) по подстроке или маске (`*.dylib`, `*.plist`, `SwiftTerm`), сброс результатов (`c`), переход вверх (`..` / `0`), песочница `is_safe_path` и защита от битых симлинков (без циклических импортов, переиспользует ключи локализации `fe_br_*`).
- **Мобильная сетка по 16 байт** — адреса и HEX-колонки помещаются на экране iPhone в a-Shell mini без переноса строк.
- **Дамп карточками** — ищет в бинарниках осмысленные ASCII-строки, показывает их карточками с числом свободных хвостовых байтов `\x00`, поддерживает фильтрацию (`s`) и правку строк на месте.
- **Подсветка совпадений** — `console.set_color()` в Pythonista 3 и ANSI-коды в обычных терминалах; совпадения зелёные и в HEX, и в ASCII.
- **Просмотр дампа** — постраничная навигация с настраиваемым шагом и числом строк, переход по смещению (`o`), к HEX (`h`), к строке (`g`), поиск и подсветка HEX в дампе (`f` / `c`); для файлов >10 МБ показываются первые 10 МБ.
- **Поиск** — точный HEX, точный текст, текст без учёта регистра и маски с нибблами (`?`, `*`, `F?`, `?3`; `MaskSearcher` оптимизирует по самому длинному фиксированному фрагменту); найденные смещения можно сразу редактировать.
- **Контекст строки** — определяет границы C-строки вокруг совпадения и выводит `[Text context]: "Full string"`.
- **Умная правка строки целиком** — если найдена часть длинной фразы, предлагает изменить всю строку с расчётом места и дополнением `\x00` (в том числе пакетно по очереди).
- **Поиск и замена** — HEX или текст (с учётом регистра и без), замена всех или выбранных номеров и диапазонов.
- **Правка по смещению** — перезапись байтов по любому смещению (hex/десятичному) с предпросмотром HEX и ASCII.
- **Калькулятор `VA ↔ Offset`** — переводит виртуальные адреса в файловые смещения и обратно по сегментам Mach-O (`MachOAnalyzer`).
- **Расширенный быстрый ARM64-патчер** — готовые пресеты и кодировщики инструкций (по `VA` или `Offset`):
  - `RET` (`C0 03 5F D6`), `NOP` (`1F 20 03 D5`)
  - `RETURN TRUE (1)`, `RETURN FALSE (0)`
  - `RETURN INT32` (`MOVZ/MOVN/MOVK W0 + RET`)
  - **`RETURN INT64`** (`MOVZ/MOVN/MOVK X0 + RET`)
  - **`RETURN FLOAT32`** / **`RETURN FLOAT64`** (`FMOV S0, W0 + RET` / `FMOV D0, X0 + RET`)
  - **`BRANCH B <target_VA>`** — кодирует безусловный относительный переход `B imm26` на нужный VA.
- **Расширенный ARM64-дизассемблер (`arm64_disasm.py`):**
  - Базовые целочисленные инструкции и управление потоком: `B`/`BL`/`B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ`/`BR`/`BLR`/`RET`/`RETAA`/`RETAB`, `ADRP`/`ADR`, `MOV`/`MOVZ`/`MOVN`/`MOVK`, логические битовые маски (`AND`/`ORR`/`EOR`/`TST`), битовые поля (`SBFM`/`UBFM`/`BFM`, `LSL`/`LSR`/`ASR`, `UXTB`/`UXTH`/`SXTB`/`SXTH`/`SXTW`, `UBFX`/`SBFX`/`BFI`), `ADD`/`SUB`/`CMP`/`CMN`, `MUL`/`MNEG`/`MADD`/`MSUB`/`UDIV`/`SDIV`, `CSEL`/`CSINC`/`CSINV`/`CSNEG`/`CSET`/`CSETM`, `SVC`/`BRK`/`NOP`, пары `STP`/`LDP` — всё без `capstone` и внешних зависимостей.
  - **Память FP/SIMD и non-temporal пары:** `LDUR`/`STUR` и пре-/постиндексные `LDR`/`STR` для `B`/`H`/`S`/`D`/`Q` (`0x3B200000`), загрузки со смещением в регистре и из литералов, `LDNP`/`STNP` (GPR и FP).
  - **Скалярная FP-арифметика и преобразования:** `FMOV`, `FCMP`, `FADD`, `FSUB`, `FMUL`, `FDIV`, `FMAX`/`FMIN`, `FMAXNM`/`FMINNM`, `FNMUL`, `FABS`, `FNEG`, `FSQRT`, `FCVT`, `FRINTN`/`P`/`M`/`Z`/`A`/`X`/`I`, `FMADD`/`FMSUB`/`FNMADD`/`FNMSUB`, `FCSEL` и преобразования FP↔Int (`SCVTF`/`UCVTF`, `FCVTZS`/`FCVTZU`, `FCVTNS`/`NU`, `FCVTPS`/`PU`, `FCVTMS`/`MU`, `FCVTAS`/`AU`).
  - **Полное декодирование векторных SIMD / NEON:**
    - Векторная арифметика: `FADD`, `FSUB`, `FMUL`, `FDIV`, `FMLA`, `FMLS`, `FCMEQ`, `FCMGE`, `FCMGT`.
    - Векторные целочисленные и логические: `ADD`, `SUB`, `MUL`, `AND`, `ORR`, `EOR`, `BIC`, `ORN`, `BSL`, `BIT`, `BIF`.
    - Структурные операции: `DUP` (элемент/регистр), `INS`, `UMOV`, `SMOV`, `MOVI`, векторный `FMOV`.
    - Двухрегистровые операции: `CNT`, `NOT`, `ABS`, `NEG`, `FABS`, `FNEG`, `FSQRT`, `REV64`, `REV32`, `REV16`.
  - **Условное сравнение:** `CCMP` / `CCMN` (с константой и регистром).
  - **Переменные сдвиги и расширяющее 64-битное умножение:** `LSL`/`LSR`/`ASR`/`ROR` (по регистру), `SMADDL`/`SMSUBL`/`SMULL`/`SMNEGL`, `UMADDL`/`UMSUBL`/`UMULL`/`UMNEGL`, `SMULH`/`UMULH`.
  - **Битовые операции и извлечение:** `CLZ`, `CLS`, `RBIT`, `REV`, `REV16`, `REV32`, `EXTR`, `ROR` (с константой).
  - **`arm64e` PAC, барьеры и TLS:** `PACIBSP`/`PACIASP`/`AUTIBSP`/`AUTIASP`/`BTI`, `BRAA`/`BRAB`/`BLRAA`/`BLRAB`, `BRAAZ`/`BRABZ`/`BLRAAZ`/`BLRABZ`, `PACIA`/`IB`/`DA`/`DB`, `AUTIA`/`IB`/`DA`/`DB`, `PACIZA`/`IZB`/`DZA`/`DZB`, `AUTIZA`/`IZB`/`DZA`/`DZB`, `XPACI`/`XPACD`, `DSB`/`DMB`/`ISB` и `MRS TPIDRRO_EL0` / `TPIDR_EL0`.
  - Автоматически отслеживает пары `ADRP + ADD` и `ADRP + LDR`, подписывая строки (`__cstring`, `__objc_classname`, **`__objc_methname`**), `@selector(...)`, `class:...`, `__cfstring`, `ivar:Class->name`, `got:...` и деманглированные символы (`LC_SYMTAB`, `__stubs`, `__got`).
  - Переход к любому `VA`/`Offset` (`g`) и применение ARM64-патчей прямо из дизассемблера (`a [VA/Off]`).
- **Улучшенный деманглер C++ и Swift 5 (`demangler.py`):**
  - Автоматически превращает символы C++ (`_Z...`, `__Z...`) и Swift (`_$s...`, `$s...`, `_$S...`) в читаемые сигнатуры без `c++filt` и компилятора.
  - **Itanium C++ ABI (`_CppParser`):** правильно разбирает верхнеуровневые `std::...` (`_ZSt9terminatev` → `std::terminate()`), точно ведёт индексы подстановок `self.subs` для инстанцирований шаблонов (`I...E`) и составных типов (`P`/`R`/`O`/`K`/`V`/`r`/`A`/`F`), поэтому символы `libc++` (`std::__1::basic_string<...>`, `std::__1::vector<...>`) разрешаются чисто; поддерживает `vtable for` (`_ZTV`), `VTT for` (`_ZTT`), `typeinfo for` (`_ZTI`), `typeinfo name for` (`_ZTS`), `guard variable for` (`_ZGV`), невиртуальные thunks (`Th..._`), указатели на функции (`PF...E`), массивы (`A..._`), параметры шаблонов (`T_`/`T0_`), типы возврата шаблонных функций и расширенные встроенные типы (`__int128`, `char16_t`, `char32_t`, `char8_t`, `_Float16`).
  - **Swift 5 (`_SwiftParser`):** разделяет путь сущности, метки параметров и рекурсивный разбор типов (так что типы вроде `Foundation.URL` не попадают в имена методов); поддерживает числовые подстановки Swift 5 (`S_`, `S0_`, `S1_`), префиксы `So`/`s`, дженерик-обёртки (`[T]`, `[K: V]`, `Set<T>`, `UnsafePointer<T>`, `Optional` `?`, `Type<T>`), теги метаданных (`Ma`, `Mn`, `Mm`, `Mc`, `Mp`, `WV`, `WZ`, `au`), а также `throws` (`K`) и `async` (`Ya`/`Tu`).
- **Разведка символов и строк (`Recon`):**
  - Извлекает и фильтрует записи `LC_SYMTAB`, `__stubs`/`__got` (включая `LC_DYLD_CHAINED_FIXUPS`, opcodes привязки `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY` и декодирование трамплинов `ADRP+LDR`), `__objc_classname`, **`__objc_methname`** (исправлено с `__objc_methnames` с обратной совместимостью) и `__cstring`.
  - Команды прямо в результатах: **`x <num>`** (найти XREFs), **`d <num>`** (открыть в дизассемблере), **`p <num>`** (быстрый ARM64-патч).
- **Сканер перекрёстных ссылок (`XREFs` — `find_xrefs_to_va`):**
  - Доступен из `Recon` (`x <num>`) или по произвольному `VA` в подменю `8 → 6`.
  - Находит прямые ссылки из `__text` (`ADRP+ADD`, `ADRP+LDR`, `ADR`, `B`, `BL`, `B.cond`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, `LDR literal`) и **косвенные двухшаговые** через `__objc_selrefs`, `__objc_classrefs`, `__objc_superrefs`, `__cfstring`, `__got`, `__auth_got`, `__la_symbol_ptr` и `__nl_symbol_ptr` (включая `LC_DYLD_CHAINED_FIXUPS` на iOS 15+).
  - Определяет охватывающую функцию по `LC_SYMTAB` и позволяет сразу перейти в дизассемблер (`d <num>`) или пропатчить (`p <num>`).
- **Список смещений** — все совпадения пронумерованы для быстрого перехода.
- **Журнал отмены (`undo_log.json`)** — пошаговый откат (с проверкой или принудительный, до 100 транзакций).
- **Импорт и экспорт JSON-патчей** — сохранение и повторное применение наборов патчей к разным версиям приложения (`hex_patcher/JSON_Patches/`).

**Структура модулей `hex_patcher/`:**

- `core/` — движок патчинга по маскам, журнал транзакций (undo), исключения, типы данных.
- `analyzers/` — анализатор Mach-O (`MachOAnalyzer`: VA↔Offset, символы, `__stubs`/`__got` с Chained Fixups и bind-opcodes dyld, `__objc_classlist` + ivars, **`__objc_methname`**, `__swift5_types`, ObjC/CSTR, XREFs), расширенный дизассемблер ARM64/`arm64e` (`Arm64Disassembler`), улучшенный деманглер C++/Swift 5 (`demangler.py`) и алгоритмы поиска (`MaskSearcher`).
- `scripting/` — скриптовый движок и API анализа (`BinaryView` с кешем `.bndb` и резолвером `@selector(...)`, `Function`, `BasicBlock`, `AppBundle`, `MicroDecompiler` для `Micro-IL`/`Pseudo-C` и `render_cfg_html` с вкладками `Graph`/`Pseudo-C`, ARM64-ассемблер, REPL и запуск `.py`-плагинов).
- `managers/` — управление копиями и историей отмены (`undo_log.json`).
- `utils/` — HEX-дамп и преобразования.
- `interactive.py` — интерактивный консольный интерфейс (браузер и поиск, VA-помощник, ARM64-патчи, дизассемблер, Recon, XREFs, Python-консоль и плагины).
- `json_patcher.py` и `JSON_Patches/` — сериализация и хранение наборов JSON-патчей.

Все правки применяются прямо во временной рабочей папке сборки. Использование Hex-патчера (или REPL и плагинов `BinaryView`) выставляет `hex_patcher_used`, и к имени готового IPA/TIPA добавляется `_patched`, даже если больше ничего не менялось. При выходе `undo_log.json` и `Temp_ipa/` удаляются автоматически.

-----

## 🐍 Python-консоль, API BinaryView, CFG, Pseudo-C и плагины

В Hex-редакторе (`15 → 7`) пункты **9 (`Python Console`)** и **10 (`Run Python Script`)** дают встроенный скриптовый движок и декомпилятор в духе **Binary Ninja** (`hex_patcher/scripting/binary_view.py` и `decompiler.py`).

### Объектная модель и API

- **`bv` (`BinaryView`):**
  - `bv.functions()` — индексирует адреса начала всех функций из `LC_FUNCTION_STARTS` (ULEB128).
  - `bv.func_at(target)` — возвращает `Function` по `VA`, пользовательскому имени, символу, ObjC-методу (`'-[Class method]'`), селектору или строке.
  - `bv.classes(filter)` / `bv.methods(filter)` — разбирает `__objc_classlist`: классы, суперклассы, `ivars` (имена, типы, VA смещений), методы экземпляра (`-`) и класса (`+`), включая современные относительные списки методов (`0x80000000` с исправленным сопоставлением `__objc_methname`) и адреса `IMP`.
  - `bv.swift_types(filter)` — разбирает `__swift5_types`: типы Swift (`class`, `struct`, `enum`) и имена их полей (без внешних зависимостей).
  - `bv.symbols(filter)` / `bv.strings(filter)` (включая `METH` из `__objc_methname`, `CLASS`, `CSTR`) / `bv.find(hex_or_mask)`.
  - **`bv.xrefs(target)`** — поддерживает **`@selector("...")` / `@selector(...)`** (через `__objc_methname` с запасным путём через `__objc_selrefs` в `_va_comments`), а также числовой `VA`, символы, строки и адреса реализаций методов.
  - `bv.disasm(target, count=20)` — быстрое дизассемблирование с пометками и метками.
  - `bv.read(va, size)` / `bv.write(va, data)` / `bv.undo()`.
  - `bv.va_to_offset(va)` / `bv.offset_to_va(offset)`.
  - **`bv.asm(va, code_str)` и `bv.patch_asm(va, code_str)`** — встроенный ARM64-ассемблер (`NOP`, `RET`, `BRK`, `BR`/`BLR`, `B`/`BL`/`B.<cond>` с абсолютными или относительными `+`/`-` адресами, `CBZ`/`CBNZ`, `MOV`, `ADD`/`ADDS`/`SUB`/`SUBS`, `CMP`/`CMN`, `FMOV`, `LDR`/`STR`/`LDRB`/`STRB`/`LDRH`/`STRH`; несколько инструкций через `;` или с новой строки).
  - **SQLite-кеш анализа `.bndb` (`BNDB_Cache/`):**
    - `bv.save_db()` / `bv.clear_db()` — сохраняет и очищает на диске символы, строки, ObjC-классы, Swift-типы, выведенные типы возврата и ваши правки для мгновенной повторной загрузки.
    - `bv.rename(target, new_name)` / `bv.comment(target, text)` — постоянные переименования функций и адресов и комментарии в `.bndb`.
    - `bv.analyze_types(limit=300)` — межпроцедурное распространение типов возврата по проиндексированным функциям, улучшающее типизацию вызовов при декомпиляции.
    - `bv.analyze_types(limit, rounds)` — итеративный анализ типов по графу вызовов.
  - **Экспорт и Frida:** `bv.export_ida_py()`, `bv.export_binja_py()`, `bv.export_ghidra_py()`, `bv.gen_frida_hook(target)`.
- **`Function` и `BasicBlock` (`decompiler.py`):**
  - `fn.cfg()` — строит граф потока управления (включая условные переходы и `switch`/таблицы переходов), делит функцию на `BasicBlock` с рёбрами `preds` и `succs` и печатает граф в консоль.
  - `fn.il(hide_arc=True)` — выводит **SSA Micro-IL**: промежуточное представление в форме статического единственного присваивания с узлами `phi`, анализом живости, сворачиванием выражений и подавлением ARC-шума (`_objc_retain*`, `_objc_release`, `_objc_autorelease*`).
  - `fn.pseudo(structured=True, hide_arc=True)` — **структурированный SSA-декомпилятор в Pseudo-C / Pseudo-ObjC**: вычисляет RPO, доминаторы, постдоминаторы (`ipdom`) и естественные циклы; выстраивает `if / else`, `while`, `continue` / `break` и `switch / case` (по восстановленным таблицам переходов), не даёт принять внутренние переходы `B` за `tailcall`, когда у блоков есть комментарии или переименования, распространяет FP-структуры и скаляры (`CGRect`, `CGSize`, `CGPoint`, `UIEdgeInsets`, `double`, `float`) через `D0–D3`/`S0` между вызовами `BL` (исправляя пустые места в `setContentSize:{d0, d1}` и `initWithFrame:{d0, d1, d2, d3}`), проверяет границы слов (`\b`) в `_emit_parallel_copies()`, восстанавливает стековые переменные (`var_X`, `fp_var_X`), сворачивает вызовы `objc_msgSend` / `objc_msgSend$` в `[receiver sel:arg]`, распространяет типы ObjC `ivar` и возвратов и сворачивает 64-битные константы `MOVZ+MOVK` (распознавая встроенные ASCII-строки). При `structured=False` выводится линейный код с `goto loc_...`.
  - `fn.graph_html(out_path=None, structured=True, hide_arc=True)` — экспортирует автономный **интерактивный HTML/SVG-просмотрщик** в тёмной теме:
    - **переключатель вкладок `[ Graph ]` / `[ Pseudo-C ]`** в верхней панели (также клавишами **`Tab`**, **`Space`** или **`F5`**);
    - многоуровневый SVG-граф с цветными кривыми Безье (зелёные/красные ветвления, оранжевые обратные рёбра циклов, синий проход вниз), удобный сенсорный зум (`-`, `Fit`, `+`, `100%`) и **перетаскивание мышью**;
    - **копирование VA по клику** на инструкцию или заголовок блока `loc_0x...` с всплывающим уведомлением;
    - вкладка **Pseudo-C** с подсветкой синтаксиса (через общий `get_pseudo_lines()`), номерами строк и кнопкой **`Copy`** (с запасным вариантом для `file://` WebView);
    - автоматический полноэкранный показ в `ui.WebView` в Pythonista.
- **`app` (`AppBundle`):**
  - `app.plist`, `app.save_plist(data)`, `app.adhoc_sign()` (пакетная Ad-Hoc подпись всех Mach-O внутри `.app`).

### Примеры для Python-консоли (пункт `9`)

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

> **Примечание:** после обновления со старой версии с имеющимся кешем `.bndb` один раз обновите кеш, чтобы проиндексировались строки `METH` из `__objc_methname` и новые деманглированные имена C++/Swift. Чтобы сохранить свои `rename()` и `comment()`, выполните:
> ```python
> bv._strings_cache = None; bv._classes_cache = None; bv._symbols_cache = None; bv._va_comments = {}; bv._va_labels = {}; bv.save_db()
> ```
> Или вызовите `bv.clear_db()` для полного сброса.

Встроенные помощники REPL: `scripts()` (список плагинов), `run_script('name.py')` и `reload()` (очистка кеша модулей при разработке плагинов в Pythonista).

### Плагины (`.py`-скрипты — пункт `10`)

Свои скрипты автоматизации и анализа можно положить в `~/Documents/IPA_Workspace/Scripts/*.py` (или выбрать откуда угодно в окне выбора файлов). При запуске плагины автоматически получают в своём пространстве имён `bv`, `app`, `BinaryView` и `color_print`.

-----

## 📁 Файловый менеджер

Пункт меню `8` открывает интерактивный файловый менеджер (`file_explorer/`) для распакованного бандла `.app`:

- **Защита песочницы** — не даёт выйти за пределы `.app`.
- **Просмотр каталогов** — показывает число элементов в подпапках.
- **Поиск по маске** — по всему `.app` (например, `*.plist`, `*.dylib`, `*.sqlite`, `*.json`, `Info`).
- **Определение типа файла** — папки (`[DIR]`), Mach-O (`[Mach-O]`), тексты и конфиги (`[Text]`), базы SQLite (`[Database]`), двоичные файлы.
- **Инструменты Mach-O (`Mach-O Tools`, пункты 1–11):**
  - Список зависимостей (`LC_LOAD_DYLIB`).
  - Пакетное и одиночное редактирование путей зависимостей (`@executable_path/`, `@loader_path/`, `@rpath/`).
  - Добавление зависимостей с выбором типа команды (`LOAD`, `WEAK`, `REEXPORT`, `UPWARD`).
  - **Ослабление зависимостей (WEAK, `LC_LOAD_WEAK_DYLIB`).**
  - **Управление `LC_RPATH` (просмотр и добавление).**
  - **Удаление ASLR (`MH_PIE`, защита 32-бит), Strip подписи (`LC_CODE_SIGNATURE`) и Ad-Hoc подпись (SHA-256).**
  - Восстановление из копий.
  - **Автооткат** — сразу восстанавливает копию, если после патча бинарник не проходит проверку Mach-O.
  - Сводка по файлу (размер, архитектуры, число зависимостей, `LC_RPATH`, статус ASLR и подписи).
- **Редактирование файлов:**
  - `Info.plist` и другие plist — интерактивный редактор ключей (строки, целые, дробные, булевы, массивы, словари) или режим сырого XML.
  - JSON — автоопределение кодировки (`utf-8`, `cp1251`, `latin-1`, `cp866`), проверка синтаксиса перед сохранением, автоформатирование.
  - Текстовые файлы — через временный файл или встроенный редактор Pythonista.
  - Базы SQLite (`.db`, `.sqlite`, `.sqlite3`).
  - Любой двоичный файл — открытие в Hex-редакторе.
- **Резервные копии** — создаются автоматически перед правками, с локальным восстановлением баз (с удалением `-wal`/`-shm`/`-journal`), конфигов и файлов (хранятся 5 последних версий).
- **Просмотрщик** — автоопределяет кодировку текста или показывает HEX-дамп для двоичных файлов.

-----

## 🗄️ Редактор баз SQLite

Интерактивная работа с базами SQLite (`.db`, `.sqlite`, `.sqlite3`) прямо внутри бандла `.app` (`file_explorer/sqlite_tools.py`). Построен на стандартном модуле `sqlite3` без внешних зависимостей — удобно для правки локальных настроек, сохранений игр, конфигов и кешей.

**Возможности:**

- **Автоматический разбор схемы** — список таблиц (включая `sqlite_sequence` и скрытые системные через `s`) с числом строк; определяет `VIEW` и таблицы `WITHOUT ROWID`.
- **Правка `sqlite_master` (`m`)** — включает `PRAGMA writable_schema = ON` для просмотра и изменения схем, DDL и триггеров.
- **Постраничный просмотр** — переключение между вертикальными карточками записей и горизонтальными ASCII-таблицами (`v`).
- **Правка ячеек** по номеру записи с автоопределением типа (`NULL`, `int`, `float`, строки).
- **Свои SQL-запросы** — `SELECT`, `UPDATE`, `DELETE` и любые другие.
- **Автобэкап** перед любым изменением базы.
- **Откат (`r`)** — восстановление копии прямо из меню базы (с очисткой `-wal`, `-shm`, `-journal`).
- **Авто WAL checkpoint** — при выходе переносит изменения в основной файл (`PRAGMA wal_checkpoint(TRUNCATE)`).

**Как пользоваться:**

1. Выберите пункт `8` (файловый менеджер) в главном меню.
2. Перейдите к файлу `.db` / `.sqlite` / `.sqlite3` (или найдите `*.sqlite`).
3. Выберите редактор баз SQLite.
4. Выберите таблицу, редактируйте ячейки или выполняйте SQL-запросы.
5. Если что-то пошло не так — восстановите копию и продолжайте.

> Изменённые базы упаковываются в финальный `.ipa` / `.tipa` при сборке (пункт `9`).

-----

## 🩻 Утоньшение бинарника

Пункт меню `16` проверяет FAT и FAT64 бинарники и удаляет устаревшие 32-битные архитектуры (ARMv7, ARMv7s), оставляя только 64-битные срезы (ARM64/ARM64e). Это уменьшает размер и освобождает место в заголовке Mach-O для инъекции твиков.

**Как это работает:**

1. Проверяет, является ли бинарник FAT (универсальным); корректно читает FAT64 (`FAT_MAGIC_64`).
2. Выводит все архитектуры (`cputype_12` = ARMv7, `arm64` = ARM64).
3. Если есть 32-битные срезы — предлагает удалить их.
4. Перед изменением создаёт копию (`.bak_thin`).
5. Утоньшает бинарник через `thin_binary_to_arm64`.
6. Показывает освобождённое место и оставшиеся архитектуры.

**Примечание:** такие бинарники больше не запустятся на 32-битных устройствах (iPhone 5 и старше).

-----

## 🔄 Восстановление из резервных копий

Скрипт автоматически копирует изменяемые файлы в `~/Documents/IPA_Workspace/Backups/` и удаляет старые копии для экономии места. Восстановить можно в трёх местах:

**В главном меню (пункт 17):**

1. **Восстановить `Info.plist`** — из копии, сделанной при входе в меню редактирования (`Backups_info_plist/`).
2. **Восстановить бинарники** — из копий `.bak` и `.bak_thin` / `.bak_macho` / `.bak_tweakrm`, созданных при правках Mach-O, удалении твиков или утоньшении.
3. **Выбрать конкретную копию** — восстановить отдельный файл.
4. **Восстановить всё** — пакетно восстановить все найденные копии бинарников.

**В файловом менеджере:** локальное восстановление баз, конфигов и файлов, быстрый откат в редакторе SQLite.

**В Hex-патчере:** пошаговый побайтовый откат по журналу транзакций (`undo_log.json`).

-----

## 🌐 Web Transfer (передача файлов по Wi-Fi)

`web_transfer.py` — встроенный защищённый многопоточный HTTP/1.1-сервер для передачи больших файлов (`.ipa`, `.tipa`, `.zip`, `.deb`, `.dylib`) с ПК на iPhone/iPad по локальной Wi-Fi-сети без кабелей и AirDrop:

- **Загрузка файлов до 5 ГБ** с буферизованным потоковым вводом-выводом (`memoryview` + `readinto1`, буфер записи 4 МБ) и сглаженным показом скорости в МБ/с.
- **Связка с патчером:** файлы попадают в `~/Documents/IPA_Patcher_Files/`, где `main.py` сразу их видит (в меню есть список и очистка).
- **Защита:** сменяемый 6-значный PIN с проверкой через `secrets.compare_digest` (устойчиво к атакам по времени), защита от перебора с блокировкой IP (на 10 минут после 5 неудачных попыток, сохраняется в `~/Documents/IPA_Patcher_Logs/blacklist.json`), лимит соединений (`MAX_CONNECTIONS = 10`), ограничение частоты (`60 req/min`), защита от обхода каталогов, заголовки CSP / XSS.
- **Работа в фоне и логи:** удержание Pythonista в фоне (`background.keep_alive()`, отключение `idle_timer`), выбор порта, отдельные логи загрузок (`web_transfer.log`) и безопасности (`audit.log` с маскировкой IP) в `~/Documents/IPA_Patcher_Logs/`.
- **Двуязычный веб-интерфейс (EN/RU)** с переключателем на страницах входа и загрузки.

-----

## 🛡️ Безопасность и устойчивость

- **Защита от обхода каталогов / Zip Slip** — пути извлечения всех архивов (`.ipa`, `.tipa`, `.zip`, `.tar`, `.deb` и др.) проверяются через `realpath` и границы `os.sep`.
- **Строгий разбор Mach-O** — ограничения `ncmds` (≤1000), `cmdsize` (≤4096 байт) и числа FAT-срезов (1–20), чтобы не зависать и не падать на повреждённых бинарниках.
- **Проверка места в заголовке** — вычисляется свободное место перед первой секцией (`min_section_offset`), чтобы load-команды не затёрли код.
- **Защита при удалении ASLR** — снятие `MH_PIE` заблокировано для 64-битных и универсальных (32+64) бинарников.
- **Поддержка FAT64** — разбор, утоньшение, strip подписи и Ad-Hoc подпись 64-битных универсальных бинарников.
- **Безопасность симлинков и дедупликация** — пакетные Strip/Ad-Hoc и просмотр файлов Hex-патчера пропускают симлинки и дедуплицируют по `os.path.realpath`.
- **Сохранение выравнивания** — выравнивание load-команд по 8 байт при патчинге путей и `__LINKEDIT` по 16 КБ для ARM64.
- **Защита от iOS Jetsam (нехватки памяти)** — потоковые чтение и запись ZIP по 1 МБ, адаптивные задержки для больших IPA (>100 МБ / >500 МБ / >1 ГБ), поиск и патчинг через `mmap` без загрузки бинарника в ОЗУ.
- **Аккуратная работа с `mmap`** — менеджеры контекста гарантируют освобождение дескрипторов и отображений.
- **Защита от зашифрованных IPA** — проверка `cryptid` блокирует инъекцию в бинарники с FairPlay.
- **Сканер подозрительных вызовов** — проверяет твики на `system`, `popen`, `exec*`, `fork`, `ptrace`, `task_for_pid`, `mach_vm_allocate`.
- **Отсев ложных срабатываний** — эвристика `_is_ascii_context` не даёт тревожиться из-за случайных байтов инструкций ARM64.
- **Проверка заголовка dylib перед инъекцией** — отклоняет 32-битные библиотеки и файлы без корректного среза ARM64/ARM64e.
- **Восстановление plist** — `save_plist_safe` и `load_plist_safe` корректно обрабатывают повреждённые XML/bplist.
- **Проверка JSON** — синтаксис проверяется до записи на диск.
- **Автобэкап SQLite и файлов** — копии всегда создаются перед изменениями.
- **Санитизация имён файлов** — не даёт выйти за пределы через `../` или абсолютные пути.
- **Строгий ввод y/n и проверка диска** — принимаются только явные ответы; `check_disk_space()` проверяет свободное место.
- **Лимит глубокого патча 200 МБ** — не даёт исчерпать память на огромных ресурсах.
- **Копии, отмена и автооткат** — в Hex-патчере, файловом менеджере и редакторе SQLite.
- **Защита от перезаписи субстрата** — подтверждение перед заменой `sb.dylib`.
- **Автоочистка временных файлов** — `Temp_ipa/` (или `./tmp`) и `undo_log.json` удаляются в блоках `finally` даже при ошибке или прерывании.
- **Умный поиск файлов** — сначала `~/Documents/tmp` и `~/Documents/IPA_Patcher_Files`, чтобы избежать ошибок доступа к системному `/tmp`.

-----

## 🔬 Внутреннее устройство Mach-O

Весь разбор и патчинг бинарников реализован вручную через `struct` без сторонних зависимостей:

- **`is_macho_binary`** — определяет файлы Mach-O/FAT по магическим байтам (`MH_MAGIC_64`, `MH_CIGAM_64`, `MH_MAGIC_32`, `MH_CIGAM_32`, `FAT_MAGIC`, `FAT_CIGAM`, `FAT_MAGIC_64`, `FAT_CIGAM_64`).
- **`get_binary_bitness` / `list_all_archs` / `get_macho_summary`** — разрядность (32, 64, FAT), архитектуры, `LC_RPATH`, число зависимостей, флаг ASLR и наличие подписи.
- **`inject_lc_load_dylib`** — добавляет load-команды (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`, `LC_LOAD_UPWARD_DYLIB`) с выравниванием и обновляет тип имеющихся; прерывается, если в заголовке не хватает места.
- **`weaken_load_dylib`** — превращает `LC_LOAD_DYLIB` в `LC_LOAD_WEAK_DYLIB`.
- **`inject_rpath` / `has_rpath` / `get_rpaths`** — чтение, проверка и добавление `LC_RPATH`.
- **`remove_aslr` / `is_aslr_enabled`** — проверяет и снимает `MH_PIE` (заблокировано для 64-битных и универсальных).
- **`strip_code_signature` / `has_code_signature`** — удаляет `LC_CODE_SIGNATURE`, безопасно обрезает хвост, обновляет `__LINKEDIT` и переупаковывает FAT/FAT64.
- **`adhoc_sign_binary`** — Ad-Hoc подпись на чистом Python (`CS_CodeDirectory` v`0x20400`, SHA-256, слот XML `-5` и слот ASN.1 DER `-7`). Поддерживает специальные слоты -1/-2/-3, альтернативный CodeDirectory, `TeamID` и динамические `execSegFlags`.
- **`patch_min_os_version`** — обновляет минимальную версию iOS в `LC_BUILD_VERSION` и `LC_VERSION_MIN_IPHONEOS`.
- **`inject_code_signature`** — низкоуровневая запись `LC_CODE_SIGNATURE`.
- **`extract_entitlements_from_binary`** — извлекает встроенные entitlements и Team ID из `LC_CODE_SIGNATURE`.
- **`is_ipa_encrypted`** — читает поле `cryptid` в `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` для определения FairPlay.
- **`thin_binary_to_arm64`** — извлекает срез arm64/arm64e из FAT/FAT64.
- **`verify_binary_architecture`** — отклоняет чисто 32-битные (ARMv7/v7s) бинарники без среза ARM64.

-----

## 🧹 Очистка подписей и временных файлов

| Файл / папка | Назначение |
| :--- | :--- |
| `_CodeSignature/` | Хеши CodeResources для проверки подписи бандла |
| `SC_Info/` | Метаданные DRM/подписи FairPlay из App Store |
| `embedded.mobileprovision` | Профиль разработчика исходной сборки |
| `CodeResources`, `PkgInfo` | Метаданные ресурсов и список защищённых файлов |
| `SignedByEsign` | Артефакт сторонних подписывающих программ |
| `__MACOSX`, `DEBIAN`, `Applications`, `Library` | Служебные и джейлбрейк-папки, не нужные в приложении |
| `~/Documents/IPA_Workspace/Temp_ipa/` | Временная папка распаковки в Pythonista — очищается при выходе (вне Pythonista используется `./tmp`) |
| `undo_log.json` | Журнал отмены Hex-патчера — удаляется при выходе |

Файлы подписи удаляются рекурсивно по всему `.app`, вложенным плагинам `.appex` и фреймворкам. Очистка временных файлов выполняется в `finally`.

**Порядок сборки:** при упаковке (пункт **9**) сначала удаляются старые файлы подписи, а подпись бандла выполняется непосредственно перед архивацией, поэтому новый `_CodeSignature/CodeResources` остаётся в готовом `.ipa` / `.tipa`.

-----

## 📲 Установка через SideStore / AltStore / TrollStore

После успешной сборки скрипт предлагает варианты прямой установки:

- **Для `.ipa` в Pythonista на iOS/iPadOS** — открывается системный **Share Sheet** (`console.open_in`); выберите **SideStore** или **AltStore** для переподписи и установки.
- **Для `.tipa`** — предлагается встроенная Ad-Hoc подпись (XML + DER) всех Mach-O перед упаковкой, затем открывается Share Sheet для установки через **TrollStore**. Подписывающий модуль также создаёт `_CodeSignature/CodeResources`.
- Свои сертификаты и профили не нужны — подписью занимается приложение для сайдлоада или встроенный Ad-Hoc подписыватель для TrollStore.
- На других платформах (a-Shell mini, macOS, Linux, Windows) результат сохраняется в `~/Documents/IPA_Workspace/Patched_ipa/` для ручной установки.

-----

## ❓ Частые вопросы

**Нужен ли джейлбрейк?**
Нет. Все изменения выполняются на уровне пакета, а сборки ставятся через AltStore, SideStore или TrollStore на стоковой iOS.

**Какие платформы поддерживаются?**
Pythonista 3 и a-Shell mini на iOS/iPadOS, а также обычный Python 3 на macOS, Linux и Windows.

**Где сохраняются готовые файлы и журналы сборок?**
В `~/Documents/IPA_Workspace/Patched_ipa/` (вместе с `changelog.json`).

**Можно ли отменить изменения?**
Исходный IPA/TIPA никогда не перезаписывается — результат всегда пишется в новый файл (`_tweaked`, `_icon`, `_patched`). Отдельные правки откатываются через undo Hex-патчера, автооткат и копии файлового менеджера, восстановление SQLite и пункт меню `17`.

**Можно ли редактировать базы приложения?**
Да. В файловом менеджере (пункт `8`) есть редактор SQLite: просмотр таблиц (включая системные и `sqlite_master`), правка ячеек `.db`/`.sqlite`/`.sqlite3`, свои SQL-запросы, автобэкап с откатом и авточекпоинт WAL.

**Можно ли внедрить несколько твиков сразу?**
Да. Пункт `7` позволяет выбрать несколько файлов: номера через пробел (`1 3`), диапазоны (`1-3`), `all` или по одному в Pythonista — все модули проверяются и внедряются за один проход, а субстрат встраивается один раз.

**Как удалить ранее внедрённые твики?**
Пунктом `20` (глубокий анализ и удаление): он находит хуки и load-команды, удаляет или ослабляет выбранные твики, не ломая ординалы `dyld`, и чистит осиротевшие субстраты и связанные файлы.

**Как снять подписи и с расширений `.appex`?**
Через `21` → `2 (Strip)` или `3 (ASLR + Strip)`: инструмент сканирует весь `.app` и позволяет снять `LC_CODE_SIGNATURE` только с `.appex` или со всех встроенных Mach-O (даже если с основного файла подпись уже снята).

**Как найти и пропатчить функцию без ПК (IDA/Hopper/Binary Ninja)?**
В Hex-патчере (пункт `15`) откройте `Hex Editor (7)` (другой бинарник или фреймворк выбирается через браузер и поиск в `3`):
* Перейдите в `VA <-> Offset, ARM64 & Recon (8)` → `Symbol & ObjC Recon (4)` для поиска классов, ObjC-методов (`__objc_methname`), символов `LC_SYMTAB`/`__stubs` (с деманглингом C++/Swift 5) или C-строк; введите **`x <num>`** для `XREFs`, **`d <num>`** для ARM64-дизассемблера с пометками и **`a`** (или **`p <num>`**) для патча. XREFs можно искать и по `VA` через `8 → 6`.
* Или откройте **`Python Console (9)`** и используйте API `BinaryView` (`bv.classes()`, `bv.swift_types()`, `bv.xrefs('@selector(...)')`, `bv.func_at(...).cfg()`, `.il()`, `.pseudo()`, `.graph_html()` с вкладками `Graph`/`Pseudo-C`, `bv.patch_asm(...)`, кеш `.bndb` через `bv.save_db()`), либо запустите `.py`-плагин пунктом **`10`**.

**Почему `bv.xrefs("-[Class method]")` вернул `[]`, а `bv.xrefs('@selector(method)')` нашёл результаты?**
В Objective-C методы вызываются динамически через `objc_msgSend` и ссылки на селекторы, а не прямыми переходами `BL` на реализацию (`IMP`). Ищите селектор (`bv.xrefs('@selector(method)')`), чтобы найти все места вызова и регистрации target-action.

**Почему нельзя отключить ASLR в современном 64-битном приложении?**
Встроенная защита блокирует снятие `MH_PIE` у 64-битных и универсальных бинарников, потому что ARM64 `dyld` и ядро XNU не запускают не-PIE бинарники. Удаление ASLR предназначено только для старых 32-битных приложений.

**Работает ли Ad-Hoc подпись без `ldid`?**
Да. Встроенная в пункт `21` (и `Mach-O Tools` №`11`) функция `adhoc_sign_binary()` написана на чистом Python и создаёт полный `CS_CodeDirectory` (SHA-256) с XML (`-5`) и ASN.1 DER (`-7`) entitlements. При упаковке `.tipa` скрипт также предлагает автоматически подписать все Mach-O. Режим полного бандла дополнительно записывает `_CodeSignature/CodeResources` (SHA-1 и SHA-256), специальные слоты (-1, -2, -3, -5, -7) и динамические флаги исполнения.

**Как экспортировать пометки в десктопные дизассемблеры?**
В Python-консоли (`15 → 7 → 9`) вызовите `bv.export_ida_py()`, `bv.export_binja_py()` или `bv.export_ghidra_py()`. Скрипты сохраняются в `BNDB_Cache/` и загружаются прямо в IDA Pro, Binary Ninja или Ghidra.

**Почему не удалась инъекция твика?**
Вероятные причины: не хватает места в заголовке Mach-O, неподдерживаемый чисто 32-битный бинарник или шифрование FairPlay. Попробуйте пункт `16` (утоньшение), чтобы убрать 32-битные срезы и освободить место.

**Какой режим общего доступа выбрать?**
Гибридный (`3`) — совместим и со старыми, и с новыми версиями iOS.

**Какой метод замены иконки выбрать?**
Гибридный (`1`) — безопасный и надёжный; сохраняет `Assets.car` и избегает вылетов на iOS 15+.

**Обязателен ли Pillow?**
Нет. Без него иконки копируются без изменения размера и всё равно работают.

**Поддерживаются ли твики Zstandard (`.zst`) и `.deb`?**
Да: рекурсивно распаковываются `data.tar.*` и `control.tar.*` (включая `.zst` встроенным декодером `zstd_lite.py` без внешних пакетов) и разрешаются зависимости из `DEBIAN/control`.

**Что, если новый Bundle ID или версия длиннее оригинала?**
Глубокая замена пропустит бинарники и нетекстовые файлы, а текстовые конфиги и `Info.plist` всё равно обновятся.

**Обязателен ли субстрат и можно ли использовать свой?**
Нет — для самостоятельных твиков выберите «Без субстрата» (`n` в пункте `11`). Если субстрат нужен (в том числе свой для проверки), импортируйте его через `i` в пункте `11`: он сохраняется в `assets/` и встраивается в `.app` как `sb.dylib`.

**Чем отличаются `.tipa` и `.ipa`?**
`.tipa` — формат TrollStore: пакуется без сжатия (`ZIP_STORED`), получает флаги entitlements TrollStore и может автоматически подписываться Ad-Hoc (XML + DER) перед упаковкой. Формат определяется автоматически и переключается пунктом `19`.

**Можно ли патчить `.tipa` так же, как `.ipa`?**
Да, все функции одинаково работают для обоих форматов; отличаются только сжатие при упаковке и автоматические entitlements.

-----

## 📦 Требования

- Python 3.8+
- Поддерживаемые платформы:
  - **iOS / iPadOS:** [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) или [a-Shell / a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943)
  - **macOS / Linux / Windows:** обычный Python 3
- Только стандартная библиотека Python (`sqlite3`, `zipfile`, `plistlib`, `struct`, `shutil`, `tempfile`, `ctypes`, `mmap`, `tarfile`, `hashlib`, `http.server`, `code`, `dataclasses`, `bisect`, `array`, `html`, `json`, `math`, `fnmatch`); модули архивов, Mach-O, Ad-Hoc подписи, дизассемблера и ассемблера ARM64/`arm64e`, деманглера C++/Swift 5, `BinaryView` (`.bndb` / `Micro-IL` / HTML с вкладками `Graph`+`Pseudo-C`), экспорта IDA/Binary Ninja/Ghidra, генератора хуков Frida, XREFs, plist, редактора SQLite и Zstandard встроены (Zero-pip)
- **Pillow** (опционально) — для качественного масштабирования и оптимизации иконок
- На macOS/Linux: системная утилита `ar` для `.deb` (обычно уже есть; без неё используется встроенный парсер)
- Для инъекции твиков: расшифрованный IPA/TIPA; `libsubstrate.dylib` / `libellekit.dylib` / свой субстрат — по желанию

-----

## ⚠️ Отказ от ответственности

Инструмент создан в образовательных и исследовательских целях для изменения **собственного** программного обеспечения и пакетов, на которые у вас есть законные права (личная настройка, разработка, отладка и тестирование ПО и субстратов в изолированной среде, изучение устройства Mach-O/IPA). Убедитесь, что ваше использование соответствует применимому законодательству и лицензионным соглашениям. Автор не несёт ответственности за неправомерное использование скрипта.

-----

<div align="center">

Создано для iOS/iPadOS, macOS, Linux, Windows · Лицензия GPLv3

</div>
