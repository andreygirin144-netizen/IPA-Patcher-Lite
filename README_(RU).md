<div align="center">

# ⚙️ IPA Patcher Lite

### Автономный локальный патчер для модификации `.ipa` и `.tipa` файлов на чистом Python — без компилятора, без внешних зависимостей

[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Pythonista 3](https://img.shields.io/badge/Pythonista-3.4+-FF6B35?style=flat-square)](http://omz-software.com/pythonista/)
[![a-Shell mini](https://img.shields.io/badge/a--Shell-mini-FF8C00?style=flat-square)](https://apps.apple.com/app/a-shell-mini/id1543537943)
[![Platform](https://img.shields.io/badge/Platform-iOS%2FiPadOS%20%7C%20macOS%20%7C%20Linux%20%7C%20Windows-lightgrey?style=flat-square)]()
[![No Dependencies](https://img.shields.io/badge/Зависимости-0%20(Zero--pip)-22C55E?style=flat-square)]()
[![Version](https://img.shields.io/badge/Версия-1.2.5-blue?style=flat-square)]()
[![License GPLv3](https://img.shields.io/badge/License-GPLv3-red?style=flat-square)](LICENSE)

**Распаковка → редактирование → менеджер субстратов (свой субстрат / ElleKit) → мульти-инъекция твиков (`.deb` / `.zst` / `.dylib`) → глубокое удаление твиков → Mach-O патчи (ASLR 32-bit / Strip главного бинарника + `.appex` + всех Mach-O / Ad-Hoc с XML+DER) → расширенные патчи → Hex-патчер (браузер папок и поиск, VA/Offset, расширенный ARM64-дизассемблер с FP/SIMD и `arm64e` PAC, улучшенный деманглер C++/Swift 5, Recon с `__objc_methname` и Swift/ObjC, XREFs по `@selector(...)`, ARM64-пресеты, Python-консоль `BinaryView`, `.bndb` кэш, CFG и HTML-просмотрщик с вкладками `Graph`/`Pseudo-C`, SSA Micro-IL, ARM64-ассемблер и `.py`-плагины) → редактор баз данных SQLite → пересборка `.ipa` / `.tipa` → Wi-Fi Web Transfer**

</div>

-----

## 📖 Содержание

- [Что это такое](#-что-это-такое)
- [Возможности](#-возможности)
- [Интернационализация (i18n) / Multi-language](#-интернационализация-i18n--multi-language-support)
- [Поддержка TrollStore (.tipa)](#-поддержка-trollstore-tipa)
- [Как это работает](#-как-это-работает)
- [Структура проекта](#-структура-проекта)
- [Установка](#-установка)
- [Использование](#-использование)
- [Меню редактирования](#-меню-редактирования)
- [Файловый шеринг: 3 режима](#-файловый-шеринг-3-режима)
- [Замена иконки: 5 методов](#-замена-иконки-5-методов)
- [Инъекция твиков подробно](#-инъекция-твиков-подробно)
- [Глубокое удаление внедрённых твиков](#-глубокое-удаление-внедрённых-твиков)
- [Mach-O патчи: ASLR, Strip и Ad-Hoc подпись (mini-ldid)](#-mach-o-патчи-aslr-strip-и-ad-hoc-подпись-mini-ldid)
- [Zstandard и распаковка архивов](#-zstandard-и-распаковка-архивов)
- [Менеджер субстратов: свой субстрат и ElleKit](#-менеджер-субстратов-свой-субстрат-и-ellekit)
- [Entitlements](#-entitlements)
- [Расширенные патчи](#-расширенные-патчи)
- [Глубокая замена Bundle ID / версии](#-глубокая-замена-bundle-id--версии)
- [Hex-патчер, ARM64-дизассемблер, Recon и XREFs](#-hex-патчер-arm64-дизассемблер-recon-и-xrefs)
- [Python-консоль, BinaryView API, CFG, Pseudo-C и плагины](#-python-консоль-binaryview-api-cfg-pseudo-c-и-плагины)
- [Файловый менеджер](#-файловый-менеджер)
- [Редактор баз данных SQLite](#-редактор-баз-данных-sqlite)
- [Прореживание бинарника](#-прореживание-бинарника)
- [Восстановление из резервных копий](#-восстановление-из-резервных-копий)
- [Web Transfer (передача файлов по Wi-Fi)](#-web-transfer-передача-файлов-по-wi-fi)
- [Безопасность и отказоустойчивость](#-безопасность-и-отказоустойчивость)
- [Работа с Mach-O](#-работа-с-mach-o)
- [Очистка подписи и временных файлов](#-очистка-подписи-и-временных-файлов)
- [Установка через SideStore / AltStore / TrollStore](#-установка-через-sidestore--altstore--trollstore)
- [FAQ](#-faq)
- [Требования](#-требования)
- [Дисклеймер](#-дисклеймер)

-----

## 🧩 Что это такое

**IPA Patcher Lite** — портативный консольный инструмент для локального анализа, модификации, реверс-инжиниринга и инъекции твиков в `.ipa` и `.tipa` (TrollStore) пакеты. Он умеет менять идентификаторы и метаданные приложения (включая **локализацию имени в `InfoPlist.strings`**), настраивать entitlements (**с извлечением базовых прав из бинарника**), заменять иконку (с маскировкой `Assets.car` вместо его удаления), настраивать файловый шеринг, выполнять **мульти-инъекцию твиков** (`.dylib`, MobileSubstrate-пакеты, `.deb`, `.zst`, фреймворки) с выбором типа команды загрузки (`LOAD` / `WEAK` / `REEXPORT` / `UPWARD`), **выборочной инъекцией в `.appex`** и подключением **любого собственного субстрата (`sb.dylib`)**, **выполнять глубокое сканирование и удаление внедрённых твиков**, применять расширенные патчи (понижение версии iOS **как в `Info.plist`, так и в `LC_BUILD_VERSION` внутри Mach-O**, снятие ограничений по устройствам, удаление плагинов), **снимать ASLR (`MH_PIE`, с предохранителем только для 32-bit), вырезать подпись (`strip`) из главного бинарника, расширений `.appex` и встроенных Mach-O и выполнять Ad-Hoc подпись (XML + ASN.1 DER)**, редактировать и анализировать бинарники во встроенном Hex-патчере (**с интерактивным браузером папок и рекурсивным поиском, Pure-Python ARM64-дизассемблером с поддержкой арифметики FP/SIMD, `CCMP`/`CCMN`, регистровых сдвигов, расширяющего умножения, битовых операций и инструкций `arm64e` PAC/TLS, улучшенным деманглером Itanium C++ и Swift 5, разведкой символов/ObjC/`__objc_methname`/Swift-типов/C-строк `Recon`, поддержкой `LC_DYLD_CHAINED_FIXUPS` и `LC_DYLD_INFO`, поиском перекрёстных ссылок `XREFs` со встроенной поддержкой `@selector(...)`, калькулятором `VA ↔ Offset`, ARM64-пресетами, а также интерактивной Python-консолью с `BinaryView` API, SQLite-кэшем `.bndb` с пользовательскими именами и комментариями, построением `CFG` и интерактивного SVG/HTML-просмотрщика с вкладками `Graph` / `Pseudo-C`, перетаскиванием мышью и копированием VA по клику, SSA Micro-IL, структурированным декомпилятором `Pseudo-C` с поддержкой циклов, `switch`/jump-table и передачи возвращаемых FP-структур, встроенным ARM64-ассемблером и системой `.py`-плагинов**), просматривать и править файлы внутри `.app` через интерактивный файловый менеджер, **редактировать встроенные базы данных SQLite (`.db`, `.sqlite`, `.sqlite3`, включая `sqlite_master`)**, удалять 32-битные архитектуры, принимать файлы по Wi-Fi через **Web Transfer**, восстанавливать файлы из резервных копий и готовить пакет к установке через **SideStore**, **AltStore** или **TrollStore** — без джейлбрейка, компилятора и сторонних библиотек.

Проект построен по концепции **Zero Dependencies**: `pip install` не требуется. Все низкоуровневые операции — разбор Mach-O и FAT/FAT64, инъекция `LC_LOAD_DYLIB`, Ad-Hoc подпись (`CS_CodeDirectory` + SHA-256 + ASN.1 DER), побайтовая замена строк в памяти, декодирование архивов Zstandard и `ar`, дизассемблирование, деманглинг (C++/Swift 5), SSA-декомпиляция и ассемблирование ARM64, построение графа потока управления (CFG) и интерактивный экспорт в HTML/SVG, декодирование `LC_DYLD_CHAINED_FIXUPS` и поиск XREFs, маскирование B-дерева каталога ассетов `Assets.car`, работа со встроенной СУБД SQLite — реализованы исключительно на стандартной библиотеке Python и системных API iOS.

Скрипт оптимизирован для локального запуска на iPhone и iPad (**Pythonista 3**, **a-Shell mini**), а также работает нативно на macOS, Linux и Windows. Окружение определяется через `try/except import` и `sys.platform`, и под него автоматически адаптируются распаковка архивов, файловые диалоги и доступные системные функции (например, Share Sheet и `ui.WebView` работают только в Pythonista на iOS). Все операции с файловой системой и архивами защищены от directory traversal и имеют ограничения на размер и структуру данных, чтобы не падать и не портить бинарники на повреждённых или враждебных входных файлах.

-----

## ✨ Возможности

| Категория | Описание |
| :--- | :--- |
| 🌍 **Многоязычность (i18n)** | Поддержка английского и русского языков с автоопределением по системе, переключением «на лету» (пункт 18) и сохранением в конфиг (`~/Documents/IPA_Workspace/config.json`) |
| 📦 **Потоковая распаковка / упаковка IPA и TIPA** | Извлекает и собирает `.ipa` и `.tipa` (ZIP) чанками по 1 МБ с сохранением POSIX-симлинков и Unix-прав доступа (`chmod`); выбор степени сжатия (`Stored`, `Deflate 6`, `Deflate 9`); при сжатии `Deflate 6` текстовые файлы (`.json`, `.plist`, `.strings`, `.xml`, `.html`, `.css`, `.js`, `.txt`, `.nib`, `.xib`) автоматически жмутся на уровне `9`; адаптивная задержка для пакетов >100 МБ / >500 МБ / >1 ГБ; временная папка `Temp_ipa/` (или `./tmp` вне Pythonista) очищается по завершении |
| 🏪 **Поддержка TrollStore (.tipa)** | Автоматическая подготовка `entitlements.plist` с TrollStore-флагами, настройка `Info.plist`, упаковка без сжатия (`ZIP_STORED`), **авто-предложение Ad-Hoc подписи (XML + DER) всех Mach-O перед сборкой**; переключение формата IPA/TIPA «на лету» (пункт 19) |
| ✏️ **Редактирование Info.plist** | Имя (`CFBundleDisplayName` / `CFBundleName`) **с обновлением всех локализаций `*.lproj/InfoPlist.strings`** (UTF-8, UTF-16, bplist, XML), версия (`CFBundleShortVersionString`), номер сборки (`CFBundleVersion`); безопасное чтение и запись plist с fallback-восстановлением |
| 📜 **Журнал сборок (`changelog.json`)** | При изменении имени, версии или Bundle ID автоматически сохраняет запись о сборке (приложение, версия, список изменений, время, имя файла) в `~/Documents/IPA_Workspace/Patched_ipa/changelog.json` |
| 🔑 **Смена Bundle ID** | Каскадно обновляет идентификатор в основном `Info.plist`, во всех `PlugIns/*.appex`, в `Watch/*.app` и в любых вложенных `.appex` по дереву `.app` |
| 🧬 **Глубокая замена ID и версии** | Единая функция патча Bundle ID и версии во всех Mach-O (с `\x00`-паддингом) и текстовых файлах (без нулей) пакета до 200 МБ; точный подсчет вхождений |
| 🔐 **Настройка Entitlements** | Генерация `entitlements.plist` с автоопределением Team ID из `embedded.mobileprovision` **и извлечением существующих прав из бинарника (`LC_CODE_SIGNATURE`)**; бесплатные и платные Apple ID; вырезание конфликтующих App Groups / iCloud; JIT и Extended Memory; TrollStore-флаги для `.tipa` |
| ✍️ **Ad-Hoc подпись (mini-ldid) + DER** | Встроенный генератор `CS_SuperBlob` / `CS_CodeDirectory` v`0x20400` на чистом Python с постраничными SHA-256 хешами (4 КБ) и вшиванием `entitlements.plist` сразу в **XML (слот `-5`) и ASN.1 DER (слот `-7`)**; поддержка тонких и FAT/FAT64 бинарников; дедупликация симлинков через `realpath` при пакетной подписи |
| 🛡️ **Удаление ASLR (32-bit Guard) и пакетный Strip подписи** | **Пункт 21 и Mach-O Tools (9, 10):** снятие флага `MH_PIE` (**жёсткий предохранитель: заблокировано для 64-bit / универсальных бинарников, работает только на 32-bit**) и вырезание `LC_CODE_SIGNATURE` с безопасной обрезкой хвоста, пересчётом `__LINKEDIT`, перепаковкой FAT/FAT64, **а также сканированием всего `.app` для Strip расширений `.appex` или всех встроенных Mach-O** |
| 📁 **Файловый шеринг: 3 режима** | Старый (`UIFileSharingEnabled`), современный (`LSSupportsOpeningDocumentsInPlace`) или гибридный (оба ключа); во всех режимах включается `UISupportsDocumentBrowser` |
| 🖼️ **Гибридная замена иконки** | 5 методов: гибридный (маскировка `Assets.car` + loose-иконки), только маскировка BOM-индекса, только loose-иконки, стандартная замена, удаление `Assets.car`. Маскировка (`AppIcon` → `XppIcon`) исключает вылеты на iOS 15–17+ |
| 🎨 **Оптимизация иконок через Pillow** | Ресайз под нужный размер (`@2x` / `@3x` / `~ipad`), квантование мелких значков; без Pillow — безопасный fallback на прямое копирование |
| 🔢 **Автоинкремент CFBundleVersion** | При замене иконки номер сборки увеличивается, чтобы iOS сбросила кэш иконок в SpringBoard |
| 💉 **Мульти-инъекция твиков** | Выбор сразу нескольких `.dylib`, `.zip`, `.deb`, `.tar`, `.lzma`, `.xz`, `.gz`, `.tgz`, `.zst` за проход; фреймворки, бандлы и библиотеки копируются с дедупликацией; зависимости из `DEBIAN/control` резолвятся автоматически; **выбор типа load-команды** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`) |
| 🧹 **Глубокое удаление внедрённых твиков** | **Пункт меню 20:** глубокое сканирование Mach-O бинарников на хуки (`MSHookFunction`, `DobbyHook`, `EKHook`, `LHHookFunctions`, `rebind_symbols`), удаление/ослабление load-команд без сдвига индексов `dyld`, подчистка orphan-субстратов и сопутствующих файлов/бандлов |
| 🧩 **Выборочная инъекция в App Extensions** | Перед инъекцией можно выбрать: вшивать только в основной бинарник (безопаснее для виджетов/уведомлений), во все `PlugIns/*.appex` или выбрать конкретные расширения вручную |
| 🗜️ **Pure-Python Zstandard** | Модуль `zstd_lite.py` распаковывает Rootless-твики `.zst` (`data.tar.zst`, `control.tar.zst`) без внешних модулей и без `subprocess` — это обходит блокировки iOS-песочницы |
| 🛡️ **Системный libarchive (ctypes)** | На iOS используется нативная `/usr/lib/libarchive.2.dylib` для LZMA/XZ при отсутствии модуля `_lzma` в Pythonista |
| 🌍 **Кроссплатформенная распаковка** | iOS — чистый Python `ar`/`zstd_lite` + `libarchive`; macOS/Linux — системная `ar` и `tarfile`; Windows и не только — встроенный Pure-Python парсер `ar`-контейнера |
| 🧩 **Менеджер субстратов (свой / ElleKit)** | Сканирование и выбор субстратов из `assets/`, импорт **любого кастомного субстрата** (`.dylib`, `.deb`, `.zip`, `.zst`) с фильтрацией и выбором нужной `.dylib`, предохранители от случайной перезаписи `sb.dylib`, режим «без субстрата» |
| 🛡️ **Проверка dylib перед инъекцией** | Валидация заголовков Mach-O, отклонение 32-битных файлов, сканирование на подозрительные вызовы (`system`, `popen`, `exec*`, `fork`, `ptrace`, `task_for_pid`, `mach_vm_*`) |
| 🛣️ **@rpath / @executable_path / @loader_path** | Переключаемый режим путей загрузки динамических библиотек с поддержкой внутренних связей твиков, **WEAK/REEXPORT/UPWARD-команд и управления `LC_RPATH`** |
| 🔍 **Проверка шифрования** | Определяет `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` (`cryptid`) перед инъекцией; **блокирует инъекцию в зашифрованные (FairPlay) IPA** |
| 🩻 **Проверка архитектуры и thinning** | Валидирует ARM64/ARM64e и автоматически утоньшает FAT-бинарник до arm64-среза перед инъекцией |
| 🩻 **Прореживание бинарника** | Пункт меню 16: удаление 32-битных архитектур (ARMv7/v7s) из FAT и FAT64 бинарников с освобождением места под load-команды |
| 🧵 **Патч строк в бинарниках** | Побайтовая замена путей загрузки с сохранением длины и `\x00`-паддингом через `mmap` |
| 🛠️ **Расширенные патчи** | Понижение `MinimumOSVersion` (**в Info.plist и в Mach-O `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS`**), удаление `UISupportedDevices`, `PlugIns`, Apple Watch, `CFBundleURLTypes`, фикс белой иконки |
| 📝 **Расширенное редактирование JSON** | Полный `Info.plist` экспортируется во временный JSON для редактирования в любом текстовом редакторе |
| 🔧 **Hex-патчер, ARM64-дизассемблер, Деманглер, Recon и XREFs** | **Интерактивный браузер папок и рекурсивный поиск (`15 → 3`)**, поиск/замена HEX/строк/масок, поиск без учёта регистра, семантические карточки, `VA ↔ Offset`, **ARM64 Quick Patcher** (`RET`, `NOP`, `BOOL`, `INT32/64`, `FLOAT32/64`, `B <VA>`), **расширенный Pure-Python ARM64-дизассемблер** (FP/SIMD `LDUR`/`STUR`, `LDNP`/`STNP`, FP-математика и конверсии, `CCMP`/`CCMN`, регистровые сдвиги, `SMADDL`/`UMADDL`/`SMULH`/`UMULH`, `CLZ`/`REV*`/`RBIT`/`EXTR`, `arm64e` PAC, `DSB`/`DMB`/`ISB`, `MRS TPIDR*`), **улучшенный деманглер C++ и Swift 5** (исправлены `std::`, `self.subs` в шаблонах, RTTI/vtable, thunks, структурный парсер Swift 5 с дженериками и тегами метаданных), **Recon** (`LC_SYMTAB`, `__stubs`/`__got` + `LC_DYLD_CHAINED_FIXUPS` и `LC_DYLD_INFO`, ObjC, **`__objc_methname`**, `__cstring`), **сканер `XREFs`** (прямые ссылки, непрямые через `__objc_selrefs`/`__cfstring`/`__got` и по **`@selector(...)`**), undo и JSON-патчи (`JSON_Patches/`) |
| 🐍 **Python-консоль, BinaryView API, .bndb кэш, Micro-IL, CFG/HTML и Pseudo-C** | **Пункты 9–10 в Hex-редакторе:** мини-движок в стиле Binary Ninja — объектная модель `BinaryView` / `Function` / `BasicBlock` / `AppBundle`, индексация `LC_FUNCTION_STARTS`, парсинг `__objc_classlist` (классы, методы `-`/`+`, `IMP`, `ivars`, относительные списки через `__objc_methname`) и **метаданных Swift (`__swift5_types`)**, **встроенное разрешение `@selector(...)`**, **SQLite-кэш анализа `.bndb`** (`BNDB_Cache/`, `save_db()`, `rename()`, `comment()`, `analyze_types()`), **SSA Micro-IL (`fn.il()`)**, **структурированный декомпилятор `Pseudo-C / Pseudo-ObjC` (`fn.pseudo()`)** с защитой внутренних переходов, передачей возвращаемых FP-структур (`CGRect`/`CGSize`/`CGPoint`), доминаторами, циклами `while` и распознаванием `switch`/jump-table, **интерактивный HTML/SVG-просмотрщик с вкладками `Graph` / `Pseudo-C` (`fn.graph_html()`)** с перетаскиванием мышью, копированием VA по клику, подсветкой синтаксиса и кнопкой `Copy`, встроенный **ARM64-ассемблер** (`bv.asm` / `bv.patch_asm`) и запуск `.py`-плагинов из `Scripts/` |
| 📁 **Файловый менеджер** | Навигация по `.app`, поиск файлов по маске, просмотр и редактирование plist/JSON/текста, расширенные инструменты Mach-O (1–11), фиксация изменений, автооткат при невалидной структуре |
| 🗄️ **Редактор баз данных SQLite** | Встроенное редактирование файлов `.db`, `.sqlite`, `.sqlite3`: автоматическое чтение схемы, скрытые системные таблицы, `sqlite_master` (`PRAGMA writable_schema = ON`), вертикальный/горизонтальный просмотр таблиц, точечное изменение значений ячеек, произвольные SQL-запросы, автобэкап, откат и автосброс WAL |
| 🌐 **Wi-Fi Web Transfer** | Встроенный защищённый HTTP/1.1 сервер (`web_transfer.py`) для загрузки файлов до 5 ГБ на iPhone через браузер с PIN-кодом, анти-брутфорсом, бан-листом (`IPA_Patcher_Logs/`) и двуязычным веб-интерфейсом |
| 🔄 **Восстановление из резервных копий** | Пункт меню 17: восстановление `Info.plist` и бинарников из бэкапов; локальное восстановление баз данных (с очисткой `-wal`/`-shm`/`-journal`) и файлов прямо в файловом менеджере |
| ✅ **Строгая валидация y/n и проверка места** | `ask_yes_no` принимает только `y`/`yes`/`д`/`да` или `n`/`no`/`н`/`нет` и переспрашивает при другом вводе; `check_disk_space()` предупреждает о нехватке свободного места |
| 🧹 **Удаление подписи и мусора** | Чистит `_CodeSignature/`, `SC_Info/`, `embedded.mobileprovision`, `CodeResources`, `PkgInfo`, `Library`/`Applications`/`DEBIAN`, артефакт `SignedByEsign` |
| 🗑️ **Автоочистка после запуска** | По завершении удаляются рабочая временная папка `Temp_ipa/` и журнал отката `undo_log.json` Hex-патчера |
| 📲 **Отправка в SideStore / AltStore / TrollStore** | В Pythonista на iOS открывается системный Share Sheet; для `.tipa` предлагается установка через TrollStore |
| 📱 **Умный выбор файлов** | В Pythonista — системные диалоги; на остальных платформах — список файлов из `~/Documents/tmp` / `IPA_Patcher_Files` / `Temp_ipa/` с выбором по номеру, диапазонам и `all` |

-----

## 🌍 Интернационализация (i18n) / Multi-language support

Проект полностью поддерживает два языка: **русский** и **английский**.

- **Автоопределение:** при первом запуске язык интерфейса автоматически определяется по системным настройкам устройства (включая `NSLocale` в Pythonista на iOS и переменные окружения на ПК).
- **Переключение «на лету»:** доступно в любой момент через пункт меню **18** (и пункт **12** в `web_transfer.py`) или при запуске через аргумент командной строки: `python3 main.py --lang en` (или `--lang ru`).
- **Сохранение:** выбранный язык автоматически сохраняется в конфигурационном файле `~/Documents/IPA_Workspace/config.json`.
- **Модульная архитектура:** тексты вынесены в чистые модульные JSON-словари в папке `locales/`, разделённые по компонентам (`_core.json`, `_explorer.json`, `_hex.json`, `_web.json`), что позволяет легко добавлять новые языки.

-----

## 🏪 Поддержка TrollStore (.tipa)

Скрипт полностью поддерживает `.tipa` для TrollStore — специального формата, который требует особой подготовки пакета.

**Автоматические настройки для `.tipa`:**

- **Entitlements для TrollStore** — в `entitlements.plist` автоматически добавляются флаги (с сохранением базовых прав из `entitlements.plist` или встроенных прав из `LC_CODE_SIGNATURE`):
  - `com.apple.developer.kernel.extended-virtual-addressing: true` — снятие лимитов ОЗУ
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`
- **Настройка `Info.plist` для совместимости:**
  - `UIApplicationSupportsMultipleScenes: false` — отключает поддержку нескольких сцен
  - `UISupportsDocumentBrowser: true` — включает браузер документов
  - `UIFileSharingEnabled: true` — включает файловый шеринг
  - `LSSupportsOpeningDocumentsInPlace: true` — поддержка открытия документов на месте
- **Автоматическая Ad-Hoc подпись (XML + DER) перед упаковкой:** перед сборкой `.tipa` скрипт предлагает прогнать встроенную `adhoc_sign_binary()` по главному бинарнику и всем `.dylib` / `.framework` / `.appex` внутри `.app` с автоматическим вшиванием подготовленного `entitlements.plist` сразу в XML (`-5`) и ASN.1 DER (`-7`) слоты (если подпись уже выполнялась через пункт `21 → 4`, повторная подпись пропускается).
- **Упаковка без сжатия (`ZIP_STORED`)** — TrollStore требует несжатые `.tipa` для быстрой установки. Скрипт сам определяет формат и применяет нужный метод упаковки.
- **Автоопределение и переключение формата** — по расширению (`.tipa` / `.ipa`) на всех этапах: распаковка, редактирование, упаковка и установка; переключение между IPA и TIPA доступно «на лету» через пункт меню **19**.
- **Установка через TrollStore** — после сборки `.tipa` скрипт предлагает открыть Share Sheet; в Pythonista на iOS появится системное меню «Открыть в», где можно выбрать TrollStore.

**Особенности:**

- Весь функционал патчинга (имя, версия, Bundle ID, иконка, твики, Mach-O патчи, BinaryView и т.д.) работает одинаково для `.ipa` и `.tipa`.
- Отличаются только метод упаковки (`ZIP_STORED` для `.tipa`, настраиваемое сжатие `ZIP_DEFLATED` для `.ipa`) и автоматические настройки entitlements.
- Итоговый файл получает расширение `.tipa` и сохраняется в `Patched_ipa`.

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
        │  имя (с локализацией) · версия · сборка · Bundle ID          │
        │  формат (IPA/TIPA) · иконка (5 методов) · мульти-твики       │
        │  удаление твиков · Mach-O (ASLR 32b / Strip+appex / Ad-Hoc)  │
        │  entitlements · расширенные патчи (Plist + LC_BUILD_VERSION) │
        │  Hex/Браузер/ARM64/Demangler/Recon/XREFs/BinaryView/CFG/HTML │
        │  ФМ + SQLite · прореживание бинарника · субстрат · бэкапы    │
        └──────────────────────────────────────────────────────────────┘
                               │
        ┌───────────────┬──────────────┬───────────────┬────────────────┬──────────────┬──────────────┐
        ▼               ▼              ▼               ▼                ▼              ▼              ▼
  Bundle ID /      Мульти-инъекция  Замена иконки   Entitlements &   Расширенные     ARM64 RE &     Файловый
  версия            · проверка       (5 методов)     Mach-O патчи     патчи          Hex патчер     менеджер и
  · Info.plist        dylib-заголов. · маскировка     · Team ID / из  · lower iOS    · Браузер папок  базы данных
  · appex/Watch     · выбор cmd_type   Assets.car       бинарника       (+ Mach-O)   · HEX/маски    · навигация
  · опц. глубокий     & целевых        (BOM-индекс)   · ASLR (32-bit) · remove       · VA/Offset    · plist/JSON
    патч бинарников   .appex         · loose-иконки   · Strip main,    PlugIns/Watch· ARM64 патчи  · SQLite
  · локализация     · LC_LOAD/WEAK/  · автоинкремент    .appex, все    URL/white    · Дизасм/XREFs · Mach-O Tools
    InfoPlist.strings REEXPORT/UPWARD  CFBundleVersion · Ad-Hoc (SHA256 icon fix    · C++/Swift 5    (1–11)
                                                        XML + DER)                   · Micro-IL /
                                                                                       Pseudo-C /
                                                                                       HTML-вкладки
                               │
                               ▼
                Очистка подписи, мусора и артефактов чужих подписей
              _CodeSignature · SC_Info · embedded.mobileprovision
           CodeResources · Library · Applications · DEBIAN · SignedByEsign
                               │
                               ▼
       (Для .tipa опционально) Ad-Hoc подпись (XML + DER) всех Mach-O в .app
                               │
                               ▼
              Упаковка → Имя_v1.0_tweaked_icon_patched.ipa/.tipa
                               │
                               ▼
     (опционально) Share Sheet → SideStore / AltStore / TrollStore
                               │
                               ▼
        Автоочистка: Temp_ipa/ (или ./tmp) и undo_log.json
```

-----

## 🗂 Структура проекта

```text
ipa_patcher/
├── main.py                 # Главный оркестратор и интерактивное меню (1–21, вкл. пакетный strip .appex/Mach-O)
├── web_transfer.py         # Защищённый Wi-Fi веб-сервер передачи файлов (PIN, бан-лист)
├── utils.py                # Консольные утилиты, цветной вывод, логирование, проверка свободного места
├── i18n.py                 # Менеджер интернационализации (автоопределение локали, конфиг, переводы)
├── assets/                 # Постоянное хранилище субстратов (libsubstrate.dylib, libellekit.dylib, свои .dylib)
├── locales/                # Файлы локализации (модульные JSON-словари для RU/EN)
│   ├── en.json             # Базовые общие строки (EN)
│   ├── ru.json             # Базовые общие строки (RU)
│   ├── en_core.json        # Ядро, entitlements, подпись, иконки (EN)
│   ├── ru_core.json        # Ядро, entitlements, подпись, иконки (RU)
│   ├── en_explorer.json    # Файловый менеджер и базы данных SQLite (EN)
│   ├── ru_explorer.json    # Файловый менеджер и базы данных SQLite (RU)
│   ├── en_hex.json         # Hex-патчер, ARM64-дизассемблер, Recon, XREFs, утилиты IPA (EN)
│   ├── ru_hex.json         # Hex-патчер, ARM64-дизассемблер, Recon, XREFs, утилиты IPA (RU)
│   ├── ru_web.json         # Web Transfer (RU)
│   └── en_web.json         # Web Transfer (EN)
│
├── core/                   # ЯДРО — вся логика модификации IPA/TIPA
│   ├── __init__.py
│   ├── constants.py        # Константы Mach-O (MH_PIE, DYLIB_CMD_TYPES, LC_*, FAT64), лимиты, VERSION
│   ├── macho.py            # Парсер Mach-O/FAT64, LOAD/WEAK/REEXPORT/UPWARD, RPATH, ASLR (32-bit guard), Strip,
│   │                       patch_min_os_version (LC_BUILD_VERSION), Ad-Hoc подпись (XML + ASN.1 DER)
│   ├── substrate.py        # Перелинковка зависимостей Substrate/ElleKit на sb.dylib, проверка опасных вызовов
│   ├── tweak_injector.py   # Мульти-инжектор твиков, распаковщик deb/ar/tar, выбор .appex, резолвер зависимостей
│   ├── tweak_remover.py    # Глубокий анализ и удаление внедрённых твиков
│   ├── zstd_lite.py        # Автономный Pure-Python декодер Zstandard (FSE, Хаффман, XXH64)
│   ├── plist_editor.py     # Безопасное чтение/запись bplist и xml-plist, обновление локализованных InfoPlist.strings
│   ├── entitlements.py     # Генератор entitlements.plist (включая TrollStore-флаги), парсер mobileprovision, извлечение прав из бинарника
│   ├── advanced_patches.py # Понижение iOS (Plist + Mach-O), удаление плагинов, Watch и URL-схем
│   ├── patch_strings.py    # In-place патчер бинарных C-строк через mmap
│   ├── signature.py        # Удаление старых подписей и чужих артефактов, Share Sheet
│   └── ipa_utils.py        # Потоковая распаковка/упаковка IPA/TIPA, мульти-пикер твиков и мобильные селекторы
│
├── file_explorer/          # ФАЙЛОВЫЙ МЕНЕДЖЕР И БАЗЫ ДАННЫХ
│   ├── __init__.py
│   ├── browser.py          # Навигация по папкам .app, поиск файлов, фиксация изменений
│   ├── file_actions.py     # Редактор текста/JSON, вызов редактора SQLite и Hex-патчера, редактор Pythonista, бэкапы
│   ├── sqlite_tools.py     # Интерактивный редактор баз данных SQLite (.db, .sqlite, .sqlite3, sqlite_master)
│   ├── macho_tools.py      # Mach-O Tools (1–11): зависимости, WEAK, LC_RPATH, ASLR (32-bit), Strip, Ad-Hoc, автооткат
│   ├── plist_tools.py      # Интерактивный редактор ключей plist
│   ├── text_viewer.py      # Детектор текста/бинарников и Hex-просмотрщик
│   ├── backups.py          # Локальные бэкапы с возможностью отката и автооткатом повреждённых файлов
│   ├── utils.py            # Утилиты файлового менеджера, форматирование размеров
│   └── types.py            # Типы данных (BackupInfo, FileInfo, ChangeSummary)
│
├── hex_patcher/            # HEX-ПАТЧЕР, ARM64 РЕВЕРС-ИНЖИНИРИНГ И BINARYVIEW API
│   ├── __init__.py
│   ├── interactive.py      # Мобильный CLI: браузер папок и поиск (15 → 3), контекст, замена строк,
│   │                       VA калькулятор, ARM64-патчи, просмотр дизассемблера, Recon, XREFs, REPL и плагины
│   ├── json_patcher.py     # Экспорт и импорт патчей в JSON
│   ├── JSON_Patches/       # Папка с сохранёнными JSON-патчами
│   │
│   ├── core/               # Движок поиска с масками, журнал транзакций (undo)
│   │   ├── __init__.py
│   │   ├── engine.py       # Движок патчинга
│   │   ├── exceptions.py   # Исключения
│   │   └── types.py        # Типы данных (PatchType, SearchMode, MachOInfo)
│   │
│   ├── analyzers/          # Анализаторы
│   │   ├── __init__.py
│   │   ├── macho.py        # Анализ Mach-O: VA ↔ Offset, LC_SYMTAB, __stubs/__got (Chained Fixups & dyld_info),
│   │   │                   __objc_classlist (классы/методы/ivars), __objc_methname, __swift5_types, CSTR, XREFs
│   │   ├── arm64_disasm.py # Pure-Python дизассемблер ARM64 (AArch64) и arm64e (FP/SIMD, CCMP, PAC, TLS)
│   │   ├── demangler.py    # Улучшенный Pure-Python деманглер C++ (_CppParser) и Swift 5 (_SwiftParser)
│   │   └── search.py       # Поиск с масками (MaskSearcher)
│   │
│   ├── scripting/          # Скриптинг, декомпилятор и движок анализа (Mini Binary Ninja)
│   │   ├── __init__.py
│   │   ├── binary_view.py  # BinaryView (.bndb кэш, резолвер @selector(...)), Function, BasicBlock,
│   │   │                   AppBundle, ARM64-ассемблер (asm/patch_asm), Python-консоль и запуск .py-плагинов
│   │   └── decompiler.py   # SSA MicroDecompiler (защита внутренних B, передача FP-структур, Micro-IL,
│   │                       Pseudo-C, интерактивный HTML/SVG-просмотрщик с вкладками Graph/Pseudo-C)
│   │
│   ├── managers/           # Менеджеры
│   │   ├── __init__.py
│   │   ├── backup.py       # Бэкапы hex-патчера
│   │   └── undo.py         # Откат изменений (undo_log.json)
│   │
│   └── utils/              # Утилиты
│       ├── __init__.py
│       └── hex_utils.py    # Парсинг и конвертация HEX, ниббл-маски
│
└── icon_tools/             # РАБОТА С ИКОНКАМИ
    ├── __init__.py
    ├── icon_manager.py     # Гибридный пайплайн замены иконки
    ├── icon_analyzer.py    # Анализ иконок, автоинкремент сборки
    ├── icon_generator.py   # Генератор сетки разрешений под iPhone и iPad
    └── boms_editor.py      # In-place маскирование токенов B-дерева Assets.car
```

Рабочее пространство `~/Documents/IPA_Workspace/`:
- `Patched_ipa/` — собранные `.ipa`/`.tipa` и журнал `changelog.json`
- `Backups/` — резервные копии бинарников и `Backups_info_plist/`
- `Logs_patcher/` — `patcher.log`
- `Scripts/` — пользовательские `.py`-плагины для `BinaryView`
- `BNDB_Cache/` — SQLite-кэш анализа `.bndb` (символы, строки `METH`, типы, пользовательские имена и комментарии)
- `Temp_ipa/` — временная папка распаковки в Pythonista (удаляется при выходе; на других платформах используется `./tmp`)
- `config.json` — сохранённый язык интерфейса

Дополнительные папки `web_transfer.py`:
- `~/Documents/IPA_Patcher_Files/` — файлы, загруженные по Wi-Fi
- `~/Documents/IPA_Patcher_Logs/` — `web_transfer.log`, `audit.log`, `blacklist.json`

-----

## 🚀 Установка

### 📱 iPhone / iPad — Pythonista 3

1. Установи [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) из App Store.
2. Скопируй все файлы проекта (включая папки `core/`, `file_explorer/`, `hex_patcher/`, `icon_tools/`, `locales/` и `assets/`) в **Pythonista → Documents**.
3. Открой `main.py` и нажми ▶ **Run** (для передачи файлов по Wi-Fi можно запустить `web_transfer.py`). Внешние модули не требуются.

### 📱 iPhone / iPad — a-Shell mini

1. Установи [a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943) из App Store.
2. Открой a-Shell mini и перейди в папку Documents: `cd ~/Documents`.
3. Скопируй все файлы проекта в эту папку.
4. Перейди в папку проекта и запусти скрипт:

```bash
cd ipa_patcher
python3 main.py
```

### 🖥️ macOS / Linux / Windows — Python

```bash
git clone https://github.com/andreygirin144-netizen/IPA-Patcher-Lite.git
cd IPA-Patcher-Lite/ipa_patcher
pip install Pillow   # опционально, для качественного Lanczos-ресайза иконок
python3 main.py
```

> Если Pillow не установлен, скрипт автоматически переходит на прямое байтовое копирование иконок.
>
> Share Sheet (прямая установка через SideStore/AltStore/TrollStore) и встроенный просмотр CFG в `ui.WebView` доступны только в Pythonista на iOS/iPadOS. На остальных платформах скрипт сохраняет готовые файлы (`.ipa`, `.tipa`, `*_cfg.html`) на диск.

-----

## 🕹 Использование

### Pythonista 3 (iOS/iPadOS)

1. Открой `main.py` в Pythonista и нажми **▶ Run**.
2. Выбери `.ipa` или `.tipa` через системный файловый пикер.
3. Пройдись по пунктам меню (имя, версия, иконка, файловый шеринг, твики, удаление твиков, Mach-O патчи / Strip / Ad-Hoc, entitlements, расширенные патчи, Hex-патчер / ARM64-дизассемблер / `BinaryView`, файловый менеджер и базы данных и т.д.).
4. Выбери **9 — Применить изменения и собрать IPA/TIPA**, подтверди сводку изменений.
5. Готовый файл появится в `~/Documents/IPA_Workspace/Patched_ipa/`.
6. Для `.tipa` скрипт предложит выполнить Ad-Hoc подпись всех бинарников и затем установку через TrollStore; для `.ipa` — через SideStore/AltStore.

### a-Shell mini (iOS/iPadOS)

1. Открой a-Shell mini, перейди в папку с проектом и запусти `python3 main.py`.
2. Заранее скопируй `.ipa` / `.tipa` (и другие нужные файлы — иконки, твики) в папку `~/Documents/tmp` (в Файлах: **На iPhone ▸ a-Shell ▸ tmp**), `~/Documents/IPA_Patcher_Files/` (от `web_transfer.py`) или в рабочую временную папку `Temp_ipa/` / `./tmp` — скрипт покажет их пронумерованным списком. Либо введи полный путь вручную.
3. Пройди по пунктам меню, используя цифровые клавиши и ввод.
4. Готовый файл сохранится в `~/Documents/IPA_Workspace/Patched_ipa/`.

> Поиск входных пакетов приоритетно идёт в доступной пользователю папке `~/Documents/tmp` и `~/Documents/IPA_Patcher_Files`, что исключает ошибки доступа к системной `/tmp`.

### macOS / Linux / Windows

```bash
python3 main.py
# → введи путь к .ipa или .tipa файлу (или выбери из списка найденных)
# → пройди интерактивное меню
# → результат сохранится в ~/Documents/IPA_Workspace/Patched_ipa/
```

Логи всех операций пишутся в `~/Documents/IPA_Workspace/Logs_patcher/patcher.log`.

-----

## 📋 Меню редактирования

```text
=================================================
      IPA PATCHER LITE - Интерактивное меню
=================================================
1. Изменить имя приложения
2. Изменить версию
3. Изменить номер сборки
4. Изменить Bundle ID
5. Включить файловый шеринг
6. Заменить иконку
7. Инъекция твиков (.dylib, .zip, .deb, .tar, .lzma, .xz, .zst)
8. Файловый менеджер (просмотр/редактирование файлов .app)
9. Применить изменения и собрать IPA/TIPA
10. Тип пути: @executable_path / @rpath / @loader_path
11. Субстрат: [Авто / Выбор из assets / Без субстрата]
12. Расширенное редактирование Info.plist (JSON)
13. Настроить права (Entitlements)
14. Расширенные патчи (понижение iOS, удаление плагинов и ограничений)
15. Hex патчер (замена строк/HEX, ARM64 RE, BinaryView)
16. Прореживание бинарника (удаление 32-битных архитектур)
17. Восстановить из резервных копий (Info.plist + бинарники)
18. Язык / Language: [RU / EN]
19. Формат сборки: [IPA / TIPA (TrollStore)]
20. Глубокий анализ и удаление твиков
21. Mach-O патчи (удаление ASLR / strip подписи / Ad-Hoc)
0. Выход без сохранения
```

| № | Пункт | Что делает |
| :--- | :--- | :--- |
| 1 | Имя приложения | Меняет `CFBundleDisplayName` и `CFBundleName` + опциональное обновление локализованных имён в `*.lproj/InfoPlist.strings` |
| 2 | Версия | Меняет `CFBundleShortVersionString`; на выбор — безопасная замена (только `Info.plist`) или глубокая (во всех файлах пакета) |
| 3 | Номер сборки | Меняет `CFBundleVersion` |
| 4 | Bundle ID | Меняет `CFBundleIdentifier` каскадно (основной `Info.plist`, `PlugIns/*.appex`, `Watch/*.app`); аналогично версии — безопасный или глубокий режим |
| 5 | Файловый шеринг | Выбор из 3 режимов: старый, современный, гибридный |
| 6 | Замена иконки | Подменю из 5 методов замены |
| 7 | Инъекция твиков | Проверяет шифрование → **мульти-выбор файлов** (`.dylib`/`.deb`/`.zst`/архивы) → выбор пути, **типа команды** (`LOAD`/`WEAK`/`REEXPORT`/`UPWARD`) и **целей `.appex`** → инъекция |
| 8 | Файловый менеджер | Интерактивный просмотр и редактирование файлов `.app`, работа с Mach-O (1–11), plist/JSON, встроенный редактор баз данных SQLite, бэкапы |
| 9 | Применить изменения и собрать IPA/TIPA | Показывает полную сводку (старое → новое) и текущую версию сборки, запускает упаковку в нужном формате (для `.tipa` предлагает Ad-Hoc подпись) |
| 10 | Тип пути | Переключает `@executable_path` / `@rpath` / `@loader_path` для инъектируемых библиотек |
| 11 | Субстрат | Менеджер субстратов: **авто**, **выбор из `assets/`**, **импорт своего субстрата / ElleKit** (`i`), **без субстрата** (`n`), **удаление `sb.dylib`** (`d`) |
| 12 | Расширенное редактирование (JSON) | Выгружает весь `Info.plist` в JSON, позволяет править его целиком и применяет обратно (отслеживая изменения Bundle ID, версии, имени, сборки и `MinimumOSVersion`) |
| 13 | Настроить права (Entitlements) | Генерирует `entitlements.plist` с учётом типа Apple ID (Free / Paid), JIT, TrollStore-флагов для `.tipa` и автоизвлечением прав из `LC_CODE_SIGNATURE` |
| 14 | Расширенные патчи | Понижение iOS (**Info.plist + Mach-O `LC_BUILD_VERSION`**), снятие ограничений по устройствам, удаление Plugins/Watch/URL-схем, фикс белой иконки |
| 15 | Hex патчер | Встроенный Hex-редактор: **браузер папок и поиск (`3`)**, поиск/замена HEX/строк/масок, дамп, семантические карточки, калькулятор `VA ↔ Offset`, ARM64-пресеты, **расширенный ARM64-дизассемблер**, **деманглер C++/Swift 5**, **Recon**, **XREFs (`@selector(...)`)**, **Python-консоль `BinaryView` (`.bndb` кэш / `Micro-IL` / HTML-просмотрщик с вкладками `Graph`+`Pseudo-C` / ARM64-ассемблер)** и **плагины** |
| 16 | Прореживание бинарника | Удаляет ARMv7/v7s из FAT/FAT64-бинарника, оставляя ARM64/ARM64e |
| 17 | Восстановление из резервных копий | Восстанавливает `Info.plist` и бинарники из бэкапов |
| 18 | Язык / Language | Мгновенное переключение интерфейса между русским и английским языками |
| 19 | Формат сборки | Переключение между обычным `.ipa` и пакетом `.tipa` (TrollStore) «на лету» |
| 20 | Глубокий анализ и удаление твиков | Сканирует бинарники на хуки, позволяет выборочно удалить внедрённые твики, orphan-субстраты и сопутствующие файлы |
| 21 | Mach-O патчи | Показывает статус главного бинарника **и количество подписанных `.appex` и прочих Mach-O**: **удаление ASLR (`MH_PIE`, только 32-bit)**, **Strip подписи (`LC_CODE_SIGNATURE`) у главного бинарника, только `.appex` или всех Mach-O внутри `.app`**, **Ad-Hoc подпись (XML + DER entitlements)** по главному бинарнику или всему `.app` |
| 0 | Выход без сохранения | Завершает работу без изменений (при наличии изменений выводит сводку и запрашивает подтверждение) |

Перед сборкой скрипт всегда показывает **полную сводку изменений** и запрашивает финальное подтверждение.

-----

## 📁 Файловый шеринг: 3 режима

Пункт `5` открывает выбор из трёх стратегий:

| № | Режим | Что включается |
| :--- | :--- | :--- |
| 1 | **Старый** | Только `UIFileSharingEnabled` — классический доступ к папке `Documents` приложения через iTunes/Finder |
| 2 | **Современный (iOS 14+)** | Только `LSSupportsOpeningDocumentsInPlace` — открытие документов на месте через приложение «Файлы» |
| 3 | **Гибридный (рекомендуется)** | Оба ключа одновременно — максимальная совместимость со старыми и новыми версиями iOS |

Независимо от режима всегда дополнительно включается `UISupportsDocumentBrowser`, который делает папку приложения видимой в системном браузере файлов — без этого ключа приложение может не отображаться в списке «На iPhone» даже с включённым шерингом.

При выборе конкретного режима «лишний» ключ из другого режима удаляется из `Info.plist`, если он там был, — переключение между режимами при повторном патче происходит чисто, без накопления неиспользуемых ключей.

-----

## 🖼️ Замена иконки: 5 методов

Пункт `6` открывает выбор из пяти стратегий (`icon_tools/icon_manager.py`, `icon_generator.py`, `boms_editor.py`). Поддерживаются только PNG-файлы в качестве источника.

| № | Метод | Что происходит |
| :--- | :--- | :--- |
| 1 | **Гибридный (рекомендуется)** | Последовательно: обработка всех бандлов (главный + `.appex` / `Watch` / виджеты) → стандартная файловая замена существующих иконок → маскировка токенов в `Assets.car` → legacy loose-метод с очисткой современных ключей `CFBundleIcons`. `Assets.car` остаётся на месте — приложение не падает из-за отсутствующих ресурсов |
| 2 | **Только маскировка Assets.car** | Патчит только бинарный BOM-индекс (`patch_boms_icon`), без замены файлов иконок — самый безопасный, но менее надёжный способ заставить iOS не использовать кэш |
| 3 | **Только loose-иконки** | Генерирует полный набор PNG нужных размеров (`generate_loose_icons`) и переписывает `CFBundleIcons*` / `CFBundleIconFiles` в `Info.plist`, чтобы iOS брала иконки из файлов, а не из `Assets.car` |
| 4 | **Только стандартная замена** | Ищет существующие файлы иконок по именам из `Info.plist` и подменяет их напрямую (`replace_icon_standard`) |
| 5 | **Удалить Assets.car** | ⚠️ Требует отдельного подтверждения — на iOS/iPadOS 15+ приложение может крашиться при запуске без `Assets.car` |

**Как работает анализ (`icon_tools/icon_analyzer.py`):**

- Извлекает имена иконок из `CFBundleIcons`, `CFBundleIcons~ipad`, легаси `CFBundleIconFiles` и `CFBundleIconName`.
- Строит полный список возможных вариантов имён (`@2x` / `@3x`, `~iphone` / `~ipad`, стандартные `AppIcon*` / `Icon*`, `iTunesArtwork`) и сканирует директорию `.app` на совпадения regex-паттерном.
- При наличии **Pillow** — ресайзит источник под нужный размер (LANCZOS/ANTIALIAS в зависимости от версии) и квантует мелкие иконки (≤40×40) до 128 цветов; без Pillow — прямое копирование оригинала без ресайза и без ошибки.
- После успешной замены **автоматически увеличивает `CFBundleVersion`** на 1 (`increment_bundle_version`), чтобы SpringBoard сбросил кэш иконок.

**Маскировка Assets.car (`icon_tools/boms_editor.py`):**

Файл `Assets.car` — это `BOMStore`-контейнер (Bill of Materials), внутри которого находятся индексные ключи вида `CFBundleIconFiles`, `AppIcon-` и т.д. Модуль ищет эти ключи побайтово (включая имена из `Info.plist`) и заменяет их на строки **той же длины** (`XFBundleIconFiles`, `XppIcon-`, `Jcon*` и т.п.), не трогая остальную структуру файла. Это «отключает» привязку системы к закэшированным иконкам внутри `Assets.car`, не удаляя сам файл и не ломая остальные ресурсы (шрифты, изображения интерфейса и т.д.).

-----

## 💉 Инъекция твиков подробно

### Поддерживаемые форматы и мульти-инъекция

В пункте `7` работает функция `pick_tweak_files()`, позволяющая выбрать за один проход **как один файл, так и сразу несколько пакетов** (например, основной твик `.deb` + библиотеку-зависимость `.deb`/`.dylib`). В консоли поддерживаются номера через пробел (`1 3`), диапазоны (`1-3`) и `all`; в Pythonista — диалог с добавлением следующих файлов.

| Формат | Обработка |
| :--- | :--- |
| `.dylib` | Проверяются заголовки Mach-O (`verify_dylib_headers`): magic-число, разрядность, наличие ARM64/ARM64e-среза; 32-битные файлы отклоняются; при неудачной проверке запрашивается подтверждение «на свой риск». Инъекция выполняется сразу, без архивации |
| `.zip` | Распаковывается стандартным `zipfile` с фильтрацией путей на traversal и безопасным восстановлением симлинков; если внутри одна папка — она становится корнем поиска |
| `.deb` | Встроенный парсер `ar` (на macOS/Linux — через утилиту `ar`, на iOS/Windows — чистый Python). Затем рекурсивно извлекаются `control.tar.*` и `data.tar.{gz,xz,lzma,zst}` |
| `.tar`, `.tgz`, `.gz`, `.xz`, `.lzma`, `.zst` | Через `tarfile` с проверкой путей и корректным разрешением символических ссылок; `.zst` — через `zstd_lite.py`; на iOS для `.xz`/`.lzma` при отсутствии `_lzma` используется фолбэк через `libarchive.2.dylib` |

### Выбор типа команды загрузки и целей среди `.appex`

* **Тип Mach-O команды (`cmd_type`):** прямо перед инъекцией можно выбрать нужный тип:
  1. `LC_LOAD_DYLIB` — стандартная обязательная загрузка (по умолчанию).
  2. `LC_LOAD_WEAK_DYLIB` — слабая загрузка (приложение не упадёт на старте, если библиотека не будет найдена).
  3. `LC_REEXPORT_DYLIB` — реэкспорт символов.
  4. `LC_LOAD_UPWARD_DYLIB` — upward-зависимость.
* **Выборочная инъекция в расширения (`PlugIns/*.appex`):** если у приложения есть расширения (виджеты, NotificationService и т. д.), скрипт спрашивает:
  1. Только в основной бинарник (рекомендуется для стабильности, чтобы тяжёлые твики не падали в лимите памяти виджетов/уведомлений).
  2. В основной бинарник + во все `.appex`.
  3. Выбрать конкретные `.appex` вручную по номерам.

### Что и как ищется внутри архивов

1. **`Library/MobileSubstrate/DynamicLibraries/`** (и `var/jb/Library/MobileSubstrate/DynamicLibraries/`) — основной путь поиска `.dylib`; корректно разрешает симлинки, если найдена ссылка вместо файла.
2. Если такой папки нет — поиск `.dylib` идёт рекурсивно по всему архиву (включая rootless-пути `var/jb/usr/lib/`, `usr/lib/`, `opt/tweak/`, `Frameworks/` и ElleKit).
3. **`Library/Frameworks/*.framework`** (и `var/jb/Library/Frameworks/`) копируются целиком (с fallback-поском по всему дереву).
4. Для `.deb` дополнительно разбирается `DEBIAN/control` — из поля `Depends:` резолвятся зависимости (сначала как `.dylib`, потом как `.framework`) и подтягиваются, если найдены в архиве.
5. Любые `*.bundle`-директории из `Application Support`, `DynamicLibraries` и `PreferenceBundles` копируются в `Frameworks/` как есть (ресурсы твика).
6. Папки `Applications/`, `DEBIAN/` и `var/jb/Applications/` удаляются как непригодные для пользовательского приложения.
7. Все найденные `.dylib` и `.framework` из нескольких выбранных архивов дедуплицируются по имени и вшиваются за один общий проход.

### Пайплайн инъекции

1. **Проверка шифрования** — читается `cryptid` в `LC_ENCRYPTION_INFO(_64)`; если приложение зашифровано (FairPlay), инъекция блокируется.
2. Проверка, что главный исполняемый файл (`CFBundleExecutable`) — валидный Mach-O с поддерживаемой архитектурой (ARM64/ARM64e; чистый ARMv7/v7s отклоняется).
3. Если бинарник FAT — он автоматически утоньшается до arm64-среза (`thin_binary_to_arm64`).
4. Создаётся `Frameworks/`, туда копируются найденные `.dylib` / `.framework` / `.bundle` из всех выбранных твиков; для каждого файла проверяются подозрительные системные вызовы и патчатся пути к CydiaSubstrate на `sb.dylib`.
5. Суммарно оценивается количество модулей по всем пакетам (`count_modules_in_tweak`) и заранее проверяется, хватит ли места в заголовке Mach-O под нужные load-команды (`check_header_space`).
6. В главный бинарник добавляются `LC_RPATH` для `@executable_path/` и `@executable_path/Frameworks/`.
7. Если субстрат включён — `libsubstrate.dylib` / `libellekit.dylib` (или выбранный вручную файл) копируется как `sb.dylib` в корень `.app`, в бинарник добавляется команда загрузки (`WEAK`, если выбран слабый режим, иначе `LC_LOAD_DYLIB`).
8. Во всех скопированных Mach-O файлах побайтово патчатся старые пути (`/Library/MobileSubstrate/DynamicLibraries/`, `/var/jb/Library/MobileSubstrate/DynamicLibraries/`, пути к фреймворкам) на новые (`@executable_path/...`, `@rpath/...` или `@loader_path/...`, в зависимости от режима) с сохранением 8-байтного выравнивания структур.
9. Для каждого `.dylib` и `.framework` в главный бинарник и выбранные `PlugIns/*.appex` добавляется load-команда выбранного типа (`cmd_type`), а в выбранные `.appex` также копируются твики и `sb.dylib`.
10. Если ни одна инъекция не удалась (не хватило места в заголовке) — операция считается неуспешной, и пользователю сообщается об этом.

-----

## 🧹 Глубокое удаление внедрённых твиков

Пункт меню `20` (`core/tweak_remover.py`) — обратная операция к инъекции: позволяет «очистить» ранее пропатченный пакет или убрать чужие твики.

- **Сканирование** всех Mach-O бинарников (`.app` и `.appex`) на наличие загруженных `.dylib`, unreferenced orphan-библиотек и хук-сигнатур (`MSHookFunction`, `MSHookMessageEx`, `DobbyHook`, `substitute_hook_functions`, `EKHook`, `LHHookFunctions`, `rebind_symbols`).
- **Безопасное удаление load-команд (Ordinal-aware):** команды в конце списка вырезаются полностью, а команды в середине списка переводятся в `LC_LOAD_WEAK_DYLIB`, чтобы не сдвинулись порядковые индексы оставшихся библиотек в `dyld`.
- **Подчистка orphan-субстратов** (`sb.dylib`, `libsubstrate.dylib`, `libellekit.dylib`), если они больше не используются ни одним бинарником.
- **Автоматическое удаление** связанных `.bundle` и `.plist` ресурсов (с созданием бэкапов перед изменением бинарников).

-----

## 🔬 Mach-O патчи: ASLR, Strip и Ad-Hoc подпись (mini-ldid)

Пункт меню `21` (а также пункты `9`, `10`, `11` внутри `Mach-O Tools` в файловом менеджере) закрывает низкоуровневые операции уровня `optool` и `ldid` прямо на устройстве без компиляции:

1. **Удаление ASLR (`remove_aslr`) с предохранителем 32-bit:**
   * Снимает бит `MH_PIE` (`0x00200000`) в заголовке Mach-O, отключая рандомизацию адресного пространства для отладки и анализа старых приложений.
   * **Предохранитель (`is_32bit_only`):** удаление ASLR принудительно **заблокировано для 64-bit и универсальных (FAT 32+64) бинарников** и работает только на чисто 32-битных бинарниках, так как на ARM64 `dyld` и ядро XNU отклоняют не-PIE исполняемые файлы.
2. **Strip подписи (`strip_code_signature`) — главный бинарник, `.appex` или весь `.app`:**
   * Удаляет команду `LC_CODE_SIGNATURE` из load-команд, проверяет, что за смещением подписи `sig_dataoff` не лежат таблицы `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_DYLD_INFO`, `LC_DYLD_CHAINED_FIXUPS` или `LC_FUNCTION_STARTS`, безопасно усекает файл, обновляет `filesize` / `vmsize` сегмента `__LINKEDIT` и пересобирает заголовки `FAT`/`FAT64` с нужным выравниванием.
   * **Встроенные Mach-O / `.appex`:** пункт `21` сканирует весь `.app` (пропуская симлинки и дедуплицируя по `os.path.realpath`), показывает количество подписанных расширений `.appex` и прочих Mach-O, а в опциях **`2 (Strip)`** и **`3 (ASLR + Strip)`** — даже если подпись главного бинарника уже снята — предлагает выбрать:
     * `1)` только расширения `.appex`;
     * `2)` все Mach-O внутри `.app` (`.appex` + `.dylib` + `.framework` + встроенные CLI-утилиты);
     * `0)` пропустить.
   * Перед изменением создаёт отдельные бэкапы в `BACKUP_DIR` и выводит предупреждение по каждому файлу, с которого не удалось снять подпись.
3. **Встроенная Ad-Hoc подпись (`adhoc_sign_binary`):**
   * Полноценный **mini-ldid на чистом Python**: сначала аккуратно сбрасывает старую подпись, выравнивает срез по 16 байт, добавляет/обновляет `LC_CODE_SIGNATURE` и `__LINKEDIT` (выравнивание `vmsize` под 16 КБ / `0x4000` для ARM64), а затем считает постраничные **SHA-256** хеши (страницы по 4 КБ) и упаковывает `CS_SuperBlob` с `CS_CodeDirectory` (версия `0x20400`, флаг `CS_ADHOC = 0x2`, `execSegBase`/`execSegLimit`/`execSegFlags`).
   * **Двойные entitlements (XML + ASN.1 DER):** если в `.app` есть `entitlements.plist` (или права уже вшиты в бинарник при `preserve_entitlements=True`), они автоматически записываются сразу в два слота:
     * Слот `-5` (`0xFADE7171`) — классический XML plist.
     * Слот `-7` (`0xFADE7172`) — бинарный **ASN.1 DER** контейнер (`0x70` / `0xB0` с сортировкой ключей), который ожидают современные версии iOS 15–18.
   * Пункт `21 → 4` выполняет пакетное Ad-Hoc подписание всех `.dylib`, `.framework` и `.appex` внутри `.app` с пропуском симлинков и дедупликацией по `realpath`, чтобы бинарники фреймворков не подписывались дважды.

-----

## 🗜️ Zstandard и распаковка архивов

Скрипт готов к современным Rootless-пакетам:

- **Распаковка `.deb`** — встроенный парсер формата `ar` вскрывает пакет без сторонних утилит.
- **Поддержка `.zst`** — `core/zstd_lite.py` распаковывает `data.tar.zst` и `control.tar.zst` на чистом Python (полная реализация RFC 8878: FSE, Хаффман, словари и проверка `XXH64` со скользящим окном памяти), без внешних процессов. Это решает проблему блокировки `subprocess` в iOS-песочницах.
- **Системный libarchive** — на iOS/iPadOS для форматов LZMA и XZ при отсутствии `_lzma` задействуется нативная `/usr/lib/libarchive.2.dylib` через `ctypes`.
- **Защита Zip Slip** — все пути проверяются на выход за пределы целевой директории (через `realpath` и проверку границ по `os.sep`), символические ссылки разрешаются безопасно.

-----

## 🧩 Менеджер субстратов: свой субстрат и ElleKit

В версии 1.1.6+ удалены устаревшие и несовместимые с песочницей субстраты (libhooker, roothide, TweakInject, pspawn), создававшие мусорные зависимости в бинарниках. При этом архитектура открыта не только под **ElleKit** / **Jailed Substrate**, но и под **тестирование любых собственных субстратов**.

**Пункт меню 11 (Управление субстратами):**

- Автоматически сканирует папку `assets/` и выводит список всех сохранённых `.dylib` библиотек с выбором по номеру.
- **Опция `i` (Импорт):** принимает любой `.dylib`, `.deb`, `.zip` или `.zst` (например, `ellekit.deb`, `libellekit.dylib` или ваш собственный кастомный хук-движок), распаковывает архив с разрешением симлинков, даёт выбрать нужную `.dylib` (если их несколько), сохраняет её в `assets/` и сразу устанавливает в `.app` как **`sb.dylib`**.
- **Опция `n` (Без субстрата):** отключает субстрат — необходимо для современных автономных модов вроде YTLite или BHTwitter.
- **Опция `d` (Удаление):** удаляет установленный `sb.dylib` из `.app`.

**Автоадаптация и предохранители:**

- При инъекции твиков (`core/substrate.py`) пути `CydiaSubstrate`, `libsubstrate.dylib` и `libellekit.dylib` (rootful и `/var/jb/...`) автоматически переписываются на `@executable_path/sb.dylib` — твик начинает работать поверх того субстрата, который выбран у тебя в `sb.dylib`.
- Если в приложении уже есть `sb.dylib`, скрипт предупреждает об этом перед заменой и запрашивает подтверждение.
- При переключении в режим «Без субстрата» скрипт предлагает удалить старый `sb.dylib` из приложения, гарантируя чистоту бинарника.

-----

## 🔐 Entitlements

Пункт меню `13` генерирует `entitlements.plist` в директории `.app`:

- **Team ID** автоматически извлекается из `embedded.mobileprovision` (поле `ApplicationIdentifierPrefix`) либо **вытягивается из самого бинарника** (`LC_CODE_SIGNATURE` → `extract_entitlements_from_binary`). Если ни провижн, ни бинарник не дали результата — используется заглушка `TEAMID12345` (будет заменена при переподписи).
- Всегда прописываются `application-identifier` и `com.apple.developer.team-identifier`.
- Удаляются потенциально проблемные ключи (`application-groups`, `associated-domains`, `ubiquity-kvstore-identifier`, `icloud-container-identifiers`), если они пришли из исходного пакета; обновляется `keychain-access-groups`.
- **Для любого аккаунта** можно включить:
  - `get-task-allow` — нужно для JIT / отладки твиков / эмуляторов.
  - Extended Virtual Memory (`com.apple.developer.kernel.extended-virtual-addressing`) — снятие лимитов ОЗУ для тяжёлых модов и игр.
- **Только для платного Apple ID ($99)** дополнительно доступны:
  - Push-уведомления (`aps-environment`).
  - Associated Domains (универсальные ссылки).
  - iCloud (`icloud-container-identifiers`, `icloud-services`).
- **Для `.tipa`** автоматически добавляются TrollStore-флаги:
  - `com.apple.developer.kernel.extended-virtual-addressing: true`
  - `com.apple.security.cs.allow-jit: true`
  - `com.apple.security.cs.allow-unsigned-executable-memory: true`
  - `com.apple.security.cs.disable-library-validation: true`
  - `get-task-allow: true`

-----

## 🛠️ Расширенные патчи

Пункт меню `14` реализован в `advanced_patches.py`. Перед применением скрипт сам определяет, какие патчи имеют смысл для конкретного пакета (`check_patch_availability`):

| Патч | Условие доступности | Эффект |
| :--- | :--- | :--- |
| Понижение iOS | Есть `MinimumOSVersion` | Меняет `MinimumOSVersion` в главном `Info.plist`, во всех `PlugIns/*.appex` **и обновляет `LC_BUILD_VERSION` / `LC_VERSION_MIN_IPHONEOS` во всех Mach-O бинарниках пакета** |
| Удаление ограничений по моделям | Есть `UISupportedDevices` | Удаляет ключ `UISupportedDevices` целиком |
| Удаление плагинов | Существует папка `PlugIns` | Полностью удаляет `PlugIns/` (полезно для бесплатных аккаунтов с лимитом на 3 App ID) |
| Удаление Apple Watch | Существует `Watch` или `WatchPlugIns` | Удаляет соответствующие директории |
| Удаление URL-схем | Есть `CFBundleURLTypes` | Удаляет ключ целиком — полезно при создании клонов приложения |
| Фикс белой иконки | Есть `CFBundleIcons`, `CFBundleIcons~ipad` или `CFBundleIconName` | Удаляет эти ключи, чтобы iOS подтянула иконку из файлов вместо `Assets.car` |

-----

## 🧬 Глубокая замена Bundle ID / версии

Помимо правки `Info.plist`, при смене Bundle ID или версии (пункты `2` и `4`, а также при правке через JSON-редактор и быстрый редактор plist) можно выбрать **глубокую замену**. Она реализована единой функцией `deep_patch_string_in_bundle`:

- Скрипт проходит по всем файлам `.app`, пропуская медиа, шрифты, скомпилированные сториборды (`.nib`, `.storyboardc`), `.car`, а также `Info.plist`, `entitlements.plist` и `embedded.mobileprovision`.
- Mach-O бинарники патчатся через `patch_strings.py` (безопасная побайтовая замена с `\x00`-паддингом через `mmap`, без сдвига файла); в лог выводится **точное число замен** в каждом файле.
- Обычные файлы (`.json`, `.xml`, `.js`, `.txt`, `.html`, `.css`, `.yaml`, `.plist`, `.strings`, файлы движков вроде `global-metadata.dat` в Unity) патчатся прямой заменой байтовой строки (без нулей для обычных текстовых конфигов); лимит размера файла — **200 МБ**.
- **Ограничение:** новое значение не должно быть длиннее старого в байтах UTF-8, иначе глубокая замена для бинарников и нетекстовых файлов пропускается (текстовые конфиги и `Info.plist` всё равно обновляются).
- Bundle ID дополнительно каскадно обновляется в `Info.plist` всех `PlugIns/*.appex` и `Watch/*.app`.

-----

## 🔧 Hex-патчер, ARM64-дизассемблер, Recon и XREFs

Пункт меню `15` открывает встроенный интерактивный Hex-редактор и ARM64 RE-инструментарий (`hex_patcher/`). Он позволяет искать, дизассемблировать и патчить байты, строки и ARM64-инструкции прямо на телефоне — без повторной сборки IPA и без внешнего компьютера.

Доступны все файлы внутри `.app` (основной бинарник, `Assets.car`, фреймворки и т.д.). Возможности:

- **Интерактивный браузер папок и поиск (`15 → 3. Другой файл`):** `_browse_app_files()` заменяет плоский список файлов на иерархическую навигацию по папкам в стиле `file_explorer`: показывает количество элементов в `[DIR]`, метки `[Mach-O]`, `[Text]` и `[Database]` с размерами, поддерживает рекурсивный поиск (`s`) по подстроке или glob-шаблону (`*.dylib`, `*.plist`, `SwiftTerm`), сброс результатов (`c`), переход к родительской папке (`..` / `0`), защиту `is_safe_path` и проверку битых симлинков (без циклических импортов, использует ключи локализации `fe_br_*`).
- **Мобильная сетка 16 байт** — адреса и hex-колонки оптимизированы под ширину экрана iPhone в a-Shell mini и не переносятся на новую строку.
- **Семантический карточный дамп** — сканирует файл на осмысленные ASCII-строки, отображает их карточками сразу с расчётом свободных нулевых байтов (`\x00`) в конце строки, поддерживает текстовый фильтр/поиск (`s`) и позволяет редактировать строки на месте.
- **Подсветка совпадений** — в Pythonista 3 вместо терминальных ANSI-кодов используется `console.set_color()`; в ANSI-терминалах — стандартные escape-последовательности. Совпадения подсвечиваются зелёным и в HEX, и в строке символов.
- **Просмотр дампа файла** — постраничная навигация с настраиваемым интервалом и количеством строк, переход по смещению (`o`), по HEX (`h`), по строкам (`g`), поиск и подсветка HEX внутри дампа (`f` / `c`); крупные файлы (>10 МБ) обрезаются до первых 10 МБ для быстрой навигации.
- **Поиск** HEX-последовательностей, точных строк и строк без учёта регистра, поддержка масок (`?`, `*`, `F?`, `?3` с оптимизацией через самый длинный фиксированный фрагмент в `MaskSearcher`); найденные смещения сохраняются и могут быть использованы для замены.
- **Отображение полного контекста** — парсер определяет границы всей C-строки вокруг найденного фрагмента и выводит `[Контекст текста]: "Полная фраза"`.
- **Умная замена строки целиком** — если найден короткий фрагмент длинной фразы, патчер предлагает отредактировать всю строку с автоматическим расчётом доступного пространства и добивкой нулями `\x00` (поддерживается и пакетное поочерёдное редактирование найденных строк целиком).
- **Поиск и замена** HEX или текста (с учётом и без учёта регистра) — пакетная замена всех совпадений или только выбранных номеров.
- **Редактирование по смещению** — замена байтов с конкретного адреса (hex или decimal) с предпросмотром текущих байтов и их ASCII-представления.
- **Калькулятор `VA ↔ Offset`** — перевод виртуального адреса (Virtual Address) в файловое смещение (File Offset) и обратно с учётом сегментов Mach-O (`MachOAnalyzer`).
- **Расширенный ARM64 Quick Patcher** — быстрые пресеты и генератор машинных кодов ARM64 (по `VA` или `Offset`):
  - `RET` (`C0 03 5F D6`), `NOP` (`1F 20 03 D5`)
  - `RETURN TRUE (1)`, `RETURN FALSE (0)`
  - `RETURN INT32` (`MOVZ/MOVN/MOVK W0 + RET`)
  - **`RETURN INT64`** (`MOVZ/MOVN/MOVK X0 + RET`)
  - **`RETURN FLOAT32`** / **`RETURN FLOAT64`** (`FMOV S0, W0 + RET` / `FMOV D0, X0 + RET`)
  - **`BRANCH B <target_VA>`** — автоматический расчёт относительного безусловного перехода `B imm26` на целевой `VA`.
- **Расширенный Pure-Python ARM64-дизассемблер (`arm64_disasm.py`):**
  - Базовые целочисленные инструкции AArch64 и управление потоком: `B`/`BL`/`B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ`/`BR`/`BLR`/`RET`/`RETAA`/`RETAB`, `ADRP`/`ADR`, `MOV`/`MOVZ`/`MOVN`/`MOVK`, логические immediate-маски (`AND`/`ORR`/`EOR`/`TST`), битовые поля (`SBFM`/`UBFM`/`BFM`, `LSL`/`LSR`/`ASR`, `UXTB`/`UXTH`/`SXTB`/`SXTH`/`SXTW`, `UBFX`/`SBFX`/`BFI`), `ADD`/`SUB`/`CMP`/`CMN`, `MUL`/`MNEG`/`MADD`/`MSUB`/`UDIV`/`SDIV`, `CSEL`/`CSINC`/`CSINV`/`CSNEG`/`CSET`/`CSETM`, `SVC`/`BRK`/`NOP`, пары `STP`/`LDP` — всё без `capstone` и внешних библиотек.
  - **Память FP/SIMD и non-temporal пары:** `LDUR`/`STUR` и пре/пост-индексные `LDR`/`STR` для `B`/`H`/`S`/`D`/`Q` (`0x3B200000`), загрузки с регистровым смещением и литералы, а также `LDNP`/`STNP` (GPR и FP).
  - **Скалярная FP-арифметика и конверсии:** `FMOV`, `FCMP`, `FADD`, `FSUB`, `FMUL`, `FDIV`, `FMAX`/`FMIN`, `FMAXNM`/`FMINNM`, `FNMUL`, `FABS`, `FNEG`, `FSQRT`, `FCVT`, `FRINTN`/`P`/`M`/`Z`/`A`/`X`/`I`, `FMADD`/`FMSUB`/`FNMADD`/`FNMSUB`, `FCSEL` и конверсии FP↔Int (`SCVTF`/`UCVTF`, `FCVTZS`/`FCVTZU`, `FCVTNS`/`NU`, `FCVTPS`/`PU`, `FCVTMS`/`MU`, `FCVTAS`/`AU`).
  - **Условное сравнение:** `CCMP` / `CCMN` (immediate и регистровые).
  - **Регистровые сдвиги и расширяющее / старшее 64-битное умножение:** `LSL`/`LSR`/`ASR`/`ROR` (сдвиг на регистр), `SMADDL`/`SMSUBL`/`SMULL`/`SMNEGL`, `UMADDL`/`UMSUBL`/`UMULL`/`UMNEGL`, `SMULH`/`UMULH`.
  - **Битовые операции и извлечение:** `CLZ`, `CLS`, `RBIT`, `REV`, `REV16`, `REV32`, `EXTR`, `ROR` (immediate).
  - **`arm64e` PAC, барьеры и TLS:** `PACIBSP`/`PACIASP`/`AUTIBSP`/`AUTIASP`/`BTI`, `BRAA`/`BRAB`/`BLRAA`/`BLRAB`, `BRAAZ`/`BRABZ`/`BLRAAZ`/`BLRABZ`, `PACIA`/`IB`/`DA`/`DB`, `AUTIA`/`IB`/`DA`/`DB`, `PACIZA`/`IZB`/`DZA`/`DZB`, `AUTIZA`/`IZB`/`DZA`/`DZB`, `XPACI`/`XPACD`, `DSB`/`DMB`/`ISB` и `MRS TPIDRRO_EL0` / `TPIDR_EL0`.
  - Автоматически склеивает пары `ADRP + ADD` и `ADRP + LDR` и подписывает строки (`__cstring`, `__objc_classname`, **`__objc_methname`**), `@selector(...)`, `class:...`, `__cfstring`, `ivar:Class->name`, `got:...` и деманглированные имена символов (`LC_SYMTAB`, `__stubs`, `__got`).
  - Позволяет переходить на любой `VA`/`Offset` (`g`) и применять ARM64-патчи прямо из листинга (`a [VA/Off]`).
- **Улучшенный Pure-Python деманглер C++ и Swift 5 (`demangler.py`):**
  - Автоматически деманглирует символы C++ (`_Z...`, `__Z...`) и Swift (`_$s...`, `$s...`, `_$S...`) в читаемые сигнатуры без `c++filt` и компилятора.
  - **Itanium C++ ABI (`_CppParser`):** корректно деманглирует `std::...` верхнего уровня (`_ZSt9terminatev` → `std::terminate()`), ведёт точную индексацию подстановок `self.subs` для инстанцирований шаблонов (`I...E`) и составных типов (`P`/`R`/`O`/`K`/`V`/`r`/`A`/`F`), поэтому символы `libc++` (`std::__1::basic_string<...>`, `std::__1::vector<...>`) разбираются чисто; поддерживает `vtable for` (`_ZTV`), `VTT for` (`_ZTT`), `typeinfo for` (`_ZTI`), `typeinfo name for` (`_ZTS`), `guard variable for` (`_ZGV`), невиртуальные thunks (`Th..._`), указатели на функции (`PF...E`), массивы (`A..._`), параметры шаблонов (`T_`/`T0_`), типы возврата шаблонных функций и расширенные встроенные типы (`__int128`, `char16_t`, `char32_t`, `char8_t`, `_Float16`).
  - **Swift 5 (`_SwiftParser`):** разделяет путь сущности, метки параметров и рекурсивный разбор типов (так что типы вроде `Foundation.URL` не попадают в имена методов); поддерживает числовые подстановки Swift 5 (`S_`, `S0_`, `S1_`), префиксы `So`/`s`, дженерик-обёртки (`[T]`, `[K: V]`, `Set<T>`, `UnsafePointer<T>`, `Optional` `?`, `Type<T>`), теги метаданных (`Ma`, `Mn`, `Mm`, `Mc`, `Mp`, `WV`, `WZ`, `au`), а также `throws` (`K`) и `async` (`Ya`/`Tu`).
- **Разведка символов и строк (`Recon`):**
  - Извлекает и фильтрует записи из `LC_SYMTAB`, `__stubs`/`__got` (включая `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_INFO` / `LC_DYLD_INFO_ONLY` bind-опкоды и декодирование `ADRP+LDR` трамплинов), `__objc_classname`, **`__objc_methname`** (исправлено с `__objc_methnames` с сохранением обратной совместимости) и `__cstring`.
  - Прямые команды в списке результатов: **`x <номер>`** (поиск перекрёстных ссылок), **`d <номер>`** (открыть функцию в ARM64-дизассемблере) и **`p <номер>`** (мгновенный ARM64-патч функции).
- **Сканер перекрёстных ссылок (`XREFs` — `find_xrefs_to_va`):**
  - Доступен как из результатов `Recon` (`x <номер>`), так и напрямую по произвольному `VA` в подменю `8 → 6`.
  - Находит прямые обращения в `__text` (`ADRP+ADD`, `ADRP+LDR`, `ADR`, `B`, `BL`, `B.cond`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, `LDR literal`) и **непрямые 2-ходовые ссылки** через `__objc_selrefs`, `__objc_classrefs`, `__objc_superrefs`, `__cfstring`, `__got`, `__auth_got`, `__la_symbol_ptr`, `__nl_symbol_ptr` (включая `LC_DYLD_CHAINED_FIXUPS` на iOS 15+).
  - Определяет функцию из `LC_SYMTAB`, внутри которой находится ссылка, и позволяет сразу открыть её в дизассемблере (`d <номер>`) или пропатчить (`p <номер>`).
- **Список найденных смещений** — все совпадения нумеруются, можно быстро переключаться между ними.
- **Журнал транзакций (`undo_log.json`)** — пошаговый откат изменений (безопасный и принудительный, до 100 транзакций).
- **Импорт и экспорт патчей в JSON** — повторное применение одинаковых правок к разным сборкам (патчи сохраняются и подхватываются из `hex_patcher/JSON_Patches/`).

**Структура модуля `hex_patcher/`:**

- `core/` — движок патчинга с масками, журнал транзакций (undo), исключения, типы данных.
- `analyzers/` — анализ структуры Mach-O (`MachOAnalyzer`: VA↔Offset, символы, `__stubs`/`__got` с Chained Fixups и dyld bind opcodes, `__objc_classlist` + ivars, **`__objc_methname`**, `__swift5_types`, ObjC/CSTR, XREFs), расширенный Pure-Python дизассемблер ARM64/`arm64e` (`Arm64Disassembler`), улучшенный деманглер C++/Swift 5 (`demangler.py`) и поисковые алгоритмы (`MaskSearcher`).
- `scripting/` — скриптовый движок и API анализа (`BinaryView` с `.bndb` кэшем и резолвером `@selector(...)`, `Function`, `BasicBlock`, `AppBundle`, `MicroDecompiler` для `Micro-IL`/`Pseudo-C` и `render_cfg_html` с вкладками `Graph`/`Pseudo-C`, ARM64-ассемблер, REPL и запуск `.py`-плагинов).
- `managers/` — управление бэкапами и историей изменений (`undo_log.json`).
- `utils/` — вспомогательные функции для дампа и конвертации hex/ASCII.
- `interactive.py` — интерактивный консольный интерфейс (браузер папок и поиск, VA-калькулятор, ARM64-патчи, дизассемблер, Recon, XREFs, вызов консоли и скриптов).
- `json_patcher.py` и `JSON_Patches/` — загрузка и сохранение наборов патчей в JSON.

Все изменения применяются прямо к файлам во временной директории сборки. При использовании Hex-патчера (или `BinaryView` REPL/плагинов) устанавливается флаг `hex_patcher_used`, и итоговый IPA/TIPA автоматически получает суффикс `_patched`, даже если больше ничего не менялось. По завершении работы `undo_log.json` удаляется вместе с содержимым `Temp_ipa/`.

-----

## 🐍 Python-консоль, BinaryView API, CFG, Pseudo-C и плагины

В меню Hex-редактора (`15 → 7`) добавлены пункты **9 (`Python Консоль`)** и **10 (`Запустить Python скрипт`)** — встроенный скриптовый движок и декомпилятор в духе **Binary Ninja** (`hex_patcher/scripting/binary_view.py` и `decompiler.py`).

### Объектная модель и API

- **`bv` (`BinaryView`):**
  - `bv.functions()` — индексирует адреса всех функций из `LC_FUNCTION_STARTS` (ULEB128).
  - `bv.func_at(target)` — возвращает объект `Function` по `VA`, пользовательскому имени, имени символа, ObjC-методу (`'-[Class method]'`), селектору или строке.
  - `bv.classes(filter)` / `bv.methods(filter)` — парсинг `__objc_classlist`: классы, суперклассы, `ivars` (имена, типы, смещения), методы экземпляра (`-`) и класса (`+`), включая современные относительные списки методов (`0x80000000` с исправленным сопоставлением `__objc_methname`) и адреса реализаций (`IMP`).
  - `bv.swift_types(filter)` — парсинг `__swift5_types`: извлечение Swift-типов (`class`, `struct`, `enum`) и их полей (без внешних библиотек).
  - `bv.symbols(filter)` / `bv.strings(filter)` (включая `METH` из `__objc_methname`, `CLASS`, `CSTR`) / `bv.find(hex_or_mask)`.
  - **`bv.xrefs(target)`** — нативно поддерживает **`@selector("...")` / `@selector(...)`** (разрешает через `__objc_methname` с фолбэком на `__objc_selrefs` в `_va_comments`), а также числовой `VA`, символы, строки и адреса реализаций методов.
  - `bv.disasm(target, count=20)` — быстрый дизассемблинг с аннотациями и метками.
  - `bv.read(va, size)` / `bv.write(va, data)` / `bv.undo()`.
  - `bv.va_to_offset(va)` / `bv.offset_to_va(offset)`.
  - **`bv.asm(va, code_str)` и `bv.patch_asm(va, code_str)`** — встроенный ARM64-ассемблер (поддерживает `NOP`, `RET`, `BRK`, `BR`/`BLR`, `B`/`BL`/`B.<cond>` с абсолютными и относительными `+`/`-` смещениями, `CBZ`/`CBNZ`, `MOV`, `ADD`/`ADDS`/`SUB`/`SUBS`, `CMP`/`CMN`, `FMOV`, `LDR`/`STR`/`LDRB`/`STRB`/`LDRH`/`STRH`; несколько инструкций разделяются через `;` или перенос строки).
  - **SQLite-кэш анализа `.bndb` (`BNDB_Cache/`):**
    - `bv.save_db()` / `bv.clear_db()` — сохраняет/очищает кэш символов, строк, ObjC-классов, Swift-типов, выведенных типов возврата и пользовательских правок на диск для мгновенного повторного открытия.
    - `bv.rename(target, new_name)` / `bv.comment(target, text)` — переименовывает функции/адреса и добавляет постоянные комментарии с сохранением в `.bndb`.
    - `bv.analyze_types(limit=300)` — прогоняет межпроцедурный вывод возвращаемых типов по проиндексированным функциям и сохраняет их для подстановки при декомпиляции вызовов.
- **`Function` и `BasicBlock` (`decompiler.py`):**
  - `fn.cfg()` — строит граф потока управления с учётом условных переходов и таблиц переходов (`switch` / jump-table), разбивает функцию на базовые блоки `BasicBlock` со связями `preds` и `succs` и выводит граф блоков в консоль.
  - `fn.il(hide_arc=True)` — выводит **SSA Micro-IL**: представление в статическом однократном присваивании (SSA) с вычислением `phi`-узлов, анализом живости переменных, сворачиванием выражений и опциональной фильтрацией ARC-шума (`_objc_retain*`, `_objc_release`, `_objc_autorelease*`).
  - `fn.pseudo(structured=True, hide_arc=True)` — **структурированный SSA-декомпилятор в Pseudo-C / Pseudo-ObjC**: вычисляет RPO, доминаторы, пост-доминаторы (`ipdom`) и естественные циклы; структурирует код в `if / else`, `while`, `continue` / `break` и `switch / case` (по найденным jump-table), не позволяет принять внутренние переходы `B` за `tailcall`, когда у блоков есть пользовательские комментарии или имена, передаёт возвращаемые FP-структуры и скаляры (`CGRect`, `CGSize`, `CGPoint`, `UIEdgeInsets`, `double`, `float`) через `D0–D3`/`S0` между вызовами `BL` (исправляя пустые слоты вроде `setContentSize:{d0, d1}` и `initWithFrame:{d0, d1, d2, d3}`), проверяет границы слов (`\b`) в `_emit_parallel_copies()`, восстанавливает стековые переменные (`var_X`, `fp_var_X`), сворачивает вызовы `objc_msgSend` / `objc_msgSend$` (включая многоаргументные селекторы с float/int аргументами) в `[receiver sel:arg]`, распространяет типы ObjC `ivars` и возвратов, а также вычисляет 64-битные константы `MOVZ+MOVK` (с детектом встроенных ASCII-строк). При `structured=False` выводит линейный листинг с `goto loc_...`.
  - `fn.graph_html(out_path=None, structured=True, hide_arc=True)` — генерирует автономный **интерактивный HTML/SVG-просмотрщик** в тёмной теме:
    - **переключатель вкладок `[ Graph ]` / `[ Pseudo-C ]`** в верхней панели (также клавиши **`Tab`**, **`Space`** или **`F5`**);
    - послойный SVG-граф CFG с цветными кривыми Безье (зелёные/красные ветки, оранжевые обратные рёбра циклов, синие переходы), удобным для тачскрина масштабированием (`-`, `Fit`, `+`, `100%`) и **перетаскиванием мышью**;
    - **копирование VA по клику** на любую строку инструкции или заголовок блока `loc_0x...` со всплывающим уведомлением;
    - **вид Pseudo-C** с подсветкой синтаксиса (через общий `get_pseudo_lines()`), номерами строк и кнопкой **`Copy`** (с фолбэком для `file://` в WebView);
    - автоматическое открытие в полноэкранном `ui.WebView` в Pythonista.
- **`app` (`AppBundle`):**
  - `app.plist`, `app.save_plist(data)`, `app.adhoc_sign()` (массовая Ad-Hoc подпись всех Mach-O внутри `.app`).

### Примеры в Python-консоли (пункт `9`)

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

> **Примечание:** после обновления со старой версии с уже существующим кэшем `.bndb` обновите кэш один раз, чтобы проиндексировались строки `METH` из `__objc_methname` и новые деманглированные имена C++/Swift. Чтобы сохранить свои `rename()` и `comment()`, выполните:
> ```python
> bv._strings_cache = None; bv._classes_cache = None; bv._symbols_cache = None; bv._va_comments = {}; bv._va_labels = {}; bv.save_db()
> ```
> Или вызовите `bv.clear_db()` для полного сброса.

В интерактивной консоли также доступны встроенные хелперы: `scripts()` (список плагинов), `run_script('name.py')` и `reload()` (сброс кэша модулей при разработке плагинов в Pythonista).

### Плагины (`.py` скрипты — пункт `10`)

Пользовательские скрипты автоматизации патчинга и анализа можно хранить в `~/Documents/IPA_Workspace/Scripts/*.py` (или выбрать любой `.py`-файл через системный пикер). При запуске плагин автоматически получает в своё окружение объекты `bv`, `app`, `BinaryView` и `color_print`.

-----

## 📁 Файловый менеджер

Пункт меню `8` открывает интерактивный файловый менеджер (`file_explorer/`) по распакованной папке `.app`:

- **Защита песочницы** — запрет выхода за пределы бандла `.app`.
- **Навигация по папкам** внутри `.app` с отображением количества элементов в директориях.
- **Поиск файлов** по маске или шаблону (например, `*.plist`, `*.dylib`, `*.sqlite`, `*.json`, `Info`) по всему `.app`.
- **Определение типов файлов**: папки (`[DIR]`), Mach-O бинарники (`[Mach-O]`), текстовые файлы и конфигурации (`[Text]`), базы данных SQLite (`[Database]`), обычные файлы.
- **Инструменты для Mach-O бинарников (`Mach-O Tools`, пункты 1–11):**
  - Просмотр списка зависимостей (`LC_LOAD_DYLIB`).
  - Изменение путей зависимостей с префиксами (`@executable_path/`, `@loader_path/`, `@rpath/`), в том числе пакетно.
  - Добавление новых зависимостей с выбором типа команды (`LOAD`, `WEAK`, `REEXPORT`, `UPWARD`).
  - **Ослабление зависимостей (WEAK, `LC_LOAD_WEAK_DYLIB`).**
  - **Управление `LC_RPATH` (просмотр и добавление).**
  - **Удаление ASLR (`MH_PIE`, с предохранителем только для 32-bit), Strip подписи (`LC_CODE_SIGNATURE`) и Ad-Hoc подпись (SHA-256).**
  - Восстановление из резервной копии.
  - **Автооткат** — мгновенное восстановление из бэкапа, если после изменения структура бинарника оказалась невалидной.
  - Информация о файле (размер, архитектуры, количество зависимостей, `LC_RPATH`, статусы ASLR и подписи).
- **Редактирование файлов:**
  - `Info.plist` и другие plist — интерактивный редактор ключей и типов данных (строки, числа, bool, массивы, словари) либо текстовый режим XML.
  - JSON — автоопределение кодировки (`utf-8`, `cp1251`, `latin-1`, `cp866`), валидация структуры перед записью, форматирование.
  - Текстовые файлы — прямое редактирование через временный файл либо во встроенном редакторе Pythonista.
  - Базы данных SQLite (`.db`, `.sqlite`, `.sqlite3`).
  - Бинарные файлы — открытие в Hex-редакторе.
- **Резервные копии** перед редактированием с локальным восстановлением баз данных (включая автоматическое удаление `-wal`/`-shm`/`-journal`), конфигураций и файлов и автоматической очисткой старых копий (хранятся последние 5 версий).
- **Просмотр содержимого** текстовых и бинарных файлов с автоопределением кодировки и HEX-дампом для бинарных данных.

-----

## 🗄️ Редактор баз данных SQLite

Интерактивное управление файлами баз данных (`.db`, `.sqlite`, `.sqlite3`) прямо внутри бандла приложения (`file_explorer/sqlite_tools.py`). Модуль построен на встроенном `sqlite3` из стандартной библиотеки Python и не требует никаких внешних зависимостей. Полезен для правки локальных настроек, игровых данных, кэшей и конфигураций, которые приложение хранит в базах внутри пакета.

**Возможности:**

- **Автоматическое считывание схемы** — вывод списка таблиц (включая `sqlite_sequence` и скрытые системные таблицы по клавише `s`) с подсчётом строк в каждой; распознавание VIEW и таблиц `WITHOUT ROWID`.
- **Редактирование `sqlite_master` (`m`)** — включение `PRAGMA writable_schema = ON` для просмотра и правки схем, DDL и триггеров.
- **Просмотр содержимого таблиц** с постраничной навигацией и переключением вида (`v`: вертикальные карточки / горизонтальная сетка).
- **Точечное редактирование значений ячеек** по номеру записи с автоматическим приведением типов данных (`NULL`, `int`, `float`, строки).
- **Произвольные SQL-запросы** — выполнение `SELECT`, `UPDATE`, `DELETE` и других команд.
- **Автоматический бэкап** — копия базы создаётся перед внесением любых изменений.
- **Встроенный откат (`r`)** — быстрое восстановление базы из резервной копии прямо из меню редактирования (с очисткой `-wal`, `-shm`, `-journal`).
- **Автосброс WAL** — при выходе изменения автоматически сливаются в основной файл (`PRAGMA wal_checkpoint(TRUNCATE)`).

**Как пользоваться:**

1. В главном меню выбери пункт `8` (Файловый менеджер).
2. Перейди к нужному файлу `.db` / `.sqlite` / `.sqlite3` (или найди его поиском по маске `*.sqlite`).
3. Выбери действие, открывающее редактор базы данных.
4. Выбери таблицу, отредактируй нужные записи или выполни SQL-запрос.
5. Если что-то пошло не так — восстанови базу из бэкапа и продолжи работу.

> Изменённые базы упаковываются в итоговый `.ipa` / `.tipa` вместе с остальными файлами при сборке (пункт `9`).

-----

## 🩻 Прореживание бинарника

Пункт меню `16` анализирует FAT и FAT64 бинарники и удаляет устаревшие 32-битные архитектуры (ARMv7, ARMv7s), оставляя современные 64-битные срезы (ARM64/ARM64e). Это уменьшает вес исполняемого файла и освобождает заголовочное пространство для инъекции твиков.

**Как работает:**

1. Проверяет, является ли бинарник FAT (универсальным); корректно читает FAT64 (`FAT_MAGIC_64`).
2. Определяет список архитектур (`cputype_12` = ARMv7, `arm64` = ARM64).
3. Если обнаружены 32-битные архитектуры — предлагает их удалить.
4. Создаёт бэкап оригинального бинарника (`.bak_thin`).
5. Выполняет прореживание через `thin_binary_to_arm64`.
6. Показывает освобождённый объём и новую архитектуру.

**Важно:** после прореживания приложение становится несовместимым с 32-битными устройствами (iPhone 5 и старше).

-----

## 🔄 Восстановление из резервных копий

Скрипт создаёт резервные копии автоматически при любом изменении файлов и сохраняет их в `~/Documents/IPA_Workspace/Backups/`. Старые копии удаляются автоматически, чтобы не занимать место. Восстановление доступно в трёх местах:

**В главном меню (пункт 17):**

1. **Восстановление `Info.plist`** — из копии, созданной при входе в меню редактирования (`Backups_info_plist/`).
2. **Восстановление бинарников** — из копий (`.bak` и `.bak_thin` / `.bak_macho` / `.bak_tweakrm`), созданных при изменении Mach-O, удалении твиков или прореживании.
3. **Выбор конкретной копии** — можно выбрать нужную резервную копию.
4. **Восстановление всех копий** — можно восстановить все найденные копии сразу.

**В файловом менеджере:** локальное восстановление баз данных, конфигураций и файлов из созданных резервных копий, а также быстрый откат базы SQLite прямо из меню редактирования.

**В Hex-патчере:** откат точечных побайтовых изменений через журнал транзакций (`undo_log.json`).

-----

## 🌐 Web Transfer (передача файлов по Wi-Fi)

Модуль `web_transfer.py` — встроенный защищённый многопоточный HTTP/1.1 сервер для передачи тяжёлых файлов (`.ipa`, `.tipa`, `.zip`, `.deb`, `.dylib`) с ПК на iPhone/iPad по локальной сети без кабеля и AirDrop:

- **Размер файлов до 5 ГБ** с потоковой буферизацией записи (`memoryview` + `readinto1`, буфер 4 МБ) и отображением сглаженной скорости в МБ/с.
- **Автоматическая интеграция с патчером:** загруженные файлы сохраняются в `~/Documents/IPA_Patcher_Files/`, откуда их сразу видит пикер в `main.py` (доступны также очистка файлов и просмотр списка из меню).
- **Защита доступа:** 6-значный PIN с ротацией и проверкой через `secrets.compare_digest` (защита от timing-атак), анти-брутфорс с баном IP (после 5 неудачных попыток на 10 минут) и сохранением в `~/Documents/IPA_Patcher_Logs/blacklist.json`, лимит одновременных соединений (`MAX_CONNECTIONS = 10`), rate-limit (`60 req/min`), защита от Directory Traversal и заголовки CSP / XSS.
- **Фоновый режим и логирование:** поддержка удержания активности в Pythonista (`background.keep_alive()`, отключение `idle_timer`), смена порта, раздельные логи загрузок (`web_transfer.log`) и аудита безопасности (`audit.log` с маскированием IP) в `~/Documents/IPA_Patcher_Logs/`.
- **Двуязычный веб-интерфейс (RU/EN)** с переключателем прямо на странице входа и загрузки.

-----

## 🛡️ Безопасность и отказоустойчивость

- **Path traversal / Zip Slip защита** — при распаковке `.ipa`, `.tipa`, `.zip`-твиков и любых архивов пути проверяются на выход за пределы целевой директории (через `realpath` и проверку границ по `os.sep`).
- **Строгий парсинг Mach-O** — функции разбора load-команд ограничивают `ncmds` (не более 1000), `cmdsize` (не более 4096 байт) и число архитектур в FAT-бинарнике (1–20).
- **Контроль заголовков Mach-O** — расчёт свободного места между заголовками и первой секцией (`min_section_offset`) предотвращает повреждение кода при добавлении load-команд.
- **Предохранитель удаления ASLR** — снятие `MH_PIE` принудительно заблокировано для 64-bit и универсальных (32+64) бинарников.
- **Поддержка FAT64** — корректное чтение, прореживание, Strip и Ad-Hoc подпись 64-битных универсальных бинарников.
- **Защита от симлинков и дедупликация** — пакетные операции Strip/Ad-Hoc и браузер файлов Hex-патчера пропускают симлинки и дедуплицируют файлы по `os.path.realpath`.
- **Соблюдение выравнивания** — сохранение 8-байтного выравнивания структур Mach-O при патчинге путей и 16 КБ выравнивания `__LINKEDIT` для ARM64.
- **Защита от Jetsam (OOM) на iOS** — потоковая упаковка ZIP чанками по 1 МБ, адаптивные задержки для тяжёлых IPA (>100 МБ / >500 МБ / >1 ГБ) и `mmap` для поиска и патчинга без лишнего копирования в RAM.
- **Безопасная работа с `mmap`** — гарантированное освобождение дескрипторов и закрытие файлов через контекстные менеджеры предотвращает блокировки в файловой системе.
- **Блокировка инъекции в зашифрованные IPA** — проверка `cryptid` перед любыми изменениями бинарника.
- **Сканирование dylib на подозрительные вызовы** — перед добавлением зависимости проверяется наличие `system`, `popen`, `exec*`, `fork`, `ptrace`, `task_for_pid`, `mach_vm_allocate`.
- **Фильтрация ложных срабатываний** — эвристика `_is_ascii_context` предотвращает ложные тревоги на случайные байты в инструкциях ARM64.
- **Проверка заголовков dylib перед инъекцией** — отклоняет 32-битные dylib и файлы без валидного ARM64/ARM64e среза.
- **Безопасная запись plist** — `save_plist_safe` умеет восстанавливать повреждённые XML/bplist файлы.
- **Валидация JSON** — структура проверяется перед записью файла.
- **Автобэкап баз данных SQLite и файлов** — резервная копия создаётся перед любыми изменениями с возможностью мгновенного отката.
- **Санитизация имён файлов** — предотвращается выход за пределы директории через `../` или абсолютные пути.
- **Строгая валидация y/n-ввода и проверка диска** — только явные `y`/`yes`/`д`/`да` или `n`/`no`/`н`/`нет`; `check_disk_space()` контролирует доступный объём памяти.
- **Ограничения размера при глубоком патче** — единый лимит 200 МБ на файл.
- **Бэкапы, undo и автооткат** — для Hex-патчера, файлового менеджера и редактора баз данных.
- **Предохранители субстрата** — подтверждение перед перезаписью существующего `sb.dylib`.
- **Автоочистка временных артефактов** — `Temp_ipa/` (или `./tmp`) и `undo_log.json` удаляются в блоке `finally`, даже при ошибке или прерывании.
- **Умный поиск файлов** — приоритет у `~/Documents/tmp` и `~/Documents/IPA_Patcher_Files`, что исключает ошибки доступа к системной `/tmp`.

-----

## 🔬 Работа с Mach-O

Весь разбор и модификация бинарников реализована вручную через `struct`, без сторонних библиотек:

- **`is_macho_binary`** — определяет тип файла по magic-числу (`MH_MAGIC_64`, `MH_CIGAM_64`, `MH_MAGIC_32`, `MH_CIGAM_32`, `FAT_MAGIC`, `FAT_CIGAM`, `FAT_MAGIC_64`, `FAT_CIGAM_64`).
- **`get_binary_bitness` / `list_all_archs` / `get_macho_summary`** — определяет разрядность (32-bit, 64-bit, FAT), список архитектур, `LC_RPATH`, число зависимостей, статусы ASLR и подписи.
- **`inject_lc_load_dylib`** — добавляет load-команду выбранного типа (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`, `LC_LOAD_UPWARD_DYLIB`) с расчётом выравнивания и обновлением типа существующей команды; перед вставкой ищет свободное место и отказывается работать, если его недостаточно.
- **`weaken_load_dylib`** — переводит существующую команду `LC_LOAD_DYLIB` в `LC_LOAD_WEAK_DYLIB`.
- **`inject_rpath` / `has_rpath` / `get_rpaths`** — добавляет, читает и проверяет наличие `LC_RPATH`, управляет путями поиска рантайма.
- **`remove_aslr` / `is_aslr_enabled`** — проверяет и снимает флаг `MH_PIE` в заголовке Mach-O (с блокировкой для 64-bit / универсальных бинарников).
- **`strip_code_signature` / `has_code_signature`** — удаляет `LC_CODE_SIGNATURE`, безопасно усекает хвост бинарника с пересчётом `__LINKEDIT` и пересобирает FAT/FAT64.
- **`adhoc_sign_binary`** — подписывает бинарник Ad-Hoc на чистом Python (`CS_CodeDirectory` v`0x20400`, SHA-256, XML слот `-5` и ASN.1 DER слот `-7`).
- **`patch_min_os_version`** — обновляет минимальную версию iOS внутри команд `LC_BUILD_VERSION` и `LC_VERSION_MIN_IPHONEOS`.
- **`inject_code_signature`** — низкоуровневая запись `LC_CODE_SIGNATURE`.
- **`extract_entitlements_from_binary`** — извлекает существующие entitlements и Team ID из `LC_CODE_SIGNATURE`.
- **`is_ipa_encrypted`** — читает `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` и поле `cryptid` (проверка флага шифрования FairPlay).
- **`thin_binary_to_arm64`** — вырезает arm64/arm64e-срез из FAT/FAT64-бинарника.
- **`verify_binary_architecture`** — отклоняет 32-битные (ARMv7/v7s) бинарники и FAT-файлы без современного 64-битного среза.

-----

## 🧹 Очистка подписи и временных файлов

| Файл / Папка | Назначение |
| :--- | :--- |
| `_CodeSignature/` | Хэши всех файлов приложения для проверки подписи |
| `SC_Info/` | Данные подписи App Store FairPlay |
| `embedded.mobileprovision` | Профиль распространения исходного разработчика |
| `CodeResources`, `PkgInfo` | Ресурсные метаданные и список защищённых файлов |
| `SignedByEsign` | Артефакт переподписи оригинального IPA сторонним инструментом |
| `__MACOSX`, `DEBIAN`, `Applications`, `Library` | Служебные каталоги, не нужные в пользовательском приложении |
| `~/Documents/IPA_Workspace/Temp_ipa/` | Рабочая временная папка распаковки в Pythonista — удаляется целиком по завершении (вне Pythonista используется `./tmp`) |
| `undo_log.json` | Журнал отката Hex-патчера — удаляется по завершении |

Удаление файлов подписи происходит рекурсивно по всему дереву `.app`, включая вложенные `.appex` и фреймворки. Очистка временных артефактов выполняется в блоке `finally`.

-----

## 📲 Установка через SideStore / AltStore / TrollStore

После успешной сборки скрипт может сразу предложить установку:

- **Для `.ipa` в Pythonista на iOS/iPadOS** — открывается системный **Share Sheet** (`console.open_in`); выбери **SideStore** или **AltStore** для переподписи.
- **Для `.tipa`** — перед упаковкой предлагается встроенная Ad-Hoc подпись всех бинарников (XML + DER), а после сборки автоматически предлагается установка через **TrollStore** (Share Sheet).
- Собственные сертификаты и провижн-профили **не требуются** — повторную подпись выполняет сам стор при установке (либо используется встроенная Ad-Hoc подпись для TrollStore).
- На остальных платформах (a-Shell mini, macOS, Linux, Windows) шаг сообщает, что файл сохранён на диск в `~/Documents/IPA_Workspace/Patched_ipa/`, и установку нужно выполнить вручную.

-----

## ❓ FAQ

**Нужен ли джейлбрейк?**
Нет. Все операции выполняются на уровне структуры пакета, готовые файлы устанавливаются через AltStore, SideStore или TrollStore на стоковой iOS.

**Какие платформы поддерживаются?**
Pythonista 3 и a-Shell mini на iOS/iPadOS, а также нативный Python на macOS, Linux и Windows.

**Где сохраняется готовый файл и история патчей?**
В директории `~/Documents/IPA_Workspace/Patched_ipa/` (там же сохраняется `changelog.json`).

**Можно ли откатить изменения?**
Скрипт никогда не изменяет исходный файл — результат всегда сохраняется в новый файл с суффиксами (`_tweaked`, `_icon`, `_patched`). Точечные правки можно откатить через undo Hex-патчера, автооткат и локальные бэкапы файлового менеджера, откат баз данных SQLite и пункт меню `17`.

**Можно ли редактировать базы данных приложений?**
Да. В файловом менеджере (пункт `8`) доступен встроенный редактор SQLite: просмотр таблиц (включая системные и `sqlite_master`), редактирование ячеек файлов `.db`, `.sqlite` и `.sqlite3`, произвольные SQL-запросы, автоматический бэкап с возможностью отката и автосброс WAL.

**Можно ли вшить сразу несколько твиков за один раз?**
Да. В пункте `7` работает мульти-пикер: можно выбрать несколько `.deb`/`.dylib`/архивов через пробел (`1 3`), диапазоном (`1-3`), `all` или последовательно в Pythonista — все модули будут проверены и вшиты за один проход, а субстрат пропишется только один раз.

**Как удалить ранее внедрённые твики?**
Воспользуйся пунктом `20` (Глубокий анализ и удаление внедрённых твиков): он найдёт хуки и load-команды, удалит/ослабит выбранные твики без сдвига индексов `dyld` и почистит orphan-субстраты и сопутствующие файлы.

**Как снять подпись и с расширений `.appex`?**
Используйте пункт `21` → `2 (Strip)` или `3 (ASLR + Strip)`: инструмент просканирует весь `.app` и позволит вырезать `LC_CODE_SIGNATURE` только из расширений `.appex` или из всех встроенных Mach-O (даже если с главного бинарника подпись уже снята).

**Как найти нужную функцию и пропатчить её без компьютера (IDA/Hopper/Binary Ninja)?**
В Hex-патчере (пункт `15`) открой `Hex-редактор (7)` (другой бинарник или фреймворк можно выбрать через браузер папок и поиск в пункте `3`):
* Через `VA <-> Offset, ARM64 & Recon (8)` → `Разведка символов (4)` найди имя класса, ObjC-метод (`__objc_methname`), символ `LC_SYMTAB`/`__stubs` (с автодеманглингом C++/Swift 5) или C-строку, введи **`x <номер>`** для поиска перекрёстных ссылок (`XREFs`), **`d <номер>`** для ARM64-листинга с аннотациями и **`a`** (или **`p <номер>`**) для патча. Также можно искать XREFs напрямую по `VA` через `8 → 6`.
* Либо открой **`Python Консоль (9)`** для работы через `BinaryView` API (`bv.classes()`, `bv.swift_types()`, `bv.xrefs('@selector(...)')`, `bv.func_at(...).cfg()`, `.il()`, `.pseudo()`, `.graph_html()` с вкладками `Graph`/`Pseudo-C`, `bv.patch_asm(...)`, `.bndb` кэш через `bv.save_db()`) или запусти `.py`-плагин через пункт **`10`**.

**Почему `bv.xrefs("-[Class method]")` вернул `[]`, а `bv.xrefs('@selector(method)')` нашёл результаты?**
В Objective-C методы вызываются динамически через `objc_msgSend` и ссылки на селекторы, а не прямыми переходами `BL` на реализацию метода (`IMP`). Ищите по селектору (`bv.xrefs('@selector(method)')`), чтобы найти все места вызова и регистрации target-action.

**Почему нельзя отключить ASLR в современном 64-битном приложении?**
Встроенный предохранитель блокирует снятие `MH_PIE` для 64-bit и универсальных бинарников: на ARM64 `dyld` и ядро XNU отказываются запускать приложения без ASLR. Удаление ASLR предназначено только для старых 32-битных бинарников.

**Работает ли Ad-Hoc подпись без `ldid`?**
Да. Встроенная в пункт `21` (и `Mach-O Tools` п. `11`) функция `adhoc_sign_binary()` написана на чистом Python и генерирует полноценный `CS_CodeDirectory` (SHA-256) с XML (`-5`) и ASN.1 DER (`-7`) entitlements. При сборке `.tipa` скрипт также предлагает автоматически подписать все Mach-O бинарники перед упаковкой.

**Почему инъекция твика не удалась?**
Нехватка места в заголовке Mach-O, неподдерживаемая архитектура (32-бит) либо зашифрованный исходный файл (App Store бинарник без расшифровки). Воспользуйся пунктом `16` (Прореживание бинарника), чтобы удалить 32-битные архитектуры и освободить заголовочное пространство.

**Какой режим файлового шеринга выбрать?**
Гибридный (`3`) — совместим со старыми и новыми версиями iOS.

**Какой метод замены иконки выбрать?**
Гибридный (`1`) — безопасный и эффективный; не удаляет `Assets.car` и не вызывает крашей на iOS 15+.

**Обязателен ли Pillow?**
Нет. Без Pillow иконки копируются без ресайза, но функционально работают.

**Поддерживаются ли твики со сжатием Zstandard (`.zst`) и `.deb`?**
Да: рекурсивная распаковка `data.tar.*` и `control.tar.*` (включая `.zst` через встроенный декодер `zstd_lite.py` без внешних библиотек) и резолвинг зависимостей из `DEBIAN/control`.

**Что если новый Bundle ID или версия длиннее старых?**
Глубокая замена для бинарников пропускается, но текстовые конфиги и `Info.plist` обновляются.

**Обязателен ли субстрат и можно ли поставить свой?**
Нет, для автономных модов выбери «Без субстрата» (`n` в пункте 11). А если нужен субстрат (включая свой собственный для тестов) — импортируй его в пункте `11` опцией `i`: он сохранится в `assets/` и встроится в `.app` как `sb.dylib`.

**Чем `.tipa` отличается от `.ipa`?**
`.tipa` — формат TrollStore: упаковывается без сжатия (`ZIP_STORED`), получает специальные entitlements-флаги и при желании автоматически подписывается Ad-Hoc (XML + DER) перед упаковкой. Скрипт определяет формат автоматически, а переключить его можно в любой момент пунктом `19`.

**Можно ли патчить `.tipa` так же, как `.ipa`?**
Да, весь функционал одинаков для обоих форматов; отличаются только упаковка и автоматические entitlements.

-----

## 📦 Требования

- Python 3.8+
- Доступные платформы:
  - **iOS / iPadOS:** [Pythonista 3](https://apps.apple.com/app/pythonista-3/id1085978097) или [a-Shell / a-Shell mini](https://apps.apple.com/app/a-shell-mini/id1543537943)
  - **macOS / Linux / Windows:** стандартный Python 3
- Только стандартная библиотека Python (`sqlite3`, `zipfile`, `plistlib`, `struct`, `shutil`, `tempfile`, `ctypes`, `mmap`, `tarfile`, `hashlib`, `http.server`, `code`, `dataclasses`, `bisect`, `array`, `html`, `json`, `math`, `fnmatch`); компоненты для архивов, Mach-O, Ad-Hoc подписи, дизассемблера и ассемблера ARM64/`arm64e`, деманглера C++/Swift 5, `BinaryView` (`.bndb` / `Micro-IL` / HTML-просмотрщик с вкладками `Graph`+`Pseudo-C`), XREFs, plist, SQLite-редактора и Zstandard включены в проект (Zero-pip)
- **Pillow** (опционально) — для качественного ресайза и оптимизации иконок
- Для macOS/Linux: системная утилита `ar` для `.deb` (обычно уже установлена; при её отсутствии используется встроенный парсер)
- Для инъекции твиков: расшифрованный IPA/TIPA; `libsubstrate.dylib` / `libellekit.dylib` / свой субстрат — опционально

-----

## ⚠️ Дисклеймер

Инструмент создан в образовательных и исследовательских целях для модификации **собственного** программного обеспечения и пакетов, к которым у вас есть законные права (личная кастомизация, разработка, отладка и тестирование ПО и субстратов в изолированных средах, изучение формата Mach-O/IPA). Перед использованием убедитесь, что ваши действия не нарушают условия использования соответствующего ПО и применимое законодательство. Автор не несёт ответственности за неправомерное использование скрипта.

-----

<div align="center">

Сделано для iOS/iPadOS, macOS, Linux, Windows · GPLv3 License

</div>
