# FamilyGuard Windows Client (Этап 2) — Установка, сборка и тестирование на Windows 10/11

## 1. Выбор механизма блокировки приложений в Windows 10/11

| Механизм Windows | Поддержка редакций | Предотвращение ДО запуска | Офлайн / после перезагрузки | Ограничения |
| :--- | :--- | :--- | :--- | :--- |
| **AppLocker** (`AppIDSvc`) | Только Enterprise / Education / Pro (MDM) | Да | Да | **Не работает на Windows 10/11 Home** |
| **WDAC / App Control for Business** | Home / Pro / Enterprise | Да (уровень ядра CI) | Да | Не подходит для частого динамического переключения по расписанию (требует компиляции `.cip` и перечитывания политик) |
| **IFEO (`HKLM\...\Image File Execution Options`) + NTFS Execute-Deny ACL для SID ребёнка** *(выбрано как основной кросс-редакционный слой)* | **Все редакции Windows 10/11 (Home, Pro, Enterprise)** | **Да** (`CreateProcess` / `NtCreateSection` блокирует до выполнения первой инструкции) | **Да** | Требует, чтобы ребёнок работал под стандартной учётной записью Windows (не Администратор) |
| **ETW `Microsoft-Windows-Kernel-Process`** *(слой мониторинга и расписания)* | Все редакции Windows 10/11 | Наблюдение в реальном времени без опроса | Да | Используется для журналирования, контроля макросов и завершения игры при окончании разрешённого окна |

`WindowsAppEnforcementEngine` сочетает **IFEO + NTFS Execute-Deny ACL** на всех редакциях Windows 10/11, дополнительно экспортирует правила **AppLocker XML** при наличии `AppIDSvc` и проверяет фактическое состояние блокировок методом `AuditEffectiveEnforcement()`.

---

## 2. Установка .NET 10 LTS SDK (Windows 10/11)

Откройте PowerShell от имени администратора:

```powershell
winget install Microsoft.DotNet.SDK.10
```

Либо скачайте официальный установщик **.NET 10.0 SDK (x64)** с `https://dotnet.microsoft.com/download/dotnet/10.0`.

Проверьте установку:

```powershell
dotnet --info
```

В выводе должна присутствовать версия `10.0.x`.

---

## 3. Сборка решения и запуск автоматических xUnit-тестов

Перейдите в каталог `native\windows-client`:

```powershell
cd native\windows-client
dotnet restore FamilyGuard.Windows.sln
dotnet build FamilyGuard.Windows.sln -c Release
dotnet test FamilyGuard.Tests\FamilyGuard.Tests.csproj -c Release
```

Также решение `FamilyGuard.Windows.sln` открывается напрямую в **Visual Studio**.

---

## 4. Установка Windows Service и первоначальная настройка

### Шаг A. Разделение учётных записей Windows (обязательно для надёжных ограничений)
1. Родитель использует учётную запись с правами **Администратора**.
2. Для ребёнка создайте **Обычную (Стандартную) учётную запись Windows** (`Параметры → Учётные записи → Другие пользователи`), например `ChildUser`.

### Шаг B. Установка службы `FamilyGuardService`
Запустите PowerShell **от имени Администратора**:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\install-service.ps1
```

Скрипт:
- опубликует `FamilyGuard.Service.exe`, `FamilyGuard.Blocker.exe` и `FamilyGuard.UI.exe` в `C:\Program Files\FamilyGuard`;
- ограничит права на `C:\ProgramData\FamilyGuard` только для `SYSTEM` и `Administrators`;
- создаст `manifest.sha256.json`;
- зарегистрирует службу `FamilyGuardService` с автоматическим перезапуском (`sc.exe failure`);
- запустит службу.

### Шаг C. Настройка в графическом интерфейсе
1. Запустите `C:\Program Files\FamilyGuard\FamilyGuard.UI.exe` **от имени Администратора**.
2. В разделе **«Расписание»** укажите имя стандартной учётной записи ребёнка (например `.\ChildUser`) и нажмите **«Сохранить расписание и применить правила»**.
3. В разделе **«Список приложений»** нажмите **«Сканировать установленные игры»** или **«Выбрать EXE-файл...»** (например, для теста можно выбрать `notepad.exe` или тестовую игру) и переведите её в **«Чёрный список»**.
4. В разделе **«Система»** убедитесь, что для выбранного файла отображается `IFEO активен = True`, `NTFS Deny = True`, `Соответствие = True`.

---

## 5. Инструкция по ручной проверке всех 12 сценариев на реальном Windows 10/11

| # | Сценарий | Как проверить на Windows 10/11 | Ожидаемый результат |
| :-: | :--- | :--- | :--- |
| 1 | Обнаружение установленной игры | Нажать «Сканировать установленные игры» в `FamilyGuard.UI` | Обнаружены `.exe` из Steam / Epic / Xbox / Riot с путями и SHA-256 |
| 2 | Запуск разрешённого приложения | Добавить приложение в `Whitelist`, войти под `ChildUser` и запустить | Программа запускается без препятствий, событие `allowed` в журнале |
| 3 | Блокировка запрещённого приложения | Добавить игру в `Blacklist`, войти под `ChildUser` и попытаться запустить | Игра **не запускается** (блокировка до старта через NTFS Execute-Deny / IFEO), появляется окно `FamilyGuard.Blocker`, событие `PRE_EXECUTION_IFEO_BLOCKED` в журнале |
| 4 | Повторная попытка запуска | Попытаться запустить заблокированную игру 3 раза подряд за 15 мин | Каждая попытка заблокирована; в журнале фиксируется предупреждение `REPEATED_BLOCKED_ATTEMPTS` |
| 5 | Запуск в разрешённое время | Установить режим `Schedule`, выставить текущее время внутри окна, запустить игру | `AuditEffectiveEnforcement` снимает IFEO/NTFS-блок, игра запускается |
| 6 | Запуск в запрещённое время | Выставить окно расписания вне текущего часа, подождать до 30 сек и запустить игру | Служба применяет IFEO/NTFS-блок, запуск заблокирован (`OUTSIDE_SCHEDULE`) |
| 7 | Перезагрузка Windows | Перезагрузить ПК и войти под `ChildUser`, попробовать запустить запрещённую игру | Служба `FamilyGuardService` стартует автоматически, игра остаётся заблокированной |
| 8 | Отсутствие интернета | Отключить Wi-Fi / Ethernet, попытаться запустить запрещённую игру | Блокировка продолжает работать автономно, события пишутся в SQLite (`queued_offline`) |
| 9 | Восстановление подключения | Включить сеть и проверить счётчик `Очередь синхронизации` в разделе «Система» | Все накопленные офлайн-события сохранены в `guard_events` и готовы к ACK-синхронизации |
| 10 | Остановка службы | От имени администратора выполнить `Stop-Service FamilyGuardService` | В SQLite и Windows Event Log записано событие `SERVICE_STOPPED` |
| 11 | Восстановление службы после сбоя | Завершить процесс `FamilyGuard.Service.exe` принудительно (`taskkill /F /IM FamilyGuard.Service.exe`) | Windows SCM автоматически перезапускает службу через 5 секунд (`sc.exe failure`) |
| 12 | Попытка изменения конфигурации без прав | Под учётной записью `ChildUser` открыть `C:\ProgramData\FamilyGuard\familyguard.db` на запись или нажать «Сохранить» в `FamilyGuard.UI` | ОС возвращает `Access Denied` по NTFS DACL; IPC-сервер отклоняет команду с `UNAUTHORIZED_ADMIN_ATTEMPT` и пишет событие в журнал |

---

## 6. Законное удаление (администратором)

```powershell
.\scripts\uninstall-service.ps1 -RemoveData
```
