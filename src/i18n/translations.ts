import type { Locale } from '../core/types';

export interface Translations {
  appName: string;
  nav: {
    architecture: string;
    parent: string;
    lab: string;
    licensing: string;
    sources: string;
  };
  topbar: {
    sectionPrefix: string;
    syncNow: string;
    syncing: string;
    offlineBadge: string;
    pairedReady: string;
  };
  status: {
    onlineLan: string;
    onlineWg: string;
    offlineAutonomous: string;
    serviceRunning: string;
    serviceStopped: string;
    integrityOk: string;
    integrityAlert: string;
    restrictionsOn: string;
    restrictionsOff: string;
    allowedNow: string;
    restrictedNow: string;
    allowed: string;
    blocked: string;
    queuedOffline: string;
    syncedAcked: string;
  };
  rules: {
    whitelist: string;
    blacklist: string;
    schedule: string;
    automation_monitored: string;
  };
  architecture: {
    title: string;
    subtitle: string;
    honestyTitle: string;
    honestyBody: string;
    topologyTitle: string;
    natNoteTitle: string;
    natNoteBody: string;
    stackTitle: string;
    structureTitle: string;
    roadmapTitle: string;
  };
  parent: {
    title: string;
    subtitle: string;
    pcState: string;
    scheduleStatus: string;
    blockedCount: string;
    syncQueue: string;
    restrictionsToggle: string;
    dailyQuota: string;
    activityTitle: string;
    activitySubtitle: string;
    appsTitle: string;
    addApp: string;
    tempUnlock: string;
    websitesTitle: string;
    addWebsite: string;
    privacyHint: string;
    scheduleTitle: string;
    weekdaysLabel: string;
    weekendsLabel: string;
    saveSchedule: string;
    eventsTitle: string;
    searchPlaceholder: string;
    notificationsTitle: string;
    emptyEvents: string;
  };
  lab: {
    title: string;
    subtitle: string;
    processTestTitle: string;
    runProcessTest: string;
    websiteTestTitle: string;
    runWebsiteTest: string;
    transportTitle: string;
    tamperTitle: string;
    testUnsignedCmd: string;
    acceptanceTitle: string;
    runAllScenarios: string;
  };
  licensing: {
    title: string;
    subtitle: string;
    pairingTitle: string;
    rotateCode: string;
    devicesTitle: string;
    fingerprintTitle: string;
    reissueLicense: string;
    transferLicense: string;
    verifyTitle: string;
    verifyValid: string;
    verifyTampered: string;
  };
  sources: {
    title: string;
    subtitle: string;
    copy: string;
    copied: string;
    download: string;
  };
}

export const TRANSLATIONS: Record<Locale, Translations> = {
  ru: {
    appName: 'FamilyGuard',
    nav: {
      architecture: 'Архитектура',
      parent: 'Панель родителя',
      lab: 'Движок и тесты',
      licensing: 'Лицензия и QR',
      sources: 'Код Windows / .NET 10',
    },
    topbar: {
      sectionPrefix: 'FamilyGuard',
      syncNow: 'Синхронизировать',
      syncing: 'Синхронизация...',
      offlineBadge: 'Автономно',
      pairedReady: 'Ed25519 активен',
    },
    status: {
      onlineLan: 'В сети · LAN mTLS',
      onlineWg: 'В сети · WireGuard VPN',
      offlineAutonomous: 'Нет сети · Автономный режим',
      serviceRunning: 'Служба работает',
      serviceStopped: 'Сбой службы',
      integrityOk: 'Целостность подтверждена',
      integrityAlert: 'Нарушение целостности',
      restrictionsOn: 'Ограничения включены',
      restrictionsOff: 'Ограничения на паузе',
      allowedNow: 'Игровое время открыто',
      restrictedNow: 'Игры ограничены по расписанию',
      allowed: 'Разрешено',
      blocked: 'Заблокировано',
      queuedOffline: 'В офлайн-очереди',
      syncedAcked: 'Синхронизировано (ACK)',
    },
    rules: {
      whitelist: 'Белый список',
      blacklist: 'Чёрный список',
      schedule: 'По расписанию',
      automation_monitored: 'Контроль макросов',
    },
    architecture: {
      title: 'FamilyGuard: Архитектура и Этап 2 (.NET 10 LTS Windows Client)',
      subtitle:
        'Локально-автономная (Local-First) система родительского контроля без центрального сервера: полноценное решение Windows 10/11 (.NET 10 LTS Service + WPF UI + IFEO/NTFS/ETW), SQLite, Ed25519 и мобильные модули Android/iOS.',
      honestyTitle: 'Инженерная граница среды выполнения',
      honestyBody:
        'Текущий контейнер работает на Linux без .NET 10 SDK. Полное решение Visual Studio (FamilyGuard.Windows.sln), служба Windows, ETW-монитор, предзапусковая блокировка IFEO + NTFS Execute-Deny ACL, WPF-интерфейс, xUnit-тесты и PowerShell-установщик находятся в /native/windows-client/ и требуют сборки и проверки на реальном Windows 10/11.',
      topologyTitle: 'Схема взаимодействия компонентов (Local-First P2P)',
      natNoteTitle: 'Честное сетевое ограничение (разные сети и NAT)',
      natNoteBody:
        'В домашней сети устройства общаются напрямую по mDNS + TLS 1.3 (mTLS). Через интернет используется защищённый туннель WireGuard VPN. Если устройства находятся за строгим NAT без настроенного WireGuard или собственного ретранслятора, мгновенная доставка не гарантируется: все события безопасно накапливаются в локальной SQLite и передаются при следующем доступном соединении.',
      stackTitle: 'Технологический стек по подсистемам',
      structureTitle: 'Модульная структура репозитория',
      roadmapTitle: 'Дорожная карта разработки (Этапы 1–7)',
    },
    parent: {
      title: 'Панель управления родителя',
      subtitle:
        'Каждое изменение правил подписывается ключом Ed25519 сопряжённого устройства и проверяется локальной службой с защитой от повтора (nonce).',
      pcState: 'Контролируемый ПК',
      scheduleStatus: 'Статус расписания',
      blockedCount: 'Блокировок и тревог',
      syncQueue: 'Очередь синхронизации',
      restrictionsToggle: 'Режим ограничений',
      dailyQuota: 'Суточный лимит игр (мин)',
      activityTitle: 'Активность и попытки запуска',
      activitySubtitle: 'Разрешённые и заблокированные события по часам (данные локальной SQLite)',
      appsTitle: 'Обнаруженные игры и приложения Windows',
      addApp: 'Добавить приложение',
      tempUnlock: '+30 мин',
      websitesTitle: 'Контроль игровых сайтов (Chrome, Edge, Firefox)',
      addWebsite: 'Добавить домен',
      privacyHint: 'Конфиденциальность: сохраняется только домен и время, без URL-путей, паролей и содержимого страниц.',
      scheduleTitle: 'Расписание игрового времени',
      weekdaysLabel: 'Пн–Пт (разрешённый интервал, остальное время запрещено)',
      weekendsLabel: 'Сб–Вс (разрешённый интервал)',
      saveSchedule: 'Сохранить расписание',
      eventsTitle: 'Журнал событий и аудит безопасности',
      searchPlaceholder: 'Поиск по игре, домену или причине...',
      notificationsTitle: 'Настройки уведомлений родителя',
      emptyEvents: 'Событий по выбранному фильтру пока нет.',
    },
    lab: {
      title: 'Движок политик, офлайн-очередь и верификация сценариев',
      subtitle:
        'Интерактивная проверка реального ядра правил, автономной очереди SQLite, защиты от поддельных команд и 10 приёмочных сценариев.',
      processTestTitle: 'Проверка запуска исполняемого файла (.exe)',
      runProcessTest: 'Проверить запуск',
      websiteTestTitle: 'Проверка посещения игрового сайта',
      runWebsiteTest: 'Проверить домен',
      transportTitle: 'Сетевой режим и офлайн-синхронизация',
      tamperTitle: 'Проверка целостности и попыток обхода',
      testUnsignedCmd: 'Отправить команду с чужого смартфона',
      acceptanceTitle: 'Матрица приёмочного тестирования (10 сценариев)',
      runAllScenarios: 'Запустить все 10 сценариев',
    },
    licensing: {
      title: 'Офлайн-лицензирование и сопряжение устройств',
      subtitle:
        'Необратимый SHA-256 отпечаток оборудования, цифровая подпись Ed25519 (.fglic), локальная проверка без сервера и QR-сопряжение.',
      pairingTitle: 'Сопряжение смартфона родителя (QR и одноразовый код)',
      rotateCode: 'Обновить код',
      devicesTitle: 'Подключённые устройства и идентификаторы',
      fingerprintTitle: 'Аппаратная привязка и выпуск/перенос лицензии',
      reissueLicense: 'Подписать лицензию',
      transferLicense: 'Перенести на новую плату',
      verifyTitle: 'Локальная криптографическая проверка .fglic',
      verifyValid: 'Проверить подлинную лицензию',
      verifyTampered: 'Имитировать подделку файла',
    },
    sources: {
      title: 'Исходные модули Windows Client (.NET 10 LTS) и протоколов (/native/)',
      subtitle:
        'Полное решение Visual Studio (.sln), Windows Service (ETW + IFEO/NTFS + IPC), WPF UI, xUnit-тесты, PowerShell-скрипты и руководство по установке на Windows 10/11.',
      copy: 'Копировать',
      copied: 'Скопировано',
      download: 'Скачать файл',
    },
  },
  en: {
    appName: 'FamilyGuard',
    nav: {
      architecture: 'Architecture',
      parent: 'Parent Console',
      lab: 'Engine & Tests',
      licensing: 'License & QR',
      sources: 'Windows / .NET 10 Code',
    },
    topbar: {
      sectionPrefix: 'FamilyGuard',
      syncNow: 'Sync Now',
      syncing: 'Syncing...',
      offlineBadge: 'Offline',
      pairedReady: 'Ed25519 Paired',
    },
    status: {
      onlineLan: 'Online · LAN mTLS',
      onlineWg: 'Online · WireGuard VPN',
      offlineAutonomous: 'Offline · Autonomous Mode',
      serviceRunning: 'Service Running',
      serviceStopped: 'Service Fault',
      integrityOk: 'Integrity Verified',
      integrityAlert: 'Integrity Alert',
      restrictionsOn: 'Restrictions Active',
      restrictionsOff: 'Restrictions Paused',
      allowedNow: 'Gaming Window Open',
      restrictedNow: 'Restricted by Schedule',
      allowed: 'Allowed',
      blocked: 'Blocked',
      queuedOffline: 'Queued Offline',
      syncedAcked: 'Synced (ACK)',
    },
    rules: {
      whitelist: 'Whitelist',
      blacklist: 'Blacklist',
      schedule: 'Scheduled',
      automation_monitored: 'Macro Monitor',
    },
    architecture: {
      title: 'FamilyGuard: Architecture & Stage 2 (.NET 10 LTS Windows Client)',
      subtitle:
        'Local-First cross-platform parental control with zero mandatory central server: complete .NET 10 LTS Windows 10/11 solution (Service + WPF UI + IFEO/NTFS/ETW), SQLite, Ed25519, and Android/iOS modules.',
      honestyTitle: 'Runtime Execution Boundary',
      honestyBody:
        'This container runs Linux without the .NET 10 SDK. The complete Visual Studio solution (FamilyGuard.Windows.sln), Windows Service, ETW monitor, IFEO + NTFS Execute-Deny pre-execution blocker, WPF desktop UI, xUnit suite, and PowerShell installer live in /native/windows-client/ and require compilation and verification on real Windows 10/11.',
      topologyTitle: 'Component Interaction Topology (Local-First P2P)',
      natNoteTitle: 'Honest Network Limitation (Cross-Network NAT)',
      natNoteBody:
        'On the local network, devices connect directly over mDNS + TLS 1.3 (mTLS). Remote access uses a user-controlled WireGuard VPN tunnel. Across restrictive NAT networks without WireGuard or a user relay, instant delivery is not guaranteed—events remain safely buffered in local SQLite until the next available link.',
      stackTitle: 'Technology Stack by Subsystem',
      structureTitle: 'Modular Project Directory Structure',
      roadmapTitle: '7-Stage Engineering Roadmap',
    },
    parent: {
      title: 'Parent Control Panel',
      subtitle:
        'Every policy mutation is signed client-side with the paired Ed25519 key and verified by the local daemon with anti-replay nonces.',
      pcState: 'Monitored PC',
      scheduleStatus: 'Schedule Status',
      blockedCount: 'Blocked & Alerts',
      syncQueue: 'Offline Outbox',
      restrictionsToggle: 'Restrictions Mode',
      dailyQuota: 'Daily Gaming Quota (min)',
      activityTitle: 'Activity & Launch Attempts',
      activitySubtitle: 'Allowed vs. blocked events recorded in local SQLite',
      appsTitle: 'Detected Windows Games & Applications',
      addApp: 'Add Application',
      tempUnlock: '+30m Grant',
      websitesTitle: 'Gaming Website Control (Chrome, Edge, Firefox)',
      addWebsite: 'Add Domain',
      privacyHint: 'Privacy by design: logs domain and timestamp only—never URL paths, passwords, or page content.',
      scheduleTitle: 'Weekly Gaming Schedule',
      weekdaysLabel: 'Mon–Fri (allowed window; outside hours blocked)',
      weekendsLabel: 'Sat–Sun (allowed window)',
      saveSchedule: 'Save Schedule',
      eventsTitle: 'Event Log & Security Audit',
      searchPlaceholder: 'Filter by app, domain, or reason...',
      notificationsTitle: 'Parent Notification Preferences',
      emptyEvents: 'No events match the current filter.',
    },
    lab: {
      title: 'Policy Engine, Offline Queue & Scenario Verification',
      subtitle:
        'Test the real rule engine, local SQLite outbox buffering, unauthorized command rejection, and all 10 acceptance scenarios.',
      processTestTitle: 'Process Launch Evaluation (.exe)',
      runProcessTest: 'Evaluate Launch',
      websiteTestTitle: 'Gaming Domain Evaluation',
      runWebsiteTest: 'Evaluate Domain',
      transportTitle: 'Network Mode & Offline Sync',
      tamperTitle: 'Integrity & Tamper Resistance Tests',
      testUnsignedCmd: 'Send Unpaired Smartphone Command',
      acceptanceTitle: 'Acceptance Verification Matrix (10 Scenarios)',
      runAllScenarios: 'Run All 10 Scenarios',
    },
    licensing: {
      title: 'Offline Licensing & Device Pairing',
      subtitle:
        'Irreversible SHA-256 hardware digest, Ed25519-signed .fglic license verified completely offline, and QR code pairing.',
      pairingTitle: 'Parent Smartphone Pairing (QR & One-Time Code)',
      rotateCode: 'Rotate Code',
      devicesTitle: 'Bound Devices & Installation IDs',
      fingerprintTitle: 'Hardware Binding, Issuance & Transfer',
      reissueLicense: 'Sign Offline License',
      transferLicense: 'Transfer to New Motherboard',
      verifyTitle: 'Local Offline .fglic Signature Verification',
      verifyValid: 'Verify Authentic License',
      verifyTampered: 'Test Tampered Payload',
    },
    sources: {
      title: 'Windows Client (.NET 10 LTS) & Protocol Sources (/native/)',
      subtitle:
        'Complete Visual Studio solution (.sln), Windows Service (ETW + IFEO/NTFS + Named Pipe IPC), WPF dark UI, xUnit tests, PowerShell scripts, and Windows 10/11 guide.',
      copy: 'Copy',
      copied: 'Copied',
      download: 'Download File',
    },
  },
  uk: {
    appName: 'FamilyGuard',
    nav: {
      architecture: 'Архітектура',
      parent: 'Панель батьків',
      lab: 'Рушій і тести',
      licensing: 'Ліцензія та QR',
      sources: 'Код Windows / .NET 10',
    },
    topbar: {
      sectionPrefix: 'FamilyGuard',
      syncNow: 'Синхронізувати',
      syncing: 'Синхронізація...',
      offlineBadge: 'Автономно',
      pairedReady: 'Ed25519 активний',
    },
    status: {
      onlineLan: 'У мережі · LAN mTLS',
      onlineWg: 'У мережі · WireGuard VPN',
      offlineAutonomous: 'Без мережі · Автономний режим',
      serviceRunning: 'Служба працює',
      serviceStopped: 'Збій служби',
      integrityOk: 'Цілісність підтверджено',
      integrityAlert: 'Порушення цілісності',
      restrictionsOn: 'Обмеження активні',
      restrictionsOff: 'Обмеження на паузі',
      allowedNow: 'Ігровий час відкрито',
      restrictedNow: 'Ігри обмежено розкладом',
      allowed: 'Дозволено',
      blocked: 'Заблоковано',
      queuedOffline: 'В офлайн-черзі',
      syncedAcked: 'Синхронізовано (ACK)',
    },
    rules: {
      whitelist: 'Білий список',
      blacklist: 'Чорний список',
      schedule: 'За розкладом',
      automation_monitored: 'Контроль макросів',
    },
    architecture: {
      title: 'FamilyGuard: Архітектура та Етап 2 (.NET 10 LTS Windows Client)',
      subtitle:
        'Локально-автономна (Local-First) система батьківського контролю без обов’язкового центрального сервера: повноцінне рішення Windows 10/11 (.NET 10 LTS Service + WPF UI + IFEO/NTFS/ETW), SQLite, Ed25519 та мобільні модулі Android/iOS.',
      honestyTitle: 'Інженерна межа середовища виконання',
      honestyBody:
        'Поточний контейнер працює на Linux без .NET 10 SDK. Повне рішення Visual Studio (FamilyGuard.Windows.sln), служба Windows, ETW-монітор, передзапускове блокування IFEO + NTFS Execute-Deny ACL, WPF-інтерфейс, xUnit-тести та PowerShell-скрипти знаходяться в /native/windows-client/ і потребують збірки та перевірки на реальному Windows 10/11.',
      topologyTitle: 'Схема взаємодії компонентів (Local-First P2P)',
      natNoteTitle: 'Чесне мережеве обмеження (різні мережі та NAT)',
      natNoteBody:
        'У локальній мережі пристрої спілкуються напряму через mDNS + TLS 1.3 (mTLS). Через інтернет використовується тунель WireGuard VPN. Без WireGuard або ретранслятора миттєва доставка між різними NAT не гарантується — події надійно зберігаються в локальній SQLite до наступного з’єднання.',
      stackTitle: 'Технологічний стек за підсистемами',
      structureTitle: 'Модульна структура проєкту',
      roadmapTitle: 'Дорожня карта розробки (Етапи 1–7)',
    },
    parent: {
      title: 'Панель керування батьків',
      subtitle:
        'Кожна зміна правил підписується ключем Ed25519 спареного пристрою та перевіряється локальною службою із захистом від повтору (nonce).',
      pcState: 'Контрольований ПК',
      scheduleStatus: 'Статус розкладу',
      blockedCount: 'Блокувань і тривог',
      syncQueue: 'Черга синхронізації',
      restrictionsToggle: 'Режим обмежень',
      dailyQuota: 'Добовий ліміт ігор (хв)',
      activityTitle: 'Активність і спроби запуску',
      activitySubtitle: 'Дозволені та заблоковані події з локальної SQLite',
      appsTitle: 'Виявлені ігри та програми Windows',
      addApp: 'Додати програму',
      tempUnlock: '+30 хв',
      websitesTitle: 'Контроль ігрових сайтів (Chrome, Edge, Firefox)',
      addWebsite: 'Додати домен',
      privacyHint: 'Конфіденційність: зберігається лише домен і час, без URL-шляхів, паролів і вмісту сторінок.',
      scheduleTitle: 'Розклад ігрового часу',
      weekdaysLabel: 'Пн–Пт (дозволений інтервал)',
      weekendsLabel: 'Сб–Нд (дозволений інтервал)',
      saveSchedule: 'Зберегти розклад',
      eventsTitle: 'Журнал подій та аудит безпеки',
      searchPlaceholder: 'Пошук за грою, доменом або причиною...',
      notificationsTitle: 'Налаштування сповіщень',
      emptyEvents: 'Подій за обраним фільтром поки немає.',
    },
    lab: {
      title: 'Рушій політик, офлайн-черга та перевірка сценаріїв',
      subtitle:
        'Перевірка реального ядра правил, автономної черги SQLite, відхилення неавторизованих команд та 10 приймальних сценаріїв.',
      processTestTitle: 'Перевірка запуску файлу (.exe)',
      runProcessTest: 'Перевірити запуск',
      websiteTestTitle: 'Перевірка ігрового сайту',
      runWebsiteTest: 'Перевірити домен',
      transportTitle: 'Мережевий режим і синхронізація',
      tamperTitle: 'Перевірка цілісності та спроб обходу',
      testUnsignedCmd: 'Надіслати команду з чужого смартфона',
      acceptanceTitle: 'Матриця приймального тестування (10 сценаріїв)',
      runAllScenarios: 'Запустити всі 10 сценаріїв',
    },
    licensing: {
      title: 'Офлайн-ліцензування та спарення пристроїв',
      subtitle:
        'Незворотний SHA-256 відбиток обладнання, цифровий підпис Ed25519 (.fglic), локальна перевірка без сервера та QR-спарення.',
      pairingTitle: 'Спарення смартфона батьків (QR та код)',
      rotateCode: 'Оновити код',
      devicesTitle: 'Підключені пристрої та ідентифікатори',
      fingerprintTitle: 'Апаратна прив’язка та перенесення ліцензії',
      reissueLicense: 'Підписати ліцензію',
      transferLicense: 'Перенести на нову плату',
      verifyTitle: 'Локальна перевірка підпису .fglic',
      verifyValid: 'Перевірити справжню ліцензію',
      verifyTampered: 'Імітувати підробку файлу',
    },
    sources: {
      title: 'Вихідні модулі Windows Client (.NET 10 LTS) та протоколів (/native/)',
      subtitle:
        'Повне рішення Visual Studio (.sln), Windows Service (ETW + IFEO/NTFS + Named Pipe IPC), WPF UI, xUnit-тести, PowerShell-скрипти та інструкція для Windows 10/11.',
      copy: 'Копіювати',
      copied: 'Скопійовано',
      download: 'Завантажити файл',
    },
  },
};
