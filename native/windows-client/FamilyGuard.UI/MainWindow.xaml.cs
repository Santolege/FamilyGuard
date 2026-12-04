using System.Windows;
using System.Windows.Controls;
using FamilyGuard.Core.Discovery;
using FamilyGuard.Core.Ipc;
using FamilyGuard.Core.Models;
using FamilyGuard.Core.Policy;
using FamilyGuard.UI.Ipc;
using Microsoft.Win32;

namespace FamilyGuard.UI;

public partial class MainWindow : Window
{
    private readonly ServiceIpcClient _ipc = new();
    private DashboardStateDto? _state;

    public MainWindow()
    {
        InitializeComponent();
        Loaded += async (_, _) => await LoadStateAsync();
    }

    private async Task LoadStateAsync()
    {
        try
        {
            StatusBannerText.Text = "Обмен с FamilyGuardService...";
            _state = await _ipc.GetStateAsync();
            RenderState();
            StatusBannerText.Text = $"Подключено к службе · Версия политики v{_state.Policy.Version}";
        }
        catch (Exception ex)
        {
            StatusBannerText.Text = $"Служба недоступна: {ex.Message}";
            KpiServiceStatus.Text = "Остановлена / Нет связи";
        }
    }

    private void RenderState()
    {
        if (_state is null) return;

        KpiServiceStatus.Text = _state.Health.ServiceRunning ? "Работает (Session 0)" : "Остановлена";
        KpiRestrictionsStatus.Text = _state.Policy.RestrictionsEnabled ? "Ограничения включены" : "Ограничения на паузе";
        KpiDetectedCount.Text = _state.Apps.Count.ToString();
        KpiAllowedCount.Text = _state.Apps.Count(a => a.RuleMode == AppRuleMode.Whitelist).ToString();
        KpiBlockedCount.Text = _state.Apps.Count(a => a.RuleMode == AppRuleMode.Blacklist).ToString();

        DashboardEventsGrid.ItemsSource = _state.RecentEvents.Take(30).ToList();
        FullEventsGrid.ItemsSource = _state.RecentEvents;
        EnforcementAuditGrid.ItemsSource = _state.EnforcementAudit;

        var wk = _state.Policy.WeeklySchedule.FirstOrDefault(d => d.DayOfWeek == 1)?.AllowedWindows.FirstOrDefault();
        var we = _state.Policy.WeeklySchedule.FirstOrDefault(d => d.DayOfWeek == 6)?.AllowedWindows.FirstOrDefault();
        if (wk is not null)
        {
            WeekdayStartBox.Text = PolicyEngine.FormatMin(wk.StartMin);
            WeekdayEndBox.Text = PolicyEngine.FormatMin(wk.EndMin);
        }
        if (we is not null)
        {
            WeekendStartBox.Text = PolicyEngine.FormatMin(we.StartMin);
            WeekendEndBox.Text = PolicyEngine.FormatMin(we.EndMin);
        }
        DailyQuotaBox.Text = _state.Policy.DailyGamingQuotaMinutes.ToString();
        ChildAccountBox.Text = _state.Policy.MonitoredChildUsername;

        SysServiceLine.Text = $"Windows Service: {(_state.Health.ServiceRunning ? "Running" : "Stopped")} · ОС: {_state.Health.OsEdition}";
        SysDbLine.Text = $"SQLite база данных: {(_state.Health.DatabaseHealthy ? "OK (WAL)" : "Ошибка")} · {_state.Health.DatabasePath}";
        SysSyncLine.Text = $"Очередь синхронизации (офлайн): {_state.Health.QueuedOfflineEvents} событий ожидают передачи родителю";
        SysVersionLine.Text = $"Версия клиента: {_state.Health.ClientVersion} · Runtime: .NET {_state.Health.DotNetVersion}";
        SysEnforcementLine.Text = $"Активные механизмы блокировки: {_state.Health.ActiveEnforcementSummary} (AppLocker={_state.Health.AppLockerAvailable})";
        SysIntegrityLine.Text = $"Целостность компонентов: {(_state.Health.IntegrityVerified ? "OK" : "НАРУШЕНА")} · Authenticode подпись: {(_state.Health.AuthenticodeSigned ? "Да" : "Не подписано (dev-сборка)")}";

        ApplyAppFilter();
    }

    private void ApplyAppFilter()
    {
        if (_state is null) return;
        var q = (AppSearchBox.Text ?? string.Empty).Trim();
        var modeFilter = (AppModeFilterBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Все";

        var filtered = _state.Apps.Where(a =>
        {
            if (modeFilter != "Все" && !a.RuleMode.ToString().Equals(modeFilter, StringComparison.OrdinalIgnoreCase))
                return false;
            if (string.IsNullOrEmpty(q)) return true;
            return a.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                   || a.ExecutableName.Contains(q, StringComparison.OrdinalIgnoreCase)
                   || a.ExecutablePath.Contains(q, StringComparison.OrdinalIgnoreCase);
        }).ToList();

        AppsGrid.ItemsSource = filtered;
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await LoadStateAsync();
    private void OnAppFilterChanged(object sender, EventArgs e) => ApplyAppFilter();

    private async void OnToggleRestrictionsClick(object sender, RoutedEventArgs e)
    {
        if (_state is null) return;
        await RunAdminActionAsync(() =>
            _ipc.SavePolicyAsync(_state.Policy with { RestrictionsEnabled = !_state.Policy.RestrictionsEnabled }));
    }

    private async void OnRescanAppsClick(object sender, RoutedEventArgs e) =>
        await RunAdminActionAsync(() => _ipc.RescanAppsAsync());

    private async void OnVerifyEnforcementClick(object sender, RoutedEventArgs e) =>
        await RunAdminActionAsync(() => _ipc.VerifyEnforcementAsync());

    private async void OnAddExeClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Выберите исполняемый файл игры или программы",
            Filter = "Исполняемые файлы (*.exe)|*.exe"
        };
        if (dlg.ShowDialog() != true) return;

        var inspected = InstalledAppScanner.InspectExecutable(dlg.FileName, AppRuleMode.Blacklist);
        if (inspected is null) return;
        await RunAdminActionAsync(() => _ipc.UpsertAppAsync(inspected));
    }

    private async void OnSetSelectedBlacklistClick(object sender, RoutedEventArgs e) =>
        await UpdateSelectedAppModeAsync(AppRuleMode.Blacklist);

    private async void OnSetSelectedWhitelistClick(object sender, RoutedEventArgs e) =>
        await UpdateSelectedAppModeAsync(AppRuleMode.Whitelist);

    private async void OnSetSelectedScheduleClick(object sender, RoutedEventArgs e) =>
        await UpdateSelectedAppModeAsync(AppRuleMode.Schedule);

    private async Task UpdateSelectedAppModeAsync(AppRuleMode mode)
    {
        if (AppsGrid.SelectedItem is not AppRule selected)
        {
            MessageBox.Show("Выберите приложение в таблице.", "FamilyGuard", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        await RunAdminActionAsync(() => _ipc.UpsertAppAsync(selected with { RuleMode = mode }));
    }

    private async void OnDeleteSelectedAppClick(object sender, RoutedEventArgs e)
    {
        if (AppsGrid.SelectedItem is not AppRule selected) return;
        await RunAdminActionAsync(() => _ipc.DeleteAppAsync(selected.Id));
    }

    private async void OnSaveScheduleClick(object sender, RoutedEventArgs e)
    {
        if (_state is null) return;
        if (!TryParseHHMM(WeekdayStartBox.Text, out var wkS) || !TryParseHHMM(WeekdayEndBox.Text, out var wkE)
            || !TryParseHHMM(WeekendStartBox.Text, out var weS) || !TryParseHHMM(WeekendEndBox.Text, out var weE)
            || !int.TryParse(DailyQuotaBox.Text, out var quota))
        {
            MessageBox.Show("Проверьте формат времени (ЧЧ:ММ) и лимита в минутах.", "FamilyGuard", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var schedule = Enumerable.Range(0, 7).Select(day => new DaySchedule(
            day,
            day is 0 or 6
                ? [new TimeWindow(Math.Min(weS, weE), Math.Max(weS, weE))]
                : [new TimeWindow(Math.Min(wkS, wkE), Math.Max(wkS, wkE))])).ToList();

        await RunAdminActionAsync(() => _ipc.SavePolicyAsync(_state.Policy with
        {
            WeeklySchedule = schedule,
            DailyGamingQuotaMinutes = Math.Clamp(quota, 15, 1440),
            MonitoredChildUsername = ChildAccountBox.Text.Trim()
        }));
    }

    private async Task RunAdminActionAsync(Func<Task<DashboardStateDto>> action)
    {
        try
        {
            _state = await action();
            RenderState();
            StatusBannerText.Text = $"Применено · Версия политики v{_state.Policy.Version}";
        }
        catch (UnauthorizedAccessException ex)
        {
            MessageBox.Show(
                $"{ex.Message}\n\nЗапустите FamilyGuard.UI от имени администратора Windows (учётной записи родителя).",
                "Требуются права администратора",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Ошибка взаимодействия со службой: {ex.Message}", "FamilyGuard", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static bool TryParseHHMM(string text, out int minutes)
    {
        minutes = 0;
        var parts = text.Trim().Split(':');
        if (parts.Length != 2) return false;
        if (!int.TryParse(parts[0], out var h) || !int.TryParse(parts[1], out var m)) return false;
        if (h < 0 || h > 24 || m < 0 || m > 59 || (h == 24 && m > 0)) return false;
        minutes = h * 60 + m;
        return true;
    }
}
