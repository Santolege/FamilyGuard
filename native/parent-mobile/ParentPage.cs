namespace FamilyGuard.Parent;

internal sealed class ParentPage : ContentPage {
    private static readonly Color Ink = Color.FromArgb("#193B36");
    private static readonly Color Muted = Color.FromArgb("#506863");
    private static readonly Color Paper = Color.FromArgb("#F5F7F2");
    private readonly VerticalStackLayout body = new() { Padding = new Thickness(22,18,22,30), Spacing = 14 };
    private readonly Label status = Text("", 14);
    private ParentClient? client;
    private ParentState? state;
    private bool busy, loaded;
    private int tab;

    public ParentPage() {
        BackgroundColor = Paper;
        Content = new ScrollView { Content = body };
        Render();
    }

    protected override async void OnAppearing() {
        base.OnAppearing();
        if (loaded) return;
        loaded = true;
        await Run(async () => {
            string? saved;
            try { saved = await SecureStorage.Default.GetAsync("familyguard-session"); }
            catch { saved = null; }
            if (!string.IsNullOrEmpty(saved)) { client = new ParentClient(saved); await Refresh(); }
        });
    }

    private static Label Text(string value, int size, bool bold = false) => new() {
        Text = value, FontSize = size, TextColor = bold ? Ink : Muted,
        FontAttributes = bold ? FontAttributes.Bold : FontAttributes.None
    };

    private Button Button(string title, Func<Task> action, bool primary = false) {
        var button = new Button { Text = title, BackgroundColor = primary ? Ink : Color.FromArgb("#E1EBDF"),
            TextColor = primary ? Colors.White : Ink, CornerRadius = 12, MinimumHeightRequest = 46 };
        button.Clicked += async (_, _) => await Run(action);
        return button;
    }

    private async Task Run(Func<Task> work) {
        if (busy) return;
        busy = true; body.IsEnabled = false;
        try { await work(); }
        catch (Exception ex) {
            status.Text = ex is HttpRequestException or TaskCanceledException
                ? "Нет связи. Проверьте Wi-Fi, строку подключения и окно Parent Link на компьютере."
                : ex.Message;
            // A failed write may have reached Windows. Refresh before offering another action.
            state = null; Render();
        } finally { body.IsEnabled = true; busy = false; }
    }

    private async Task Refresh() {
        status.Text = "Получаем данные…";
        state = await client!.Get();
        status.Text = $"Обновлено в {DateTime.Now:t}";
        Render();
    }

    private void Render() {
        body.Clear();
        body.Add(Text("FamilyGuard", 32, true));
        if (client is null) {
            body.Add(Text("Подключение к компьютеру", 22, true));
            body.Add(Text("Откройте Parent Link на ПК. Подключите телефон к той же сети и вставьте приватную строку FG1.", 16));
            var entry = new Entry { Placeholder = "Строка FG1", IsPassword = true, TextColor = Ink,
                PlaceholderColor = Muted, BackgroundColor = Colors.White, IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
            body.Add(entry);
            body.Add(Button("Подключить компьютер", async () => {
                var value = entry.Text?.Trim() ?? "";
                var candidate = new ParentClient(value);
                try { state = await candidate.Get(); }
                catch { candidate.Dispose(); throw; }
                client = candidate;
                status.Text = $"Обновлено в {DateTime.Now:t}";
                try { await SecureStorage.Default.SetAsync("familyguard-session", value); }
                catch { status.Text += " · Подключение сохранено только до закрытия приложения."; }
                entry.Text = ""; Render();
            }, true));
            body.Add(status);
            return;
        }

        body.Add(Text(state?.Computer ?? "Подключённый компьютер", 22, true));
        body.Add(status);
        body.Add(Button("Обновить", Refresh));
        if (state is { } current) {
            var nav = new Grid { ColumnSpacing = 6 };
            string[] titles = ["Обзор","События","Правила"];
            for (int i = 0; i < titles.Length; i++) {
                nav.ColumnDefinitions.Add(new ColumnDefinition(GridLength.Star));
                var index = i;
                var b = Button(titles[i], () => { tab = index; Render(); return Task.CompletedTask; }, tab == i);
                b.FontSize = 13; b.Padding = new Thickness(2); nav.Add(b, i, 0);
            }
            body.Add(nav);
            if (tab == 0) {
                body.Add(Text(current.Mode == "AuditOnly" ? "Режим аудита" : current.Mode, 25, true));
                if (current.Mode == "AuditOnly") body.Add(Text("Windows записывает срабатывания правил. Приложения продолжают запускаться.", 16));
                body.Add(Text($"Служба FamilyGuard · {(current.ServiceRunning ? "работает" : "остановлена")}\nApplication Identity · {(current.AppIdRunning ? "работает" : "остановлена")}\nБаза журнала · {(current.DatabaseHealthy ? "доступна" : "ошибка")}", 16));
                body.Add(Text($"Дневная квота · {current.Quota} мин", 19, true));
                if (current.CanManage) body.Add(Button("Изменить квоту", async () => {
                    var value = await DisplayPromptAsync("Дневная квота","От 15 до 1440 минут.","Сохранить","Отмена",
                        initialValue:current.Quota.ToString(), keyboard:Keyboard.Numeric);
                    if (value is null) return;
                    if (!int.TryParse(value,out var n) || n is < 15 or > 1440) {
                        await DisplayAlertAsync("Проверьте значение","Введите целое число от 15 до 1440.","Закрыть"); return;
                    }
                    await Apply(new("quota",null,null,null,n,current.Version));
                }));
            } else if (tab == 1) {
                body.Add(Text("Последние события", 21, true));
                if (current.Events.Length == 0) body.Add(Text("Служба пока не записала событий.", 16));
                foreach (var e in current.Events) {
                    body.Add(Text(e.Name, 17, true));
                    body.Add(Text($"{e.At.ToLocalTime():g} · {e.Decision}\n{e.Reason}", 14));
                }
            } else {
                body.Add(Text("Правила приложений", 21, true));
                if (current.Apps.Length == 0) body.Add(Text("Список пуст. Добавьте приложение и выберите учётную запись ребёнка на компьютере.", 16));
                foreach (var a in current.Apps) {
                    body.Add(Text(a.Name, 17, true));
                    body.Add(Text(ModeName(a.Mode), 15));
                    if (current.CanManage) body.Add(Button("Изменить правило", async () => {
                        string[] modes = ["Whitelist","Blacklist","Schedule"];
                        var choice = await DisplayActionSheetAsync(a.Name,"Отмена",null,modes.Select(ModeName).ToArray());
                        var next = modes.FirstOrDefault(m => ModeName(m) == choice);
                        if (next is null || next == a.Mode) return;
                        if (await DisplayAlertAsync("Изменить правило?", $"{a.Name} · {ModeName(next)}", "Сохранить","Отмена"))
                            await Apply(new("rule",a.Id,next,a.Mode,null,current.Version));
                    }));
                }
            }
            if (!current.CanManage) body.Add(Text("Доступен просмотр. Для изменения правил запустите Parent Link с параметром --manage и включите аудит на ПК.", 14));
        }
        body.Add(Button("Отключить телефон", async () => {
            if (!await DisplayAlertAsync("Отключить телефон?","Для подключения снова понадобится строка с компьютера.","Отключить","Отмена")) return;
            SecureStorage.Default.Remove("familyguard-session");
            client.Dispose(); client = null; state = null; status.Text = ""; tab = 0; Render();
        }));
    }

    private async Task Apply(Change change) {
        state = await client!.Apply(change);
        status.Text = $"Служба сохранила изменения в {DateTime.Now:t}";
        Render();
    }
    private static string ModeName(string mode) => mode switch {
        "Whitelist" => "Разрешено", "Blacklist" => "Запрещено по правилу",
        "Schedule" => "По расписанию", "AutomationMonitored" => "Наблюдение", _ => mode
    };
}
