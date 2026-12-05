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
    private readonly System.Text.Json.Nodes.JsonObject computers = new();
    private string? selected;
    private async Task StoreComputers() => await SecureStorage.Default.SetAsync("familyguard-computers",computers.ToJsonString());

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
            var list=await SecureStorage.Default.GetAsync("familyguard-computers");
            if(list!=null && System.Text.Json.Nodes.JsonNode.Parse(list) is System.Text.Json.Nodes.JsonObject dict)
                foreach(var item in dict) computers[item.Key]=item.Value?.DeepClone();
            string? saved;
            try { saved = await SecureStorage.Default.GetAsync("familyguard-session"); }
            catch { saved = null; }
            if (computers.Count==0 && !string.IsNullOrEmpty(saved)) { client = new ParentClient(saved); await Refresh(); selected=state!.Computer; computers[selected]=saved; await StoreComputers(); } else Render();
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
            body.Add(Text("Подключённые компьютеры", 22, true));
            foreach(var item in computers){
                var key=item.Key;
                body.Add(Button(key,async ()=>{selected=key;client=new ParentClient((string)computers[key]!);await Refresh();}));
            }
            body.Add(Text("Наведите камеру телефона на QR-код на экране компьютера.", 16));
            body.Add(Button("Сканировать QR-код", async () => {
                if (await Permissions.RequestAsync<Permissions.Camera>() != PermissionStatus.Granted) {
                    status.Text = "Для сканирования разрешите доступ к камере в настройках телефона."; return;
                }
                var scanner = new ScannerPage();
                await Navigation.PushModalAsync(scanner);
                var value = await scanner.Result;
                if (value is null) return;
                var name=await DisplayPromptAsync("Кто контролирует компьютер?","Имя родителя","Далее","Отмена",maxLength:64);
                if(string.IsNullOrWhiteSpace(name))return;
                var password=new Entry { IsPassword=true, MaxLength=128, Placeholder="Не менее 8 символов" };
                var done=new TaskCompletionSource<string?>();
                var save=new Button {Text="Связать устройства"}; var cancel=new Button {Text="Отмена"};
                var dialog=new ContentPage { Content=new VerticalStackLayout { Padding=24, Spacing=12, Children={Text("Пароль для открытия FamilyGuard на ПК",21,true),password,save,cancel} } };
                save.Clicked+=async (_,_)=>{if(password.Text?.Length>=8){done.TrySetResult(password.Text);await Navigation.PopModalAsync();}};
                cancel.Clicked+=async (_,_)=>{done.TrySetResult(null);await Navigation.PopModalAsync();};
                dialog.Disappearing+=(_,_)=>done.TrySetResult(null);
                await Navigation.PushModalAsync(dialog);
                var secret=await done.Task;
                if(secret==null)return;
                value=await ParentClient.Claim(value,name.Trim(),secret);
                var pendingKey=value.Split('|')[1];computers[pendingKey]=value; await StoreComputers();
                var candidate = new ParentClient(value);
                try { state = await candidate.Get(); }
                catch { candidate.Dispose(); throw; }
                client = candidate; computers.Remove(pendingKey); selected=state.Computer; computers[selected]=value; await StoreComputers();
                status.Text = $"Обновлено в {DateTime.Now:t}";
                try { await SecureStorage.Default.SetAsync("familyguard-session", value); }
                catch { status.Text += " · Подключение сохранено только до закрытия приложения."; }
                Render();
            }, true));
            body.Add(status);
            return;
        }

        body.Add(Text(state?.Computer ?? "Подключённый компьютер", 22, true));
        body.Add(status);
        body.Add(Button("Все компьютеры",()=>{client?.Dispose();client=null;state=null;tab=0;Render();return Task.CompletedTask;}));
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
                body.Add(Button("Техническая информация",()=>DisplayAlertAsync("Техническая информация",$"Служба: {current.ServiceRunning}\nApplication Identity: {current.AppIdRunning}\nБаза событий: {current.DatabaseHealthy}\nВерсия настроек: {current.Version}","Закрыть")));
                body.Add(Button("Учётная запись ребёнка",async ()=>{var name=await DisplayPromptAsync("Стандартная учётная запись Windows","Введите локальное имя ребёнка.","Сохранить","Отмена");if(!string.IsNullOrWhiteSpace(name))await Apply(new("child",name.Trim(),null,null,null,current.Version));}));
                bool disabled=current.Mode!="Enforced";
                body.Add(Button(disabled?"Включить контроль":"Отключить контроль",async ()=>{
                    if(await DisplayAlertAsync("Изменить режим контроля?",current.Computer,"Применить","Отмена"))
                        await Apply(new(disabled?"enable":"disable",null,null,null,null,current.Version));
                }));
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
                body.Add(Text("Попытки запуска запрещённых приложений", 21, true));
                var attempts=current.Events.Where(e=>e.Reason=="APPLOCKER_AUDIT_WOULD_BLOCK" || e.Reason=="APPLOCKER_PRE_EXECUTION_BLOCKED" || e.Reason.StartsWith("AUDIT_",StringComparison.Ordinal)).ToArray();
                if (attempts.Length == 0) body.Add(Text("Служба пока не записала событий.", 16));
                foreach (var e in attempts) {
                    body.Add(Text(e.Name, 17, true));
                    body.Add(Text($"{e.At.ToLocalTime():g} · {e.Decision}\n{e.Reason}", 14));
                }
            } else {
                body.Add(Text("Правила приложений", 21, true));
                if (current.Apps.Length == 0) body.Add(Text("Список пуст. Добавьте приложение и выберите учётную запись ребёнка на компьютере.", 16));
                body.Add(Button("Найти приложения на ПК",async ()=>{
                    status.Text="Ищем приложения на компьютере…";
                    var scanned=await client!.Apply(new("scan",null,null,null,null,current.Version));
                    state=scanned;
                    var added=scanned.Apps.Count(a=>!current.Apps.Any(old=>old.Id==a.Id));
                    status.Text=added>0?$"Добавлено приложений: {added}":"Новых приложений в папках поиска не найдено.";
                    Render();
                }));
                body.Add(Button("Добавить программу по пути",async ()=>{
                    var path=await DisplayPromptAsync("Программа на ПК","Укажите полный путь к EXE. Его можно скопировать из свойств ярлыка на ПК.","Добавить","Отмена",maxLength:260);
                    if(!string.IsNullOrWhiteSpace(path))await Apply(new("add-exe",path.Trim().Trim('"'),null,null,null,current.Version));
                }));
                foreach (var group in current.Apps.GroupBy(a=>a.Mode)) { body.Add(Text(group.Key=="Whitelist"?"Белый список":group.Key=="Blacklist"?"Чёрный список":ModeName(group.Key),20,true)); foreach (var a in group) {
                    body.Add(Text(a.Name, 17, true));
                    body.Add(Text(ModeName(a.Mode), 15));
                    body.Add(Button("Расписание по дням",async ()=>{
                        var editor=new SchedulePage(a.Schedule);
                        await Navigation.PushModalAsync(editor);
                        var schedule=await editor.Result;
                        if(schedule!=null)await Apply(new("rule",a.Id,"Schedule",a.Mode,null,current.Version,schedule));
                    }));
                    body.Add(Button("Изменить правило", async () => {
                        string[] modes = ["Whitelist","Blacklist","Schedule"];
                        var choice = await DisplayActionSheetAsync(a.Name,"Отмена",null,modes.Select(ModeName).ToArray());
                        var next = modes.FirstOrDefault(m => ModeName(m) == choice);
                        if (next is null || next == a.Mode) return;
                        if (await DisplayAlertAsync("Изменить правило?", $"{a.Name} · {ModeName(next)}", "Сохранить","Отмена"))
                            await Apply(new("rule",a.Id,next,a.Mode,null,current.Version));
                    }));
                }
            }
            }
        }
        body.Add(Button("Отключить телефон", async () => {
            if (!await DisplayAlertAsync("Отключить телефон?","Для подключения снова понадобится строка с компьютера.","Отключить","Отмена")) return;
            computers.Remove(selected ?? state?.Computer ?? ""); await StoreComputers(); SecureStorage.Default.Remove("familyguard-session");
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

