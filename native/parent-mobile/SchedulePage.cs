namespace FamilyGuard.Parent;

internal sealed class SchedulePage : ContentPage {
    readonly TaskCompletionSource<ParentDay[]?> completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    readonly Entry[] hours = new Entry[7];
    readonly Label error = new() { TextColor = Colors.DarkRed };
    ParentDay[]? result;
    public Task<ParentDay[]?> Result => completion.Task;

    public SchedulePage(ParentDay[]? existing) {
        var content=new VerticalStackLayout { Padding=24, Spacing=12 };
        content.Add(new Label { Text="Расписание по дням",FontSize=25,FontAttributes=FontAttributes.Bold });
        content.Add(new Label { Text="Укажите разрешённые часы по времени ПК, например 16:00–18:00, 20:00–21:00. Пустой день — запуск запрещён. Для всего дня введите 00:00–24:00." });
        string[] names=["Понедельник","Вторник","Среда","Четверг","Пятница","Суббота","Воскресенье"];
        for(int i=0;i<7;i++){
            var day=(i+1)%7;
            var windows=existing?.FirstOrDefault(d=>d.DayOfWeek==day)?.AllowedWindows;
            var entry=new Entry { Placeholder="Выходной от игр", Text=windows==null?"":string.Join(", ",windows.Select(w=>$"{Format(w.StartMin)}–{Format(w.EndMin)}")) };
            hours[day]=entry;
            content.Add(new Label { Text=names[i],FontAttributes=FontAttributes.Bold });content.Add(entry);
        }
        var save=new Button { Text="Сохранить и применить" }; save.Clicked+=async (_,_)=>await Save();
        var cancel=new Button { Text="Отмена" };cancel.Clicked+=async (_,_)=>await Navigation.PopModalAsync();
        content.Add(error);content.Add(save);content.Add(cancel);
        Content=new ScrollView { Content=content };
    }

    async Task Save() {
        var days=new ParentDay[7];
        for(int day=0;day<7;day++){
            var windows=new List<ParentWindow>();
            foreach(var part in (hours[day].Text??"").Split(',',StringSplitOptions.TrimEntries|StringSplitOptions.RemoveEmptyEntries)){
                var range=part.Replace('–','-').Split('-',StringSplitOptions.TrimEntries);
                if(range.Length!=2 || !Minutes(range[0],out var start)||!Minutes(range[1],out var end)||start>=end||windows.Count>=8){
                    error.Text="Проверьте часы. Формат 16:00–18:00, до восьми интервалов на день.";return;
                }
                windows.Add(new(start,end));
            }
            days[day]=new(day,windows.OrderBy(w=>w.StartMin).ToArray());
        }
        result=days;
        await Navigation.PopModalAsync();
    }

    protected override void OnDisappearing() { base.OnDisappearing(); completion.TrySetResult(result); }
    static string Format(int n) => $"{n/60:00}:{n%60:00}";
    static bool Minutes(string s,out int minutes) {
        minutes=0;
        if(s=="24:00"){minutes=1440;return true;}
        if(!TimeOnly.TryParseExact(s,"HH:mm",System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.None,out var time))return false;
        minutes=time.Hour*60+time.Minute;return true;
    }
}
