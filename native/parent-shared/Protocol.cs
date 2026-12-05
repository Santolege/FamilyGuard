using System.Text.Json.Serialization;
namespace FamilyGuard.Parent;

public sealed record ParentWindow(int StartMin, int EndMin);
public sealed record ParentDay(int DayOfWeek, ParentWindow[] AllowedWindows);
public sealed record ParentApp(string Id, string Name, string Mode, ParentDay[]? Schedule = null);
public sealed record ParentEvent(DateTimeOffset At, string Name, string Decision, string Reason);
public sealed record ParentState(string Computer, string Mode, bool ServiceRunning, bool AppIdRunning,
    bool DatabaseHealthy, bool CanManage, int Quota, int Version, ParentApp[] Apps, ParentEvent[] Events);
public sealed record Change(string Action, string? Id, string? Mode, string? PreviousMode, int? Minutes, int Version, ParentDay[]? Schedule = null);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(ParentState))]
[JsonSerializable(typeof(Change))]
internal partial class ParentJson : JsonSerializerContext { }

