using System.Text.Json.Serialization;
namespace FamilyGuard.Parent;

public sealed record ParentApp(string Id, string Name, string Mode);
public sealed record ParentEvent(DateTimeOffset At, string Name, string Decision, string Reason);
public sealed record ParentState(string Computer, string Mode, bool ServiceRunning, bool AppIdRunning,
    bool DatabaseHealthy, bool CanManage, int Quota, int Version, ParentApp[] Apps, ParentEvent[] Events);
public sealed record Change(string Action, string? Id, string? Mode, string? PreviousMode, int? Minutes, int Version);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(ParentState))]
[JsonSerializable(typeof(Change))]
internal partial class ParentJson : JsonSerializerContext { }
