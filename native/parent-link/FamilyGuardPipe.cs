using System.Text.Json;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using FamilyGuard.Parent;

internal sealed class FamilyGuardPipe {
    private const string Name = "FamilyGuard.Service.IPC.v2";

    public async Task<JsonObject> Send(string command, JsonNode? value, CancellationToken cancel) {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(45));
        using var pipe = new NamedPipeClientStream(".", Name, PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(4000, timeout.Token);
        var utf8 = new UTF8Encoding(false);
        using var writer = new StreamWriter(pipe, utf8, leaveOpen:true) { AutoFlush = true };
        using var reader = new StreamReader(pipe, utf8, leaveOpen:true);
        var request = new JsonObject { ["command"] = command, ["payloadJson"] = value?.ToJsonString() };
        await writer.WriteLineAsync(request.ToJsonString().AsMemory(), timeout.Token);
        var line = await reader.ReadLineAsync(timeout.Token);
        var response = JsonNode.Parse(line ?? throw new IOException())!.AsObject();
        if (response["success"]?.GetValue<bool>() != true) throw new IOException("Service rejected the request.");
        return JsonNode.Parse(response["dataJson"]!.GetValue<string>())!.AsObject();
    }

    public static ParentState Project(JsonObject raw, bool manage) {
        var policy = raw["policy"]!;
        var health = raw["health"]!;
        var apps = raw["apps"]!.AsArray().Select(a => new ParentApp((string)a!["id"]!,
            (string)a["name"]!, (string)a["ruleMode"]!, a["customSchedule"]?.Deserialize<ParentDay[]>(new JsonSerializerOptions(JsonSerializerDefaults.Web)))).ToArray();
        var events = raw["recentEvents"]!.AsArray().Take(30).Select(e => new ParentEvent(
            e!["occurredAt"]!.GetValue<DateTimeOffset>(), (string)e["targetName"]!,
            (string)e["decision"]!, (string)e["reasonCode"]!)).ToArray();
        var mode = (string)policy["enforcementMode"]!;
        return new(Environment.MachineName, mode, (bool)health["serviceRunning"]!,
            (bool)health["appIdSvcRunning"]!, (bool)health["databaseHealthy"]!,
            manage && mode == "AuditOnly" && (bool)policy["restrictionsEnabled"]!,
            (int)policy["dailyGamingQuotaMinutes"]!, (int)policy["version"]!, apps, events);
    }
}


