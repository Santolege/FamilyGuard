using System.Diagnostics;
using FamilyGuard.Parent;

bool management = args.Length == 2 && args[1] == "--test-quota";
using var gateway = Process.Start(new ProcessStartInfo(args[0], management ? "127.0.0.1 --manage" : "127.0.0.1") {
    RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true
}) ?? throw new Exception("Gateway did not start.");
try {
    string? line;
    do { line = await gateway.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15)); }
    while (line != null && !line.StartsWith("FG1|"));
    if (line == null) throw new Exception("Gateway did not provide pairing.");
    var parts = line.Split('|');
    using (var invalid = new ParentClient(string.Join('|',parts[0],parts[1],new string('0',64),parts[3]))) {
        try { await invalid.Get(); throw new Exception("Unexpected trust."); } catch (HttpRequestException) { }
    }
    using (var invalid = new ParentClient(string.Join('|',parts[0],parts[1],parts[2],new string('0',64)))) {
        try { await invalid.Get(); throw new Exception("Unexpected authorization."); }
        catch (InvalidOperationException ex) when (ex.Message.Contains("Сеанс")) { }
    }
    using var phone = new ParentClient(line);
    var first = await phone.Get();
    if (!first.ServiceRunning || !first.DatabaseHealthy) throw new Exception("Unhealthy service.");
    Console.WriteLine($"TLS pin, authorization, service and database OK. Mode={first.Mode}, events={first.Events.Length}");
    var minutes = first.Quota == 120 ? 135 : 120;
    if (!management) {
        try { await phone.Apply(new("quota",null,null,null,minutes,first.Version)); throw new Exception("Read-only write accepted."); }
        catch (InvalidOperationException ex) when (ex.Message.Contains("просмотр")) { }
        Console.WriteLine("Read-only configuration rejected the mutation.");
    } else {
        if (first.Mode != "AuditOnly" || !first.CanManage || first.Apps.Length != 0)
            throw new Exception("Live quota test requires an empty AuditOnly configuration.");
        try {
            await phone.Apply(new("quota",null,null,null,minutes,first.Version));
            if ((await phone.Get()).Quota != minutes) throw new Exception("Write verification failed.");
            Console.WriteLine($"Service confirmed quota {minutes}.");
        } finally {
            var current = await phone.Get();
            if (current.Quota == minutes) await phone.Apply(new("quota",null,null,null,first.Quota,current.Version));
            if ((await phone.Get()).Quota != first.Quota) throw new Exception("Quota rollback failed.");
            Console.WriteLine($"Restored and verified quota {first.Quota}.");
        }
    }
} finally {
    if (!gateway.HasExited) { gateway.Kill(); await gateway.WaitForExitAsync(); }
}
