using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using FamilyGuard.Parent;
using Microsoft.AspNetCore.Server.Kestrel.Core;

if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("FamilyGuard Parent Link requires Windows.");
if (args.Length == 0 && !Console.IsInputRedirected) {
    var candidates = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
        .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up)
        .SelectMany(n => n.GetIPProperties().UnicastAddresses)
        .Select(n => n.Address).Where(ip => PrivateAddress(ip) && !IPAddress.IsLoopback(ip)).Distinct().ToArray();
    Console.WriteLine("FamilyGuard · Подключение родителей");
    if (candidates.Length == 0) {
        Console.WriteLine("Подключите компьютер к домашней сети и запустите программу снова.");
        Console.ReadLine(); return 2;
    }
    for (int i = 0; i < candidates.Length; i++) Console.WriteLine($"{i+1}. {candidates[i]}");
    Console.Write("Выберите адрес домашней сети [1]: ");
    string? input = Console.ReadLine();
    int index = 1;
    if (!string.IsNullOrWhiteSpace(input) && (!int.TryParse(input,out index) || index < 1 || index > candidates.Length)) return 2;
    bool elevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    bool allow = false;
    if (elevated) {
        Console.Write("Разрешить изменение квоты и правил в режиме аудита? [y/N] ");
        allow = string.Equals(Console.ReadLine()?.Trim(),"y",StringComparison.OrdinalIgnoreCase);
    } else Console.WriteLine("Для управления запустите шлюз от имени администратора.");
    args = allow ? [candidates[index-1].ToString(),"--manage"] : [candidates[index-1].ToString()];
}
if (args.Length is < 1 or > 2 || (args.Length == 2 && args[1] != "--manage") ||
    !IPAddress.TryParse(args[0], out var address) || !PrivateAddress(address)) {
    Console.Error.WriteLine("FamilyGuard.ParentLink.exe <private LAN IPv4 address> [--manage]");
    return 2;
}
var manage = args.Length == 2;
if (manage && !new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) {
    Console.Error.WriteLine("Start Parent Link as administrator to enable management."); return 2;
}
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var request = new CertificateRequest("CN=FamilyGuard Parent Link", key, HashAlgorithmName.SHA256);
var san = new SubjectAlternativeNameBuilder();
san.AddIpAddress(address);
request.CertificateExtensions.Add(san.Build());
using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-2), DateTimeOffset.UtcNow.AddDays(7));
// Schannel requires a persisted key handle. The import uses the current user's temporary key container.
using var cert = X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pfx), null);
var secret = RandomNumberGenerator.GetBytes(32);
string token = Convert.ToHexString(secret);
var pin = Convert.ToHexString(SHA256.HashData(cert.RawData));
var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { Args = [] });
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(options => {
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 4096;
    options.Limits.MaxConcurrentConnections = 24;
    options.Listen(address, 48761, listen => { listen.Protocols = HttpProtocols.Http1; listen.UseHttps(cert); });
});
var app = builder.Build();
var pipe = new FamilyGuardPipe();
using var gate = new SemaphoreSlim(1);
app.Use(async (ctx, next) => {
    ctx.Response.Headers.CacheControl = "no-store";
    var auth = ctx.Request.Headers.Authorization.ToString();
    if (!auth.StartsWith("Bearer ", StringComparison.Ordinal) || auth.Length != 71 ||
        !CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(auth[7..]), System.Text.Encoding.ASCII.GetBytes(token))) {
        ctx.Response.StatusCode = 401; return;
    }
    // Never accept browser-originated requests on this native-client endpoint.
    if (ctx.Request.Headers.ContainsKey("Origin")) { ctx.Response.StatusCode = 403; return; }
    try { await next(); }
    catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException or OperationCanceledException) {
        Console.Error.WriteLine($"FamilyGuard IPC: {ex.GetType().Name}");
        if (!ctx.Response.HasStarted && !ctx.RequestAborted.IsCancellationRequested) ctx.Response.StatusCode = 503;
    } catch (Exception ex) {
        Console.Error.WriteLine($"{ex.GetType().Name}: {ex.Message}\n{ex.StackTrace}");
        if (!ctx.Response.HasStarted) ctx.Response.StatusCode = 500;
    }
});
app.MapGet("/v1/state", async (CancellationToken ct) =>
    Results.Json(FamilyGuardPipe.Project(await pipe.Send("GET_STATE", null, ct), manage), ParentJson.Default.ParentState));
app.MapPost("/v1/change", async (HttpRequest http, CancellationToken ct) => {
    if (!manage) return Results.StatusCode(403);
    if (!http.HasJsonContentType()) return Results.StatusCode(415);
    Change? change;
    try { change = await JsonSerializer.DeserializeAsync(http.Body, ParentJson.Default.Change, ct); }
    catch (JsonException) { return Results.BadRequest(); }
    if (change is null) return Results.BadRequest();
    if (!await gate.WaitAsync(0, ct)) return Results.StatusCode(409);
    try {
        var raw = await pipe.Send("GET_STATE", null, ct);
        var state = FamilyGuardPipe.Project(raw, manage);
        if (!state.CanManage || change.Version != state.Version) return Results.StatusCode(409);
        JsonObject result;
        if (change.Action == "quota" && change.Minutes is >= 15 and <= 1440) {
            var policy = raw["policy"]!.DeepClone();
            policy["dailyGamingQuotaMinutes"] = change.Minutes.Value;
            result = await pipe.Send("SAVE_POLICY", policy, ct);
        } else if (change.Action == "rule" && change.Mode is "Whitelist" or "Blacklist" or "Schedule") {
            if (string.IsNullOrWhiteSpace((string?)raw["policy"]!["monitoredChildUsername"])) return Results.StatusCode(422);
            var rule = raw["apps"]!.AsArray().FirstOrDefault(a => (string?)a!["id"] == change.Id);
            if (rule is null || (string?)rule["ruleMode"] != change.PreviousMode) return Results.StatusCode(409);
            rule["ruleMode"] = change.Mode;
            result = await pipe.Send("UPSERT_APP", rule, ct);
        } else return Results.BadRequest();
        Console.WriteLine($"{DateTimeOffset.Now:t}  Parent changed {change.Action}.");
        return Results.Json(FamilyGuardPipe.Project(result, manage), ParentJson.Default.ParentState);
    } finally { gate.Release(); }
});
await app.StartAsync();
Console.WriteLine("FamilyGuard Parent Link — " + (manage ? "monitoring and audit policy management" : "monitoring"));
Console.WriteLine("Private pairing string (paste into the parent's phone):");
var pairing = $"FG1|{address}|{pin}|{token}";
Console.WriteLine(pairing);
if (!Console.IsOutputRedirected) {
    Console.WriteLine("Сканируйте QR камерой телефона, скопируйте текст и вставьте в FamilyGuard.");
    using var qr = QRCoder.QRCodeGenerator.GenerateQrCode(pairing, QRCoder.QRCodeGenerator.ECCLevel.M);
    var rows = qr.ModuleMatrix;
    var oldForeground = Console.ForegroundColor;
    var oldBackground = Console.BackgroundColor;
    try {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Console.ForegroundColor = ConsoleColor.Black;
        Console.BackgroundColor = ConsoleColor.White;
        for (int y = 0; y < rows.Count; y += 2) {
            var line = new char[rows.Count];
            for (int x = 0; x < rows.Count; x++) {
                bool upper = rows[y][x], lower = y + 1 < rows.Count && rows[y+1][x];
                line[x] = (upper,lower) switch { (true,true) => '█', (true,false) => '▀', (false,true) => '▄', _ => ' ' };
            }
            Console.WriteLine(new string(line));
        }
    } finally { Console.ForegroundColor = oldForeground; Console.BackgroundColor = oldBackground; }
}
Console.WriteLine("Ctrl+C disconnects all phones. Restarting creates new credentials.");
await app.WaitForShutdownAsync();
return 0;

static bool PrivateAddress(IPAddress ip) {
    var b = ip.GetAddressBytes();
    return b.Length == 4 && (b[0] == 127 || b[0] == 10 || b[0] == 192 && b[1] == 168 || b[0] == 172 && b[1] is >= 16 and <= 31);
}

