using System.Text.Json.Nodes;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using FamilyGuard.Parent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace FamilyGuard.Service;
public sealed class ParentAccess(ILogger<ParentAccess> logger) : BackgroundService {
    static readonly object Sync = new();
    static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"FamilyGuard");
    static readonly string FileName = Path.Combine(Folder,"parent-access.json");
    static string? invitation;
    static DateTimeOffset expires, nextPasswordAttempt;
    static readonly SemaphoreSlim writes = new(1);
    static readonly FamilyGuardPipe ipc = new();
    sealed record Parent(string Name,string Hash);
    sealed record Config(string Salt,string PasswordHash,List<Parent> Parents);
    static Config Read() => File.Exists(FileName) ? JsonSerializer.Deserialize<Config>(File.ReadAllText(FileName))! : new("","",[]);
    static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    static byte[] Derive(string password,string salt) => Rfc2898DeriveBytes.Pbkdf2(password,Convert.FromHexString(salt),200000,HashAlgorithmName.SHA256,32);
    public static string Info() { lock(Sync) return string.Join(", ", Read().Parents.Select(p=>p.Name)); }
    public static bool Unlock(string password) {
        lock(Sync) {
            var config=Read();
            if(config.Parents.Count==0) return true;
            if(password.Length>128 || DateTimeOffset.UtcNow<nextPasswordAttempt) return false;
            nextPasswordAttempt=DateTimeOffset.UtcNow.AddSeconds(1);
            return CryptographicOperations.FixedTimeEquals(Derive(password,config.Salt),Convert.FromHexString(config.PasswordHash));
        }
    }
    static IPAddress? Address() => NetworkInterface.GetAllNetworkInterfaces()
        .Where(n=>n.OperationalStatus==OperationalStatus.Up && n.NetworkInterfaceType is NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.Ethernet)
        .OrderByDescending(n=>n.GetIPProperties().GatewayAddresses.Count>0)
        .SelectMany(n=>n.GetIPProperties().UnicastAddresses).Select(a=>a.Address)
        .FirstOrDefault(ip=> { var b=ip.GetAddressBytes(); return b.Length==4 && (b[0]==10 || b[0]==192 && b[1]==168 || b[0]==172 && b[1] is >=16 and <=31); });
    static X509Certificate2 Certificate(IPAddress address) {
        var file=Path.Combine(Folder,"parent-"+address+".pfx");
        if(!File.Exists(file)) {
            using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req=new CertificateRequest("CN=FamilyGuard",key,HashAlgorithmName.SHA256);
            var san=new SubjectAlternativeNameBuilder(); san.AddIpAddress(address); req.CertificateExtensions.Add(san.Build());
            using var cert=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddYears(3));
            File.WriteAllBytes(file+".tmp",cert.Export(X509ContentType.Pfx)); File.Move(file+".tmp",file,true);
        }
        return X509CertificateLoader.LoadPkcs12FromFile(file,null);
    }
    public static string Invite() {
        lock(Sync) {
            var ip=Address() ?? throw new IOException("ПК должен быть подключён к домашней сети.");
            using var cert=Certificate(ip);
            var ticket=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            invitation=Hash(ticket); expires=DateTimeOffset.UtcNow.AddMinutes(3);
            return $"FG2|{ip}|{Convert.ToHexString(SHA256.HashData(cert.RawData))}|{ticket}";
        }
    }
    public record Claim(string Name,string Password);
    protected override async Task ExecuteAsync(CancellationToken stop) {
        while(!stop.IsCancellationRequested) {
            try {
                var ip=Address();
                if(ip!=null && File.Exists(Path.Combine(Folder,"parent-"+ip+".pfx"))) {
                    X509Certificate2 cert; lock(Sync) cert=Certificate(ip);
                    using(cert) {
                        var b=WebApplication.CreateSlimBuilder(); b.Logging.ClearProviders();
                        b.WebHost.ConfigureKestrel(k=>{k.Limits.MaxRequestBodySize=4096;k.Limits.MaxConcurrentConnections=20;k.Listen(ip,48761,l=>l.UseHttps(cert));});
                        await using var app=b.Build();
                        app.Use(async(ctx,next)=>{
                            ctx.Response.Headers.CacheControl="no-store";
                            if(ctx.Request.Headers.ContainsKey("Origin")) {ctx.Response.StatusCode=403;return;}
                            var header=ctx.Request.Headers.Authorization.ToString();
                            if(header.Length!=71 || !header.StartsWith("Bearer ",StringComparison.Ordinal)) {ctx.Response.StatusCode=401;return;}
                            var digest=Hash(header[7..]);
                            bool valid;lock(Sync) valid=ctx.Request.Path=="/v2/pair" ? digest==invitation && expires>DateTimeOffset.UtcNow : Read().Parents.Any(p=>p.Hash==digest);
                            if(!valid) {ctx.Response.StatusCode=401;return;}
                            await next();
                        });
                        app.MapPost("/v2/pair",(Claim claim,HttpRequest request)=>{
                            if(string.IsNullOrWhiteSpace(claim.Name)||claim.Name.Length>64||claim.Password is null ||claim.Password.Length is <8 or >128)return Results.BadRequest();
                            lock(Sync) {
                                if(Hash(request.Headers.Authorization.ToString()[7..])!=invitation || expires<=DateTimeOffset.UtcNow)return Results.Unauthorized();
                                var config=Read();
                                if(config.Parents.Count>0 && !Unlock(claim.Password))return Results.StatusCode(403);
                                var salt=config.Parents.Count==0?Convert.ToHexString(RandomNumberGenerator.GetBytes(16)):config.Salt;
                                var token=Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                                var updated=new Config(salt,Convert.ToHexString(Derive(claim.Password,salt)),[..config.Parents,new(claim.Name.Trim(),Hash(token))]);
                                File.WriteAllText(FileName+".tmp",JsonSerializer.Serialize(updated));File.Move(FileName+".tmp",FileName,true);invitation=null;
                                return Results.Text(token);
                            }
                        });
                        app.MapGet("/v1/state",async(CancellationToken ct)=>Results.Json(FamilyGuardPipe.Project(await ipc.Send("GET_STATE",null,ct),true),ParentJson.Default.ParentState));
                        MapChanges(app);
                        await app.StartAsync(stop);
                        while(!stop.IsCancellationRequested && Equals(ip,Address())) await Task.Delay(3000,stop);
                        await app.StopAsync();
                    }
                }
            } catch(Exception e) when(!stop.IsCancellationRequested) {logger.LogWarning(e,"Parent connection unavailable");}
            await Task.Delay(2000,stop);
        }
    }
    [System.Runtime.InteropServices.DllImport("Netapi32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    static extern int NetUserGetLocalGroups(string? server,string user,int level,int flags,out IntPtr buffer,int length,out int read,out int total);
    [System.Runtime.InteropServices.DllImport("Netapi32.dll")]
    static extern int NetApiBufferFree(IntPtr buffer);
    static bool StandardAccount(string? name) {
        if(string.IsNullOrWhiteSpace(name)||name.Length>20||name.Contains('\\')||name.Contains('@'))return false;
        var err=NetUserGetLocalGroups(null,name,0,1,out var buffer,-1,out int read,out int total);
        try {
            if(err!=0 || read!=1 || total!=1)return false;
            var group=System.Runtime.InteropServices.Marshal.PtrToStringUni(System.Runtime.InteropServices.Marshal.ReadIntPtr(buffer));
            var sid=(System.Security.Principal.SecurityIdentifier)new System.Security.Principal.NTAccount(group!).Translate(typeof(System.Security.Principal.SecurityIdentifier));
            return sid.IsWellKnown(System.Security.Principal.WellKnownSidType.BuiltinUsersSid);
        }catch(System.Security.Principal.IdentityNotMappedException){return false;}
        finally{if(buffer!=IntPtr.Zero)NetApiBufferFree(buffer);}
    }
    static void MapChanges(WebApplication app) {
app.MapPost("/v1/change", async (HttpRequest http, CancellationToken ct) => {
    
    if (!http.HasJsonContentType()) return Results.StatusCode(415);
    Change? change;
    try { change = await JsonSerializer.DeserializeAsync(http.Body, ParentJson.Default.Change, ct); }
    catch (JsonException) { return Results.BadRequest(); }
    if (change is null) return Results.BadRequest();
    if (!await writes.WaitAsync(0, ct)) return Results.StatusCode(409);
    try {
        var raw = await ipc.Send("GET_STATE", null, ct);
        var state = FamilyGuardPipe.Project(raw, true);
        if (change.Version != state.Version) return Results.StatusCode(409);
        if(change.Action=="child") {
            if(!StandardAccount(change.Id) || state.Mode=="Enforced")return Results.StatusCode(422);
            var policy=raw["policy"]!.DeepClone();policy["monitoredChildUsername"]=Environment.MachineName+"\\"+change.Id;
            var saved=await ipc.Send("SAVE_POLICY",policy,ct);
            return Results.Json(FamilyGuardPipe.Project(saved,true),ParentJson.Default.ParentState);
        }
        var username=((string?)raw["policy"]!["monitoredChildUsername"]??"").Split('\\');
        bool safeChild=username.Length==2 && username[0].Equals(Environment.MachineName,StringComparison.OrdinalIgnoreCase) && StandardAccount(username[1]);
        if(change.Action is "enable" or "disable") {
            if(change.Action=="enable" && !safeChild)return Results.StatusCode(422);
            var target=change.Action=="enable"?"Enforced":"Disabled";
            var saved=await ipc.Send("SET_ENFORCEMENT_MODE",new JsonObject { ["mode"]=target },ct);
            return Results.Json(FamilyGuardPipe.Project(saved,true),ParentJson.Default.ParentState);
        }
        if(state.Mode=="Enforced" && !safeChild)return Results.StatusCode(422);
        if(change.Action=="scan")return Results.Json(FamilyGuardPipe.Project(await ipc.Send("RESCAN_APPS",null,ct),true),ParentJson.Default.ParentState);
        JsonObject result;
        if(change.Action=="add-exe") {
            var path=change.Id;
            if(path is null || path.Length>260 || path.Length<7 || !char.IsAsciiLetter(path[0]) || path[1]!=':' || path[2]!='\\' || !path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase))return Results.BadRequest();
            path=Path.GetFullPath(path);
            if(new DriveInfo(Path.GetPathRoot(path)!).DriveType!=DriveType.Fixed || !File.Exists(path))return Results.BadRequest();
            var folder=Path.GetDirectoryName(path)!;
            foreach(var candidate in new[]{Environment.GetFolderPath(Environment.SpecialFolder.Windows),AppContext.BaseDirectory}) {
                if(!string.IsNullOrEmpty(candidate) && (folder+Path.DirectorySeparatorChar).StartsWith(Path.TrimEndingDirectorySeparator(candidate)+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))return Results.StatusCode(422);
            }
            if(raw["apps"]!.AsArray().Any(a=>string.Equals((string?)a?["executablePath"],path,StringComparison.OrdinalIgnoreCase)))return Results.StatusCode(409);
            var appRule=FamilyGuard.Core.Discovery.InstalledAppScanner.InspectExecutable(path,FamilyGuard.Core.Models.AppRuleMode.Whitelist);
            if(appRule is null)return Results.BadRequest();
            var node=JsonSerializer.SerializeToNode(appRule,new JsonSerializerOptions(JsonSerializerDefaults.Web))!.AsObject();
            node["id"]="manual-"+Guid.NewGuid().ToString("N");
            result=await ipc.Send("UPSERT_APP",node,ct);
        } else if (change.Action == "quota" && change.Minutes is >= 15 and <= 1440) {
            var policy = raw["policy"]!.DeepClone();
            policy["dailyGamingQuotaMinutes"] = change.Minutes.Value;
            result = await ipc.Send("SAVE_POLICY", policy, ct);
        } else if (change.Action == "rule" && change.Mode is "Whitelist" or "Blacklist" or "Schedule") {
            if (!safeChild) return Results.StatusCode(422);
            var rule = raw["apps"]!.AsArray().FirstOrDefault(a => (string?)a!["id"] == change.Id);
            if (rule is null || (string?)rule["ruleMode"] != change.PreviousMode) return Results.StatusCode(409);
            if(change.Schedule is { } days) {
                if(change.Mode!="Schedule" || days.Length!=7 || days.Any(d=>d is null || d.DayOfWeek is <0 or >6 ||
                    d.AllowedWindows is null || d.AllowedWindows.Length>8 || d.AllowedWindows.Any(w=>w is null || w.StartMin<0 || w.EndMin>1440 || w.StartMin>=w.EndMin))
                    || days.Select(d=>d.DayOfWeek).Distinct().Count()!=7)return Results.BadRequest();
                rule["customSchedule"]=JsonSerializer.SerializeToNode(days,new JsonSerializerOptions(JsonSerializerDefaults.Web));
            }
            rule["ruleMode"] = change.Mode;
            result = await ipc.Send("UPSERT_APP", rule, ct);
        } else return Results.BadRequest();
        Console.WriteLine($"{DateTimeOffset.Now:t}  Parent changed {change.Action}.");
        return Results.Json(FamilyGuardPipe.Project(result, true), ParentJson.Default.ParentState);
    } finally { writes.Release(); }
});
    }
}

