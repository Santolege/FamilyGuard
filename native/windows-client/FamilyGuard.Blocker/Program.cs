using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using FamilyGuard.Core.Ipc;

namespace FamilyGuard.Blocker;

/// <summary>
/// ISOLATED EXPERIMENTAL COMPONENT (DISABLED BY DEFAULT IN STAGE 2.1).
///
/// Primary application blocking in FamilyGuard uses documented Windows AppLocker policies (AppIDSvc).
/// This optional IFEO Debugger stub is NOT deployed or activated automatically because IFEO is a
/// debugging hook (filename-only, global across accounts) rather than an OS application-control policy.
/// It is preserved strictly as an isolated experimental utility for opt-in laboratory testing only.
/// </summary>
[SupportedOSPlatform("windows")]
public static class Program
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public static async Task<int> Main(string[] args)
    {
        var blockedPath = args.Length > 0 ? args[0] : "Unknown Executable";
        var blockedName = Path.GetFileName(blockedPath);
        var username = $"{Environment.UserDomainName}\\{Environment.UserName}";

        await NotifyServiceAsync(blockedName, blockedPath, username);

        var message =
            $"[Experimental IFEO] Запуск приложения \"{blockedName}\" остановлен FamilyGuard.\n\n" +
            $"Путь: {blockedPath}\n" +
            "Для промышленной эксплуатации рекомендуется штатный режим Windows AppLocker.";

        MessageBoxW(IntPtr.Zero, message, "FamilyGuard — Экспериментальная блокировка IFEO", 0x00000030);
        return 5; // ERROR_ACCESS_DENIED
    }

    private static async Task NotifyServiceAsync(string exeName, string exePath, string username)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await using var pipe = new NamedPipeClientStream(".", IpcConstants.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(cts.Token);

            await using var writer = new StreamWriter(pipe, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);

            var payload = JsonSerializer.Serialize(new LogBlockedAttemptDto(exeName, exePath, username), JsonOpts);
            var req = new IpcRequest("LOG_EXPERIMENTAL_IFEO_BLOCK", payload);
            await writer.WriteLineAsync(JsonSerializer.Serialize(req, JsonOpts));

            // Await server acknowledgment line before closing pipe to avoid broken-pipe race conditions
            _ = await reader.ReadLineAsync(cts.Token);
        }
        catch
        {
            // Service unreachable — still return ERROR_ACCESS_DENIED
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);
}
