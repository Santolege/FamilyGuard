using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using FamilyGuard.Core.Ipc;

namespace FamilyGuard.Blocker;

/// <summary>
/// Lightweight executable registered in HKLM Image File Execution Options (IFEO) Debugger value.
/// Invoked by Windows CreateProcess BEFORE a blocked game executable can start.
/// Reports the intercepted attempt to FamilyGuardService via Named Pipe IPC and shows a clear user notice.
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
            $"Запуск приложения \"{blockedName}\" заблокирован системой родительского контроля FamilyGuard.\n\n" +
            $"Путь: {blockedPath}\n" +
            "Если требуется временный доступ, обратитесь к родителю (администратору).";

        MessageBoxW(IntPtr.Zero, message, "FamilyGuard — Запуск заблокирован", 0x00000030); // MB_ICONWARNING
        return 5; // ERROR_ACCESS_DENIED
    }

    private static async Task NotifyServiceAsync(string exeName, string exePath, string username)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", IpcConstants.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(timeout: 1500);
            await using var writer = new StreamWriter(pipe, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };
            var payload = JsonSerializer.Serialize(new LogBlockedAttemptDto(exeName, exePath, username), JsonOpts);
            var req = new IpcRequest("LOG_IFEO_BLOCK", payload);
            await writer.WriteLineAsync(JsonSerializer.Serialize(req, JsonOpts));
        }
        catch
        {
            // Service unreachable — still prevent target app from launching
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);
}
