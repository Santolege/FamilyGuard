using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;

internal static class Setup
{
    private static int Main(string[] args)
    {
        string folder = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        if (args.Length == 1 && String.Equals(args[0], "/uninstall", StringComparison.OrdinalIgnoreCase))
        {
            var child = new ProcessStartInfo {
                FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                Arguments = "-NoProfile -ExecutionPolicy RemoteSigned -File \"" + Path.Combine(folder, "uninstall-service.ps1") + "\"",
                WorkingDirectory = Environment.SystemDirectory, UseShellExecute = false
            };
            Process.Start(child);
            return 0;
        }
        string script = Path.Combine(folder, "install-service.ps1");
        string log = Path.Combine(Path.GetTempPath(), "FamilyGuard-Setup-" + Guid.NewGuid().ToString("N") + ".log");
        try
        {
            var info = new ProcessStartInfo {
                FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                Arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"" + script + "\"",
                WorkingDirectory = folder, UseShellExecute = false,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            using (var writer = File.CreateText(log))
            using (var process = new Process { StartInfo = info })
            {
                DataReceivedEventHandler record = (sender, e) => {
                    if (e.Data == null) return;
                    lock (writer) { writer.WriteLine(e.Data); writer.Flush(); Console.WriteLine(e.Data); }
                };
                process.OutputDataReceived += record;
                process.ErrorDataReceived += record;
                process.Start();
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                process.WaitForExit();
                Console.WriteLine("Setup log: " + log);
                return process.ExitCode;
            }
        }
        catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
    }
}
