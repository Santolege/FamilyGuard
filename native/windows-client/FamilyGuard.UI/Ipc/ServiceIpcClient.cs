using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using FamilyGuard.Core.Ipc;
using FamilyGuard.Core.Models;

namespace FamilyGuard.UI.Ipc;

public sealed class ServiceIpcClient
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    public async Task<DashboardStateDto> GetStateAsync(CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("GET_STATE"), ct);
        return ParseState(resp);
    }

    public async Task<DashboardStateDto> SavePolicyAsync(PolicyConfig policy, CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("SAVE_POLICY", JsonSerializer.Serialize(policy, JsonOpts)), ct);
        return ParseState(resp);
    }

    public async Task<DashboardStateDto> UpsertAppAsync(AppRule rule, CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("UPSERT_APP", JsonSerializer.Serialize(rule, JsonOpts)), ct);
        return ParseState(resp);
    }

    public async Task<DashboardStateDto> DeleteAppAsync(string appId, CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("DELETE_APP", JsonSerializer.Serialize(appId, JsonOpts)), ct);
        return ParseState(resp);
    }

    public async Task<DashboardStateDto> RescanAppsAsync(CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("RESCAN_APPS"), ct);
        return ParseState(resp);
    }

    public async Task<DashboardStateDto> VerifyEnforcementAsync(CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("VERIFY_ENFORCEMENT"), ct);
        return ParseState(resp);
    }

    private static async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken ct)
    {
        using var pipe = new NamedPipeClientStream(".", IpcConstants.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(timeout: 3000, ct);

        await using var writer = new StreamWriter(pipe, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);

        await writer.WriteLineAsync(JsonSerializer.Serialize(request, JsonOpts));
        var raw = await reader.ReadLineAsync(ct);
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException("Empty response from FamilyGuardService.");
        }

        var response = JsonSerializer.Deserialize<IpcResponse>(raw, JsonOpts)
                       ?? throw new InvalidOperationException("Malformed IPC response.");
        if (!response.Success)
        {
            throw new UnauthorizedAccessException(response.ErrorMessage ?? "Service rejected command.");
        }
        return response;
    }

    private static DashboardStateDto ParseState(IpcResponse resp) =>
        JsonSerializer.Deserialize<DashboardStateDto>(resp.DataJson!, JsonOpts)
        ?? throw new InvalidOperationException("Invalid DashboardStateDto payload.");
}
