using System.IO;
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
        return ParsePayload<DashboardStateDto>(resp);
    }

    public async Task<DashboardStateDto> SavePolicyAsync(PolicyConfig policy, CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("SAVE_POLICY", JsonSerializer.Serialize(policy, JsonOpts)), ct);
        return ParsePayload<DashboardStateDto>(resp);
    }

    public async Task<DashboardStateDto> SetEnforcementModeAsync(
        EnforcementMode mode,
        bool enableNtfsSecondary = false,
        bool enableExperimentalIfeo = false,
        CancellationToken ct = default)
    {
        var dto = new SetEnforcementModeDto(mode, enableNtfsSecondary, enableExperimentalIfeo);
        var resp = await SendAsync(new IpcRequest("SET_ENFORCEMENT_MODE", JsonSerializer.Serialize(dto, JsonOpts)), ct);
        return ParsePayload<DashboardStateDto>(resp);
    }

    public async Task<DashboardStateDto> UpsertAppAsync(AppRule rule, CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("UPSERT_APP", JsonSerializer.Serialize(rule, JsonOpts)), ct);
        return ParsePayload<DashboardStateDto>(resp);
    }

    public async Task<DashboardStateDto> DeleteAppAsync(string appId, CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("DELETE_APP", JsonSerializer.Serialize(appId, JsonOpts)), ct);
        return ParsePayload<DashboardStateDto>(resp);
    }

    public async Task<DashboardStateDto> RescanAppsAsync(CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("RESCAN_APPS"), ct);
        return ParsePayload<DashboardStateDto>(resp);
    }

    public async Task<DashboardStateDto> VerifyEnforcementAsync(CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("VERIFY_ENFORCEMENT"), ct);
        return ParsePayload<DashboardStateDto>(resp);
    }

    public async Task<DashboardStateDto> RollbackBaselineAsync(CancellationToken ct = default)
    {
        var resp = await SendAsync(new IpcRequest("ROLLBACK_BASELINE"), ct);
        return ParsePayload<DashboardStateDto>(resp);
    }

    public async Task<AppLockerTestResultDto> TestAppLockerPathAsync(string executablePath, string? username = null, CancellationToken ct = default)
    {
        var dto = new TestAppLockerPathDto(executablePath, username);
        var resp = await SendAsync(new IpcRequest("TEST_APPLOCKER_PATH", JsonSerializer.Serialize(dto, JsonOpts)), ct);
        return ParsePayload<AppLockerTestResultDto>(resp);
    }

    internal static async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken ct)
    {
        await using var pipe = new NamedPipeClientStream(".", IpcConstants.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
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

    private static T ParsePayload<T>(IpcResponse resp) =>
        JsonSerializer.Deserialize<T>(resp.DataJson!, JsonOpts)
        ?? throw new InvalidOperationException($"Invalid {typeof(T).Name} payload.");
}

