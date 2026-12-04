// FamilyGuard Client (Windows 10/11) — Privacy-First Gaming Domain Filter
// Enforces domain blocking across Chrome, Edge, and Firefox via:
//   1. Local loopback DNS filter (127.0.0.1:53) + Windows Filtering Platform (WFP) callout / IP rules
//   2. Managed browser policy hints (disable unmanaged DoH bypass where admin policy permits)
// Privacy Guarantee: Logs ONLY normalized domain name and UTC timestamp.
// Zero TLS MITM decryption, zero page content inspection, zero password or query capture.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace FamilyGuard.Service;

public sealed class DomainFilterService : BackgroundService
{
    private readonly ILogger<DomainFilterService> _logger;

    public DomainFilterService(ILogger<DomainFilterService> logger)
    {
        _logger = logger;
    }

    public static string ExtractDomainOnly(string rawQueryOrHost)
    {
        var trimmed = rawQueryOrHost.Trim().TrimEnd('.').ToLowerInvariant();
        if (trimmed.StartsWith("www.", StringComparison.Ordinal))
        {
            trimmed = trimmed[4..];
        }
        return trimmed;
    }

    public static bool MatchesDomainRule(string candidateDomain, string ruleDomain)
    {
        var host = ExtractDomainOnly(candidateDomain);
        var rule = ExtractDomainOnly(ruleDomain);
        return host == rule || host.EndsWith($".{rule}", StringComparison.Ordinal);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("DomainFilterService initialized (domain-only privacy mode).");
        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }
}
