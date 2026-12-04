using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text.Json;

namespace FamilyGuard.Parent;

internal sealed class ParentClient : IDisposable {
    private readonly HttpClient http;

    public ParentClient(string pairing) {
        var parts = pairing.Trim().Split('|');
        if (parts.Length != 4 || parts[0] != "FG1" || !IPAddress.TryParse(parts[1], out var ip) ||
            ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            parts[2].Length != 64 || parts[3].Length != 64 || !parts.Skip(2).All(p => p.All(Uri.IsHexDigit)))
            throw new FormatException("Вставьте полную строку FG1 с экрана компьютера.");
        var expected = Convert.FromHexString(parts[2]);
        var handler = new SocketsHttpHandler {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            SslOptions = new SslClientAuthenticationOptions {
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                    cert != null && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0 &&
                    CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(cert.GetRawCertData()))
            }
        };
        http = new HttpClient(handler) { BaseAddress = new Uri($"https://{ip}:48761/"), Timeout = TimeSpan.FromSeconds(50) };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", parts[3]);
    }

    public async Task<ParentState> Get() {
        using var response = await http.GetAsync("v1/state");
        return await Read(response);
    }
    public async Task<ParentState> Apply(Change change) {
        using var response = await http.PostAsJsonAsync("v1/change", change, ParentJson.Default.Change);
        return await Read(response);
    }
    private static async Task<ParentState> Read(HttpResponseMessage response) {
        if (!response.IsSuccessStatusCode) throw new InvalidOperationException((int)response.StatusCode switch {
            401 => "Сеанс завершён. Подключитесь по новой строке с ПК.",
            403 => "На компьютере включён только просмотр.",
            409 => "Настройки изменились. Обновите данные перед повтором.",
            422 => "Выберите учётную запись ребёнка в программе на компьютере.",
            503 => "Шлюз доступен. Проверьте службу FamilyGuard на компьютере.",
            _ => $"Компьютер вернул ошибку {(int)response.StatusCode}."
        });
        return await response.Content.ReadFromJsonAsync(ParentJson.Default.ParentState)
            ?? throw new JsonException("Нет данных от компьютера.");
    }
    public void Dispose() => http.Dispose();
}
