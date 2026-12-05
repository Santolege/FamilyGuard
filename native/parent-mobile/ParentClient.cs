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
        if (parts.Length != 4 || (parts[0] != "FG1" && parts[0] != "FG2") || !IPAddress.TryParse(parts[1], out var ip) ||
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

    public static async Task<string> Claim(string invite,string name,string password) {
        using var pending=new ParentClient(invite);
        var payload=new System.Text.Json.Nodes.JsonObject { ["name"]=name, ["password"]=password };
        using var content=new StringContent(payload.ToJsonString(),System.Text.Encoding.UTF8,"application/json");
        using var response=await pending.http.PostAsync("v2/pair",content);
        if(!response.IsSuccessStatusCode) throw new InvalidOperationException(response.StatusCode==HttpStatusCode.Forbidden?"Пароль не совпадает.":"Подключение отклонено. Откройте новый QR-код на компьютере.");
        var token=await response.Content.ReadAsStringAsync();
        if(token.Length!=64 || !token.All(Uri.IsHexDigit))throw new InvalidDataException("Некорректный ответ компьютера.");
        return "FG1|"+string.Join("|",invite.Split('|').Skip(1).Take(2))+"|"+token;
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
            422 => "Выберите стандартную локальную учётную запись ребёнка на вкладке «Обзор». Для смены пользователя отключите контроль.",
            503 => "Шлюз доступен. Проверьте службу FamilyGuard на компьютере.",
            _ => $"Компьютер вернул ошибку {(int)response.StatusCode}."
        });
        return await response.Content.ReadFromJsonAsync(ParentJson.Default.ParentState)
            ?? throw new JsonException("Нет данных от компьютера.");
    }
    public void Dispose() => http.Dispose();
}

