using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;

/// <summary>Application de test : horloge simulée, journaux capturés (FakeLogger), secret de webhook fictif.</summary>
public sealed class Fabrique : WebApplicationFactory<Program>
{
    public const string SecretWebhook = "secret-de-test-fictif-0123456789-abcdefghij";
    public FakeTimeProvider Horloge { get; } = new(DateTimeOffset.UtcNow);

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("Paiement:SecretWebhook", SecretWebhook);
        builder.ConfigureLogging(l => l.ClearProviders().AddFakeLogging());
        builder.ConfigureTestServices(s => s.AddSingleton<TimeProvider>(Horloge));
    }

    public FakeLogCollector Journaux => Services.GetFakeLogCollector();

    public HttpClient Client() => CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        HandleCookies = true,
        AllowAutoRedirect = false,
    });

    public static Task<HttpResponseMessage> Connecter(HttpClient c, string login, string motDePasse) =>
        c.PostAsJsonAsync("/api/login", new { login, motDePasse });

    public HttpRequestMessage Webhook(string corps, string? signature = null, DateTimeOffset? quand = null)
    {
        var horodatage = (quand ?? Horloge.GetUtcNow()).ToUnixTimeSeconds().ToString();
        signature ??= Convert.ToHexStringLower(HMACSHA256.HashData(
            Encoding.UTF8.GetBytes(SecretWebhook), Encoding.UTF8.GetBytes($"{horodatage}.{corps}")));
        var m = new HttpRequestMessage(HttpMethod.Post, "/api/paiements/webhook")
        {
            Content = new StringContent(corps, Encoding.UTF8, "application/json"),
        };
        m.Headers.Add("X-Horodatage", horodatage);
        m.Headers.Add("X-Signature", signature);
        return m;
    }

    public string StatutPaiement(string reference) =>
        (string)Services.GetRequiredService<Base>()
            .Lire("SELECT statut FROM paiements WHERE reference = $r", ("$r", reference))[0]["statut"];
}
