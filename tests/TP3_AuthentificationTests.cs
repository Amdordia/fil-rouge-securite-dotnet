using System.Net;
using Microsoft.Extensions.DependencyInjection;

/// <summary>TP3 — mots de passe, sessions, limitation des tentatives, signature des paiements.</summary>
public class TP3_AuthentificationTests
{
    // ---------- 1. Stockage des mots de passe
    [Fact]
    public async Task Les_mots_de_passe_sont_stockes_en_PBKDF2_et_les_MD5_sont_migres()
    {
        using var f = new Fabrique();
        (await Fabrique.Connecter(f.Client(), "moussa", "Fleuve-Niger-2026")).EnsureSuccessStatusCode();

        var hashes = f.Services.GetRequiredService<Base>().Lire("SELECT mdp FROM etudiants");
        foreach (var l in hashes)
        {
            var octets = Convert.FromBase64String((string)l["mdp"]);  // un hash MD5 hexadécimal n'est pas du Base64 valide de cette forme
            Assert.Equal(0x01, octets[0]);                           // marqueur du format V3 de PasswordHasher (PBKDF2)
            Assert.True(octets.Length > 32);                         // sel + sous-clé
        }
    }

    // ---------- 2. Sessions : cookie durci, jeton imprévisible, révocation, expiration
    [Fact]
    public async Task Le_cookie_de_session_est_HttpOnly_Secure_SameSite()
    {
        using var f = new Fabrique();
        var r = await Fabrique.Connecter(f.Client(), "awa", "Soleil-Bamako-2026");
        var cookie = r.Headers.GetValues("Set-Cookie").Single().ToLowerInvariant();

        Assert.Contains("httponly", cookie);
        Assert.Contains("secure", cookie);
        Assert.Contains("samesite=strict", cookie);
    }

    [Fact]
    public async Task Le_jeton_de_session_est_long_et_imprevisible()
    {
        using var f = new Fabrique();
        string Jeton(HttpResponseMessage r) =>
            r.Headers.GetValues("Set-Cookie").Single().Split(';')[0].Split('=', 2)[1];

        var j1 = Jeton(await Fabrique.Connecter(f.Client(), "awa", "Soleil-Bamako-2026"));
        var j2 = Jeton(await Fabrique.Connecter(f.Client(), "awa", "Soleil-Bamako-2026"));

        Assert.True(j1.Length >= 43, $"jeton trop court : {j1}");  // 256 bits en Base64Url
        Assert.NotEqual(j1, j2);
        Assert.False(long.TryParse(j1, out _), "jeton séquentiel");
    }

    [Fact]
    public async Task Apres_deconnexion_la_session_est_revoquee()
    {
        using var f = new Fabrique();
        var c = f.Client();
        var connexion = await Fabrique.Connecter(c, "awa", "Soleil-Bamako-2026");
        var cookie = connexion.Headers.GetValues("Set-Cookie").Single().Split(';')[0]; // « nom=jeton »

        await c.PostAsync("/api/logout", null);

        // On rejoue l'ancien jeton depuis un autre client : il doit être refusé côté serveur.
        var rejeu = f.CreateClient(new() { BaseAddress = new Uri("https://localhost"), HandleCookies = false });
        rejeu.DefaultRequestHeaders.Add("Cookie", cookie);
        var r = await rejeu.GetAsync("/api/notes/1");

        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
    }

    [Fact]
    public async Task La_session_expire_apres_15_minutes_d_inactivite()
    {
        using var f = new Fabrique();
        var c = f.Client();
        (await Fabrique.Connecter(c, "awa", "Soleil-Bamako-2026")).EnsureSuccessStatusCode();

        f.Horloge.Advance(TimeSpan.FromMinutes(16));
        var r = await c.GetAsync("/api/notes/1");

        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
    }

    // ---------- 3. Limitation des tentatives
    [Fact]
    public async Task Apres_5_echecs_le_compte_est_temporairement_bloque()
    {
        using var f = new Fabrique();
        var c = f.Client();
        for (var i = 0; i < 5; i++)
            await Fabrique.Connecter(c, "awa", $"mauvais-{i}");

        var r = await Fabrique.Connecter(c, "awa", "Soleil-Bamako-2026"); // même le bon mot de passe

        Assert.Equal(HttpStatusCode.TooManyRequests, r.StatusCode);
    }

    [Fact]
    public async Task Le_blocage_est_leve_apres_la_fenetre()
    {
        using var f = new Fabrique();
        var c = f.Client();
        for (var i = 0; i < 5; i++)
            await Fabrique.Connecter(c, "awa", $"mauvais-{i}");

        f.Horloge.Advance(TimeSpan.FromMinutes(16));
        var r = await Fabrique.Connecter(c, "awa", "Soleil-Bamako-2026");

        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    // ---------- 3 bis. Signature des notifications de paiement
    [Fact]
    public async Task Notification_non_signee_refusee_et_paiement_inchange()
    {
        using var f = new Fabrique();
        var r = await f.Client().SendAsync(f.Webhook("""{"reference":"INS-001","montant":50000}""", signature: "00"));

        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Equal("EN_ATTENTE", f.StatutPaiement("INS-001"));
    }

    [Fact]
    public async Task Notification_correctement_signee_confirme_le_paiement()
    {
        using var f = new Fabrique();
        var r = await f.Client().SendAsync(f.Webhook("""{"reference":"INS-001","montant":50000}"""));

        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal("PAYE", f.StatutPaiement("INS-001"));
    }

    [Fact]
    public async Task Notification_rejouee_trop_tard_refusee()
    {
        using var f = new Fabrique();
        var ancienne = f.Horloge.GetUtcNow().AddMinutes(-10);
        var r = await f.Client().SendAsync(f.Webhook("""{"reference":"INS-001","montant":50000}""", quand: ancienne));

        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Equal("EN_ATTENTE", f.StatutPaiement("INS-001"));
    }

    [Fact]
    public async Task Notification_avec_montant_falsifie_refusee()
    {
        using var f = new Fabrique();
        var r = await f.Client().SendAsync(f.Webhook("""{"reference":"INS-001","montant":1}"""));

        Assert.Equal(HttpStatusCode.Conflict, r.StatusCode);
        Assert.Equal("EN_ATTENTE", f.StatutPaiement("INS-001"));
    }
}
