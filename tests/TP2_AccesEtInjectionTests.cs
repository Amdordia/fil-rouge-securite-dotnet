using System.Net;

/// <summary>TP2 — chaque test échoue sur la version vulnérable et réussit sur la version sécurisée.</summary>
public class TP2_AccesEtInjectionTests
{
    [Fact]
    public async Task Awa_ne_peut_pas_lire_la_note_de_moussa_IDOR()
    {
        using var f = new Fabrique();
        var c = f.Client();
        (await Fabrique.Connecter(c, "awa", "Soleil-Bamako-2026")).EnsureSuccessStatusCode();

        var r = await c.GetAsync("/api/notes/2");           // note n°2 = moussa

        Assert.Equal(HttpStatusCode.NotFound, r.StatusCode);
    }

    [Fact]
    public async Task Injection_SQL_dans_l_identifiant_ne_renvoie_pas_les_notes_des_autres()
    {
        using var f = new Fabrique();
        var c = f.Client();
        (await Fabrique.Connecter(c, "awa", "Soleil-Bamako-2026")).EnsureSuccessStatusCode();

        var r = await c.GetAsync("/api/notes/0%20OR%201=1");
        var corps = await r.Content.ReadAsStringAsync();

        Assert.NotEqual(HttpStatusCode.OK, r.StatusCode);
        Assert.DoesNotContain("9", corps);                   // la note de moussa n'apparaît pas
    }

    [Fact]
    public async Task Erreur_SQL_ne_divulgue_ni_pile_ni_requete()
    {
        using var f = new Fabrique();
        var c = f.Client();
        (await Fabrique.Connecter(c, "awa", "Soleil-Bamako-2026")).EnsureSuccessStatusCode();

        var r = await c.GetAsync("/api/notes/1'");
        var corps = await r.Content.ReadAsStringAsync();

        Assert.DoesNotContain("SqliteException", corps);
        Assert.DoesNotContain("SELECT", corps);
    }

    [Fact]
    public async Task Non_regression_awa_lit_sa_propre_note()
    {
        using var f = new Fabrique();
        var c = f.Client();
        (await Fabrique.Connecter(c, "awa", "Soleil-Bamako-2026")).EnsureSuccessStatusCode();

        var r = await c.GetAsync("/api/notes/1");

        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("15", await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Sans_session_la_lecture_est_refusee()
    {
        using var f = new Fabrique();
        var r = await f.Client().GetAsync("/api/notes/1");
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
    }

    [Fact]
    public async Task Les_reponses_portent_les_en_tetes_anti_XSS()
    {
        using var f = new Fabrique();
        var r = await f.Client().GetAsync("/api/notes/1");

        Assert.Equal("nosniff", r.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Contains("default-src 'none'", r.Headers.GetValues("Content-Security-Policy").Single());
    }
}
