using System.Net;

/// <summary>Tests de journalisation avec FakeLogger (Microsoft.Extensions.Diagnostics.Testing).</summary>
public class JournalisationTests
{
    private const string MotDePasseEnvoye = "MotDePasse-Secret-Fictif-42!";

    [Fact]
    public async Task Apres_une_connexion_refusee_aucun_journal_ne_contient_le_mot_de_passe()
    {
        using var f = new Fabrique();
        await Fabrique.Connecter(f.Client(), "awa", MotDePasseEnvoye);

        var journaux = f.Journaux.GetSnapshot();
        Assert.Contains(journaux, j => j.Message.Contains("auth.echec"));          // l'échec est bien tracé…
        Assert.DoesNotContain(journaux, j => j.Message.Contains(MotDePasseEnvoye)); // …sans le mot de passe
        Assert.DoesNotContain(journaux, j => j.Message.Contains("awa"));            // ni l'identifiant en clair
    }

    [Fact]
    public async Task Compte_inconnu_et_mauvais_mot_de_passe_donnent_la_meme_reponse()
    {
        using var f = new Fabrique();
        var inconnu = await Fabrique.Connecter(f.Client(), "personne-fictive", "x");
        var mauvais = await Fabrique.Connecter(f.Client(), "awa", "x");

        Assert.Equal(inconnu.StatusCode, mauvais.StatusCode);
        Assert.Equal(await inconnu.Content.ReadAsStringAsync(), await mauvais.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Webhook_a_signature_invalide_401_journalise_et_ne_confirme_rien()
    {
        using var f = new Fabrique();
        var corps = """{"reference":"INS-001","montant":50000}""";

        var r = await f.Client().SendAsync(f.Webhook(corps, signature: new string('a', 64)));

        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        var journaux = f.Journaux.GetSnapshot();
        Assert.Contains(journaux, j => j.Message.Contains("paiement.signature_invalide"));
        Assert.DoesNotContain(journaux, j => j.Message.Contains("INS-001"));   // le corps n'est pas journalisé
        Assert.Equal("EN_ATTENTE", f.StatutPaiement("INS-001"));
    }

    [Fact]
    public async Task Succes_de_connexion_journalise_auth_succes_avec_UserId()
    {
        using var f = new Fabrique();
        await Fabrique.Connecter(f.Client(), "awa", "Soleil-Bamako-2026");

        var succes = f.Journaux.GetSnapshot().Single(j => j.Message.Contains("auth.succes"));
        Assert.Contains(succes.StructuredState!, kv => kv.Key == "UserId" && kv.Value == "1");
    }

    [Fact]
    public async Task Lecture_refusee_de_la_note_d_autrui_journalise_acces_refuse()
    {
        using var f = new Fabrique();
        var c = f.Client();
        await Fabrique.Connecter(c, "awa", "Soleil-Bamako-2026");
        await c.GetAsync("/api/notes/2");

        Assert.Contains(f.Journaux.GetSnapshot(), j => j.Message.Contains("acces.refuse"));
    }
}
