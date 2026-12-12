// VERSION SÉCURISÉE du fil rouge — corrections des TP2 (accès, injection), TP3 (authentification,
// sessions, limitation, signature des paiements), plus la journalisation et la gestion des erreurs.
// Usage pédagogique, en local uniquement.
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Identity;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://127.0.0.1:3001");
builder.WebHost.ConfigureKestrel(k => k.AddServerHeader = false);

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<IPasswordHasher<Etudiant>, PasswordHasher<Etudiant>>(); // PBKDF2-HMAC-SHA512, 100 000 itérations, sel 128 bits
builder.Services.AddSingleton<Base>();
builder.Services.AddSingleton<Sessions>();
builder.Services.AddSingleton<AntiForceBrute>();
builder.Services.AddSingleton<EmpreinteCompte>();
builder.Services.AddSingleton(sp => new SignatureWebhook(sp.GetRequiredService<IConfiguration>()["Paiement:SecretWebhook"]));

// TP3 — limitation de débit par adresse IP sur la connexion (en plus du blocage par compte).
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("connexion", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "inconnue",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = ctx.RequestServices.GetRequiredService<IConfiguration>()
                .GetValue("Securite:ConnexionsParMinuteParIp", 20),
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
        }));
});

var app = builder.Build();
app.Services.GetRequiredService<SignatureWebhook>(); // échec fermé : vérifie le secret dès le démarrage

// Une exception est journalisée côté serveur avec un identifiant de corrélation ;
// le client ne reçoit que cet identifiant (plus de pile d'appel ni de message interne).
app.Use(async (ctx, suite) =>
{
    try { await suite(ctx); }
    catch (Exception e)
    {
        var correlation = ctx.TraceIdentifier;
        ctx.RequestServices.GetRequiredService<ILogger<Program>>().LogError(e,
            "{Evenement} {Correlation} {Route}", "erreur.serveur", correlation, ctx.Request.Path.Value);
        if (ctx.Response.HasStarted) throw;
        ctx.Response.Clear();
        ctx.Response.StatusCode = StatusCodes.Status500InternalServerError;
        await ctx.Response.WriteAsJsonAsync(new { erreur = "Erreur interne", correlation });
    }
});

// En-têtes de sécurité (API JSON : aucune ressource active autorisée).
app.Use(async (ctx, suite) =>
{
    var h = ctx.Response.Headers;
    h.XContentTypeOptions = "nosniff";
    h.ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'";
    h.XFrameOptions = "DENY";
    h["Referrer-Policy"] = "no-referrer";
    h["Cross-Origin-Resource-Policy"] = "same-origin";   // signalé par ZAP (règle 90004)
    h.CacheControl = "no-store";
    await suite(ctx);
});

app.UseRateLimiter();

static string Ip(HttpContext ctx) => ctx.Connection.RemoteIpAddress?.ToString() ?? "inconnue";

// Réponse unique pour tout échec de connexion : même statut, même corps.
static IResult EchecConnexion() =>
    Results.Json(new { erreur = "Identifiant ou mot de passe incorrect" }, statusCode: StatusCodes.Status401Unauthorized);

// ---------------------------------------------------------------- Authentification (TP3)
app.MapPost("/api/login", (Connexion c, HttpContext ctx, Base db, IPasswordHasher<Etudiant> hasher,
    Sessions sessions, AntiForceBrute antiForceBrute, EmpreinteCompte empreinte, ILogger<Program> log) =>
{
    var ip = Ip(ctx);
    var login = c.Login ?? "";
    var compte = empreinte.Calculer(login);

    if (antiForceBrute.EstBloque(login))
    {
        log.LogWarning("{Evenement} {Ip} {Compte}", "auth.bloque", ip, compte);
        ctx.Response.Headers.RetryAfter = ((int)AntiForceBrute.Fenetre.TotalSeconds).ToString();
        return Results.Json(new { erreur = "Trop de tentatives, réessayez plus tard" }, statusCode: StatusCodes.Status429TooManyRequests);
    }

    var valide = login.Length is > 0 and <= 100 && c.MotDePasse is { Length: > 0 and <= 256 };
    var trouve = valide ? db.TrouverEtudiant(login) : null;
    var (ok, nouveauHash) = MotsDePasse.Verifier(hasher, trouve?.Etudiant, trouve?.Hash, c.MotDePasse ?? "");

    if (!ok || trouve is null)
    {
        antiForceBrute.Echec(login);
        // Ni le mot de passe, ni l'identifiant en clair : seulement une empreinte courte.
        log.LogWarning("{Evenement} {Ip} {Compte}", "auth.echec", ip, compte);
        return EchecConnexion();
    }

    var etudiant = trouve.Value.Etudiant;
    if (nouveauHash is not null)
    {
        db.Executer("UPDATE etudiants SET mdp = $h WHERE id = $id", ("$h", nouveauHash), ("$id", etudiant.Id));
        log.LogInformation("{Evenement} {UserId}", "auth.hash_migre", etudiant.Id);
    }

    antiForceBrute.Succes(login);
    var jeton = sessions.Ouvrir(etudiant.Id);
    ctx.Response.Cookies.Append(Sessions.NomCookie, jeton, new CookieOptions
    {
        HttpOnly = true,                 // inaccessible au JavaScript (XSS)
        Secure = true,                   // HTTPS uniquement
        SameSite = SameSiteMode.Strict,  // pas envoyé par un site tiers (CSRF)
        Path = "/",
        MaxAge = Sessions.DureeAbsolue,
    });
    log.LogInformation("{Evenement} {Ip} {UserId}", "auth.succes", ip, etudiant.Id);
    return Results.Ok(new { ok = true });
}).RequireRateLimiting("connexion");

app.MapPost("/api/logout", (HttpContext ctx, Sessions sessions) =>
{
    sessions.Revoquer(ctx.Request.Cookies[Sessions.NomCookie]);
    ctx.Response.Cookies.Delete(Sessions.NomCookie, new CookieOptions { Secure = true, Path = "/" });
    return Results.NoContent();
});

app.MapPost("/api/logout/partout", (HttpContext ctx, Sessions sessions, ILogger<Program> log) =>
{
    var moi = sessions.Valider(ctx.Request.Cookies[Sessions.NomCookie]);
    if (moi is null) return Results.Unauthorized();
    var n = sessions.RevoquerTout(moi.Value);
    log.LogInformation("{Evenement} {UserId} {Nombre}", "auth.revocation", moi.Value, n);
    return Results.NoContent();
});

// ---------------------------------------------------------------- Notes (TP2)
// {id:long} : toute valeur non numérique (« 1 OR 1=1 ») ne correspond à aucune route ⇒ 404.
app.MapGet("/api/notes/{id:long}", (long id, HttpContext ctx, Base db, Sessions sessions, ILogger<Program> log) =>
{
    var moi = sessions.Valider(ctx.Request.Cookies[Sessions.NomCookie]);
    if (moi is null) return Results.Unauthorized();

    // Requête paramétrée ET filtre sur le propriétaire : refus par défaut.
    var lignes = db.Lire("SELECT id, matiere, note FROM notes WHERE id = $id AND etudiant_id = $moi",
        ("$id", id), ("$moi", moi.Value));

    if (lignes.Count == 0)
    {
        var proprietaire = db.Lire("SELECT etudiant_id FROM notes WHERE id = $id", ("$id", id));
        if (proprietaire.Count > 0)
            log.LogWarning("{Evenement} {Ip} {UserId} {Route} {Proprietaire}",
                "acces.refuse", Ip(ctx), moi.Value, "/api/notes/{id}", proprietaire[0]["etudiant_id"]);
        // Même réponse que « n'existe pas » : on ne révèle pas l'existence de la note d'autrui.
        return Results.NotFound();
    }

    log.LogInformation("{Evenement} {Ip} {UserId} {Proprietaire}", "notes.lecture", Ip(ctx), moi.Value, moi.Value);
    return Results.Ok(lignes);
});

// ---------------------------------------------------------------- Paiements (TP3)
app.MapPost("/api/paiements/webhook", async (HttpRequest req, Base db, SignatureWebhook signature,
    TimeProvider horloge, ILogger<Program> log) =>
{
    var ip = Ip(req.HttpContext);
    var corps = await LireCorpsLimite(req, 16 * 1024);
    if (corps is null) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

    // Échec fermé : une signature absente, fausse ou trop ancienne arrête le traitement.
    if (!signature.EstValide(req.Headers["X-Signature"], req.Headers["X-Horodatage"], corps, horloge.GetUtcNow()))
    {
        log.LogWarning("{Evenement} {Ip}", "paiement.signature_invalide", ip);   // pas le corps
        return Results.Unauthorized();
    }

    PaiementDto? p;
    try { p = JsonSerializer.Deserialize<PaiementDto>(corps, JsonSerializerOptions.Web); }
    catch (JsonException) { p = null; }
    if (p is null || string.IsNullOrWhiteSpace(p.Reference) || p.Reference.Length > 64 || p.Montant <= 0)
    {
        log.LogWarning("{Evenement} {Ip}", "paiement.invalide", ip);
        return Results.BadRequest();
    }

    // Le montant doit correspondre et le paiement doit être en attente (idempotence, pas de double confirmation).
    var maj = db.Executer(
        "UPDATE paiements SET statut='PAYE' WHERE reference=$r AND montant=$m AND statut='EN_ATTENTE'",
        ("$r", p.Reference), ("$m", p.Montant));
    if (maj == 0)
    {
        log.LogWarning("{Evenement} {Ip} {Reference}", "paiement.rejete", ip, p.Reference);
        return Results.Conflict();
    }

    log.LogInformation("{Evenement} {Ip} {Reference}", "paiement.confirme", ip, p.Reference);
    return Results.Ok();
});

app.Run();

static async Task<string?> LireCorpsLimite(HttpRequest req, int max)
{
    if (req.ContentLength > max) return null;
    using var lecteur = new StreamReader(req.Body, Encoding.UTF8);
    var tampon = new char[max + 1];
    int total = 0, lus;
    while (total <= max && (lus = await lecteur.ReadAsync(tampon.AsMemory(total, max + 1 - total))) > 0)
        total += lus;
    return total > max ? null : new string(tampon, 0, total);
}

record Connexion(string? Login, string? MotDePasse);
record PaiementDto(string? Reference, long Montant);
public partial class Program { }
