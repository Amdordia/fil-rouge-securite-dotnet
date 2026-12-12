// CODE VOLONTAIREMENT VULNÉRABLE : usage pédagogique, en local uniquement.
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://127.0.0.1:3001");
var app = builder.Build();

static string Md5(string s) => Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(s)));
var db = new Base(Md5);
var sessions = new ConcurrentDictionary<string, long>();
var compteur = 0;

app.Use(async (ctx, suite) =>
{
    try { await suite(ctx); }
    catch (Exception e)
    {
        ctx.Response.StatusCode = 500;
        await ctx.Response.WriteAsync(e.ToString());
    }
});

app.MapPost("/api/login", (Connexion c, HttpResponse reponse) =>
{
    var u = db.Lire("SELECT id FROM etudiants WHERE login = $l AND mdp = $m",
        ("$l", c.Login), ("$m", Md5(c.MotDePasse)));
    if (u.Count == 0) return Results.Unauthorized();
    var id = Interlocked.Increment(ref compteur).ToString();
    sessions[id] = (long)u[0]["id"];
    reponse.Cookies.Append("sid", id);
    return Results.Ok();
});

app.MapGet("/api/notes/{id}", (string id, HttpRequest requete) =>
{
    if (!sessions.ContainsKey(requete.Cookies["sid"] ?? "")) return Results.Unauthorized();
    return Results.Ok(db.Lire("SELECT * FROM notes WHERE id = " + id));
});

app.MapPost("/api/paiements/notification", (Notification n) =>
{
    db.Executer("UPDATE paiements SET statut='PAYE' WHERE reference=$r", ("$r", n.Reference));
    return Results.Ok();
});

app.Run();

record Connexion(string Login, string MotDePasse);
record Notification(string Reference, long Montant);
public partial class Program { }
