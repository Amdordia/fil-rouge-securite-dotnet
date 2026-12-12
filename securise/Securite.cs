using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Primitives;

/// <summary>TP3 — vérification des mots de passe avec migration MD5 → PBKDF2 (PasswordHasher).</summary>
public static class MotsDePasse
{
    // Hash factice : permet de faire le même travail (même durée) quand le compte n'existe pas.
    private static readonly PasswordHasher<Etudiant> HasherFactice = new();
    private static readonly string HashFactice = HasherFactice.HashPassword(new Etudiant(0, ""), Guid.NewGuid().ToString());

    public static string Md5Herite(string motDePasse) =>
        Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(motDePasse)));

    private static bool EstMd5Herite(string hash) =>
        hash.Length == 32 && hash.All(Uri.IsHexDigit);

    /// <returns>(succès, nouveau hash à enregistrer ou null)</returns>
    public static (bool Ok, string? NouveauHash) Verifier(
        IPasswordHasher<Etudiant> hasher, Etudiant? etudiant, string? hash, string motDePasse)
    {
        if (etudiant is null || hash is null)
        {
            hasher.VerifyHashedPassword(new Etudiant(0, ""), HashFactice, motDePasse); // temps constant
            return (false, null);
        }

        if (EstMd5Herite(hash))
        {
            var ok = CryptographicOperations.FixedTimeEquals(
                Convert.FromHexString(hash), MD5.HashData(Encoding.UTF8.GetBytes(motDePasse)));
            return ok ? (true, hasher.HashPassword(etudiant, motDePasse)) : (false, null);
        }

        return hasher.VerifyHashedPassword(etudiant, hash, motDePasse) switch
        {
            PasswordVerificationResult.Success => (true, null),
            PasswordVerificationResult.SuccessRehashNeeded => (true, hasher.HashPassword(etudiant, motDePasse)),
            _ => (false, null),
        };
    }
}

/// <summary>TP3 — sessions côté serveur : jeton aléatoire 256 bits, expiration absolue et d'inactivité, révocation.</summary>
public sealed class Sessions(TimeProvider horloge)
{
    public const string NomCookie = "__Host-sid";
    public static readonly TimeSpan DureeAbsolue = TimeSpan.FromHours(1);
    public static readonly TimeSpan DureeInactivite = TimeSpan.FromMinutes(15);

    private sealed record Session(long EtudiantId, DateTimeOffset Creation, DateTimeOffset DerniereActivite);

    // On ne stocke que l'empreinte SHA-256 du jeton : une fuite de la table ne donne pas de session utilisable.
    private readonly ConcurrentDictionary<string, Session> _sessions = new();

    public string Ouvrir(long etudiantId)
    {
        var jeton = System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var maintenant = horloge.GetUtcNow();
        _sessions[Empreinte(jeton)] = new Session(etudiantId, maintenant, maintenant);
        return jeton;
    }

    public long? Valider(string? jeton)
    {
        if (string.IsNullOrEmpty(jeton) || jeton.Length > 64) return null;
        var cle = Empreinte(jeton);
        if (!_sessions.TryGetValue(cle, out var s)) return null;
        var maintenant = horloge.GetUtcNow();
        if (maintenant - s.Creation > DureeAbsolue || maintenant - s.DerniereActivite > DureeInactivite)
        {
            _sessions.TryRemove(cle, out _);
            return null;
        }
        _sessions[cle] = s with { DerniereActivite = maintenant };
        return s.EtudiantId;
    }

    public void Revoquer(string? jeton)
    {
        if (!string.IsNullOrEmpty(jeton)) _sessions.TryRemove(Empreinte(jeton), out _);
    }

    public int RevoquerTout(long etudiantId)
    {
        var n = 0;
        foreach (var (cle, s) in _sessions)
            if (s.EtudiantId == etudiantId && _sessions.TryRemove(cle, out _)) n++;
        return n;
    }

    private static string Empreinte(string jeton) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(jeton)));
}

/// <summary>TP3 — limitation des tentatives par compte : 5 échecs en 15 min ⇒ blocage 15 min.</summary>
public sealed class AntiForceBrute(TimeProvider horloge)
{
    public const int EchecsMax = 5;
    public static readonly TimeSpan Fenetre = TimeSpan.FromMinutes(15);

    private sealed record Compteur(int Echecs, DateTimeOffset Debut);
    private readonly ConcurrentDictionary<string, Compteur> _compteurs = new();

    private static string Cle(string login) => login.Trim().ToLowerInvariant();

    public bool EstBloque(string login) =>
        _compteurs.TryGetValue(Cle(login), out var c)
        && c.Echecs >= EchecsMax
        && horloge.GetUtcNow() - c.Debut < Fenetre;

    public void Echec(string login)
    {
        var maintenant = horloge.GetUtcNow();
        _compteurs.AddOrUpdate(Cle(login),
            _ => new Compteur(1, maintenant),
            (_, c) => maintenant - c.Debut >= Fenetre ? new Compteur(1, maintenant) : c with { Echecs = c.Echecs + 1 });
    }

    public void Succes(string login) => _compteurs.TryRemove(Cle(login), out _);
}

/// <summary>
/// TP3 — signature des notifications de paiement : HMAC-SHA256( secret, horodatage + "." + corps ).
/// En-têtes : X-Horodatage (secondes Unix), X-Signature (hexadécimal). Tolérance : 5 minutes (anti-rejeu).
/// </summary>
public sealed class SignatureWebhook
{
    public static readonly TimeSpan Tolerance = TimeSpan.FromMinutes(5);
    private readonly byte[] _secret;

    public SignatureWebhook(string? secret)
    {
        // Échec fermé : sans secret configuré, l'application refuse de démarrer.
        if (string.IsNullOrWhiteSpace(secret) || secret.Length < 32)
            throw new InvalidOperationException("Paiement:SecretWebhook absent ou trop court (32 caractères minimum).");
        _secret = Encoding.UTF8.GetBytes(secret);
    }

    public static string Calculer(byte[] secret, string horodatage, string corps) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(secret, Encoding.UTF8.GetBytes($"{horodatage}.{corps}")));

    public bool EstValide(StringValues signature, StringValues horodatage, string corps, DateTimeOffset maintenant)
    {
        if (signature.Count != 1 || horodatage.Count != 1) return false;
        if (!long.TryParse(horodatage[0], out var secondes)) return false;
        var emission = DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(secondes, 0, 253402300799));
        if ((maintenant - emission).Duration() > Tolerance) return false;

        byte[] recue;
        try { recue = Convert.FromHexString(signature[0]!); }
        catch (FormatException) { return false; }

        var attendue = Convert.FromHexString(Calculer(_secret, horodatage[0]!, corps));
        return CryptographicOperations.FixedTimeEquals(recue, attendue);
    }
}

/// <summary>Journalisation — empreinte courte (HMAC tronqué) d'un identifiant saisi, pour corréler sans l'écrire en clair.</summary>
public sealed class EmpreinteCompte(IConfiguration config)
{
    private readonly byte[] _cle = Encoding.UTF8.GetBytes(config["Journal:CleEmpreinte"] ?? "cle-de-developpement-a-remplacer");

    public string Calculer(string? identifiant) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(_cle,
            Encoding.UTF8.GetBytes((identifiant ?? "").Trim().ToLowerInvariant())))[..12];
}
