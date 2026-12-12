using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;

/// <summary>
/// Accès SQLite du fil rouge, version sécurisée.
/// Règle : toute requête passe par des paramètres ($nom). Aucune concaténation de valeur dans le SQL.
/// </summary>
public sealed class Base : IDisposable
{
    private readonly string _chaine = $"Data Source=fil-{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
    private readonly SqliteConnection _gardienne;   // maintient la base en mémoire

    public Base(IPasswordHasher<Etudiant> hasher)
    {
        _gardienne = new SqliteConnection(_chaine);
        _gardienne.Open();
        Executer("""
            CREATE TABLE etudiants(id INTEGER PRIMARY KEY, login TEXT UNIQUE, mdp TEXT NOT NULL);
            CREATE TABLE notes(id INTEGER PRIMARY KEY, etudiant_id INTEGER NOT NULL REFERENCES etudiants(id), matiere TEXT, note REAL);
            CREATE TABLE paiements(reference TEXT PRIMARY KEY, montant INTEGER NOT NULL, statut TEXT NOT NULL);
            """);
        const string ajout = "INSERT INTO etudiants VALUES ($id,$login,$mdp)";
        var awa = new Etudiant(1, "awa");
        // awa : compte déjà migré vers PBKDF2 (PasswordHasher, format V3).
        Executer(ajout, ("$id", 1), ("$login", "awa"), ("$mdp", hasher.HashPassword(awa, "Soleil-Bamako-2026")));
        // moussa : compte « hérité » encore en MD5, migré automatiquement à sa prochaine connexion (TP3).
        Executer(ajout, ("$id", 2), ("$login", "moussa"), ("$mdp", MotsDePasse.Md5Herite("Fleuve-Niger-2026")));
        Executer("INSERT INTO notes VALUES (1,1,'Securite',15),(2,2,'Securite',9)");
        Executer("INSERT INTO paiements VALUES ('INS-001',50000,'EN_ATTENTE')");
    }

    private static SqliteCommand Preparer(SqliteConnection c, string sql, (string Nom, object Valeur)[] p)
    {
        var commande = c.CreateCommand();
        // Faux positif Semgrep trié (TP4) : « sql » est toujours une constante avec des $paramètres ;
        // la concaténation chez les appelants est bloquée par la règle fil-rouge-sql-concatenation.
        commande.CommandText = sql; // nosemgrep: csharp.lang.security.sqli.csharp-sqli.csharp-sqli
        foreach (var (nom, valeur) in p) commande.Parameters.AddWithValue(nom, valeur);
        return commande;
    }

    public int Executer(string sql, params (string, object)[] p)
    {
        using var c = new SqliteConnection(_chaine);
        c.Open();
        using var commande = Preparer(c, sql, p);
        return commande.ExecuteNonQuery();
    }

    public List<Dictionary<string, object>> Lire(string sql, params (string, object)[] p)
    {
        using var c = new SqliteConnection(_chaine);
        c.Open();
        using var commande = Preparer(c, sql, p);
        using var lecteur = commande.ExecuteReader();
        var lignes = new List<Dictionary<string, object>>();
        while (lecteur.Read())
            lignes.Add(Enumerable.Range(0, lecteur.FieldCount)
                .ToDictionary(lecteur.GetName, lecteur.GetValue));
        return lignes;
    }

    public (Etudiant Etudiant, string Hash)? TrouverEtudiant(string login)
    {
        var l = Lire("SELECT id, login, mdp FROM etudiants WHERE login = $l", ("$l", login));
        if (l.Count == 0) return null;
        return (new Etudiant((long)l[0]["id"], (string)l[0]["login"]), (string)l[0]["mdp"]);
    }

    public void Dispose() => _gardienne.Dispose();
}

public sealed record Etudiant(long Id, string Login);
