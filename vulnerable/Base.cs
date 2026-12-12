using Microsoft.Data.Sqlite;

public sealed class Base : IDisposable
{
    private readonly string _chaine = $"Data Source=fil-{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
    private readonly SqliteConnection _gardienne;   // maintient la base en mémoire

    public Base(Func<string, string> hacher)
    {
        _gardienne = new SqliteConnection(_chaine);
        _gardienne.Open();
        Executer("""
            CREATE TABLE etudiants(id INTEGER PRIMARY KEY, login TEXT UNIQUE, mdp TEXT);
            CREATE TABLE notes(id INTEGER PRIMARY KEY, etudiant_id INTEGER, matiere TEXT, note REAL);
            CREATE TABLE paiements(reference TEXT PRIMARY KEY, montant INTEGER, statut TEXT);
            INSERT INTO notes VALUES (1,1,'Securite',15),(2,2,'Securite',9);
            INSERT INTO paiements VALUES ('INS-001',50000,'EN_ATTENTE');
            """);
        const string ajout = "INSERT INTO etudiants VALUES ($id,$login,$mdp)";
        Executer(ajout, ("$id", 1), ("$login", "awa"), ("$mdp", hacher("Soleil-Bamako-2026")));
        Executer(ajout, ("$id", 2), ("$login", "moussa"), ("$mdp", hacher("Fleuve-Niger-2026")));
    }

    private SqliteCommand Preparer(SqliteConnection c, string sql, (string Nom, object Valeur)[] p)
    {
        var commande = c.CreateCommand();
        commande.CommandText = sql;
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

    public void Dispose() => _gardienne.Dispose();
}
