# Fil rouge .NET / Angular

À exécuter en local uniquement. SDK .NET 10 (et Angular CLI pour la partie front).

    dotnet run --project vulnerable        # version fournie, volontairement vulnérable
    $env:Paiement__SecretWebhook = "<32+ caractères>"; dotnet run --project securise   # version corrigée

    dotnet test tests                      # tests sur la version sécurisée (22/22)
    dotnet test tests -p:Cible=vulnerable  # mêmes tests sur la version vulnérable (échecs attendus)

Angular : `ng new portail`, copier `angular/securise/annonce.component.ts` (et son `.spec.ts`) dans `src/app`,
puis `ng serve --proxy-config angular/proxy.conf.json` / `ng test`.

Comptes fictifs : awa / Soleil-Bamako-2026 ; moussa / Fleuve-Niger-2026
