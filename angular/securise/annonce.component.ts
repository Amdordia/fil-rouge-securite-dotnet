import { Component, input } from '@angular/core';

/**
 * TP2 — correction de la XSS.
 * Avant : bypassSecurityTrustHtml(contenu) désactivait le nettoyage d'Angular,
 * donc <img src=x onerror=...> s'exécutait chez chaque lecteur de l'annonce.
 * Après : on laisse Angular nettoyer le HTML ([innerHTML] passe par le DomSanitizer
 * en contexte HTML : balises de mise en forme conservées, scripts et attributs on* supprimés).
 * Si l'annonce est du texte simple, préférer l'interpolation {{ contenu() }} (échappement total).
 */
@Component({
  selector: 'app-annonce',
  template: `<div [innerHTML]="contenu()"></div>`,
})
export class AnnonceComponent {
  readonly contenu = input.required<string>();
}
