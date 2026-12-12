import { TestBed } from '@angular/core/testing';
import { AnnonceComponent } from './annonce.component';

// Échoue avec la version vulnérable (bypassSecurityTrustHtml), réussit avec la version corrigée.
describe('AnnonceComponent (XSS)', () => {
  it("supprime les gestionnaires d'événements et garde la mise en forme", () => {
    const fixture = TestBed.createComponent(AnnonceComponent);
    fixture.componentRef.setInput('contenu', '<b>Inscriptions ouvertes</b><img src="x" onerror="window.__xss = 1">');
    fixture.detectChanges();

    const html: string = fixture.nativeElement.innerHTML;
    expect(html).toContain('<b>Inscriptions ouvertes</b>');
    expect(html).not.toContain('onerror');
    expect((window as any).__xss).toBeUndefined();
  });
});
