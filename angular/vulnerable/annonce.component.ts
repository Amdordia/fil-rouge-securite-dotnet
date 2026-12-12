import { Component, inject, input } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';

@Component({
  selector: 'app-annonce',
  template: `<div [innerHTML]="html()"></div>`,
})
export class AnnonceComponent {
  private readonly sanitizer = inject(DomSanitizer);
  readonly contenu = input.required<string>();

  html() {
    return this.sanitizer.bypassSecurityTrustHtml(this.contenu());
  }
}
