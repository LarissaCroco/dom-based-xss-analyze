// Angular example — DomSanitizer bypass policy.
declare class DomSanitizer {
  bypassSecurityTrustHtml(html: string): unknown;
  bypassSecurityTrustUrl(url: string): unknown;
  bypassSecurityTrustResourceUrl(url: string): unknown;
  bypassSecurityTrustScript(script: string): unknown;
  bypassSecurityTrustStyle(style: string): unknown;
  sanitize(ctx: number, value: string): string;
}
declare class ActivatedRoute {
  snapshot: { queryParams: Record<string, string>; paramMap: { get(k: string): string | null } };
}
declare const DOMPurify: { sanitize(html: string): string };

export class ProfileComponent {
  trustedHtml: unknown;

  constructor(private sanitizer: DomSanitizer, private route: ActivatedRoute) {}

  loadUnsafe(): void {
    const raw = this.route.snapshot.queryParams['bio'];
    // sast-expect-vulnerability
    this.trustedHtml = this.sanitizer.bypassSecurityTrustHtml(raw);
  }

  loadSanitized(): void {
    const raw = this.route.snapshot.queryParams['bio'];
    const clean = DOMPurify.sanitize(raw);
    // sast-expect-safe
    this.trustedHtml = this.sanitizer.bypassSecurityTrustHtml(clean);
  }

  loadStatic(): void {
    // sast-expect-safe
    this.trustedHtml = this.sanitizer.bypassSecurityTrustHtml('<b>static banner</b>');
  }

  directDomSink(): void {
    const id = this.route.snapshot.paramMap.get('id') ?? '';
    const el = document.querySelector('#target')!;
    // sast-expect-vulnerability
    el.innerHTML = '<span>' + id + '</span>';
  }

  loadUrlUnsafe(): void {
    const redirect = this.route.snapshot.queryParams['redirect'];
    // sast-expect-vulnerability
    this.trustedHtml = this.sanitizer.bypassSecurityTrustUrl(redirect);
  }

  loadResourceUrlUnsafe(): void {
    const resource = this.route.snapshot.queryParams['resource'];
    // sast-expect-vulnerability
    this.trustedHtml = this.sanitizer.bypassSecurityTrustResourceUrl(resource);
  }

  loadScriptUnsafe(): void {
    const script = this.route.snapshot.queryParams['script'];
    // sast-expect-vulnerability
    this.trustedHtml = this.sanitizer.bypassSecurityTrustScript(script);
  }

  loadStyleUnsafe(): void {
    const style = this.route.snapshot.queryParams['style'];
    // sast-expect-vulnerability
    this.trustedHtml = this.sanitizer.bypassSecurityTrustStyle(style);
  }
}
