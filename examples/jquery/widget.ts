// jQuery example — $(...).html() sink.
declare const $: (selector: string) => { html(value: string): void };
declare const DOMPurify: { sanitize(html: string): string };

function renderBioWithJQuery(): void {
  const bio = location.hash;
  // sast-expect-vulnerability
  $('#bio').html(bio);
}

function renderBioSafely(): void {
  const bio = location.hash;
  const clean = DOMPurify.sanitize(bio);
  // sast-expect-safe
  $('#bio').html(clean);
}
