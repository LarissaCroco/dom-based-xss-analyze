// Vanilla TS example — mixed vulnerable and safe flows.
declare const DOMPurify: { sanitize(html: string): string };

function renderGreeting(): void {
  const params = new URLSearchParams(location.search);
  const name = params.get('name');

  // sast-expect-vulnerability
  document.getElementById('greet')!.innerHTML = `<h1>Hello ${name}</h1>`;
}

function renderSafeGreeting(): void {
  const params = new URLSearchParams(location.search);
  const name = params.get('name');
  const clean = DOMPurify.sanitize(name ?? '');

  // sast-expect-safe
  document.getElementById('greet')!.innerHTML = clean;
}

function writeReferrer(): void {
  const ref = document.referrer;
  // sast-expect-vulnerability
  document.write('<p>Came from: ' + ref + '</p>');
}

function insertBanner(): void {
  const fragment = location.hash;
  let banner = '<div>';
  banner += fragment;
  // sast-expect-vulnerability
  document.body.insertAdjacentHTML('beforeend', banner + '</div>');
}

function staticContent(): void {
  // sast-expect-safe
  document.getElementById('footer')!.innerHTML = '<p>© 2026 ACME Corp</p>';
}

function suppressedFlow(): void {
  const q = location.search;
  // sast-ignore-next-line: xss-sanitized-externally
  document.getElementById('box')!.innerHTML = q;
}
