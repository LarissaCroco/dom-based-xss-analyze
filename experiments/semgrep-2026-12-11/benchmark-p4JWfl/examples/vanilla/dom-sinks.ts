// Vanilla TS example — one function per remaining DOM_XSS sink rule not
// already demonstrated in app.ts (innerHTML, document.write,
// insertAdjacentHTML). Each source->sink flow is intentionally direct and
// unsanitized so the analyzer's ground-truth annotations stay accurate.

function replaceOuterHtml(): void {
  const path = location.pathname;
  const card = document.getElementById('card')!;
  // sast-expect-vulnerability
  card.outerHTML = `<div>${path}</div>`;
}

function writelnUrl(): void {
  const url = document.URL;
  // sast-expect-vulnerability
  document.writeln('<p>' + url + '</p>');
}

function insertFragment(): void {
  const cookie = document.cookie;
  const range = document.createRange();
  // sast-expect-vulnerability
  range.createContextualFragment(cookie);
}

function embedFrame(): void {
  const payload = window.name;
  const iframe = document.getElementById('preview') as unknown as { srcdoc: string };
  // sast-expect-vulnerability
  iframe.srcdoc = payload;
}

function redirectViaHref(): void {
  const target = localStorage.getItem('redirect') ?? '';
  // sast-expect-vulnerability
  location.href = target;
}

function redirectViaAssign(): void {
  const target = sessionStorage.getItem('next') ?? '';
  // sast-expect-vulnerability
  location.assign(target);
}

function redirectViaReplace(): void {
  const fragment = location.hash;
  // sast-expect-vulnerability
  location.replace(fragment);
}

function runExpression(): void {
  const expr = location.hash;
  // sast-expect-vulnerability
  eval(expr);
}

function scheduleFromHash(): void {
  const code = location.hash;
  // sast-expect-vulnerability
  setTimeout(code as unknown as TimerHandler, 1000);
}

function pollWithCookie(): void {
  const code = document.cookie;
  // sast-expect-vulnerability
  setInterval(code as unknown as TimerHandler, 5000);
}

function buildDynamicFunction(): void {
  const body = location.search;
  // sast-expect-vulnerability
  new Function(body);
}

function wireHandler(): void {
  const handler = location.hash;
  const btn = document.getElementById('btn')!;
  // sast-expect-vulnerability
  btn.setAttribute('onclick', handler);
}

function loadScriptFromReferrer(): void {
  const src = document.referrer;
  const scriptEl = document.createElement('script');
  // sast-expect-vulnerability
  scriptEl.src = src;
}
