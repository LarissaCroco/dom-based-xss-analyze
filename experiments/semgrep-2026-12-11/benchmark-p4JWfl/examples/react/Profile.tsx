// React example — dangerouslySetInnerHTML flows.
import React from 'react';
declare const DOMPurify: { sanitize(html: string): string };

export function Bio(): JSX.Element {
  const bio = new URLSearchParams(location.search).get('bio') ?? '';
  return (
    // sast-expect-vulnerability
    <div dangerouslySetInnerHTML={{ __html: bio }} />
  );
}

export function SafeBio(): JSX.Element {
  const bio = new URLSearchParams(location.search).get('bio') ?? '';
  const clean = DOMPurify.sanitize(bio);
  return (
    // sast-expect-safe
    <div dangerouslySetInnerHTML={{ __html: clean }} />
  );
}

export function StaticBanner(): JSX.Element {
  // sast-expect-safe
  return <div dangerouslySetInnerHTML={{ __html: '<b>Welcome!</b>' }} />;
}
