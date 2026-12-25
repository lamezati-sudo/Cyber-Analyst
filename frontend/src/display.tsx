const icons: Record<string, string> = {
  shield: 'M12 2 3 6v6c0 4 4 8 9 10 5-2 9-6 9-10V6L12 2ZM6 12h3l2-4 2 8 2-4h3',
  Explore: 'M10 3a7 7 0 1 0 0 14 7 7 0 1 0 0-14M15 15l6 6',
  Queue: 'M3 4h18v16H3z M3 9h18 M9 9v11',
  Sources: 'M2 12h5l3-8 4 16 3-8h5',
  Datasets: 'm12 3 10 5-10 5L2 8l10-5ZM2 12l10 5 10-5M2 16l10 5 10-5',
  refresh: 'M20 11a8 8 0 1 0-2 6M20 4v7h-7',
  logout: 'M10 4H4v16h6M9 12h12m-5-5 5 5-5 5',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6',
  cloud: 'M7 18a5 5 0 0 1-1-10 7 7 0 0 1 13 2 4 4 0 0 1-1 8Z',
  web: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2q-9 10 0 20 9-10 0-20Z',
  package: 'm12 2 9 5v10l-9 5-9-5V7l9-5ZM3 7l9 5 9-5M12 12v10M7 5l9 5',
  application: 'M8 6l-6 6 6 6M16 6l6 6-6 6M14 3l-4 18',
  arrow: 'M5 12h14m-6-6 6 6-6 6',
  warning: 'M12 3 2 21h20L12 3ZM12 10v4m0 3v.2',
  check: 'm4 12 5 5L20 6',
  time: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0Zm-9-5v5l4 2',
};

export function Icon({ name }: { name: string }) {
  return (
    <svg
      aria-hidden="true"
      width="18"
      height="18"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={icons[name] || icons.Sources} />
    </svg>
  );
}

const names: Record<string, string> = {
  matched_success: 'SDK and S3 request IDs match',
  request_id_mismatch: 'SDK and S3 request IDs differ',
  conflicting_mapping: 'Gateway mappings disagree',
  service_request_id_mismatch: 'Service request ID differs',
  edge_gateway: 'Edge to gateway',
  application_gateway: 'Application to gateway',
  cloud_read: 'Cloud read',
  web: 'Web request',
  runtime: 'Runtime alert',
  cloud: 'Cloud alert',
  package: 'Package advisory',
  application: 'SDK attempt',
  investigate: 'Investigate',
  review_attribution: 'Review attribution',
  review_approval: 'Review approval',
  exposure_review: 'Review exposure',
  verify_coverage: 'Verify coverage',
  escalate: 'Escalate',
  retired_build: 'Retired build',
  cloudtrail: 'CloudTrail',
  source_alert: 'Source alert',
  waf: 'WAF',
  sdk_s3: 'SDK to S3',
  app_handled: 'Application handled',
  web_read_linked: 'Web read linked',
  advisory_under_review: 'Advisory under review',
};
export function label(s: string) {
  return Object.hasOwn(names, s)
    ? names[s]
    : s.charAt(0).toUpperCase() + s.slice(1).replaceAll('_', ' ');
}
export function clock(s: string) {
  return new Date(s).toISOString().slice(11, 19);
}
export function date(s: string) {
  return new Date(s).toLocaleDateString('en-GB', {
    timeZone: 'UTC',
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}
export function short(s: string) {
  return s.slice(0, 8).toUpperCase();
}
export function failure(e: unknown) {
  return e instanceof Error ? e.message : 'Data unavailable';
}
export type Context = { workspace: string; deny: (err: unknown) => void };

export function Priority({ value }: { value: string }) {
  return (
    <span className={'priority ' + value}>
      <i />
      {label(value)}
    </span>
  );
}
