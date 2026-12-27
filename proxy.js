import { ox } from './lib/oxarium.js';

let refresh;

// In front of every page and route (Next.js 16; on Next.js 15 name the file and the export
// `middleware`): refreshes the session before it expires, so server components only read it.
// Returning nothing lets the request through.
export function proxy(request) {
  const sdk = ox();
  if (!sdk) return;
  refresh ??= sdk.auth.middleware();
  return refresh(request);
}

export const config = { matcher: ['/((?!_next/|_oxarium/|api/health|favicon.ico|robots.txt).*)'] };
