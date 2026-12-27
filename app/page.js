import { headers } from 'next/headers';
import { loadMe } from '../lib/oxarium.js';
import Home from './home.js';

// Rendered on the server for every request. It reads the session; proxy.js refreshed it.
export const dynamic = 'force-dynamic';

export default async function Page() {
  return <Home initial={await loadMe(await headers())} />;
}
