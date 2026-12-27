# An older version of it: where its code sends somebody, and under which address it sees that it was called.
put package.json <<'P'
{ "name": "next-old", "private": true, "scripts": { "dev": "next dev", "build": "next build", "start": "next start" },
  "dependencies": { "next": "14.2.35", "react": "18.3.1", "react-dom": "18.3.1" } }
P
put app/layout.jsx <<'P'
export default function Layout({ children }) { return <html><body>{children}</body></html>; }
P
put app/page.jsx <<'P'
export default function Page() { return <p>an older one</p>; }
P
put app/here/route.js <<'P'
export function GET(request) { return new Response(`called at ${request.nextUrl.origin}`); }
P
put app/go/route.js <<'P'
import { NextResponse } from "next/server";
export function GET(request) { return NextResponse.redirect(new URL("/start", request.url)); }
P
put middleware.js <<'P'
import { NextResponse } from "next/server";
export function middleware(request) {
  const { origin, pathname } = request.nextUrl;
  if (pathname === "/old") return NextResponse.redirect(new URL("/start", request.url));
  if (pathname === "/inside") return NextResponse.rewrite(new URL(`/here?before=${origin}`, request.url));
}
P
printf 'node_modules\n.next\n' | put .gitignore
lock
text="an older one"
also=("/here 200 called at https://app.example.com" "/inside 200 x-middleware-rewrite: /here?before=https://app.example.com"
  "/go 307 location: https://app.example.com/start" "/old 307 location: /start")
