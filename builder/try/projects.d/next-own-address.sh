# It asks for its own address: while it is built for the links in its pages, and when it runs for its sign-in.
node "npx create-next-app@latest next-own-address --yes --ts --app --no-src-dir --disable-git --use-npm --skip-install && cd next-own-address && npm install --package-lock-only --ignore-scripts"
put app/layout.tsx <<'P'
export const metadata = { metadataBase: new URL(process.env.NEXT_PUBLIC_APP_URL!), alternates: { canonical: "/start" } };
export default function Layout({ children }: { children: React.ReactNode }) { return <html><body>{children}</body></html>; }
P
put app/page.tsx <<'P'
export default function Page() { return <p>it is found at {process.env.NEXT_PUBLIC_APP_URL}</p>; }
P
put app/back/route.ts <<'P'
import { connection } from "next/server";
export async function GET() { await connection(); return new Response(`back to ${process.env.NEXTAUTH_URL}, seen by ${process.env.ALLOWED_HOSTS}`); }
P
# Where somebody is sent, and under which address the code sees that it was called.
put app/here/route.ts <<'P'
import type { NextRequest } from "next/server";
export function GET(request: NextRequest) { return new Response(`called at ${request.nextUrl.origin}`); }
P
put app/go/route.ts <<'P'
import { NextResponse } from "next/server";
export function GET(request: Request) { return NextResponse.redirect(new URL("/start", request.url)); }
P
put proxy.ts <<'P'
import { NextResponse, type NextRequest } from "next/server";
export function proxy(request: NextRequest) {
  const { origin, pathname } = request.nextUrl;
  if (pathname === "/old") return NextResponse.redirect(new URL("/start", request.url));
  if (pathname === "/inside") return NextResponse.rewrite(new URL(`/here?before=${origin}`, request.url));
}
P
printf 'NEXT_PUBLIC_APP_URL=http://localhost:3000\nNEXTAUTH_URL=http://localhost:3000/api/auth\nALLOWED_HOSTS=localhost\n' | put .env.example
printf '!.env.example\n' >> "$made/$name/.gitignore"
text='<link rel="canonical" href="https://app.example.com/start"/>'
also=("/back 200 back to https://app.example.com/api/auth, seen by app.example.com" "/here 200 called at https://app.example.com"
  "/inside 200 x-middleware-rewrite: /here?before=https://app.example.com" "/go 307 location: https://app.example.com/start" "/old 307 location: /start")
