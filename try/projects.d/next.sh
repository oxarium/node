node "npx create-next-app@latest next --yes --ts --app --no-src-dir --disable-git --use-npm --skip-install && cd next && npm install --package-lock-only --ignore-scripts"
put app/api/hello/route.ts <<'P'
export async function GET(request: Request) { return Response.json({ hello: process.env.GREETING, proto: request.headers.get('x-forwarded-proto'), url: request.url }); }
P
text="Next.js" also=("/api/hello 200 \"hello\":\"hi\"" "/next.svg 200 svg" "/nothing 404")
