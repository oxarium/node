node "npx nuxi@latest init nuxt --packageManager npm --gitInit=false --template minimal --modules '' --no-install --force && cd nuxt && npm install --package-lock-only --ignore-scripts"
put server/api/hello.ts <<'P'
export default defineEventHandler((event) => ({ hello: process.env.GREETING, url: getRequestURL(event, { xForwardedHost: true, xForwardedProto: true }).href }))
P
text="Nuxt" also=("/api/hello 200 https://app.example.com/api/hello")
