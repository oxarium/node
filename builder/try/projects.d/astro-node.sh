node "npm create astro@latest astro-node -- --template basics --no-install --no-git --yes && cd astro-node && npm install && npx astro add node --yes && rm -rf node_modules"
put src/pages/now.astro <<'P'
---
export const prerender = false;
---
<p>greeting {process.env.GREETING} {Astro.url.protocol}</p>
P
put src/pages/say.ts <<'P'
export const prerender = false;
export async function POST({ request, url }) { return new Response(`${(await request.formData()).get("name")} at ${url.origin}`); }
P
text="Astro" also=("/now 200 greeting hi https:" "POST:/say 200 Ada at https://app.example.com" "/nothing 404")
