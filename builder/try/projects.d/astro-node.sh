node "npm create astro@latest astro-node -- --template basics --no-install --no-git --yes && cd astro-node && npm install && npx astro add node --yes && rm -rf node_modules"
put src/pages/now.astro <<'P'
---
export const prerender = false;
---
<p>greeting {process.env.GREETING} {Astro.url.protocol}</p>
P
text="Astro" also=("/now 200 greeting hi" "/nothing 404")
