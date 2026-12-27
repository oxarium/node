# An older version of it, which refuses a form whose address it does not know as its own.
put package.json <<'P'
{ "name": "astro-old", "private": true, "type": "module", "scripts": { "dev": "astro dev", "build": "astro build" },
  "dependencies": { "@astrojs/node": "^9.5.0", "astro": "5.18.2" } }
P
put astro.config.mjs <<'P'
import node from "@astrojs/node";
import { defineConfig } from "astro/config";
export default defineConfig({ output: "server", adapter: node({ mode: "standalone" }) });
P
put src/pages/index.astro <<'P'
<p>an older one at {Astro.url.origin}</p>
P
put src/pages/say.ts <<'P'
import type { APIRoute } from "astro";
export const POST: APIRoute = async ({ request, url }) => new Response(`${(await request.formData()).get("name")} at ${url.origin}`);
P
printf 'node_modules\ndist\n' | put .gitignore
lock
text="an older one at https://app.example.com" also=("POST:/say 200 Ada at https://app.example.com" "/nothing 404")
