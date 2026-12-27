node "npx sv@latest create sveltekit --template demo --types ts --no-add-ons --no-install && cd sveltekit && npm install --package-lock-only --ignore-scripts"
put src/routes/say/+server.ts <<'P'
export async function POST({ request, url }) { return new Response(`${(await request.formData()).get("name")} at ${url.origin}`); }
P
text="Welcome" also=("/about 200 About" "/sverdle 200" "POST:/say 200 Ada at https://app.example.com" "/nothing 404")
