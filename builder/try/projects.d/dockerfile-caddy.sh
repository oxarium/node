# Its image names four ports: 80, 443 twice, and that of its settings.
put Dockerfile <<'P'
FROM caddy:2-alpine
COPY public /usr/share/caddy
P
echo "<h1>served by Caddy</h1>" | put public/index.html
text="served by Caddy"
