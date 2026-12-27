put package.json <<'P'
{ "name": "files", "scripts": { "start": "npx --yes http-server ./pages -p $PORT" } }
P
echo '<h1>from http-server</h1>' | put pages/index.html
text="from http-server"
