# A lockfile of Yarn that no longer fits its package.json.
put package.json <<'P'
{ "name": "page", "scripts": { "start": "node index.js" }, "dependencies": { "express": "^4.21.0" } }
P
in=old-yarn node "yarn install --ignore-scripts && rm -rf node_modules && npm pkg set dependencies.express=^5.0.0"
echo 'require("express")().get("/{*all}", (_, res) => res.send("hello from five")).listen(process.env.PORT)' | put index.js
text="hello from five"
