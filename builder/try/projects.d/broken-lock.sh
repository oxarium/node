# A lockfile that two people have merged by hand.
put package.json <<'P'
{ "name": "page", "packageManager": "pnpm@10.32.1", "scripts": { "start": "node index.js" }, "dependencies": { "express": "^5.0.0" } }
P
in=broken-lock node "npm install -g --prefix /tmp pnpm@10.32.1 >/dev/null && /tmp/bin/pnpm install --lockfile-only"
printf "\nlockfileVersion: '9.0'\n" >> "$made/$name/pnpm-lock.yaml"
echo 'require("express")().get("/{*all}", (_, res) => res.send("hello from five")).listen(process.env.PORT)' | put index.js
text="hello from five"
