node "npm install -g --prefix /tmp pnpm@10 >/dev/null; export PATH=/tmp/bin:\$PATH; npx create-turbo@latest turborepo -m pnpm --no-git && rm -rf turborepo/node_modules turborepo/*/*/node_modules"
fails="holds more than one app: apps/docs (Next.js), apps/web (Next.js)"
