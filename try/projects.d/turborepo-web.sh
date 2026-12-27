node "npm install -g --prefix /tmp pnpm@10 >/dev/null; export PATH=/tmp/bin:\$PATH; npx create-turbo@latest turborepo-web -m pnpm --no-git && rm -rf turborepo-web/node_modules turborepo-web/*/*/node_modules"
put oxarium.toml <<'P'
[services.web]
root = "apps/web"
P
text="Turborepo"
