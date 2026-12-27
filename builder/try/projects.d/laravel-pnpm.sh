# Its assets are built with pnpm, and a script of its own wants its database while it is installed.
composer create-project laravel/laravel laravel-pnpm
python3 - "$made/$name/composer.json" <<'P'
import json, sys
project = json.load(open(sys.argv[1]))
project["scripts"]["post-install-cmd"] = ["@php artisan db:show"]
json.dump(project, open(sys.argv[1], "w"), indent=4)
P
in=laravel-pnpm node "npm pkg set packageManager=pnpm@10.32.1 && rm -f package-lock.json && npm install -g --prefix /tmp pnpm@10.32.1 >/dev/null && /tmp/bin/pnpm install --lockfile-only"
text=Laravel also=("/up 200" "/build/manifest.json 200 assets" "/.env 404")
needs="APP_KEY database"
