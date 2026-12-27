# Its assets are built by a package of their own, which the top one only names.
composer create-project laravel/laravel laravel-parts
python3 - "$made/$name" <<'P'
import json, os, sys
top = json.load(open(sys.argv[1] + "/package.json"))
os.makedirs(sys.argv[1] + "/resources/site")
json.dump({"name": "site", "private": True, "scripts": {"build": "cd ../.. && vite build"}}, open(sys.argv[1] + "/resources/site/package.json", "w"))
top["scripts"], top["workspaces"] = {}, ["resources/site"]
json.dump(top, open(sys.argv[1] + "/package.json", "w"), indent=4)
P
rm -f "$made/$name/package-lock.json"
text=Laravel also=("/up 200" "/build/manifest.json 200 assets" "/.env 404")
needs="APP_KEY database"
