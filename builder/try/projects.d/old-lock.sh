# A lockfile from another system, that no longer fits its package.json either.
put package.json <<'P'
{ "name": "page", "scripts": { "build": "vite build" }, "devDependencies": { "vite": "^7.0.0" } }
P
put index.html <<'P'
<!doctype html><title>a page</title><script type="module" src="/main.js"></script>
P
echo 'console.log(1)' | put main.js
lock
python3 - "$made/$name/package-lock.json" <<'P'
import json, sys
lock = json.load(open(sys.argv[1]))
lock["packages"] = {k: v for k, v in lock["packages"].items() if "linux" not in k}
json.dump(lock, open(sys.argv[1], "w"), indent=2)
P
text="a page"
