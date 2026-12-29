#!/usr/bin/env bash
# Projects that cannot be built: what a deployment says of each has to name its fault.
#   builder/try/wrong.sh [NAME…], from the top of the repository, where made/ holds the two programs
set -uo pipefail
top=$PWD none=no-such-package-of-oxarium
put() { mkdir -p "$(dirname "$1")"; cat > "$1"; }
package() { jq -n --argjson more "$1" '{name: "shop", version: "1.0.0", private: true} + $more' | put package.json; }
page() { put app/page.tsx; echo 'export default function Root({ children }: { children: React.ReactNode }) { return <html><body>{children}</body></html> }' | put app/layout.tsx; package '{"scripts": {"build": "next build", "start": "next start"}, "dependencies": {"next": "latest", "react": "latest", "react-dom": "latest"}, "devDependencies": {"typescript": "^5", "@types/react": "latest", "@types/node": "latest"}}'; }

ALL=(python-package python-version python-headers python-stack npm-package npm-version npm-peers npm-command npm-throws
  pnpm-package yarn-package bun-package heap next-types next-import next-window vite-import svelte-env svelte-config astro-import
  nuxt-import eslint tsc webpack esbuild go-name go-module go-version rust-name rust-package rust-manifest php-package
  ruby-gem ruby-version ruby-native ruby-code ruby-sealed
  docker-command docker-copy docker-base docker-word docker-quiet)

# In its folder: makes the project, and sets what has to be said.
make_it() {
  case $1 in
    python-package) printf 'Flask==3.1.0\n%s==1\n' $none | put requirements.txt; echo 'from flask import Flask; app = Flask(__name__)' | put app.py; says="$none was not found" ;;
    python-version) printf 'Flask==99.0\n' | put requirements.txt; echo 'from flask import Flask; app = Flask(__name__)' | put app.py; says="flask==99.0" ;;
    python-headers) printf 'Flask==3.1.0\npygraphviz==1.14\n' | put requirements.txt; echo 'from flask import Flask; app = Flask(__name__)' | put app.py; says="pygraphviz" ;;
    python-stack) printf 'FROM python:3.14-slim\nWORKDIR /app\nCOPY . .\nRUN python manage.py collectstatic\nCMD python manage.py\n' | put Dockerfile; echo 'import shop.settings' | put manage.py; printf 'import os\nimport no_such_module\n' | put shop/settings.py; says="shop/settings.py:2: ModuleNotFoundError: No module named 'no_such_module'" ;;
    npm-package) package '{"scripts": {"start": "node index.js"}, "dependencies": {"express": "^5", "'$none'": "^1.0.0"}}'; echo 1 | put index.js; says="$none" ;;
    npm-version) package '{"scripts": {"start": "node index.js"}, "dependencies": {"express": "^99.0.0"}}'; echo 1 | put index.js; says="express@^99.0.0" ;;
    npm-peers) package '{"scripts": {"start": "node index.js"}, "dependencies": {"react": "19.0.0", "react-beautiful-dnd": "13.1.1"}}'; echo 1 | put index.js; says='from react-beautiful-dnd@13.1.1' ;;
    npm-command) package '{"scripts": {"build": "no-such-command build", "start": "node index.js"}, "dependencies": {"express": "^5"}}'; echo 1 | put index.js; says="no-such-command: not found" ;;
    npm-throws) package '{"scripts": {"build": "node build.js", "start": "node index.js"}, "dependencies": {"express": "^5"}}'; echo 1 | put index.js; printf 'function pages() {\n  throw new Error("the list of pages is empty")\n}\npages()\n' | put build.js; says="Error: the list of pages is empty" ;;
    pnpm-package) package '{"packageManager": "pnpm@10.24.0", "scripts": {"start": "node index.js"}, "dependencies": {"express": "^5", "'$none'": "^1.0.0"}}'; echo 1 | put index.js; says="$none" ;;
    yarn-package) package '{"scripts": {"start": "node index.js"}, "dependencies": {"'$none'": "^1.0.0"}}'; printf '# yarn lockfile v1\n\n\n' | put yarn.lock; echo 1 | put index.js; says="$none" ;;
    bun-package) package '{"packageManager": "bun@1.5.0", "scripts": {"start": "bun index.js"}, "dependencies": {"'$none'": "^1.0.0"}}'; echo 1 | put index.js; says="$none" ;;
    heap) package '{"scripts": {"build": "node --max-old-space-size=40 build.js", "start": "node index.js"}, "dependencies": {"express": "^5"}}'; echo 1 | put index.js; echo 'const all = []; for (;;) all.push(new Array(1000).fill({}).map(() => ({ a: 1 })))' | put build.js; says="out of memory: FATAL ERROR: Reached heap limit" ;;
    next-types) printf 'export default function Home() {\n  const price: number = "ten"\n  return <h1>{price}</h1>\n}\n' | page; says="app/page.tsx(2,9): error TS2322: Type 'string' is not assignable to type 'number'." ;;
    next-import) printf 'import thing from "%s"\nexport default function Home() { return <h1>{thing}</h1> }\n' $none | page; says="Can't resolve '$none'" ;;
    next-window) printf 'export default function Home() { return <h1>{window.innerWidth}</h1> }\n' | page; says="window is not defined" ;;
    vite-import) package '{"scripts": {"build": "vite build"}, "devDependencies": {"vite": "latest"}}'; echo '<script type="module" src="/src/main.js"></script>' | put index.html; echo "import thing from '$none'; console.log(thing)" | put src/main.js; says="$none" ;;
    svelte-env) package '{"type": "module", "scripts": {"build": "vite build"}, "devDependencies": {"@sveltejs/adapter-node": "^5", "@sveltejs/kit": "^2", "@sveltejs/vite-plugin-svelte": "^6", "svelte": "^5", "vite": "^7"}}'; echo 'import adapter from "@sveltejs/adapter-node"; export default { kit: { adapter: adapter() } }' | put svelte.config.js; echo 'import { sveltekit } from "@sveltejs/kit/vite"; export default { plugins: [sveltekit()] }' | put vite.config.js; echo '<html><head>%sveltekit.head%</head><body>%sveltekit.body%</body></html>' | put src/app.html; echo '<h1>shop</h1>' | put src/routes/+page.svelte; printf 'import { KEY_OF_THE_SHOP } from "$env/static/private"\nexport const load = () => ({ long: KEY_OF_THE_SHOP.length })\n' | put src/routes/+page.server.js; says="KEY_OF_THE_SHOP" ;;
    svelte-config) package '{"type": "module", "scripts": {"build": "vite build"}, "devDependencies": {"@sveltejs/adapter-node": "latest", "@sveltejs/kit": "latest", "@sveltejs/vite-plugin-svelte": "latest", "svelte": "latest", "vite": "latest"}}'; echo 'import adapter from "@sveltejs/adapter-node"; export default { kit: { adapter: adapter() } }' | put svelte.config.js; echo 'import { sveltekit } from "@sveltejs/kit/vite"; export default { plugins: [sveltekit()] }' | put vite.config.js; echo '<html><head>%sveltekit.head%</head><body>%sveltekit.body%</body></html>' | put src/app.html; echo '<h1>shop</h1>' | put src/routes/+page.svelte; says="\`svelte.config.js\` is no longer used" ;;
    nuxt-import) package '{"type": "module", "scripts": {"build": "nuxt build"}, "dependencies": {"nuxt": "latest", "vue": "latest"}}'; printf '<script setup>\nimport thing from "%s"\n</script>\n<template><h1>{{ thing }}</h1></template>\n' $none | put app/app.vue; says="$none" ;;
    eslint) package '{"type": "module", "scripts": {"build": "eslint . && vite build"}, "devDependencies": {"@eslint/js": "latest", "eslint": "latest", "vite": "latest"}}'; echo 'import js from "@eslint/js"; export default [js.configs.recommended]' | put eslint.config.js; echo '<script type="module" src="/src/main.js"></script>' | put index.html; echo 'const total = 1' | put src/main.js; says="src/main.js:1:7: 'total' is assigned a value but never used" ;;
    astro-import) package '{"type": "module", "scripts": {"build": "astro build"}, "dependencies": {"astro": "latest"}}'; printf -- '---\nimport thing from "%s"\n---\n<h1>{thing}</h1>\n' $none | put src/pages/index.astro; says="$none" ;;
    tsc) package '{"scripts": {"build": "tsc", "start": "node dist/index.js"}, "dependencies": {"express": "^5"}, "devDependencies": {"typescript": "^5"}}'; echo '{"compilerOptions": {"outDir": "dist", "strict": true, "types": []}, "include": ["src"]}' | put tsconfig.json; printf 'const price: number = "ten"\nexport const twice = prise * 2\n' | put src/index.ts; says="src/index.ts(1,7): error TS2322" ;;
    webpack) package '{"scripts": {"build": "webpack --mode production", "start": "node dist/main.js"}, "devDependencies": {"webpack": "latest", "webpack-cli": "latest"}}'; echo "import thing from '$none'; console.log(thing)" | put src/index.js; says="Can't resolve '$none'" ;;
    esbuild) package '{"scripts": {"build": "esbuild src/index.ts --bundle --outfile=dist/index.js", "start": "node dist/index.js"}, "devDependencies": {"esbuild": "latest"}}'; echo "import thing from '$none'; console.log(thing)" | put src/index.ts; says="src/index.ts:1:18: [ERROR] Could not resolve \"$none\"" ;;
    go-name) printf 'module example.com/shop\n\ngo 1.25\n' | put go.mod; printf 'package main\n\nfunc main() { println(greeting) }\n' | put main.go; says="./main.go:3:23: undefined: greeting" ;;
    go-module) printf 'module example.com/shop\n\ngo 1.25\n' | put go.mod; printf 'package main\n\nimport "github.com/labstack/echo/v4"\n\nfunc main() { echo.New() }\n' | put main.go; says="no required module provides package github.com/labstack/echo/v4" ;;
    go-version) printf 'module example.com/shop\n\ngo 1.99\n' | put go.mod; printf 'package main\n\nfunc main() {}\n' | put main.go; says="1.99" ;;
    rust-manifest) printf '[package]\nname = "shop"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nserde = { version = "1", feature = ["derive"], path = "../serde" }\n' | put Cargo.toml; echo 'fn main() {}' | put src/main.rs; says="no matching package named \`serde\` found" ;;
    rust-name) printf '[package]\nname = "shop"\nversion = "0.1.0"\nedition = "2024"\n' | put Cargo.toml; printf 'fn main() {\n    println!("{}", greeting);\n}\n' | put src/main.rs; says="src/main.rs:2:20: error[E0425]: cannot find value \`greeting\` in this scope" ;;
    rust-package) printf '[package]\nname = "shop"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\n%s = "1"\n' $none | put Cargo.toml; echo 'fn main() {}' | put src/main.rs; says="$none" ;;
    php-package) echo '{"require": {"no-such/package-of-oxarium": "^1.0"}}' | put composer.json; echo '<?php require "vendor/autoload.php";' | put index.php; says="no-such/package-of-oxarium" ;;
    ruby-gem) printf 'source "https://rubygems.org"\ngem "sinatra"\ngem "%s"\n' $none | put Gemfile; echo 'require "sinatra"' | put app.rb; says="Could not find gem '$none' in rubygems repository" ;;
    ruby-version) printf 'source "https://rubygems.org"\ngem "sinatra", "99.0"\n' | put Gemfile; echo 'require "sinatra"' | put app.rb; says="Could not find gem 'sinatra (= 99.0)'" ;;
    ruby-native) printf 'source "https://rubygems.org"\ngem "sinatra"\ngem "ruby-ldap"\n' | put Gemfile; echo 'require "sinatra"' | put app.rb; says=", which is not there" ;;
    ruby-code) printf 'source "https://rubygems.org"\ngem "railties"\ngem "propshaft"\n' | put Gemfile; printf 'require_relative "config/application"\nRails.application.load_tasks\n' | put Rakefile
      printf 'APP_PATH = File.expand_path("../config/application", __dir__)\nrequire "rails/commands"\n' | put bin/rails; echo 'require_relative "application"; Rails.application.initialize!' | put config/environment.rb
      printf 'require "rails"\nrequire "action_controller/railtie"\nrequire "propshaft"\nmodule Shop\n  class Application < Rails::Application; end\nend\n' | put config/application.rb
      printf 'Rails.application.config.greeting = Greeting.new\n' | put config/initializers/greeting.rb; says="uninitialized constant Greeting" ;;
    ruby-sealed) printf 'source "https://rubygems.org"\ngem "railties"\ngem "propshaft"\n' | put Gemfile; printf 'require_relative "config/application"\nRails.application.load_tasks\n' | put Rakefile
      printf 'APP_PATH = File.expand_path("../config/application", __dir__)\nrequire "rails/commands"\n' | put bin/rails; echo 'require_relative "application"; Rails.application.initialize!' | put config/environment.rb
      printf 'require "rails"\nrequire "action_controller/railtie"\nrequire "propshaft"\nmodule Shop\n  class Application < Rails::Application; end\nend\n' | put config/application.rb
      echo 'c2VhbGVk--c2VhbGVk--c2VhbGVk' | put config/credentials.yml.enc
      printf 'Rails.application.config.price = Rails.application.credentials.stripe[:price]\n' | put config/initializers/stripe.rb; says="builds have to see RAILS_MASTER_KEY" ;;
    docker-command) printf 'FROM debian:trixie-slim\nCOPY . .\nRUN make all\nCMD ./shop\n' | put Dockerfile; says="make: not found" ;;
    docker-copy) printf 'FROM debian:trixie-slim\nCOPY no-such-file /etc/\nCMD ./shop\n' | put Dockerfile; says="no-such-file" ;;
    docker-base) printf 'FROM localhost:5000/no-such-image:1\nCMD ./shop\n' | put Dockerfile; says="no-such-image:1" ;;
    docker-word) printf 'FROM debian:trixie-slim\nRUNN make all\nCMD ./shop\n' | put Dockerfile; says="unknown instruction: RUNN" ;;
    docker-quiet) printf 'FROM debian:trixie-slim\nRUN exit 3\nCMD ./shop\n' | put Dockerfile; says="exit code: 3" ;;
    *) echo "no such project: $1"; exit 2 ;;
  esac
}

chmod 755 made/*; mkdir -p out static-image; cp made/oxarium-static LICENSE THIRD-PARTY-NOTICES.md images/static/Dockerfile static-image/; cp -R images/static/srv static-image/
docker run -d --name registry -p 127.0.0.1:5000:5000 registry:3 >/dev/null
docker build -q -t localhost:5000/static:1 static-image >/dev/null; for _ in 1 2 3 4 5; do docker push -q localhost:5000/static:1 && break; sleep 1; done
docker buildx create --name like-the-builder --driver docker-container --driver-opt image=moby/buildkit:v0.35.2,network=host >/dev/null

bad=0
[ $# -gt 0 ] || set -- "${ALL[@]}"
for name in "$@"; do
  src=$top/source/$name; mkdir -p "$src"; cd "$src" || exit 1; says=""
  make_it "$name"; cd "$top" || exit 1
  if ! OXARIUM_BUILD_TEMPLATES="$top/images/builder/templates" made/oxarium-build plan "$src" > out/plan 2> out/why; then
    echo "BAD  $name: it is not planned: $(cat out/why)"; bad=1; continue
  fi
  at() { head -n 1 out/plan | jq -r "$1"; }
  mapfile -d '' -t args < <(head -n 1 out/plan | jq --raw-output0 '.args | to_entries[] | "--build-arg", "\(.key)=\(.value | sub("registry.invalid/"; "localhost:5000/"))"')
  [ "$(at '.target // ""')" = "" ] || args+=(--target "$(at .target)")
  if docker buildx build --builder like-the-builder --progress=plain -f "$(at .dockerfile)" "${args[@]}" "$(at .context)" > "out/$name.log" 2>&1; then
    echo "BAD  $name: it was built"; bad=1; continue
  fi
  why=$(made/oxarium-build why < "out/$name.log")
  if grep -qF -- "$says" <<< "$why"; then echo "ok   $name: $why"; else echo "BAD  $name: $why"; echo "     and not: $says"; bad=1; fi
done
exit $bad
