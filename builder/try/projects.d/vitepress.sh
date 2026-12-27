put package.json <<'P'
{ "devDependencies": { "vitepress": "^1.6.0" }, "scripts": { "docs:dev": "vitepress dev docs", "docs:build": "vitepress build docs" } }
P
printf '# The first page\n\n[second](./second)\n' | put docs/index.md; echo '# The second page' | put docs/second.md
lock
text="The first page" also=("/second 200 The second page" "/nothing 404")
