put package.json <<'P'
{ "name": "pages", "scripts": { "start": "eleventy --serve", "build": "eleventy" }, "devDependencies": { "@11ty/eleventy": "^3.0.0" } }
P
printf '# Written in Markdown\n' | put index.md; printf '# About\n' | put about.md
lock
text="Written in Markdown" also=("/about/ 200 About" "/nothing 404")
