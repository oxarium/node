node "npm create astro@latest astro -- --template basics --no-install --no-git --yes && cd astro && npm install --package-lock-only --ignore-scripts"
put src/pages/about.astro <<'P'
<h1>About it</h1>
P
text="Astro" also=("/about/ 200 About it" "/about 301" "/nothing 404" "/favicon.svg 200 svg")
