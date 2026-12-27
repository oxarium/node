# The same without such a page: files are all that is left of it.
node "npm create astro@latest astro-vercel-files -- --template basics --no-install --no-git --yes && cd astro-vercel-files && npm install && npx astro add vercel --yes && rm -rf node_modules"
text="Astro" also=("/nothing 404")
