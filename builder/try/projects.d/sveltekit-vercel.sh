# Set up for another host, and run here all the same.
node "npx sv@latest create sveltekit-vercel --template demo --types ts --no-add-ons --no-install && cd sveltekit-vercel && sed -i 's#@sveltejs/adapter-auto#@sveltejs/adapter-vercel#' svelte.config.* vite.config.* 2>/dev/null; npm pkg delete devDependencies.@sveltejs/adapter-auto && npm install --package-lock-only --ignore-scripts -D @sveltejs/adapter-vercel@latest"
text="Welcome" also=("/about 200 About" "/sverdle 200" "/nothing 404")
