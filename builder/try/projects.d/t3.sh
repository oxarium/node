# create-t3-app: it looks at all its variables as soon as it is built, and again when it starts.
node "npx create-t3-app@latest t3 --CI --noGit --noInstall --appRouter --tailwind --trpc --nextAuth --prisma --dbProvider postgres --eslint && cd t3 && npm install --package-lock-only --ignore-scripts"
env+=(-e AUTH_DISCORD_ID=1 -e AUTH_DISCORD_SECRET=2)
needs="AUTH_SECRET database AUTH_DISCORD_ID AUTH_DISCORD_SECRET" text="Create" also=("/api/auth/providers 200 discord" "/nothing 404")
