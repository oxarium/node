bun "bun create elysia elysia && rm -rf elysia/node_modules"
sed -i 's/listen(3000)/listen(process.env.PORT ?? 3000)/' "$made/elysia/src/index.ts"
text="Hello Elysia"
