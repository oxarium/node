node "npm init adonisjs@latest adonis -- --kit=hypermedia --pkg=npm </dev/null"
cat "$made/$name/.env.example" "$made/$name/package.json" "$made/$name/start/env.ts"
text="Adonis"
needs="APP_KEY disk LOG_LEVEL SESSION_DRIVER DB_DATABASE"
