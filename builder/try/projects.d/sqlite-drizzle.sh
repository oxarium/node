put package.json <<'P'
{ "name": "small", "type": "module", "scripts": { "start": "node index.js" }, "dependencies": { "better-sqlite3": "^12.0.0", "drizzle-orm": "^0.45.0" }, "devDependencies": { "drizzle-kit": "^0.31.0" } }
P
put drizzle.config.ts <<'P'
import { defineConfig } from "drizzle-kit";
export default defineConfig({ dialect: "sqlite", schema: "./schema.js", out: "./drizzle", dbCredentials: { url: process.env.DB_FILE_NAME! } });
P
put schema.js <<'P'
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";
export const notes = sqliteTable("notes", { id: integer().primaryKey(), text: text() });
P
put index.js <<'P'
import { createServer } from "node:http";
import { drizzle } from "drizzle-orm/better-sqlite3";
import { notes } from "./schema.js";
const db = drizzle(process.env.DB_FILE_NAME);
createServer((q, r) => {
  if (q.url === "/add") db.insert(notes).values({ text: "one" }).run();
  r.end("notes " + db.select().from(notes).all().length);
}).listen(process.env.PORT);
P
echo 'DB_FILE_NAME=local.db' | put .env.example
in=$name node "npm install --ignore-scripts && npx drizzle-kit generate && rm -rf node_modules"
needs="disk" text="notes 0" adds=/add kept="notes 1"
