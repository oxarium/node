node "npx nuxi@latest init nuxt-drizzle --packageManager npm --gitInit=false --template minimal --modules '' --no-install --force && cd nuxt-drizzle && npm pkg set scripts.start='node .output/server/index.mjs' dependencies.drizzle-orm=^0.45.0 dependencies.pg=^8.0.0 devDependencies.drizzle-kit=^0.31.0"
put drizzle.config.ts <<'P'
import { defineConfig } from "drizzle-kit";
export default defineConfig({ dialect: "postgresql", schema: "./server/schema.ts", out: "./drizzle", dbCredentials: { url: process.env.DATABASE_URL! } });
P
put server/schema.ts <<'P'
import { pgTable, serial, text } from "drizzle-orm/pg-core";
export const notes = pgTable("notes", { id: serial().primaryKey(), text: text().notNull() });
P
put server/api/notes.get.ts <<'P'
import { drizzle } from "drizzle-orm/node-postgres";
import { notes } from "../schema";
const db = drizzle(process.env.DATABASE_URL!);
export default defineEventHandler(async () => { await db.insert(notes).values({ text: process.env.NUXT_SESSION_PASSWORD!.length > 31 ? "one" : "" }); return `notes ${(await db.select().from(notes)).length > 0}`; });
P
in=$name node "npm install --ignore-scripts && DATABASE_URL=postgres://a@b/c npx drizzle-kit generate"
needs="NUXT_SESSION_PASSWORD database" text="Nuxt" also=("/api/notes 200 notes true")
