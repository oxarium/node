node "npx create-next-app@latest next-drizzle --yes --ts --app --src-dir --disable-git --use-pnpm --skip-install && cd next-drizzle && npm pkg set scripts.build='drizzle-kit migrate && next build' dependencies.drizzle-orm=^0.45.0 dependencies.postgres=^3.4.0 devDependencies.drizzle-kit=^0.31.0"
put drizzle.config.ts <<'P'
import { defineConfig } from "drizzle-kit";
export default defineConfig({ dialect: "postgresql", schema: "./src/schema.ts", out: "./drizzle", dbCredentials: { url: process.env.DATABASE_URL! } });
P
put src/schema.ts <<'P'
import { pgTable, serial, text } from "drizzle-orm/pg-core";
export const notes = pgTable("notes", { id: serial().primaryKey(), text: text().notNull() });
P
put src/app/api/notes/route.ts <<'P'
import { connection } from "next/server";
import { drizzle } from "drizzle-orm/postgres-js";
import { notes } from "../../../schema";
const db = drizzle(process.env.DATABASE_URL!);
export async function GET() { await connection(); await db.insert(notes).values({ text: "one" }); return Response.json({ notes: (await db.select().from(notes)).length > 0 }); }
P
node "export PATH=/tmp/bin:\$PATH; npm install -g --prefix /tmp pnpm@10 >/dev/null && cd next-drizzle && pnpm install --ignore-scripts && DATABASE_URL=postgres://a@b/c npx drizzle-kit generate"
needs="database" text="Next.js" also=("/api/notes 200 \"notes\":true" "/nothing 404")
