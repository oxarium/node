node "npx create-next-app@latest next-prisma --yes --ts --app --no-src-dir --disable-git --use-npm --skip-install && cd next-prisma && npm pkg set scripts.build='prisma generate && next build' 'dependencies.@prisma/client=^7.0.0' 'dependencies.@prisma/adapter-pg=^7.0.0' dependencies.dotenv=^17.0.0 devDependencies.prisma=^7.0.0 && npm install --package-lock-only --ignore-scripts"
put prisma/schema.prisma <<'P'
generator client {
  provider = "prisma-client"
  output   = "../app/generated/prisma"
}
datasource db {
  provider = "postgresql"
}
model Note {
  id   Int    @id @default(autoincrement())
  text String
}
P
put prisma/migrations/migration_lock.toml <<'P'
provider = "postgresql"
P
put prisma/migrations/20260101000000_first/migration.sql <<'P'
CREATE TABLE "Note" ("id" SERIAL NOT NULL, "text" TEXT NOT NULL, CONSTRAINT "Note_pkey" PRIMARY KEY ("id"));
P
put prisma.config.ts <<'P'
import "dotenv/config";
import { defineConfig, env } from "prisma/config";
export default defineConfig({ schema: "prisma/schema.prisma", migrations: { path: "prisma/migrations" }, datasource: { url: env("DATABASE_URL") } });
P
put app/api/notes/route.ts <<'P'
import { connection } from "next/server";
import { PrismaPg } from "@prisma/adapter-pg";
import { PrismaClient } from "../../generated/prisma/client";
const secret = process.env.AUTH_SECRET;
if (!secret || secret.length < 32) throw new Error("AUTH_SECRET is missing");
const db = new PrismaClient({ adapter: new PrismaPg({ connectionString: process.env.DATABASE_URL }) });
export async function GET() { await connection(); await db.note.create({ data: { text: "one" } }); return Response.json({ notes: (await db.note.count()) > 0 }); }
P
printf 'DATABASE_URL="postgresql://me:me@localhost:5432/me"\nAUTH_SECRET=\nRESEND_API_KEY=re_123\n' | put .env.example
printf '!.env.example\n' >> "$made/$name/.gitignore"
needs="AUTH_SECRET database RESEND_API_KEY" text="Next.js" also=("/api/notes 200 \"notes\":true" "/next.svg 200 svg" "/nothing 404")
