node "npx create-next-app@latest sqlite-next --yes --ts --app --no-src-dir --disable-git --use-npm --skip-install && cd sqlite-next && npm pkg set scripts.build='prisma generate && next build' 'dependencies.@prisma/client=^7.0.0' 'dependencies.@prisma/adapter-better-sqlite3=^7.0.0' dependencies.dotenv=^17.0.0 devDependencies.prisma=^7.0.0 && npm install --package-lock-only --ignore-scripts"
put prisma/schema.prisma <<'P'
generator client {
  provider = "prisma-client"
  output   = "../app/generated/prisma"
}
datasource db {
  provider = "sqlite"
}
model Note {
  id   Int    @id @default(autoincrement())
  text String
}
P
put prisma.config.ts <<'P'
import "dotenv/config";
import { defineConfig, env } from "prisma/config";
export default defineConfig({ schema: "prisma/schema.prisma", datasource: { url: env("DATABASE_URL") } });
P
put app/api/notes/route.ts <<'P'
import { PrismaBetterSqlite3 } from "@prisma/adapter-better-sqlite3";
import { PrismaClient } from "../../generated/prisma/client";
const db = new PrismaClient({ adapter: new PrismaBetterSqlite3({ url: process.env.DATABASE_URL! }) });
export async function GET(request: Request) {
  if (new URL(request.url).searchParams.has("add")) await db.note.create({ data: { text: "one" } });
  return Response.json({ notes: await db.note.count() });
}
P
echo 'DATABASE_URL="file:./dev.db"' | put .env.example
printf '!.env.example\n' >> "$made/$name/.gitignore"
needs="disk" path=/api/notes text='"notes":0' adds="/api/notes?add" kept='"notes":1' also=("/ 200 Next.js")
