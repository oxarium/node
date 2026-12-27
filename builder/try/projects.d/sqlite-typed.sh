# Prisma compares the queries in prisma/sql with the tables, while it writes its client.
put package.json <<'P'
{ "name": "small", "scripts": { "start": "node index.js" }, "dependencies": { "@prisma/client": "^6.0.0", "express": "^5.0.0" }, "devDependencies": { "prisma": "^6.0.0" } }
P
put prisma/schema.prisma <<'P'
generator client {
  provider        = "prisma-client-js"
  previewFeatures = ["typedSql"]
}
datasource db {
  provider = "sqlite"
  url      = env("DATABASE_URL")
}
model Note {
  id Int @id @default(autoincrement())
}
P
put prisma/migrations/migration_lock.toml <<'P'
provider = "sqlite"
P
put prisma/migrations/20260101000000_first/migration.sql <<'P'
CREATE TABLE "Note" ("id" INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT);
P
echo 'SELECT count(*) AS total FROM Note' | put prisma/sql/total.sql
put index.js <<'P'
const { PrismaClient } = require("@prisma/client");
const { total } = require("@prisma/client/sql");
const db = new PrismaClient();
const app = require("express")();
app.get("/add", async (q, r) => { await db.note.create({ data: {} }); r.send("added"); });
app.get("/", async (q, r) => r.send("notes " + (await db.$queryRawTyped(total()))[0].total));
app.listen(process.env.PORT);
P
printf 'DATABASE_URL="file:./dev.db"\n' | put .env.example
lock
needs="disk" text="notes 0" adds=/add kept="notes 1"
