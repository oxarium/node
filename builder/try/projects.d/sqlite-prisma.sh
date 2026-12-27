# Prisma 6, whose schema has the address itself.
put package.json <<'P'
{ "name": "small", "scripts": { "start": "node index.js" }, "dependencies": { "@prisma/client": "^6.0.0", "express": "^5.0.0" }, "devDependencies": { "prisma": "^6.0.0" } }
P
put prisma/schema.prisma <<'P'
generator client {
  provider = "prisma-client-js"
}
datasource db {
  provider = "sqlite"
  url      = "file:./dev.db"
}
model Note {
  id Int @id @default(autoincrement())
}
P
put index.js <<'P'
const { PrismaClient } = require("@prisma/client");
const db = new PrismaClient();
const app = require("express")();
app.get("/add", async (q, r) => { await db.note.create({ data: {} }); r.send("added"); });
app.get("/", async (q, r) => r.send("notes " + (await db.note.count())));
app.listen(process.env.PORT);
P
lock
needs="disk" text="notes 0" adds=/add kept="notes 1"
