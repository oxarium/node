put package.json <<'P'
{ "name": "notes", "type": "module", "scripts": { "start": "prisma db push --skip-generate && tsx src/index.ts", "postinstall": "prisma generate" }, "dependencies": { "@prisma/client": "6.19.0", "hono": "^4.0.0", "@hono/node-server": "^1.0.0" }, "devDependencies": { "prisma": "6.19.0", "tsx": "^4.20.0" } }
P
put prisma/schema.prisma <<'P'
generator client {
  provider = "prisma-client-js"
}
datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}
model Note {
  id   Int    @id @default(autoincrement())
  text String
}
P
put src/index.ts <<'P'
import { serve } from '@hono/node-server';
import { Hono } from 'hono';
import { PrismaClient } from '@prisma/client';
const db = new PrismaClient();
const app = new Hono();
app.get('/', async (c) => { await db.note.create({ data: { text: 'one' } }); return c.text(`notes in the database: ${await db.note.count() > 0}`); });
serve({ fetch: app.fetch, port: Number(process.env.PORT ?? 3000) });
P
lock
text="notes in the database: true"
needs="database"
