put package.json <<'P'
{ "name": "small", "scripts": { "start": "bun index.ts" } }
P
put index.ts <<'P'
import { Database } from "bun:sqlite";
const db = new Database("mydb.sqlite", { create: true });
db.run("create table if not exists t (a)");
Bun.serve({ port: process.env.PORT, fetch(request) {
  if (request.url.endsWith("/add")) db.run("insert into t values (1)");
  return new Response("rows " + (db.query("select count(*) as n from t").get() as { n: number }).n);
} });
P
bun "bun install" || true
needs="disk" text="rows 0" adds=/add kept="rows 1"
