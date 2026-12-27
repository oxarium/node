node "npx create-next-app@latest sqlite-next-file --yes --ts --app --src-dir --disable-git --use-npm --skip-install && cd sqlite-next-file && npm pkg set dependencies.better-sqlite3=^12.0.0 devDependencies.@types/better-sqlite3=^7.0.0 && npm install --package-lock-only --ignore-scripts && mkdir data && node -e \"new (require('node:sqlite').DatabaseSync)('data/app.db').exec('create table notes (text); insert into notes values (1)')\""
put src/lib/db.ts <<'P'
import Database from "better-sqlite3";
export const db = new Database("data/app.db");
P
put src/app/api/notes/route.ts <<'P'
import { db } from "../../../lib/db";
export async function GET(request: Request) {
  if (new URL(request.url).searchParams.has("add")) db.exec("insert into notes values (2)");
  return Response.json(db.prepare("select count(*) as notes from notes").get());
}
P
# The one row that its repository has, and one more.
needs="disk" path=/api/notes text='"notes":1' adds="/api/notes?add" kept='"notes":2'
