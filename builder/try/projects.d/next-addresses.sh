# Its code wants the address of its database as soon as it is read, also while it is built, and under a name of its own.
node "npx create-next-app@latest next-addresses --yes --ts --app --no-src-dir --disable-git --use-npm --skip-install && cd next-addresses && npm pkg set dependencies.pg=^8.0.0 && npm install --package-lock-only --ignore-scripts"
put lib/db.js <<'P'
import { Pool } from "pg";
if (!process.env.POSTGRES_URL) throw new Error("POSTGRES_URL environment variable is not set");
export const db = new Pool({ connectionString: process.env.POSTGRES_URL });
P
put app/now/route.js <<'P'
import { connection } from "next/server";
import { db } from "../../lib/db";
export async function GET() { await connection(); return Response.json((await db.query("select 1 + 1 as two")).rows[0]); }
P
needs="database" text="Next.js" also=('/now 200 {"two":2}')
