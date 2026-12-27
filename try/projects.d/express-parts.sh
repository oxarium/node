put package.json <<'P'
{ "name": "parts", "scripts": { "start": "node index.js" }, "dependencies": { "express": "^5.0.0", "pg": "^8.0.0", "dotenv": "^17.0.0" } }
P
put index.js <<'P'
require("dotenv").config();
const { Pool } = require("pg");
const db = new Pool({ host: process.env.DB_HOST, port: Number(process.env.DB_PORT), user: process.env.DB_USERNAME, password: process.env.DB_PASSWORD, database: process.env.DB_DATABASE });
const app = require("express")();
app.get("/", async (q, r) => r.send(`${process.env.DB_CONNECTION} ${(await db.query("select 40 + 2 as n")).rows[0].n}`));
app.listen(process.env.APP_PORT || 5000);
P
printf 'APP_PORT=5000\nDB_CONNECTION=postgres\nDB_HOST=localhost\nDB_PORT=5432\nDB_USERNAME=postgres\nDB_PASSWORD=\nDB_DATABASE=shop\nJWT_SECRET=\nMAIL_FROM=shop@example.com\n' | put .env.example
needs="JWT_SECRET database MAIL_FROM" text="postgres 42"
