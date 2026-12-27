put package.json <<'P'
{ "name": "natives", "engines": { "node": "22.x" }, "scripts": { "start": "node index.mjs" }, "dependencies": { "better-sqlite3": "^12.0.0", "sharp": "^0.34.0", "bcrypt": "^6.0.0", "@node-rs/argon2": "^2.0.0", "pg": "^8.16.0" } }
P
put index.mjs <<'P'
import http from 'node:http'; import Database from 'better-sqlite3'; import sharp from 'sharp'; import bcrypt from 'bcrypt'; import { hash } from '@node-rs/argon2'; import pg from 'pg';
const db = new Database('/tmp/a.db'); db.exec('create table if not exists t (a)');
const png = await sharp({ create: { width: 64, height: 64, channels: 3, background: 'red' } }).png().toBuffer();
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
http.createServer(async (_q, r) => { const { rows } = await pool.query('select 40 + 2 as n'); r.end(`sqlite ${db.prepare('select 1 as n').get().n} sharp ${png.length > 100} bcrypt ${(await bcrypt.hash('x', 4)).length} argon ${(await hash('x')).slice(0, 9)} pg ${rows[0].n} ${process.version}`); }).listen(process.env.PORT);
P
lock
text='sqlite 1 sharp true bcrypt 60 argon $argon2id pg 42 v22'
needs="database"
