# Code that takes its database with TLS only, as it was written for a database somewhere on the internet.
case $name in
*--django)
  pipx install django >/dev/null; (cd "$made/$name" && django-admin startproject shop .)
  printf 'Django\ndj-database-url\npsycopg[binary]\n' | put requirements.txt
  python3 - "$made/$name/shop/settings.py" <<'P'
import re, sys
s = open(sys.argv[1]).read()
s = s.replace("from pathlib import Path", "from pathlib import Path\nimport dj_database_url")
s = re.sub(r"DATABASES = \{.*?\n\}", 'DATABASES = {"default": dj_database_url.config(conn_max_age=600, ssl_require=True)}', s, flags=re.S)
open(sys.argv[1], "w").write(s)
P
  path=/admin/login/ text="Django administration" ;;
*)
  put package.json <<'P'
{ "name": "visits", "type": "module", "scripts": { "start": "node index.js" }, "dependencies": { "express": "^5.1.0", "pg": "^8.16.0" } }
P
  put index.js <<'P'
import express from 'express';
import pg from 'pg';

const production = process.env.NODE_ENV === 'production';
const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: production ? { rejectUnauthorized: false } : false,
});
await pool.query('create table if not exists visits (at timestamptz not null default now())');
const app = express();
app.get('/', async (_req, res) => {
  await pool.query('insert into visits default values');
  const { rows } = await pool.query('select count(*)::int as visits from visits');
  res.send(`visits so far: ${rows[0].visits}`);
});
app.listen(Number(process.env.PORT ?? 3000));
P
  lock
  text="visits so far: " ;;
esac
needs="database"
