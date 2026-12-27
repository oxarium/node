put package.json <<'P'
{ "name": "small", "scripts": { "start": "node index.js" }, "dependencies": { "better-sqlite3": "^12.0.0" } }
P
echo "const db = new (require('better-sqlite3'))('data.db'); db.exec('create table if not exists t (a)'); require('http').createServer((q, r) => r.end('rows ' + db.prepare('select count(*) as n from t').get().n)).listen(process.env.PORT)" | put index.js
needs="disk" text="rows 0"
