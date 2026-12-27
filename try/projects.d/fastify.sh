put package.json <<'P'
{ "name": "api", "scripts": { "start": "node server.js" }, "dependencies": { "fastify": "^5.0.0" } }
P
put server.js <<'P'
const app = require('fastify')({ logger: true });
app.get('/', async () => ({ hello: 'from fastify' }));
app.listen({ port: 3000, host: '0.0.0.0' });
P
text="from fastify"
