# It names no address, and Fastify takes localhost then. Its start script wants a file that is only on a computer.
put package.json <<'P'
{ "name": "api", "scripts": { "start": "node --env-file=.env server.js" }, "dependencies": { "fastify": "^5.0.0" } }
P
put server.js <<'P'
const app = require('fastify')({ logger: true });
app.get('/', async () => ({ hello: 'from fastify' }));
app.listen({ port: 3000 });
P
text="from fastify"
