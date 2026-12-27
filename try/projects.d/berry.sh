node "npm install -g --prefix /tmp @yarnpkg/cli-dist@4 >/dev/null; export PATH=/tmp/bin:\$PATH; mkdir -p berry && cd berry && echo '{\"name\":\"berry\",\"scripts\":{\"start\":\"node index.js\"},\"dependencies\":{\"koa\":\"^3.0.0\"}}' > package.json && YARN_NODE_LINKER=node-modules YARN_ENABLE_IMMUTABLE_INSTALLS=false yarn install && rm -rf node_modules .yarn"
put index.js <<'P'
const Koa = require('koa'); const app = new Koa(); app.use((c) => { c.body = 'hello from koa'; }); app.listen(process.env.PORT);
P
text="hello from koa"
