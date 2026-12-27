put package.json <<'P'
{ "name": "shop", "version": "1.0.0", "main": "index.js", "scripts": { "start": "node index.js", "dev": "nodemon index.js" }, "dependencies": { "express": "^5.1.0" }, "devDependencies": { "nodemon": "^3.1.0" } }
P
put index.js <<'P'
const app = require('express')();
app.set('trust proxy', true);
app.get('/', (req, res) => res.send(`hello from express ${process.version} ${req.protocol} ${req.hostname} ${req.ip}`));
app.listen(process.env.PORT || 3000, () => console.log('it listens'));
P
text="hello from express v24" says="it listens" also=("/ 200 https app.example.com 203.0.113.9")
