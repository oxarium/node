put package.json <<'P'
{ "name": "old", "main": "app.js", "dependencies": { "express": "~4.17.1", "ejs": "^3.1.0" } }
P
put app.js <<'P'
const express = require('express'), app = express(), port = 3000;
app.set('view engine', 'ejs'); app.use(express.static('public'));
app.get('/', (req, res) => res.render('home', { name: 'express 4' }));
app.listen(port, () => console.log(`Example app listening on port ${port}`));
P
echo '<h1>hello from <%= name %></h1>' | put views/home.ejs; echo 'body{}' | put public/a.css
text="hello from express 4" also=("/a.css 200 body")
