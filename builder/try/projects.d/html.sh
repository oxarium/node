echo '<!doctype html><h1>only a page</h1>' | put index.html; echo '<h1>about</h1>' | put about.html; echo SECRET=1 | put .env
text="only a page" also=("/about 200 about" "/.env 404")
