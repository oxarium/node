pipx install uv==0.14.0 >/dev/null
(cd "$made/$name" && uv init --package --name shop --python 3.13 . && uv add fastapi uvicorn sqlalchemy 'psycopg[binary]')
put src/shop/main.py <<'P'
import os
from fastapi import FastAPI
from sqlalchemy import create_engine, text
from shop.words import hello
engine = create_engine(os.environ["DATABASE_URL"].replace("postgres://", "postgresql+psycopg://"))
app = FastAPI()
@app.get("/")
def home():
    with engine.connect() as c: return hello + str(c.execute(text("select 40 + 2")).scalar())
P
echo 'hello = "from a package of its own: "' | put src/shop/words.py
text='from a package of its own: 42'
needs="database"
