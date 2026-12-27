printf 'fastapi[standard]\nsqlalchemy\n' | put requirements.txt
put app/main.py <<'P'
from fastapi import FastAPI
from sqlalchemy import create_engine, text
engine = create_engine("sqlite:///./sql_app.db", connect_args={"check_same_thread": False})
with engine.begin() as db:
    db.execute(text("create table if not exists t (a)"))
app = FastAPI()
@app.get("/")
def home():
    with engine.begin() as db:
        return {"rows": db.execute(text("select count(*) from t")).scalar()}
@app.get("/add")
def add():
    with engine.begin() as db:
        db.execute(text("insert into t values (1)"))
P
needs="disk" text='"rows":0' adds=/add kept='"rows":1'
