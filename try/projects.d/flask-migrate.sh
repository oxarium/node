printf 'Flask\nFlask-SQLAlchemy\nFlask-Migrate\npsycopg2-binary\n' | put requirements.txt
put shop.py <<'P'
import os
from flask import Flask
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "").replace("postgres://", "postgresql://")
db = SQLAlchemy(app)
Migrate(app, db)
class Note(db.Model):
    id = db.Column(db.Integer, primary_key=True)
@app.route("/")
def home():
    db.session.add(Note()); db.session.commit()
    return f"notes {Note.query.count() > 0} key {len(app.config['SECRET_KEY'])}"
P
echo 'web: gunicorn shop:app --log-file -' | put Procfile
docker run --rm -u "$me" -e HOME=/tmp -e SECRET_KEY=a -e DATABASE_URL=sqlite:////tmp/a.db -v "$made/$name:/w" -w /w python:3.13-slim sh -c "pip install -q --user -r requirements.txt 2>/dev/null; export PATH=/tmp/.local/bin:\$PATH FLASK_APP=shop; flask db init && flask db migrate -m first" >/dev/null
rm -rf "$made/$name/__pycache__"
needs="SECRET_KEY database" text="notes True key 64"
