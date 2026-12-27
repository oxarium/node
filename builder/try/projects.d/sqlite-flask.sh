printf 'Flask==3.1.0\nFlask-SQLAlchemy==3.1.1\n' | put requirements.txt
put app.py <<'P'
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///shop.db"
db = SQLAlchemy(app)
class Note(db.Model):
    id = db.Column(db.Integer, primary_key=True)
with app.app_context():
    db.create_all()
@app.route("/")
def home():
    return f"notes {Note.query.count()}"
@app.route("/add")
def add():
    db.session.add(Note())
    db.session.commit()
    return "added"
P
needs="disk" text="notes 0" adds=/add kept="notes 1"
