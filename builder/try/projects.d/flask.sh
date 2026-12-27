printf 'Flask==3.1.0\nflask-sqlalchemy\npsycopg2==2.9.10\n' | put requirements.txt
put app.py <<'P'
import os
from flask import Flask, render_template, request, url_for
from flask_sqlalchemy import SQLAlchemy
app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"].replace("postgres://", "postgresql://")
db = SQLAlchemy(app)
@app.route("/")
def home():
    return render_template("home.html", n=db.session.execute(db.text("select 40 + 2")).scalar(), where=request.url)
if __name__ == "__main__":
    app.run(debug=True)
P
echo '<h1>hello from flask {{ n }}</h1> {{ where }}' | put templates/home.html
text="hello from flask 42" also=("/ 200 https://app.example.com/")
needs="database"
