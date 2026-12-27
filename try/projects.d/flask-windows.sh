printf 'Flask==3.1.0\r\npandas\r\n' | iconv -f UTF-8 -t UTF-16 > "$made/$name/requirements.txt"
put wsgi.py <<'P'
import pandas as pd
from flask import Flask
def create_app():
    app = Flask(__name__)
    @app.route("/")
    def home(): return f"rows {len(pd.DataFrame({'a': [1, 2, 3]}))}"
    return app
P
text="rows 3"
