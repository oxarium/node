pipx install poetry >/dev/null; pipx install django >/dev/null
(cd "$made/$name" && django-admin startproject config . && poetry init -n --name notes --python '>=3.12,<4' && poetry add django gunicorn whitenoise dj-database-url 'psycopg[binary]' --lock)
python3 - "$made/$name/config/settings.py" <<'P'
import re, sys
s = open(sys.argv[1]).read()
s = s.replace("ALLOWED_HOSTS = []", 'ALLOWED_HOSTS = os.environ["HOSTS"].split(",")').replace("from pathlib import Path", "import os\nfrom pathlib import Path\nimport dj_database_url")
s = re.sub(r"SECRET_KEY = .*", 'SECRET_KEY = os.environ["SECRET_KEY"]', s).replace("DEBUG = True", "DEBUG = False")
s = re.sub(r"DATABASES = \{.*?\n\}", 'DATABASES = {"default": dj_database_url.config()}', s, flags=re.S)
s = s.replace('"django.middleware.security.SecurityMiddleware",', '"django.middleware.security.SecurityMiddleware",\n    "whitenoise.middleware.WhiteNoiseMiddleware",').replace("'django.middleware.security.SecurityMiddleware',", "'django.middleware.security.SecurityMiddleware',\n    'whitenoise.middleware.WhiteNoiseMiddleware',")
s += '\nSTATIC_ROOT = BASE_DIR / "staticfiles"\n'
open(sys.argv[1], "w").write(s)
P
env=(-e HOSTS=app.example.com)
path=/admin/login/ text="Django administration" also=("/static/admin/css/base.css 200 --primary" "/nothing 404 Not Found")
needs="SECRET_KEY database"
