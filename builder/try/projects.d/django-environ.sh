pipx install django >/dev/null; (cd "$made/$name" && django-admin startproject shop .)
printf 'Django\ndjango-environ\nredis\npsycopg[binary]\n' | put requirements.txt
python3 - "$made/$name/shop/settings.py" <<'P'
import re, sys
s = open(sys.argv[1]).read()
s = s.replace("from pathlib import Path", "from pathlib import Path\nimport environ\nenv = environ.Env()").replace("ALLOWED_HOSTS = []", 'ALLOWED_HOSTS = env.list("ALLOWED_HOSTS")')
s = re.sub(r"SECRET_KEY = .*", 'SECRET_KEY = env("SECRET_KEY")', s).replace("DEBUG = True", 'DEBUG = env.bool("DEBUG", False)')
s = re.sub(r"DATABASES = \{.*?\n\}", 'DATABASES = {"default": env.db()}\nCACHES = {"default": env.cache("REDIS_URL")}\nPAGES = env.int("PAGES")', s, flags=re.S)
s = s.replace('STATIC_URL = "static/"', 'STATIC_URL = "static/"\nSTATIC_ROOT = "/var/www/shop/static"').replace("STATIC_URL = 'static/'", "STATIC_URL = 'static/'\nSTATIC_ROOT = '/var/www/shop/static'")
open(sys.argv[1], "w").write(s)
P
env=(-e ALLOWED_HOSTS=app.example.com -e REDIS_URL=redis://127.0.0.1/1 -e PAGES=20)
path=/admin/login/ text="Django administration" also=("/static/admin/css/base.css 200 --primary" "/nothing 404 Not Found")
needs="SECRET_KEY database redis"
