pipx install django >/dev/null; (cd "$made/$name" && django-admin startproject shop .)
echo Django | put requirements.txt
python3 - "$made/$name/shop/settings.py" <<'P'
import sys
s = open(sys.argv[1]).read()
s = s.replace("from pathlib import Path", "import os\nfrom pathlib import Path").replace("ALLOWED_HOSTS = []", 'ALLOWED_HOSTS = os.environ.get("HOSTS").split(",")').replace("DEBUG = True", "DEBUG = False")
open(sys.argv[1], "w").write(s)
P
env=(-e HOSTS=app.example.com)
path=/admin/login/ text="Django administration" says="static files copied" also=("/static/admin/css/base.css 200 --primary")
needs="database"
