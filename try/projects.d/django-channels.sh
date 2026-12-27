pipx install django >/dev/null; (cd "$made/$name" && django-admin startproject live .)
printf 'Django\nchannels\ndaphne\n' | put requirements.txt
sed -i "s/^INSTALLED_APPS = \[/INSTALLED_APPS = [\n    'daphne',/" "$made/$name/live/settings.py"; echo "ASGI_APPLICATION = 'live.asgi.application'" >> "$made/$name/live/settings.py"
path=/admin/login/ text="Django administration"
needs="database"
