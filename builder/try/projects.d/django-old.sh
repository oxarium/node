# An older Django starts only with an older Python and an older driver. It names a host, and that is another one.
pipx install 'django==4.1.13' >/dev/null; (cd "$made/$name" && django-admin startproject shop .)
sed -i "s/ALLOWED_HOSTS = \[\]/ALLOWED_HOSTS = ['shop.example.org']/" "$made/$name/shop/settings.py"
echo 'Django==4.1.13' | put requirements.txt
env=(-e OXARIUM_URL=https://app.example.com)
path=/admin/login/ text="Django administration"
also=("/static/admin/css/base.css 200 --primary" "/nothing 404")
needs="database"
