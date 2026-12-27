pipx install pipenv >/dev/null
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nstarlette = "*"\nuvicorn = "*"\n\n[requires]\npython_version = "3.12"\n' | put Pipfile
(cd "$made/$name" && pipenv lock)
printf 'import sys\nfrom starlette.applications import Starlette\nfrom starlette.responses import PlainTextResponse\nfrom starlette.routing import Route\nasync def home(request): return PlainTextResponse("starlette " + sys.version)\napp = Starlette(routes=[Route("/", home)])\n' | put app/main.py
text="starlette 3.12"
