echo 'fastapi[standard]' | put requirements.txt
put main.py <<'P'
import os, sys
from fastapi import FastAPI, Request
app = FastAPI(title="Shop")
@app.get("/")
def home(request: Request):
    return {"hello": os.environ.get("GREETING"), "python": sys.version.split()[0], "url": str(request.url), "client": request.client.host}
P
text='"hello":"hi"' also=("/docs 200 Swagger" "/ 200 https://app.example.com/" "/ 200 203.0.113.9" "/nothing 404")
