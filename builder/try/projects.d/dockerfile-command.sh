# As FastAPI's documentation has it: no EXPOSE, and the port is in the command.
put Dockerfile <<'P'
FROM python:3.14-slim
WORKDIR /code
COPY ./requirements.txt /code/requirements.txt
RUN pip install --no-cache-dir --upgrade -r /code/requirements.txt
COPY ./app /code/app
CMD ["fastapi", "run", "app/main.py", "--port", "80"]
P
echo 'fastapi[standard]' | put requirements.txt
: | put app/__init__.py
printf 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/")\ndef home():\n    return {"port": "in its command"}\n' | put app/main.py
text='"port":"in its command"'
