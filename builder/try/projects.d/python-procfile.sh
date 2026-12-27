printf 'fastapi\nuvicorn\n' | put requirements.txt
printf 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/")\ndef home():\n    return {"port": "in its Procfile"}\n' | put main.py
echo 'web: uvicorn main:app --host 0.0.0.0 --port 8000' | put Procfile
text='"port":"in its Procfile"'
