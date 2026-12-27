printf 'torch\nflask\n' | put requirements.txt
printf 'import torch\nfrom flask import Flask\napp = Flask(__name__)\n@app.route("/")\ndef home(): return f"torch {torch.ones(2, 2).sum().item()} {torch.__version__}"\n' | put app.py
text="torch 4.0" memory=1g
