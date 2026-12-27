printf 'flask==2.2.5\nwerkzeug==2.2.3\nnumpy==1.24.4\npandas==1.5.3\npydantic==1.10.13\n' | put requirements.txt
printf 'import sys, numpy, pandas\nfrom flask import Flask\napplication = Flask(__name__)\n@application.route("/")\ndef home(): return f"{sys.version_info.major}.{sys.version_info.minor} numpy {numpy.__version__} pandas {pandas.__version__}"\n' | put application.py
text="numpy 1.24.4 pandas 1.5.3"
