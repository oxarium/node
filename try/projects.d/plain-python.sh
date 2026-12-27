printf 'import os\nfrom http.server import BaseHTTPRequestHandler, HTTPServer\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"nothing but python")\nHTTPServer(("0.0.0.0", int(os.environ["PORT"])), H).serve_forever()\n' | put main.py
: | put requirements.txt
text="nothing but python"
