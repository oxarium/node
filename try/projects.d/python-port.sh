put server.py <<'P'
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"a port of its own")
HTTPServer(("", 8000), H).serve_forever()
P
: | put requirements.txt
text="a port of its own"
