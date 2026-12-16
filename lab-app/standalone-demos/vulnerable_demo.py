
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

BASE = Path(r"C:\SOC-Lab")
PUBLIC = BASE / "public"
PROOF = BASE / "lab-proof.txt"

class DemoHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path.lower()

        if path == "/welcome.txt":
            data = (PUBLIC / "welcome.txt").read_bytes()
            self.send_response(200)

        elif path == "/%2e%2e/lab-proof.txt":
            # Deliberate lab-only authorization failure.
            # Only the harmless proof file is accessible.
            data = PROOF.read_bytes()
            self.send_response(200)

        else:
            self.send_error(404, "Not found")
            return

        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

print("AI-SOC controlled vulnerability demo running on port 8080", flush=True)

HTTPServer(("192.168.50.20", 8080), DemoHandler).serve_forever()
