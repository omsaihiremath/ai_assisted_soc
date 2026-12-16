
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit, unquote

# Directory containing files the web server may access
BASE = Path(r"C:\SOC-Lab\public").resolve()


class LabHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)

        # Default page
        if path == "/":
            path = "/welcome.txt"

        # Block path traversal attempts
        if ".." in path or "\\" in path:
            self.send_error(403, "Path traversal blocked")
            return

        # Resolve requested file path
        target = (BASE / path.lstrip("/")).resolve()

        # Ensure requested file remains inside public
        if BASE not in target.parents and target != BASE:
            self.send_error(403, "Access denied")
            return

        # Check whether file exists
        if not target.is_file():
            self.send_error(404, "File not found")
            return

        # Read and return file
        data = target.read_bytes()

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()

        self.wfile.write(data)


print("AI-SOC lab server running on port 8080", flush=True)

HTTPServer(
    ("192.168.50.20", 8080),
    LabHandler
).serve_forever()
