
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
import json
import time
import os

HOST = "192.168.50.20"
PORT = 8080

# Synthetic laboratory credentials only.
LAB_USER = "soc_test"
LAB_PASSWORD = os.environ.get("LAB_AUTH_PASSWORD")
if not LAB_PASSWORD:
    raise SystemExit("Set LAB_AUTH_PASSWORD before starting the lab.")

failed_attempts = {}

class AuthHandler(BaseHTTPRequestHandler):

    def do_POST(self):
        if self.path != "/login":
            self.send_error(404)
            return

        length = int(self.headers.get("Content-Length", 0))

        if length > 1024:
            self.send_error(413)
            return

        body = self.rfile.read(length).decode("utf-8")
        fields = parse_qs(body)

        username = fields.get("username", [""])[0]
        password = fields.get("password", [""])[0]

        client = self.client_address[0]

        if username == LAB_USER and password == LAB_PASSWORD:
            status = 200
            result = "LOGIN_SUCCESS"
            failed_attempts[client] = 0
        else:
            status = 401
            result = "LOGIN_FAILED"
            failed_attempts[client] = (
                failed_attempts.get(client, 0) + 1
            )

        print(
            "AUTH_EVENT",
            client,
            result,
            "failed_count=" + str(failed_attempts[client]),
            flush=True
        )

        response = json.dumps({
            "result": result,
            "failed_attempts": failed_attempts[client]
        }).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


print("AI-SOC Authentication Lab running on port 8080", flush=True)

HTTPServer((HOST, PORT), AuthHandler).serve_forever()
