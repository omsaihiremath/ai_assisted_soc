
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
import json

HOST = "192.168.50.20"
PORT = 8080

USERS = {
    "student": "user",
    "administrator": "admin"
}

class PrivilegeHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        request = urlsplit(self.path)
        params = parse_qs(request.query)

        username = params.get("user", [""])[0]
        role = USERS.get(username)

        if role is None:
            self.respond(401, {
                "result": "UNKNOWN_USER"
            })
            return

        if request.path == "/profile":
            self.respond(200, {
                "user": username,
                "role": role
            })

        elif request.path == "/admin/secure":
            if role != "admin":
                self.respond(403, {
                    "result": "ACCESS_DENIED"
                })
            else:
                self.respond(200, {
                    "result": "ADMIN_ACCESS_GRANTED"
                })

        elif request.path == "/admin/vulnerable":
            # Deliberately missing role authorization.
            self.respond(200, {
                "result": "ADMIN_ACCESS_GRANTED",
                "security_issue": "MISSING_ROLE_CHECK"
            })

        else:
            self.send_error(404)

    def respond(self, status, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

print("AI-SOC Privilege Escalation Lab running on port 8080",
      flush=True)

HTTPServer((HOST, PORT), PrivilegeHandler).serve_forever()
