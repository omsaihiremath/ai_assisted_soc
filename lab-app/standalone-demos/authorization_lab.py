
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from http.cookies import SimpleCookie
import secrets
import json
import html
import os

HOST = "192.168.50.20"
PORT = 8081

# Fictional laboratory accounts only.
USERS = {
    "student": {
        "password": os.environ.get("LAB_STUDENT_PASSWORD"),
        "role": "student"
    },
    "administrator": {
        "password": os.environ.get("LAB_ADMIN_PASSWORD"),
        "role": "admin"
    }
}

if not all(u["password"] for u in USERS.values()):
    raise SystemExit("Set LAB_STUDENT_PASSWORD and LAB_ADMIN_PASSWORD before starting the lab.")

SESSIONS = {}
LAB_SETTINGS = {"mode": "normal"}


class AuthorizationLab(BaseHTTPRequestHandler):

    def respond(self, status, data, cookie=None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def current_user(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return None

        token = cookie.get("lab_session")
        if token is None:
            return None

        return SESSIONS.get(token.value)

    def do_GET(self):
        path = self.path.split("?")[0]

        if path == "/":
            page = """
            <html>
            <head>
            <title>AI-SOC Authorization Lab</title>
            <style>
            body {
                background:#101827;
                color:white;
                font-family:Arial;
                max-width:700px;
                margin:60px auto;
            }
            .card {
                background:#1d293b;
                padding:24px;
                border-radius:12px;
                margin:20px 0;
            }
            input,button {
                padding:12px;
                margin:6px;
            }
            button {
                background:#1674cc;
                color:white;
                border:0;
                border-radius:6px;
                cursor:pointer;
            }
            a {color:#65d6ff;}
            </style>
            </head>
            <body>
            <h1>AI-SOC Authorization Testing Lab</h1>
            <p>Authenticated, isolated laboratory demonstration</p>

            <div class="card">
              <h2>Login</h2>
              <form method="POST" action="/login">
                <input name="username" placeholder="Username">
                <input name="password" type="password"
                       placeholder="Password">
                <button>Login</button>
              </form>
            </div>

            <div class="card">
              <h2>Authorization Tests</h2>
              <p><a href="/profile">View Current Session</a></p>
              <p><a href="/admin/secure">Secure Admin Access</a></p>
              <p><a href="/admin/vulnerable">
                Vulnerable Admin Access</a></p>
              <p><a href="/settings">View Lab Settings</a></p>
            </div>

            <div class="card">
              <h2>Simulated Admin Action</h2>
              <form method="POST" action="/admin/secure/action">
                <button>Secure: Change Lab Setting</button>
              </form>
              <form method="POST" action="/admin/vulnerable/action">
                <button>Vulnerable: Change Lab Setting</button>
              </form>
            </div>

            <form method="POST" action="/logout">
              <button>Logout</button>
            </form>
            </body></html>
            """
            body = page.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        user = self.current_user()

        if user is None:
            self.respond(401, {"result": "LOGIN_REQUIRED"})
            return

        if path == "/profile":
            self.respond(200, user)

        elif path == "/settings":
            self.respond(200, LAB_SETTINGS)

        elif path == "/admin/secure":
            if user["role"] != "admin":
                self.respond(403, {"result": "ACCESS_DENIED"})
            else:
                self.respond(200, {
                    "result": "ADMIN_ACCESS_GRANTED"
                })

        elif path == "/admin/vulnerable":
            # Deliberately missing authorization check.
            self.respond(200, {
                "result": "ADMIN_ACCESS_GRANTED",
                "role": user["role"],
                "security_issue": "MISSING_ROLE_CHECK"
            })

        else:
            self.send_error(404)

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length", 0))

        if length > 1024:
            self.send_error(413)
            return

        fields = parse_qs(
            self.rfile.read(length).decode("utf-8")
        )

        if path == "/login":
            username = fields.get("username", [""])[0]
            password = fields.get("password", [""])[0]
            account = USERS.get(username)

            if account and secrets.compare_digest(
                password, account["password"]
            ):
                token = secrets.token_urlsafe(32)
                SESSIONS[token] = {
                    "username": username,
                    "role": account["role"]
                }
                self.respond(
                    200,
                    {"result": "LOGIN_SUCCESS",
                     "role": account["role"]},
                    "lab_session=" + token +
                    "; HttpOnly; SameSite=Strict; Path=/"
                )
            else:
                self.respond(401, {"result": "LOGIN_FAILED"})
            return

        if path == "/logout":
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie.get("lab_session")
            if token:
                SESSIONS.pop(token.value, None)

            self.respond(
                200,
                {"result": "LOGGED_OUT"},
                "lab_session=; Max-Age=0; HttpOnly; Path=/"
            )
            return

        user = self.current_user()

        if user is None:
            self.respond(401, {"result": "LOGIN_REQUIRED"})
            return

        if path == "/admin/secure/action":
            if user["role"] != "admin":
                self.respond(403, {"result": "ACCESS_DENIED"})
                return

        elif path != "/admin/vulnerable/action":
            self.send_error(404)
            return

        # Harmless simulated administrative state change.
        LAB_SETTINGS["mode"] = (
            "maintenance"
            if LAB_SETTINGS["mode"] == "normal"
            else "normal"
        )

        print(
            "AUTHORIZATION_EVENT",
            user["username"],
            user["role"],
            path,
            flush=True
        )

        self.respond(200, {
            "result": "SETTING_CHANGED",
            "mode": LAB_SETTINGS["mode"],
            "role": user["role"]
        })


print("AI-SOC Authorization Lab listening on port 8081",
      flush=True)

HTTPServer((HOST, PORT), AuthorizationLab).serve_forever()
