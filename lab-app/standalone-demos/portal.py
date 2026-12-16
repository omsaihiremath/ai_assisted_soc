
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from pathlib import Path
import sqlite3
import json
import html
import os

HOST = "192.168.50.20"
PORT = 8080
ROOT = Path(r"C:\SOC-Lab")
DB = ROOT / "sqli_demo.db"

LAB_USER = "soc_test"
LAB_PASSWORD = os.environ.get("LAB_AUTH_PASSWORD")
if not LAB_PASSWORD:
    raise SystemExit("Set LAB_AUTH_PASSWORD before starting the lab.")
failures = {}

def initialize_database():
    with sqlite3.connect(str(DB)) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY,
                name TEXT,
                category TEXT
            )
        """)
        conn.executemany(
            "INSERT OR IGNORE INTO products VALUES (?, ?, ?)",
            [
                (1, "Laptop", "Electronics"),
                (2, "Keyboard", "Electronics"),
                (3, "Notebook", "Stationery")
            ]
        )

class Portal(BaseHTTPRequestHandler):

    def respond(self, status, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def page(self, title, content):
        document = """
        <!DOCTYPE html>
        <html>
        <head>
          <meta charset="utf-8">
          <title>AI-SOC Security Testing Portal</title>
          <style>
            body {font-family:Arial;background:#101827;color:#eee;
                  margin:40px auto;max-width:850px}
            h1 {color:#65d6ff}
            a {color:#65d6ff}
            .card {background:#1d293b;padding:20px;margin:16px 0;
                   border-radius:10px}
            input,select,button {padding:10px;margin:6px}
            button {background:#1674cc;color:white;border:0;
                    border-radius:5px;cursor:pointer}
          </style>
        </head>
        <body>
        <h1>AI-SOC Security Testing Portal</h1>
        <p>Isolated laboratory security demonstration</p>
        """ + content + """
        <p><a href="/">Back to Dashboard</a></p>
        </body></html>
        """
        data = document.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        req = urlsplit(self.path)
        p = parse_qs(req.query)
        path = req.path

        if path == "/":
            self.page("Home", """
            <div class="card"><h2>Authentication Abuse</h2>
            <a href="/auth">Open Login Portal</a></div>
            <div class="card"><h2>SQL Injection</h2>
            <a href="/sql">Open SQL Lab</a></div>
            <div class="card"><h2>Path Traversal</h2>
            <a href="/files">Open File Access Lab</a></div>
            <div class="card"><h2>Broken Access Control</h2>
            <a href="/roles">Open Authorization Lab</a></div>
            """)

        elif path == "/auth":
            self.page("Authentication", """
            <div class="card">
            <h2>Authentication Testing</h2>
            <form method="POST" action="/login">
              <input name="username" placeholder="Username">
              <input name="password" type="password"
                     placeholder="Password">
              <button type="submit">Login</button>
            </form></div>
            """)

        elif path == "/sql":
            self.page("SQL", """
            <div class="card">
            <h2>SQL Injection Lab</h2>
            <form action="/vulnerable" method="GET">
              <input name="id" placeholder="Product ID">
              <button>Vulnerable Search</button>
            </form>
            <form action="/secure" method="GET">
              <input name="id" placeholder="Product ID">
              <button>Secure Search</button>
            </form></div>
            """)

        elif path == "/files":
            self.page("Files", """
            <div class="card">
            <h2>File Access Testing</h2>
            <p><a href="/welcome.txt">Normal file access</a></p>
            <p>Controlled proof-file access uses the
            laboratory test request.</p>
            </div>
            """)

        elif path == "/roles":
            self.page("Roles", """
            <div class="card">
            <h2>Authorization Testing</h2>
            <p><a href="/profile?user=student">Student Profile</a></p>
            <p><a href="/admin/secure?user=student">
            Secure Admin Endpoint</a></p>
            <p><a href="/admin/vulnerable?user=student">
            Vulnerable Admin Endpoint</a></p>
            </div>
            """)

        elif path in ("/vulnerable", "/secure"):
            product_id = p.get("id", [""])[0]

            if len(product_id) > 100:
                self.send_error(400)
                return

            try:
                with sqlite3.connect(str(DB)) as conn:
                    if path == "/vulnerable":
                        query = (
                            "SELECT id,name,category FROM products WHERE id = "
                            + product_id
                        )
                        rows = conn.execute(query).fetchall()
                    else:
                        rows = conn.execute(
                            "SELECT id,name,category FROM products WHERE id=?",
                            (product_id,)
                        ).fetchall()

                self.respond(200, {
                    "products": [
                        {"id": r[0], "name": r[1], "category": r[2]}
                        for r in rows
                    ]
                })
            except sqlite3.Error:
                self.respond(400, {"error": "Invalid query"})

        elif path == "/welcome.txt":
            self.respond(200, {"message": "Welcome to AI-SOC Lab"})

        elif path.lower() == "/%2e%2e/lab-proof.txt":
            self.respond(200, {
                "proof": "AI-SOC LAB PROOF - Controlled demonstration"
            })

        elif path == "/profile":
            user = p.get("user", [""])[0]
            self.respond(200, {
                "user": user,
                "role": "user"
            })

        elif path == "/admin/secure":
            self.respond(403, {"result": "ACCESS_DENIED"})

        elif path == "/admin/vulnerable":
            self.respond(200, {
                "result": "ADMIN_ACCESS_GRANTED",
                "security_issue": "MISSING_ROLE_CHECK"
            })

        else:
            self.send_error(404)

    def do_POST(self):
        if self.path != "/login":
            self.send_error(404)
            return

        length = int(self.headers.get("Content-Length", 0))
        if length > 1024:
            self.send_error(413)
            return

        fields = parse_qs(
            self.rfile.read(length).decode("utf-8")
        )

        username = fields.get("username", [""])[0]
        password = fields.get("password", [""])[0]
        client = self.client_address[0]

        if username == LAB_USER and password == LAB_PASSWORD:
            failures[client] = 0
            self.respond(200, {"result": "LOGIN_SUCCESS"})
        else:
            failures[client] = failures.get(client, 0) + 1
            self.respond(401, {
                "result": "LOGIN_FAILED",
                "failed_attempts": failures[client]
            })

initialize_database()
print("AI-SOC Portal running at http://192.168.50.20:8080",
      flush=True)

HTTPServer((HOST, PORT), Portal).serve_forever()
