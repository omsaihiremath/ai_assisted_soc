
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
import sqlite3
import json
from pathlib import Path

HOST = "192.168.50.20"
PORT = 8080
DB = Path(r"C:\SOC-Lab\sqli_demo.db")

def initialize_database():
    with sqlite3.connect(str(DB)) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL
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

class SQLLabHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        request = urlsplit(self.path)
        params = parse_qs(request.query)
        product_id = params.get("id", [""])[0]

        if request.path not in ("/vulnerable", "/secure"):
            self.send_error(404)
            return

        if len(product_id) > 100:
            self.send_error(400, "Input too long")
            return

        try:
            with sqlite3.connect(str(DB)) as conn:
                if request.path == "/vulnerable":
                    # Deliberately unsafe query construction.
                    query = (
                        "SELECT id, name, category FROM products "
                        "WHERE id = " + product_id
                    )
                    rows = conn.execute(query).fetchall()
                else:
                    # Secure parameterized query.
                    rows = conn.execute(
                        "SELECT id, name, category FROM products WHERE id = ?",
                        (product_id,)
                    ).fetchall()

            result = {
                "mode": request.path,
                "products": [
                    {"id": r[0], "name": r[1], "category": r[2]}
                    for r in rows
                ]
            }
            status = 200

        except sqlite3.Error:
            result = {"error": "Invalid query"}
            status = 400

        data = json.dumps(result).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

initialize_database()
print("AI-SOC SQL Injection Lab running on port 8080", flush=True)
HTTPServer((HOST, PORT), SQLLabHandler).serve_forever()
