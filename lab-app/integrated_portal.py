"""AI-SOC isolated training portal. Python 3.8+, standard library only.

Run on the designated lab target; do not expose to the internet.
The SQL and traversal modules use constrained synthetic demonstrations.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from http.cookies import SimpleCookie
from html import escape
from evidence_logger import record_evidence
import json
import secrets
import time
import re
import os

HOST = os.environ.get('LAB_HOST', '192.168.50.20')
PORT = int(os.environ.get('LAB_PORT', '8080'))
PRODUCTS = [
    {'id': 1, 'name': 'Laptop', 'category': 'Electronics'},
    {'id': 2, 'name': 'Keyboard', 'category': 'Electronics'},
    {'id': 3, 'name': 'Notebook', 'category': 'Stationery'},
]

def _require_env(name):
    """Read a lab credential from the environment; never hard-code it."""
    value = os.environ.get(name)
    if not value:
        raise SystemExit('Set the %s environment variable before starting the lab.' % name)
    return value


# Fictional lab accounts. Passwords come from the environment (see .env.example).
AUTH_USER = 'soc_test'
AUTH_PASSWORD = _require_env('LAB_AUTH_PASSWORD')
USERS = {
    'student': {'password': _require_env('LAB_STUDENT_PASSWORD'), 'role': 'student'},
    'administrator': {'password': _require_env('LAB_ADMIN_PASSWORD'), 'role': 'admin'},
}
SESSIONS = {}
FAILURES = {}
LAB_SETTINGS = {'mode': 'normal'}

STYLE = '''
*{box-sizing:border-box}body{background:#101827;color:#eaf1fc;font:16px Arial,sans-serif;max-width:900px;margin:35px auto;padding:0 20px}
h1{color:#65d6ff;margin-bottom:8px}a{color:#65d6ff}.muted{color:#a9b8ce}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px}
.card{background:#1d293b;border:1px solid #33445c;border-radius:12px;padding:22px;margin:16px 0}
input,button{font:inherit;padding:11px;border-radius:6px;margin:5px 4px 5px 0}input{background:#f7f9fc;color:#172334;border:1px solid #9db0c7;max-width:100%}
button{background:#1674cc;color:#fff;border:0;cursor:pointer}button:hover{background:#248ce7}.danger{background:#a94943}.result{white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1422;padding:14px;border-radius:8px;min-height:46px}
small{color:#b5c4d8}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
'''

# Client-side fetch keeps users on the page while preserving request paths.
SCRIPT = '''
async function send(form, target){
  const data=new FormData(form), method=(form.method||'GET').toUpperCase();
  let url=form.action, opts={method,credentials:'same-origin'};
  if(method==='GET'){url+='?'+new URLSearchParams(data).toString();}
  else {opts.headers={'Content-Type':'application/x-www-form-urlencoded'};opts.body=new URLSearchParams(data).toString();}
  const out=document.getElementById(target);
  try {const r=await fetch(url,opts);const body=await r.text();
    let formatted=body;try{formatted=JSON.stringify(JSON.parse(body),null,2)}catch(e){}
    out.textContent='HTTP '+r.status+' '+r.statusText+'\\n'+formatted;
  }catch(e){out.textContent='Request failed: '+e.message}
  return false;
}
async function run(url,target,method='GET'){
 const out=document.getElementById(target);
 try{const r=await fetch(url,{method,credentials:'same-origin'});let v=await r.text();
 try{v=JSON.stringify(JSON.parse(v),null,2)}catch(e){}
 out.textContent='HTTP '+r.status+' '+r.statusText+'\\n'+v;
 }catch(e){out.textContent='Request failed: '+e.message}
}
'''

class Portal(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print('PORTAL', self.client_address[0], fmt % args, flush=True)

    def reply(self, status, obj, cookie=None):
        raw = json.dumps(obj).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        if cookie:
            self.send_header('Set-Cookie', cookie)
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def page(self, content):
        body = ('''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AI-SOC Security Testing Portal</title><style>'''
                + STYLE + '</style></head><body><h1>AI-SOC Security Testing Portal</h1><p class="muted">Isolated laboratory security demonstration</p>'
                + content + '<p><a href="/">Back to Dashboard</a></p><script>' + SCRIPT + '</script></body></html>').encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def current_user(self):
        try:
            cookies = SimpleCookie()
            cookies.load(self.headers.get('Cookie', ''))
            token = cookies.get('lab_session')
            return SESSIONS.get(token.value) if token else None
        except Exception:
            return None

    def fields(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            self.reply(400, {'error': 'Invalid Content-Length'})
            return None
        if length < 0 or length > 2048:
            self.reply(413, {'error': 'Request too large'})
            return None
        return parse_qs(self.rfile.read(length).decode('utf-8', 'replace'))

    def do_GET(self):
        parsed = urlsplit(self.path)
        path, params = parsed.path, parse_qs(parsed.query)
        if path == '/':
            self.page('''<div class="grid">
            <div class="card"><h2>Authentication Abuse</h2><p>Test login failures.</p><a href="/auth">Open Login Portal</a></div>
            <div class="card"><h2>SQL Injection</h2><p>Compare unsafe and parameterized query behavior.</p><a href="/sql">Open SQL Lab</a></div>
            <div class="card"><h2>Path Traversal</h2><p>Compare normal and encoded file requests.</p><a href="/files">Open File Lab</a></div>
            <div class="card"><h2>Broken Access Control</h2><p>Use a real lab session and test admin-only actions.</p><a href="/authorization">Open Authorization Lab</a></div>
            </div>''')
        elif path == '/auth':
            self.page('''<div class="card"><h2>Authentication Abuse</h2><p>Submit an incorrect lab password repeatedly to demonstrate HTTP 401 monitoring.</p>
            <form method="POST" action="/login" onsubmit="return send(this,'auth-result')">
            <input name="username" value="soc_test" aria-label="Username" required><input type="password" name="password" placeholder="Password" aria-label="Password" required>
            <button>Login</button></form><div id="auth-result" class="result" aria-live="polite">Awaiting login.</div></div>''')
        elif path == '/sql':
            self.page('''<div class="card"><h2>SQL Injection — synthetic product data</h2><p>Try product ID 1 or the lab expression <code>1 OR 1=1</code>.</p>
            <form method="GET" action="/vulnerable" onsubmit="return send(this,'sql-v')"><input name="id" placeholder="Product ID" required><button>Vulnerable Search</button></form>
            <div id="sql-v" class="result">Awaiting test.</div>
            <form method="GET" action="/secure" onsubmit="return send(this,'sql-s')"><input name="id" placeholder="Product ID" required><button>Secure Search</button></form>
            <div id="sql-s" class="result">Awaiting test.</div><small>The unsafe result is simulated against a fixed dataset; arbitrary SQL is never executed.</small></div>''')
        elif path == '/files':
            self.page('''<div class="card"><h2>Path Traversal — controlled simulation</h2>
            <p>Normal file request:</p><button onclick="run('/welcome.txt','file-result')">Read welcome file</button>
            <p>Encoded traversal test (the URL is preserved by JavaScript fetch):</p>
            <button onclick="run('/%2e%2e/lab-proof.txt','file-result')">Request lab proof</button>
            <div id="file-result" class="result">Awaiting test.</div>
            <small>The proof is a predefined response, not unrestricted file-system access.</small></div>''')
        elif path == '/authorization':
            self.page('''<div class="card"><h2>Authenticated Authorization Lab</h2>
            <p>Use fictional student or administrator credentials. The student should not be able to change an admin setting.</p>
            <form method="POST" action="/authorization/login" onsubmit="return send(this,'role-result')">
            <input name="username" value="student" aria-label="Username" required><input type="password" name="password" placeholder="Password" aria-label="Password" required>
            <button>Log in</button></form>
            <div class="row"><button onclick="run('/authorization/profile','role-result')">View Session</button>
            <button onclick="run('/authorization/settings','role-result')">View Settings</button></div>
            <div class="row"><button onclick="run('/authorization/admin/secure/action','role-result','POST')">Secure Admin Action</button>
            <button class="danger" onclick="run('/authorization/admin/vulnerable/action','role-result','POST')">Vulnerable Admin Action</button></div>
            <button onclick="run('/authorization/logout','role-result','POST')">Log out</button>
            <div id="role-result" class="result" aria-live="polite">Log in first.</div>
            <small>Only a fictional in-memory setting changes. No operating-system privileges are modified.</small></div>''')
        elif path in ('/vulnerable', '/secure'):
            value = params.get('id', [''])[0].strip()
            if len(value) > 100:
                self.reply(400, {'error': 'Input too long'}); return
            if path == '/vulnerable' and re.fullmatch(r'1\s+OR\s+1\s*=\s*1', value, re.I):
                found = PRODUCTS
            elif value.isdecimal():
                found = [p for p in PRODUCTS if p['id'] == int(value)]
            else:
                found = []
            self.reply(200, {'mode': path[1:], 'products': found})
        elif path == '/welcome.txt':
            self.reply(200, {'message': 'Welcome to AI-SOC Lab'})
        elif path.lower() == '/%2e%2e/lab-proof.txt':
            self.reply(200, {'proof': 'AI-SOC LAB PROOF - Controlled demonstration'})
        elif path.startswith('/authorization/'):
            user = self.current_user()
            if not user:
                self.reply(401, {'result': 'LOGIN_REQUIRED'}); return
            if path == '/authorization/profile':
                self.reply(200, user)
            elif path == '/authorization/settings':
                self.reply(200, LAB_SETTINGS)
            else:
                self.send_error(404)
        elif path == '/admin/vulnerable':
            # Legacy endpoint preserved for prior isolated Snort signature tests.
            self.reply(200, {'result': 'ADMIN_ACCESS_GRANTED', 'security_issue': 'MISSING_ROLE_CHECK', 'legacy_demo': True})
        elif path == '/admin/secure':
            self.reply(403, {'result': 'ACCESS_DENIED'})
        elif path == '/profile':
            self.reply(200, {'user': params.get('user', [''])[0], 'role': 'user', 'legacy_demo': True})
        else:
            self.send_error(404)

    def do_POST(self):
        path = urlsplit(self.path).path
        fields = self.fields()
        if fields is None:
            return
        if path == '/login':
            username = fields.get('username', [''])[0]
            password = fields.get('password', [''])[0]
            client = self.client_address[0]
            if username == AUTH_USER and secrets.compare_digest(password, AUTH_PASSWORD):
                FAILURES[client] = 0
                self.reply(200, {'result': 'LOGIN_SUCCESS'})
            else:
                FAILURES[client] = FAILURES.get(client, 0) + 1
                self.reply(401, {'result': 'LOGIN_FAILED', 'failed_attempts': FAILURES[client]})
            return
        if path == '/authorization/login':
            username = fields.get('username', [''])[0]
            password = fields.get('password', [''])[0]
            account = USERS.get(username)
            if account and secrets.compare_digest(password, account['password']):
                token = secrets.token_urlsafe(32)
                SESSIONS[token] = {'username': username, 'role': account['role']}
                self.reply(200, {'result': 'LOGIN_SUCCESS', 'role': account['role']},
                           'lab_session=' + token + '; HttpOnly; SameSite=Strict; Path=/authorization')
            else:
                self.reply(401, {'result': 'LOGIN_FAILED'})
            return
        if path == '/authorization/logout':
            try:
                cookie = SimpleCookie(); cookie.load(self.headers.get('Cookie', ''))
                token = cookie.get('lab_session')
                if token:
                    SESSIONS.pop(token.value, None)
            except Exception:
                pass
            self.reply(200, {'result': 'LOGGED_OUT'},
                       'lab_session=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/authorization')
            return
        if path not in ('/authorization/admin/secure/action', '/authorization/admin/vulnerable/action'):
            self.send_error(404); return
        user = self.current_user()
        if user is None:
            self.reply(401, {'result': 'LOGIN_REQUIRED'}); return
	
        if path.endswith('/secure/action') and user['role'] != 'admin':
            record_evidence({
                "event_type": "authorization_test",
                "source_ip": self.client_address[0],
                "source_port": self.client_address[1],
                "authenticated_user": user["username"],
                "authenticated_role": user["role"],
                "endpoint": path,
                "http_status": 403,
                "admin_setting_modified": False,
                "observed_outcome": "blocked"
            })

            self.reply(403, {
                "result": "ACCESS_DENIED",
                "role": user["role"]
            })
            return
       
           
       
        LAB_SETTINGS["mode"] = (
            "maintenance"
            if LAB_SETTINGS["mode"] == "normal"
            else "normal"
        )

        unauthorized = (
            "/vulnerable/" in path
            and user["role"] != "admin"
        )

        record_evidence({
            "event_type": "authorization_test",
            "source_ip": self.client_address[0],
            "source_port": self.client_address[1],
            "authenticated_user": user["username"],
            "authenticated_role": user["role"],
            "endpoint": path,
            "http_status": 200,
            "admin_setting_modified": True,
            "new_setting": LAB_SETTINGS["mode"],
            "observed_outcome": (
                "unauthorized_application_action_succeeded"
                if unauthorized
                else "authorized_admin_action_succeeded"
            )
        })

        print(
            "AUTHORIZATION_EVENT",
            user["username"],
            user["role"],
            path,
            flush=True
        )

        
        self.reply(200, {'result': 'SETTING_CHANGED', 'mode': LAB_SETTINGS['mode'],
                         'role': user['role'], 'security_issue': 'MISSING_ROLE_CHECK' if '/vulnerable/' in path else None})

if __name__ == '__main__':
    print('AI-SOC integrated portal listening at http://%s:%d' % (HOST, PORT), flush=True)
    ThreadingHTTPServer((HOST, PORT), Portal).serve_forever()
