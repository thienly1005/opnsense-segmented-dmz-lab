"""
Intentionally vulnerable lab web application for Suricata IDS testing.
DO NOT deploy to production or expose directly to the Internet.
- /search intentionally echoes raw query input to trigger IDS signatures.
- Uses Flask's built-in development server (isolated homelab only).
"""

import hmac
import logging
import os
from flask import Flask, render_template_string, request

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)

HTML = """
<h2>Enterprise Internal Portal (LAN Container)</h2>
<form method="POST" action="/login">
  User: <input name="username"> Pass: <input name="password" type="password">
  <button type="submit">Login</button>
</form>
<p>{{ msg }}</p>
"""


@app.route("/", methods=["GET"])
def index():
    return render_template_string(HTML, msg="System Operational")


@app.route("/login", methods=["POST"])
def login():
    admin_pass = os.environ.get("LAB_ADMIN_PASS")
    if not admin_pass:
        app.logger.error("LAB_ADMIN_PASS environment variable is not set")
        return render_template_string(HTML, msg="Service not configured"), 503

    u = request.form.get("username", "")
    p = request.form.get("password", "")
    if u == "admin" and hmac.compare_digest(
        p.encode("utf-8"), admin_pass.encode("utf-8")
    ):
        return render_template_string(HTML, msg="Welcome Admin!"), 200

    ip = request.headers.get("X-Real-IP", request.remote_addr)
    app.logger.warning("Failed login attempt for user=%s from=%s", u, ip)
    return render_template_string(HTML, msg="Invalid credentials"), 401


@app.route("/search", methods=["GET"])
def search():
    # Intentionally unescaped for Suricata IDS (SQLi/XSS/LFI) lab testing
    q = request.args.get("q", "")
    return f"Search query processed: {q}", 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)