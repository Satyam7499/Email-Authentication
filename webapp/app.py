"""Web tool: paste a raw email header, get a parsed authentication summary."""
from __future__ import annotations

import sys
from pathlib import Path

from flask import Flask, jsonify, render_template, request

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gateway.header_analyzer import analyze_header  # noqa: E402

MAX_HEADER_BYTES = 64 * 1024

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_HEADER_BYTES


@app.get("/")
def index():
    return render_template("index.html", summary=None, raw="")


@app.post("/")
def analyze_form():
    raw = request.form.get("header", "")
    return render_template("index.html", summary=analyze_header(raw) if raw.strip() else None, raw=raw)


@app.post("/api/analyze")
def analyze_api():
    raw = request.get_data(as_text=True) if not request.is_json else (request.json or {}).get("header", "")
    if not raw.strip():
        return jsonify(error="empty header"), 400
    return jsonify(analyze_header(raw).to_dict())


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
