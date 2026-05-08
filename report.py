import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
from http.server import BaseHTTPRequestHandler

class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body   = self.rfile.read(length)
        data   = json.loads(body or "{}")
        url    = (data.get("url") or "").strip()
        label  = int(data.get("label", 1))
        desc   = data.get("description", "")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        if not url:
            self.wfile.write(json.dumps({"error": "No URL"}).encode())
            return

        # On Vercel, we just acknowledge the report
        # In production, connect to a database like Supabase or PlanetScale
        self.wfile.write(json.dumps({
            "message": f"✅ Report received for: {url}. Thank you for helping make the web safer!",
            "url": url,
            "label": label,
            "description": desc
        }).encode())

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
