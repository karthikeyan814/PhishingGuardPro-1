import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
import joblib
import numpy as np
from http.server import BaseHTTPRequestHandler
from features import extract_features, to_vector

MODEL_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "model.pkl")

BLACKLIST = [
    "http://paypal-secure-login.tk/verify",
    "http://amazon-update-account.ml/signin",
    "http://secure-apple-id.gq/update/password",
    "http://hdfc-netbanking-secure.tk/signin",
    "http://sbi-online-banking.ml/account/verify",
    "http://chase-bank-alert.gq/update/credentials",
    "http://microsoft-account.support-center.tk/verify",
    "http://netflix-billing-update.site/account/payment",
    "http://google-account-verify.xyz/auth",
    "http://facebook-account-suspended.ml/recover",
]

model = None

def load_model():
    global model
    if os.path.exists(MODEL_PATH):
        model = joblib.load(MODEL_PATH)

def is_blacklisted(url):
    return any(url.startswith(b) for b in BLACKLIST)

def get_reason(f, verdict, conf):
    clues = []
    if f.get("has_ip_address"):     clues.append("IP address instead of domain")
    if f.get("is_shortener"):       clues.append("URL shortener hides destination")
    if f.get("suspicious_tld"):     clues.append("Suspicious TLD (.tk/.ml/.xyz/.gq)")
    if f.get("brand_in_subdomain"): clues.append("Brand spoofed in subdomain")
    if f.get("has_login_keyword"):  clues.append("Login/credential keywords in URL")
    if f.get("url_is_very_long"):   clues.append("Extremely long URL")
    if f.get("many_subdomains"):    clues.append("Excessive subdomains (3+)")
    if not f.get("uses_https"):     clues.append("No HTTPS encryption")
    if f.get("num_at", 0) > 0:     clues.append("@ symbol in URL")
    if not clues:
        return "✅ No suspicious signals." if verdict == "SAFE" else f"⚠️ ML flagged ({conf:.0f}% confidence)."
    return "🚨 Signals: " + "; ".join(clues) + f". ({conf:.0f}% phishing probability)"

load_model()

class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length  = int(self.headers.get("Content-Length", 0))
        body    = self.rfile.read(length)
        data    = json.loads(body or "{}")
        url     = (data.get("url") or "").strip()

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        if not url:
            self.wfile.write(json.dumps({"error": "No URL"}).encode())
            return

        if is_blacklisted(url):
            self.wfile.write(json.dumps({
                "url": url, "verdict": "PHISHING", "confidence": 100,
                "blacklisted": True, "reason": "⛔ Known phishing URL — blacklist match",
                "features": {}
            }).encode())
            return

        features = extract_features(url)
        vec      = np.array([to_vector(features)])

        if model is None:
            prob = 0.5
        else:
            prob = float(model.predict_proba(vec)[0][1])

        conf    = round(prob * 100, 1)
        verdict = "PHISHING" if conf >= 70 else ("SUSPICIOUS" if conf >= 30 else "SAFE")
        reason  = get_reason(features, verdict, conf)

        self.wfile.write(json.dumps({
            "url": url, "verdict": verdict, "confidence": conf,
            "blacklisted": False, "reason": reason, "features": features
        }).encode())

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
