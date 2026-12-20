
from flask import Flask, request, jsonify, render_template_string
import re
import ipaddress
from urllib.parse import urlparse

app = Flask(__name__)


# FRAUD DETECTION FUNCTION

def detect_fraud(text, scan_type):

    text = text.strip()
    lower_text = text.lower()

    score = 0
    reasons = []

    if not text:
        return {
            "risk": "Invalid Input",
            "score": 0,
            "reasons": ["Enter content to scan."]
        }

    # URL DETECTION

    if scan_type == "url":

        url = text if "://" in text else "https://" + text

        parsed = urlparse(url)
        host = parsed.hostname or ""

        if not host or "." not in host:
            score += 40
            reasons.append("Invalid or unusual domain.")

        if parsed.scheme != "https":
            score += 15
            reasons.append("HTTPS is not used.")

        try:
            ipaddress.ip_address(host)

            score += 30
            reasons.append("IP address used instead of domain.")

        except ValueError:
            pass

        if "@" in parsed.netloc:
            score += 25
            reasons.append("Unusual @ symbol detected.")

        if host.startswith("xn--") or ".xn--" in host:
            score += 25
            reasons.append("Internationalized domain encoding detected.")

        if len(host.split(".")) > 4:
            score += 15
            reasons.append("Unusually many subdomains.")

        shorteners = [
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "cutt.ly"
        ]

        if any(s in host for s in shorteners):
            score += 20
            reasons.append("URL uses a link shortener.")

        suspicious = [
            "login",
            "verify",
            "free-prize",
            "claim",
            "update-account",
            "secure"
        ]

        if any(word in lower_text for word in suspicious):
            score += 10
            reasons.append("Suspicious keyword found.")

    # SMS AND EMAIL DETECTION

    elif scan_type in ["sms", "email"]:

        fraud_words = [
            "urgent",
            "congratulations",
            "winner",
            "lottery",
            "prize",
            "account suspended",
            "verify now",
            "limited time",
            "claim now",
            "act immediately",
            "click here"
        ]

        sensitive_words = [
            "password",
            "otp",
            "pin",
            "cvv",
            "bank details",
            "credit card"
        ]

        payment_words = [
            "send money",
            "transfer money",
            "pay immediately",
            "processing fee",
            "upi payment",
            "refund fee"
        ]

        for word in fraud_words:

            if word in lower_text:

                score += 10

                reasons.append(
                    "Suspicious phrase: " + word
                )

        for word in sensitive_words:

            if word in lower_text:

                score += 15

                reasons.append(
                    "Sensitive information mentioned: " + word
                )

        for word in payment_words:

            if word in lower_text:

                score += 15

                reasons.append(
                    "Potential payment scam indicator: " + word
                )

        if re.search(r"https?://|www\.", lower_text):

            score += 15

            reasons.append("Message contains a website link.")

    else:

        return {
            "risk": "Invalid Input",
            "score": 0,
            "reasons": ["Unsupported scan type."]
        }

    # RISK CLASSIFICATION

    score = min(score, 100)

    if score >= 60:
        risk = "High Risk"

    elif score >= 30:
        risk = "Medium Risk"

    else:
        risk = "Low Risk"

    if not reasons:

        reasons.append(
            "No obvious suspicious indicators detected."
        )

    return {
        "risk": risk,
        "score": score,
        "reasons": reasons
    }


# HOME PAGE

@app.route("/")
def home():

    with open("index.html", "r", encoding="utf-8") as file:

        html = file.read()

    return render_template_string(html)


# SCANNING API

@app.route("/api/scan", methods=["POST"])
def scan():

    data = request.get_json(silent=True) or {}

    text = data.get("text", "")
    scan_type = data.get("type", "url")

    if not isinstance(text, str) or not text.strip():

        return jsonify({
            "error": "Please enter content to scan."
        }), 400

    if len(text) > 10000:

        return jsonify({
            "error": "Input is too long."
        }), 400

    result = detect_fraud(text, scan_type)

    return jsonify(result)


# START SERVER

if __name__ == "__main__":

    app.run(debug=True)
