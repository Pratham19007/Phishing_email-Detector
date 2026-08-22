import os
import tempfile
from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

from header_analysis import analyze_headers
from ml_detector import ml_analyze
from spam_scan import scan_email

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze_email():
    email_text = (request.form.get("email_text") or "").strip()
    uploaded_file = request.files.get("email_file")

    try:
        if uploaded_file and uploaded_file.filename:
            filename = secure_filename(uploaded_file.filename)
            temp_path = os.path.join(tempfile.gettempdir(), filename)
            uploaded_file.save(temp_path)
            try:
                with open(temp_path, "r", encoding="utf-8", errors="replace") as f:
                    email_text = f.read()
                sa_flag, sa_output = scan_email(temp_path)
            finally:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
        elif email_text:
            sa_flag, sa_output = False, "SpamAssassin not run for pasted text on this machine."
        else:
            sa_flag, sa_output = False, "SpamAssassin not run without an uploaded file."
    except Exception as exc:
        sa_flag, sa_output = False, f"SpamAssassin error: {exc}"

    if not email_text:
        return jsonify({"error": "Please upload an email or paste email text."}), 400

    ml_result = ml_analyze(email_text)
    ml_flag = ml_result["flag"]
    header_flags = analyze_headers(email_text)

    reasons = []
    if sa_flag:
        reasons.append("SpamAssassin flagged the email as suspicious")
    if ml_flag:
        reasons.append("ML detection identified phishing patterns")
    if header_flags:
        reasons.extend(header_flags)

    verdict = "Phishing email detected" if reasons else "Legitimate email"
    status = "danger" if reasons else "safe"

    return jsonify(
        {
            "status": status,
            "verdict": verdict,
            "spam_assassin": {"flag": sa_flag, "output": sa_output},
            "ml_detector": ml_result,
            "header_issues": header_flags,
            "reasons": reasons,
        }
    )


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
