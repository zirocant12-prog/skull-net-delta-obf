import os
import sys
from flask import Flask, render_template, request, jsonify

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from delta_cryptor import obfuscate_for_delta

app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))

MAX_CHARS = 2_500_000
MAX_UPLOAD_BYTES = 4_000_000


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/upload", methods=["POST"])
def api_upload():
    if "file" not in request.files:
        return jsonify({"error": "Walang na-attach na file."}), 400

    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Walang napiling file."}), 400

    low = uploaded.filename.lower()
    if not (low.endswith(".lua") or low.endswith(".txt")):
        return jsonify({"error": "Tanging .lua o .txt files lang ang pwede."}), 400

    raw = uploaded.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        return jsonify({"error": f"Masyadong malaki ang file (max {MAX_UPLOAD_BYTES // 1_000_000}MB)."}), 400

    text = raw.decode("utf-8", errors="replace")
    if len(text) > MAX_CHARS:
        return jsonify({"error": f"Masyadong mahaba ang script (max {MAX_CHARS:,} chars)."}), 400

    return jsonify({
        "filename": uploaded.filename,
        "code": text,
        "chars": len(text),
    })


@app.route("/api/obfuscate", methods=["POST"])
def api_obfuscate():
    data = request.get_json(silent=True) or {}
    code = data.get("code", "")

    try:
        rounds = int(data.get("rounds", 1))
    except (TypeError, ValueError):
        rounds = 1
    rounds = max(1, min(3, rounds))

    if not isinstance(code, str) or not code.strip():
        return jsonify({"error": "Maglagay o mag-upload muna ng Lua script."}), 400

    if len(code) > MAX_CHARS:
        return jsonify({"error": f"Masyadong mahaba ang script (max {MAX_CHARS:,} characters)."}), 400

    try:
        result = obfuscate_for_delta(code, rounds=rounds)
        if not result:
            return jsonify({"error": "Walang output na na-generate."}), 500
        return jsonify({"output": result, "length": len(result)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
