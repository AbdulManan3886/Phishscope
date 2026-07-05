import os
from flask import Flask, request, jsonify, render_template
from analyser import analyse_email

app = Flask(__name__)


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/analyse", methods=["POST"])
def analyse():
    try:
        data = request.get_json()

        print("RAW JSON RECEIVED:", data)

        if not data:
            return jsonify({"error": "No JSON data received"}), 400

        email_text = data.get("email_text", "")

        print("EMAIL TEXT LENGTH:", len(email_text))
        print("EMAIL TEXT PREVIEW:", repr(email_text[:300]))

        if not email_text.strip():
            return jsonify({"error": "No email text provided"}), 400

        result = analyse_email(email_text)

        print("ANALYSIS RESULT:", result)

        return jsonify(result)

    except Exception as error:
        print("ERROR:", error)
        return jsonify({"error": str(error)}), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=True, use_reloader=False)