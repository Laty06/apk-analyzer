from flask import Flask, request, jsonify, render_template
from parser_apk import parse_apk
from analyzer import analyze
from report import generate_report
import os
import traceback

app = Flask(__name__)
UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/upload", methods=["POST"])
def upload():
    try:
        if "apk" not in request.files:
            return jsonify({"error": "Aucun fichier APK"}), 400

        apk_file = request.files["apk"]
        if not apk_file.filename.endswith(".apk"):
            return jsonify({"error": "Le fichier doit être un .apk"}), 400

        apk_path = os.path.join(UPLOAD_FOLDER, apk_file.filename)
        apk_file.save(apk_path)

        apk_data = parse_apk(apk_path)
        results  = analyze(apk_data)
        report_path = generate_report(results)

        return jsonify({
            "apk_data": apk_data,
            "results":  results,
            "report":   report_path
        })
    except Exception as e:
        print(traceback.format_exc())
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(debug=True, port=5000)