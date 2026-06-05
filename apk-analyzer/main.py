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
        # Vérifier qu'un fichier est bien envoyé
        if "apk" not in request.files:
            return jsonify({"error": "Aucun fichier APK reçu"}), 400

        apk_file = request.files["apk"]

        # Vérifier que c'est bien un .apk
        if not apk_file.filename.endswith(".apk"):
            return jsonify({"error": "Le fichier doit être un .apk"}), 400

        # Sauvegarder le fichier
        apk_path = os.path.join(UPLOAD_FOLDER, apk_file.filename)
        apk_file.save(apk_path)

        # Personne 1 — parsing
        apk_data = parse_apk(apk_path)

        # Personne 3 — analyse sécurité
        results = analyze(apk_data)

        # Personne 3 — rapport
        report_path = generate_report(results)

        return jsonify({
            "apk_data": apk_data,
            "results":  results,
            "report":   report_path
        })

    except Exception as e:
        # Affiche l'erreur exacte dans le terminal
        print("\n" + "="*50)
        print("ERREUR BACKEND :")
        print(traceback.format_exc())
        print("="*50 + "\n")
        # Retourne toujours du JSON, jamais du HTML
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(debug=True, port=5000)