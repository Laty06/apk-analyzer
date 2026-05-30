# report.py — Personne 3 (Rapport PDF/HTML)
# Responsable : génération du rapport final

from jinja2 import Environment, FileSystemLoader
import os
from datetime import datetime

OUTPUT_DIR = "reports"

def generate_report(results: dict) -> str:
    """
    Génère un rapport HTML à partir des résultats d'analyse.
    Retourne le chemin du fichier généré.
    """
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    env = Environment(loader=FileSystemLoader("templates"))
    template = env.get_template("report.html")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    package   = results.get("package", "unknown").replace(".", "_")
    filename  = f"report_{package}_{timestamp}.html"
    filepath  = os.path.join(OUTPUT_DIR, filename)

    # Couleur selon le niveau de risque
    level_colors = {
        "CRITIQUE": "#E24B4A",
        "ÉLEVÉ":    "#EF9F27",
        "MODÉRÉ":   "#378ADD",
        "FAIBLE":   "#1D9E75",
    }
    level        = results.get("level", "FAIBLE")
    level_color  = level_colors.get(level, "#888780")

    html = template.render(
        results=results,
        level_color=level_color,
        generated_at=datetime.now().strftime("%d/%m/%Y à %H:%M"),
    )

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"Rapport généré : {filepath}")
    return filepath
