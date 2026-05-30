# APK Security Analyzer

Analyseur de sécurité d'applications Android en Python.

## Prérequis

- Python 3.10+
- Java 11+ (`java -version`)
- APKTool : https://apktool.org
- JADX : https://github.com/skylot/jadx/releases

## Installation

```bash
git clone https://github.com/votre-equipe/apk-analyzer.git
cd apk-analyzer
pip install -r requirements.txt
```

## Lancement

```bash
python main.py
```

Ouvrir : http://localhost:5000

## Structure

```
apk-analyzer/
├── main.py          # Personne 1 — orchestration Flask
├── parser_apk.py    # Personne 1 — décompilation APK
├── analyzer.py      # Personne 3 — logique sécurité
├── report.py        # Personne 3 — génération rapport
├── templates/
│   ├── index.html   # Personne 2 — interface web
│   └── report.html  # Personne 3 — template rapport
├── uploads/         # APKs uploadés (auto-créé)
├── decompiled/      # APKs décompilés (auto-créé)
├── reports/         # Rapports générés (auto-créé)
└── requirements.txt
```

## Workflow Git

```bash
# Chaque membre travaille sur sa branche
git checkout -b feature/p1-parser     # Personne 1
git checkout -b feature/p2-frontend   # Personne 2
git checkout -b feature/p3-analyzer   # Personne 3

# Commits réguliers
git add .
git commit -m "feat: description de ce que j'ai fait"
git push origin feature/ma-branche

# Pull Request sur GitHub pour merger dans main
```

## Membres

| Membre | Fichiers | Rôle |
|--------|----------|------|
| Personne 1 | `parser_apk.py`, `main.py` | Backend & décompilation |
| Personne 2 | `templates/index.html` | Frontend & dashboard |
| Personne 3 | `analyzer.py`, `report.py`, `templates/report.html` | Sécurité & rapports |
