# APK Security Analyzer

Outil d'analyse automatique de la sécurité des applications Android.  
Il décompile un fichier APK, détecte les vulnérabilités et génère un rapport HTML.

---

## Fonctionnalités

- Upload d'un fichier APK via une interface web
- Décompilation automatique avec APKTool
- Détection des permissions dangereuses
- Détection des combinaisons de permissions à risque
- Recherche d'URLs non sécurisées, IPs et tokens hardcodés
- Score de risque global sur 100
- Génération d'un rapport HTML téléchargeable

---

## Architecture

```
APK uploadé
    ↓
parser_apk.py   →   Décompilation (APKTool) + extraction données
    ↓
analyzer.py     →   Détection vulnérabilités + calcul score
    ↓
report.py       →   Génération rapport HTML (Jinja2)
    ↓
Interface web   →   Affichage résultats (Flask)
```

---

## Prérequis

| Outil | Version | Lien |
|-------|---------|------|
| Python | 3.10+ | https://python.org |
| Java | 11+ | https://adoptium.net |
| APKTool | 3.x | https://apktool.org |
| Git | latest | https://git-scm.com |

---

## Installation

### 1. Cloner le projet

```bash
git clone https://github.com/votre-equipe/apk-analyzer.git
cd apk-analyzer
```

### 2. Installer les dépendances Python

```bash
pip install flask jinja2
```

### 3. Installer APKTool (Windows)

- Télécharger `apktool.bat` et `apktool.jar` sur https://apktool.org
- Copier les deux fichiers dans `C:\Windows\`
- Modifier `parser_apk.py` ligne 8 :

```python
APKTOOL_PATH = "java -jar C:/Windows/apktool.jar"
```

- Modifier `parser_apk.py` ligne 43 :

```python
cmd = ["java", "-jar", "C:/Windows/apktool.jar", "d", apk_path, "-o", output_path, "--no-src", "-f"]
```

---

## Lancement

```bash
python main.py
```

Ouvrir dans le navigateur :
```
http://localhost:5000
```

---

## Utilisation

1. Cliquer sur **Déposer votre fichier APK**
2. Sélectionner un fichier `.apk`
3. Cliquer **Analyser l'APK**
4. Consulter les résultats dans le dashboard
5. Télécharger le rapport HTML complet

---

## Structure du projet

```
apk-analyzer/
├── main.py               # Serveur Flask + routes API
├── parser_apk.py         # Décompilation APK + extraction données
├── analyzer.py           # Logique de détection + scoring
├── report.py             # Génération rapport HTML
├── templates/
│   ├── index.html        # Interface web
│   └── report.html       # Template rapport
├── uploads/              # APKs uploadés (auto-créé)
├── decompiled/           # APKs décompilés (auto-créé)
├── reports/              # Rapports générés (auto-créé)
├── requirements.txt      # Dépendances Python
└── README.md
```

---

## Équipe

| Membre                         | Rôle                        | Fichiers                   |
|--------------------------------|-----------------------------|----------------------------|
| Personne 1 "Andary Nour"       | Backend & Décompilation     | `parser_apk.py`, `main.py` |
| Personne 2  " El Bahi Chaimae "| Frontend & Dashboard        | `templates/index.html` |
| Personne 3  " Chraiha Latifa " | Analyse Sécurité & Rapports | `analyzer.py`, `report.py`, `templates/report.html` |

---

## Workflow Git

```bash
# Créer sa branche
git checkout -b feature/ma-branche

# Travailler et sauvegarder
git add .
git commit -m "feat: description"
git push

# Récupérer le travail des autres
git checkout main
git pull
git checkout feature/ma-branche
git merge main
```

---

## Exemple de résultat

```
Package  : org.fdroid.fdroid
Score    : 73 / 100
Niveau   : CRITIQUE
Permissions détectées : 28
Critiques : 1
Services  : 16
```

---

## Technologies utilisées

- **Python 3** — langage principal
- **Flask** — serveur web
- **APKTool** — décompilation APK
- **Jinja2** — génération rapports HTML
- **Java** — requis pour APKTool
