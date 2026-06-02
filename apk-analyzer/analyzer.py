# analyzer.py — Personne 3 (Analyse Sécurité)

import re

# ──────────────────────────────────────────────
# Permissions sensibles
# ──────────────────────────────────────────────

DANGEROUS_PERMISSIONS = {

    # Critiques (20 pts)
    "READ_SMS": {
        "score": 20,
        "label": "Lecture SMS",
        "level": "critique"
    },
    "SEND_SMS": {
        "score": 20,
        "label": "Envoi SMS",
        "level": "critique"
    },
    "RECORD_AUDIO": {
        "score": 20,
        "label": "Accès microphone",
        "level": "critique"
    },
    "PROCESS_OUTGOING_CALLS": {
        "score": 20,
        "label": "Interception appels",
        "level": "critique"
    },
    "READ_CALL_LOG": {
        "score": 15,
        "label": "Historique appels",
        "level": "critique"
    },

    # Élevées (10-15 pts)
    "ACCESS_FINE_LOCATION": {
        "score": 15,
        "label": "GPS précis",
        "level": "eleve"
    },
    "ACCESS_COARSE_LOCATION": {
        "score": 10,
        "label": "Localisation approximative",
        "level": "eleve"
    },
    "CAMERA": {
        "score": 15,
        "label": "Accès caméra",
        "level": "eleve"
    },
    "READ_CONTACTS": {
        "score": 15,
        "label": "Lecture contacts",
        "level": "eleve"
    },
    "READ_PHONE_STATE": {
        "score": 10,
        "label": "Accès informations téléphone (IMEI)",
        "level": "eleve"
    },
    "READ_EXTERNAL_STORAGE": {
        "score": 10,
        "label": "Lecture stockage externe",
        "level": "eleve"
    },
    "WRITE_EXTERNAL_STORAGE": {
        "score": 10,
        "label": "Écriture stockage externe",
        "level": "eleve"
    },

    # Modérées (5-8 pts)
    "INTERNET": {
        "score": 5,
        "label": "Accès internet",
        "level": "modere"
    },
    "RECEIVE_BOOT_COMPLETED": {
        "score": 5,
        "label": "Démarrage automatique",
        "level": "modere"
    },
    "BLUETOOTH": {
        "score": 5,
        "label": "Accès Bluetooth",
        "level": "modere"
    },
    "NFC": {
        "score": 8,
        "label": "Communication NFC",
        "level": "modere"
    },
    "READ_CALENDAR": {
        "score": 5,
        "label": "Lecture calendrier",
        "level": "modere"
    },

    # Faibles (1-3 pts)
    "VIBRATE": {
        "score": 1,
        "label": "Vibration",
        "level": "faible"
    }
}

# ──────────────────────────────────────────────
# Combinaisons de permissions dangereuses
# ──────────────────────────────────────────────

DANGEROUS_COMBOS = [
    {
        "permissions": ["CAMERA", "INTERNET"],
        "score": 15,
        "level": "critique",
        "description": "CAMERA + INTERNET : risque d'espionnage via caméra"
    },
    {
        "permissions": ["READ_SMS", "INTERNET"],
        "score": 20,
        "level": "critique",
        "description": "READ_SMS + INTERNET : risque d'exfiltration de SMS"
    },
    {
        "permissions": ["RECORD_AUDIO", "INTERNET"],
        "score": 20,
        "level": "critique",
        "description": "RECORD_AUDIO + INTERNET : risque d'écoute à distance"
    },
    {
        "permissions": ["ACCESS_FINE_LOCATION", "INTERNET"],
        "score": 15,
        "level": "critique",
        "description": "GPS + INTERNET : tracking de localisation en temps réel"
    },
    {
        "permissions": ["READ_CONTACTS", "INTERNET"],
        "score": 10,
        "level": "eleve",
        "description": "READ_CONTACTS + INTERNET : risque de vol de contacts"
    },
    {
        "permissions": ["READ_CALL_LOG", "INTERNET"],
        "score": 15,
        "level": "critique",
        "description": "READ_CALL_LOG + INTERNET : exfiltration historique appels"
    },
]

# ──────────────────────────────────────────────
# Pénalités strings
# ──────────────────────────────────────────────

HTTP_PENALTY   = 10
IP_PENALTY     = 8
BASE64_PENALTY = 5
MAX_SCORE      = 100

BASE64_REGEX =r'^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$'

# ──────────────────────────────────────────────
# Fonction principale
# ──────────────────────────────────────────────

def analyze(apk_data):
    """
    Point d'entrée principal.
    Reçoit le dict de parser_apk.py, retourne le rapport complet.
    """
    permissions = apk_data.get("permissions", [])
    strings     = apk_data.get("strings", [])

    findings = []

    # 1. Permissions individuelles
    findings.extend(_check_permissions(permissions))

    # 2. Combinaisons dangereuses
    findings.extend(_check_dangerous_combos(permissions))

    # 3. Strings suspectes (URLs, IPs, base64)
    findings.extend(_check_strings(strings))

    # 4. Score total plafonné à 100
    total_score = min(sum(f["score"] for f in findings), MAX_SCORE)

    return {
        "package":  apk_data.get("package", "unknown"),
        "score":    total_score,
        "level":    _risk_level(total_score),
        "permissions": permissions,
        "services": apk_data.get("services", []),
        "findings": findings,
        "summary": {
            "total_findings":    len(findings),
            "critical_count":    len([f for f in findings if f.get("level") == "critique"]),
            "suspicious_urls":   len([f for f in findings if f.get("type") == "http_url"]),
            "hardcoded_ips":     len([f for f in findings if f.get("type") == "hardcoded_ip"]),
            "hardcoded_secrets": len([f for f in findings if f.get("type") == "base64"]),
            "dangerous_combos":  len([f for f in findings if f.get("type") == "combo"]),
        },
        "recommendations": _generate_recommendations(findings)
    }

# ──────────────────────────────────────────────
# Vérification permissions
# ──────────────────────────────────────────────

def _check_permissions(permissions):
    findings = []
    for perm in permissions:
        if perm in DANGEROUS_PERMISSIONS:
            info = DANGEROUS_PERMISSIONS[perm]
            findings.append({
                "type":        "permission",
                "name":        perm,
                "label":       info["label"],
                "score":       info["score"],
                "level":       info["level"],
                "description": f"Permission détectée : {info['label']}"
            })
    return findings

# ──────────────────────────────────────────────
# Vérification combinaisons
# ──────────────────────────────────────────────

def _check_dangerous_combos(permissions):
    """
    Détecte les combinaisons de permissions particulièrement dangereuses.
    Ex: CAMERA + INTERNET = risque d'espionnage
    """
    findings = []
    for combo in DANGEROUS_COMBOS:
        # Vérifie que TOUTES les permissions du combo sont présentes
        if all(p in permissions for p in combo["permissions"]):
            findings.append({
                "type":        "combo",
                "name":        " + ".join(combo["permissions"]),
                "score":       combo["score"],
                "level":       combo["level"],
                "description": combo["description"]
            })
    return findings

# ──────────────────────────────────────────────
# Vérification strings
# ──────────────────────────────────────────────

def _check_strings(strings):
    """
    Détecte les URLs HTTP non sécurisées, IPs hardcodées, tokens base64.
    CORRECTION : on ne limite plus à 20 résultats.
    """
    findings = []
    for s in strings:
        if re.match(r'^http://', s):
            findings.append({
                "type":        "http_url",
                "value":       s,
                "score":       HTTP_PENALTY,
                "level":       "eleve",
                "description": f"URL non sécurisée (HTTP) : {s}"
            })
        elif re.match(r'^(?:\d{1,3}\.){3}\d{1,3}$', s):
            findings.append({
                "type":        "hardcoded_ip",
                "value":       s,
                "score":       IP_PENALTY,
                "level":       "modere",
                "description": f"Adresse IP codée en dur : {s}"
            })
        elif re.match(BASE64_REGEX, s):
            findings.append({
                "type":        "base64",
                "value":       s[:50] + "...",
                "score":       BASE64_PENALTY,
                "level":       "faible",
                "description": "Possible clé API ou token encodé en base64"
            })
    return findings  # ← CORRECTION : plus de [:20]

# ──────────────────────────────────────────────
# Niveau de risque
# ──────────────────────────────────────────────

def _risk_level(score):
    if score >= 60: return "CRITIQUE"
    if score >= 40: return "ÉLEVÉ"
    if score >= 20: return "MODÉRÉ"
    return "FAIBLE"

# ──────────────────────────────────────────────
# Recommandations
# ──────────────────────────────────────────────

def _generate_recommendations(findings):
    """
    Génère des recommandations uniques basées sur les findings.
    CORRECTION : utilise un set dès le départ pour éviter les doublons.
    """
    recommendations = set()

    for f in findings:
        if f["type"] == "http_url":
            recommendations.add(
                "Remplacer toutes les URLs HTTP par HTTPS."
            )
        elif f["type"] == "permission":
            recommendations.add(
                f"Vérifier la nécessité de : {f['name']} ({f['label']})"
            )
        elif f["type"] == "hardcoded_ip":
            recommendations.add(
                "Éviter les adresses IP codées en dur — utiliser un fichier de config."
            )
        elif f["type"] == "base64":
            recommendations.add(
                "Ne jamais stocker de clés API ou tokens directement dans le code source."
            )
        elif f["type"] == "combo":
            recommendations.add(
                f"Combinaison risquée détectée : {f['name']} — justifier l'usage."
            )

    return list(recommendations)
