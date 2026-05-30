# analyzer.py — Personne 3 (Analyse Sécurité)
# Responsable : logique de détection des risques et calcul du score

# ── Permissions classées par niveau de risque ─────────────────────

DANGEROUS_PERMISSIONS = {
    # Critiques (20 pts chacune)
    "READ_SMS":               {"score": 20, "label": "Lecture SMS",         "level": "critique"},
    "SEND_SMS":               {"score": 20, "label": "Envoi SMS",           "level": "critique"},
    "RECORD_AUDIO":           {"score": 20, "label": "Micro activé",        "level": "critique"},
    "PROCESS_OUTGOING_CALLS": {"score": 20, "label": "Interception appels", "level": "critique"},
    "READ_CALL_LOG":          {"score": 15, "label": "Historique appels",   "level": "critique"},

    # Élevées (15 pts)
    "ACCESS_FINE_LOCATION":   {"score": 15, "label": "GPS précis",          "level": "eleve"},
    "CAMERA":                 {"score": 15, "label": "Accès caméra",        "level": "eleve"},
    "READ_CONTACTS":          {"score": 15, "label": "Lecture contacts",    "level": "eleve"},
    "READ_EXTERNAL_STORAGE":  {"score": 10, "label": "Lecture stockage",    "level": "eleve"},
    "WRITE_EXTERNAL_STORAGE": {"score": 10, "label": "Écriture stockage",   "level": "eleve"},

    # Modérées (5 pts)
    "INTERNET":               {"score": 5,  "label": "Accès internet",      "level": "modere"},
    "RECEIVE_BOOT_COMPLETED": {"score": 5,  "label": "Démarrage auto",      "level": "modere"},
    "VIBRATE":                {"score": 1,  "label": "Vibration",           "level": "faible"},
}

HTTP_PENALTY   = 10   # URL en clair (non HTTPS)
IP_PENALTY     = 8    # Adresse IP hardcodée
BASE64_PENALTY = 5    # Possible clé encodée

MAX_SCORE = 100


def analyze(apk_data: dict) -> dict:
    """
    Prend le dict de parse_apk() et retourne le rapport d'analyse.
    """
    permissions = apk_data.get("permissions", [])
    strings     = apk_data.get("strings", [])

    findings = []
    total_score = 0

    # 1. Analyse des permissions
    perm_findings = _check_permissions(permissions)
    findings.extend(perm_findings)
    total_score += sum(f["score"] for f in perm_findings)

    # 2. Analyse des strings (URLs, IPs, base64)
    string_findings = _check_strings(strings)
    findings.extend(string_findings)
    total_score += sum(f["score"] for f in string_findings)

    # 3. Normalisation du score sur 100
    total_score = min(total_score, MAX_SCORE)

    return {
        "package":    apk_data.get("package", "unknown"),
        "score":      total_score,
        "level":      _risk_level(total_score),
        "findings":   findings,
        "permissions": permissions,
        "services":   apk_data.get("services", []),
        "summary": {
            "total_findings":    len(findings),
            "critical_count":    sum(1 for f in findings if f.get("level") == "critique"),
            "suspicious_urls":   sum(1 for f in findings if f.get("type") == "http_url"),
            "hardcoded_secrets": sum(1 for f in findings if f.get("type") == "base64"),
        }
    }


# ── Fonctions internes ────────────────────────────────────────────

def _check_permissions(permissions: list) -> list:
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
                "description": f"Permission {perm} détectée : {info['label']}"
            })
    return findings


def _check_strings(strings: list) -> list:
    import re
    findings = []
    for s in strings:
        if re.match(r'http://', s):
            findings.append({
                "type":        "http_url",
                "value":       s[:80],
                "score":       HTTP_PENALTY,
                "level":       "eleve",
                "description": f"URL non sécurisée (HTTP) : {s[:60]}..."
            })
        elif re.match(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', s):
            findings.append({
                "type":        "hardcoded_ip",
                "value":       s,
                "score":       IP_PENALTY,
                "level":       "modere",
                "description": f"Adresse IP codée en dur : {s}"
            })
        elif len(s) > 40:
            findings.append({
                "type":        "base64",
                "value":       s[:40] + "...",
                "score":       BASE64_PENALTY,
                "level":       "faible",
                "description": "Possible clé ou token encodé en base64"
            })
    return findings[:20]  # max 20 findings de type string


def _risk_level(score: int) -> str:
    if score >= 60:  return "CRITIQUE"
    if score >= 40:  return "ÉLEVÉ"
    if score >= 20:  return "MODÉRÉ"
    return "FAIBLE"
