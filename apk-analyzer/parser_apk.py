# parser_apk.py — Personne 1 (Backend & Décompilation)
# Responsable : extraction des données brutes depuis l'APK

import subprocess
import os
import xml.etree.ElementTree as ET

APKTOOL_PATH = "java -jar C:/Windows/apktool.jar"   # ou chemin absolu ex: /usr/local/bin/apktool
JADX_PATH    = "jadx"      # ou chemin absolu ex: /usr/local/bin/jadx
OUTPUT_DIR   = "decompiled"

def parse_apk(apk_path: str) -> dict:
    """
    Décompile l'APK et retourne un dictionnaire structuré.
    C'est LE point d'entrée utilisé par main.py et analyzer.py.
    """
    apk_name = os.path.splitext(os.path.basename(apk_path))[0]
    output_path = os.path.join(OUTPUT_DIR, apk_name)

    _decompile_apktool(apk_path, output_path)

    permissions = _extract_permissions(output_path)
    activities  = _extract_activities(output_path)
    services    = _extract_services(output_path)
    strings     = _extract_strings(output_path)
    package     = _extract_package_name(output_path)

    return {
        "package":     package,
        "permissions": permissions,
        "activities":  activities,
        "services":    services,
        "strings":     strings,
    }


# ── Fonctions internes ────────────────────────────────────────────

def _decompile_apktool(apk_path: str, output_path: str):
    """Lance APKTool pour extraire le manifest et les ressources."""
    if os.path.exists(output_path):
        return  # déjà décompilé
    cmd = ["java", "-jar", "C:/Windows/apktool.jar", "d", apk_path, "-o", output_path, "--no-src", "-f"]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"APKTool erreur : {result.stderr}")


def _get_manifest(output_path: str):
    """Parse le AndroidManifest.xml décompilé."""
    manifest_path = os.path.join(output_path, "AndroidManifest.xml")
    if not os.path.exists(manifest_path):
        return None
    return ET.parse(manifest_path).getroot()


def _extract_permissions(output_path: str) -> list:
    """Retourne la liste des permissions déclarées."""
    root = _get_manifest(output_path)
    if root is None:
        return []
    ns = "http://schemas.android.com/apk/res/android"
    permissions = []
    for elem in root.findall("uses-permission"):
        name = elem.get(f"{{{ns}}}name", "")
        if name:
            permissions.append(name.replace("android.permission.", ""))
    return permissions


def _extract_activities(output_path: str) -> list:
    """Retourne la liste des activités."""
    root = _get_manifest(output_path)
    if root is None:
        return []
    ns = "http://schemas.android.com/apk/res/android"
    return [
        a.get(f"{{{ns}}}name", "")
        for a in root.findall(".//activity")
    ]


def _extract_services(output_path: str) -> list:
    """Retourne la liste des services (souvent suspects)."""
    root = _get_manifest(output_path)
    if root is None:
        return []
    ns = "http://schemas.android.com/apk/res/android"
    return [
        s.get(f"{{{ns}}}name", "")
        for s in root.findall(".//service")
    ]


def _extract_package_name(output_path: str) -> str:
    root = _get_manifest(output_path)
    if root is None:
        return "unknown"
    return root.get("package", "unknown")


def _extract_strings(output_path: str) -> list:
    """
    Cherche des chaînes suspectes dans tous les fichiers smali :
    URLs, IPs, tokens hardcodés.
    """
    import re
    suspicious = []
    patterns = [
        r'https?://[^\s\'"]+',          # URLs HTTP/HTTPS
        r'\b(?:\d{1,3}\.){3}\d{1,3}\b', # Adresses IP
        r'[A-Za-z0-9+/]{40,}={0,2}',   # Base64 (clés potentielles)
    ]
    smali_dir = os.path.join(output_path, "smali")
    if not os.path.exists(smali_dir):
        return []
    for root_dir, _, files in os.walk(smali_dir):
        for fname in files:
            if not fname.endswith(".smali"):
                continue
            fpath = os.path.join(root_dir, fname)
            with open(fpath, "r", errors="ignore") as f:
                content = f.read()
            for pattern in patterns:
                matches = re.findall(pattern, content)
                suspicious.extend(matches)
    return list(set(suspicious))  # dédoublonnage
