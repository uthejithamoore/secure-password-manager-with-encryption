import os
import re
import shutil
import subprocess
import tempfile

WEAK_CRYPTO_PATTERNS = {
    "MD5 (broken hash algorithm)": r"\bMD5\b",
    "SHA1 (weak hash algorithm)": r"\bSHA-?1\b",
    "DES (broken cipher)": r"\bDES\b(?!ede)",
    "RC4 (broken stream cipher)": r"\bRC4\b",
    "ECB cipher mode (insecure)": r"AES/ECB|ECB/NoPadding",
}
CLEARTEXT_URL_PATTERN = r'"http://[^\s"\'<>]*"'
JADX_PATH = shutil.which("jadx") or "/home/claude/jadx/bin/jadx"

def decompile_apk(apk_path: str, output_dir: str = None, timeout: int = 120) -> str:
    if output_dir is None:
        output_dir = tempfile.mkdtemp(prefix="jadx_out_")
    subprocess.run([JADX_PATH, "-d", output_dir, apk_path], capture_output=True, timeout=timeout, check=False)
    return os.path.join(output_dir, "sources")

def scan_decompiled_app_code(sources_dir: str, package_name: str) -> list:
    findings = []
    package_path = os.path.join(sources_dir, *package_name.split("."))
    if not os.path.isdir(package_path):
        return findings
    for root, _, files in os.walk(package_path):
        for fname in files:
            if not fname.endswith(".java"):
                continue
            filepath = os.path.join(root, fname)
            try:
                with open(filepath, "r", errors="ignore") as f:
                    lines = f.readlines()
            except Exception:
                continue
            for lineno, line in enumerate(lines, start=1):
                for algo_name, pattern in WEAK_CRYPTO_PATTERNS.items():
                    if re.search(pattern, line):
                        findings.append({"finding": f"Weak crypto ({algo_name}) used in app's own code: {fname}, line {lineno}", "category": "Insufficient Cryptography", "severity": "High"})
                for match in re.findall(CLEARTEXT_URL_PATTERN, line):
                    findings.append({"finding": f"Hardcoded HTTP (cleartext) usage in app's own code: {fname}, line {lineno} - {match.strip(chr(34))}", "category": "Insecure Communication", "severity": "High"})
    return findings
