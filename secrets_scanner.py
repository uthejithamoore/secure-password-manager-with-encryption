import re

SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Generic API Key": r"(?i)(api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
    "Bearer Token": r"(?i)bearer\s+[A-Za-z0-9\-\._~\+\/]{20,}",
    "Hardcoded Password": r"(?i)(password|passwd|pwd)['\"]?\s*[:=]\s*['\"][^'\"]{4,}['\"]",
    "Generic Secret": r"(?i)(secret|token)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]",
}
WEAK_CRYPTO_PATTERNS = {
    "MD5 (broken hash algorithm)": r"\bMD5\b",
    "SHA1 (weak hash algorithm)": r"\bSHA-?1\b",
    "DES (broken cipher)": r"\bDES\b(?!ede)",
    "RC4 (broken stream cipher)": r"\bRC4\b",
    "ECB cipher mode (insecure)": r"AES/ECB|ECB/NoPadding",
}
CLEARTEXT_URL_PATTERN = r"http://[^\s\"'<>]{4,}"

def get_all_code_strings(apk_obj) -> list:
    all_strings = []
    DEX = None
    for import_path in ("androguard.core.dex", "androguard.core.bytecodes.dex"):
        try:
            module = __import__(import_path, fromlist=["DEX"])
            DEX = module.DEX
            break
        except (ImportError, ModuleNotFoundError, AttributeError):
            continue
    if DEX is not None:
        try:
            for dex_bytes in apk_obj.get_all_dex():
                d = DEX(dex_bytes)
                all_strings.extend(d.get_strings())
            return all_strings
        except Exception:
            pass
    try:
        from androguard.misc import AnalyzeAPK
        apk_path = getattr(apk_obj, "filename", None)
        if apk_path:
            _, dex_list, _ = AnalyzeAPK(apk_path)
            for dex_obj in dex_list:
                all_strings.extend(dex_obj.get_strings())
    except Exception:
        pass
    return all_strings

def get_all_text_blobs(apk_obj) -> list:
    all_text_blobs = []
    try:
        arsc = apk_obj.get_android_resources()
        if arsc:
            for package_name in arsc.get_packages_names():
                for locale in arsc.get_locales(package_name):
                    try:
                        res_strings = arsc.get_string_resources(package_name, locale)
                        all_text_blobs.append(res_strings.decode(errors="ignore") if isinstance(res_strings, bytes) else str(res_strings))
                    except Exception:
                        continue
    except Exception:
        pass
    for filename in apk_obj.get_files():
        if filename.endswith((".xml", ".json", ".txt", ".properties", ".cfg")):
            try:
                content = apk_obj.get_file(filename)
                all_text_blobs.append(content.decode(errors="ignore"))
            except Exception:
                continue
    all_text_blobs.extend(get_all_code_strings(apk_obj))
    return all_text_blobs

def scan_for_secrets(apk_obj) -> list:
    findings = []
    combined_text = "\n".join(get_all_text_blobs(apk_obj))
    for secret_type, pattern in SECRET_PATTERNS.items():
        matches = re.findall(pattern, combined_text)
        for match in matches[:5]:
            findings.append({"finding": f"Possible {secret_type} found in app code/resources", "category": "Insufficient Cryptography", "severity": "High"})
    return findings

def scan_for_weak_crypto(apk_obj) -> list:
    findings = []
    combined_text = "\n".join(get_all_text_blobs(apk_obj))
    seen = set()
    for algo_name, pattern in WEAK_CRYPTO_PATTERNS.items():
        if re.search(pattern, combined_text) and algo_name not in seen:
            seen.add(algo_name)
            findings.append({"finding": f"Weak cryptographic algorithm referenced in app code: {algo_name}", "category": "Insufficient Cryptography", "severity": "Medium"})
    return findings

def scan_for_cleartext_urls(apk_obj) -> list:
    findings = []
    combined_text = "\n".join(get_all_text_blobs(apk_obj))
    noisy_domains = ["goo.gl", "google.com", "googleapis.com", "w3.org", "apache.org"]
    matches = re.findall(CLEARTEXT_URL_PATTERN, combined_text)
    unique_matches = list(dict.fromkeys(matches))
    relevant_matches = [m for m in unique_matches if not any(d in m for d in noisy_domains)]
    for url in relevant_matches[:5]:
        findings.append({"finding": f"Hardcoded plaintext HTTP URL found in code: {url}", "category": "Insecure Communication", "severity": "Medium"})
    return findings
