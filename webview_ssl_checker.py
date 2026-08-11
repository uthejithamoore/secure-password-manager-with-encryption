"""
webview_ssl_checker.py
Scans decompiled app source (from jadx) for two specific issue types
requested in the Cognizant hackathon spec: insecure WebView configuration,
and disabled/bypassed SSL certificate validation (lack of pinning).
Only scans the app's OWN package - same approach as jadx_analyzer.py.
"""

import os
import re

WEBVIEW_PATTERNS = {
    "JavaScript enabled in WebView": r"setJavaScriptEnabled\s*\(\s*true\s*\)",
    "JavaScript interface exposed to WebView": r"addJavascriptInterface\s*\(",
    "WebView file access enabled": r"setAllowFileAccess\s*\(\s*true\s*\)",
    "WebView universal file access from URLs enabled": r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)",
}

# Trust-all SSL patterns: a custom TrustManager/HostnameVerifier that skips
# real validation - a classic, serious way apps disable certificate checking.
SSL_BYPASS_PATTERNS = {
    "Custom TrustManager present (verify it does not skip validation)": r"X509TrustManager",
    "Hostname verification bypass (ALLOW_ALL_HOSTNAME_VERIFIER)": r"ALLOW_ALL_HOSTNAME_VERIFIER",
    "Custom HostnameVerifier present (verify it does not always return true)": r"implements\s+HostnameVerifier",
}


def scan_webview_and_ssl_issues(sources_dir: str, package_name: str) -> list:
    """
    Scan the app's own decompiled package for insecure WebView configuration
    and SSL/certificate validation bypass patterns.
    """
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
                for issue_name, pattern in WEBVIEW_PATTERNS.items():
                    if re.search(pattern, line):
                        findings.append({
                            "finding": f"{issue_name}: {fname}, line {lineno}",
                            "category": "Improper Platform Usage",
                            "severity": "High"
                        })

                for issue_name, pattern in SSL_BYPASS_PATTERNS.items():
                    if re.search(pattern, line):
                        findings.append({
                            "finding": f"{issue_name}: {fname}, line {lineno}",
                            "category": "Insecure Communication",
                            "severity": "Medium"  # flagged for manual review - presence isn't automatically a bypass
                        })

    return findings
