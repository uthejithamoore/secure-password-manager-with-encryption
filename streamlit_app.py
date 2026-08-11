import streamlit as st
import tempfile
import os
import logging
logging.getLogger("androguard").setLevel(logging.CRITICAL)

from manifest_parser import load_apk, get_permissions, flag_dangerous_permissions, get_exported_components, check_manifest_flags, check_min_sdk_version
from secrets_scanner import scan_for_secrets, scan_for_weak_crypto, scan_for_cleartext_urls
from report_generator import generate_report, generate_html_report
from jadx_analyzer import decompile_apk, scan_decompiled_app_code
from webview_ssl_checker import scan_webview_and_ssl_issues

SEVERITY_COLOR = {"High": "#f8d7da", "Medium": "#fff3cd", "Low": "#d4edda"}
SEVERITY_TEXT = {"High": "#721c24", "Medium": "#856404", "Low": "#155724"}

st.set_page_config(page_title="Mobile Application Security Analyser", layout="wide")
st.title("Mobile Application Security Analyser")
st.caption("Static APK security auditor - upload an APK to scan it for common security misconfigurations.")

deep_scan = st.checkbox("Run deep scan (jadx decompilation - slower, more accurate, includes WebView/SSL checks)")
uploaded_file = st.file_uploader("Upload an APK file", type=["apk"])

if uploaded_file is not None:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as tmp:
        tmp.write(uploaded_file.read())
        apk_path = tmp.name

    with st.spinner("Scanning APK..."):
        apk_obj = load_apk(apk_path)
        permission_findings = flag_dangerous_permissions(get_permissions(apk_obj))
        component_findings = get_exported_components(apk_obj)
        flag_findings = check_manifest_flags(apk_obj)
        sdk_findings = check_min_sdk_version(apk_obj)
        secret_findings = scan_for_secrets(apk_obj)
        crypto_findings = scan_for_weak_crypto(apk_obj)
        url_findings = scan_for_cleartext_urls(apk_obj)

        deep_findings, webview_ssl_findings = [], []
        if deep_scan:
            package_name = apk_obj.get_package()
            sources_dir = decompile_apk(apk_path)
            deep_findings = scan_decompiled_app_code(sources_dir, package_name)
            webview_ssl_findings = scan_webview_and_ssl_issues(sources_dir, package_name)

        report = generate_report(permission_findings, component_findings, flag_findings, sdk_findings,
                                  secret_findings, crypto_findings, url_findings, deep_findings, webview_ssl_findings)

    os.unlink(apk_path)

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Findings", report["total"])
    col2.metric("High", report["summary"]["High"])
    col3.metric("Medium", report["summary"]["Medium"])
    col4.metric("Low", report["summary"]["Low"])

    st.subheader("OWASP Mobile Top 10 Categories Found")
    st.bar_chart(report["category_counts"])

    st.subheader("Findings")
    for f in report["findings"]:
        sev = f.get("severity", "Low")
        bg = SEVERITY_COLOR.get(sev, "#f0f0f0")
        text = SEVERITY_TEXT.get(sev, "#333")
        st.markdown(f"""<div style="background-color:{bg}; color:{text}; padding:10px; border-radius:6px; margin-bottom:6px;">
        <b>[{sev}]</b> {f.get('finding','')} <br><i>OWASP Category: {f.get('category','')}</i></div>""", unsafe_allow_html=True)

    generate_html_report(report, output_path="temp_report.html")
    with open("temp_report.html", "r") as f:
        html_bytes = f.read()
    st.download_button("Download Full HTML Report", data=html_bytes, file_name="security_report.html", mime="text/html")
    os.remove("temp_report.html")
else:
    st.info("Upload an APK file above to begin the scan.")
