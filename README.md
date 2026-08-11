# Mobile Application Security Analyser (v5)

## Setup
pip install -r requirements.txt
For --deep scans, also install jadx (needs Java): https://github.com/skylot/jadx/releases
Update JADX_PATH in jadx_analyzer.py if jadx isn't on your system PATH.

## Run
python main.py test_apks/insecurebankv2.apk           # quick scan
python main.py test_apks/insecurebankv2.apk --deep    # + jadx decompile + WebView/SSL checks
streamlit run streamlit_app.py                          # web UI, deep scan is a checkbox

## New in v5: webview_ssl_checker.py
Detects insecure WebView configuration (JavaScript enabled, exposed JS
interfaces, file access flags) and SSL/certificate validation bypass
patterns (custom TrustManager, hostname verification bypass) - directly
addressing the Cognizant spec's "insecure WebView use" and "lack of
certificate pinning" requirements. Scans only the app's own decompiled
package, same approach as jadx_analyzer.py.
