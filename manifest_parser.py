import logging
logging.getLogger("androguard").setLevel(logging.CRITICAL)
from androguard.core.apk import APK

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
DANGEROUS_PERMISSIONS = ["READ_SMS", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "CAMERA", "RECORD_AUDIO", "READ_CALL_LOG", "WRITE_EXTERNAL_STORAGE"]

def load_apk(apk_path: str):
    return APK(apk_path)

def get_permissions(apk_obj) -> list:
    return apk_obj.get_permissions()

def flag_dangerous_permissions(permissions: list) -> list:
    findings = []
    for perm in permissions:
        short_name = perm.split(".")[-1]
        if short_name in DANGEROUS_PERMISSIONS:
            findings.append({"finding": f"Dangerous permission requested: {perm}", "category": "Improper Platform Usage", "severity": "High"})
    return findings

def get_exported_components(apk_obj) -> list:
    findings = []
    tag_map = {"activity": "Activity", "service": "Service", "receiver": "BroadcastReceiver", "provider": "ContentProvider"}
    manifest_root = apk_obj.get_android_manifest_xml()
    for tag, comp_type in tag_map.items():
        for node in manifest_root.iter(tag):
            name = node.get(f"{ANDROID_NS}name")
            exported = node.get(f"{ANDROID_NS}exported")
            if exported == "true":
                findings.append({"finding": f"Exported {comp_type}: {name}", "category": "Improper Platform Usage", "severity": "Medium"})
    return findings

def check_manifest_flags(apk_obj) -> list:
    findings = []
    manifest_root = apk_obj.get_android_manifest_xml()
    app_node = manifest_root.find("application")
    if app_node is not None:
        debuggable = app_node.get(f"{ANDROID_NS}debuggable")
        cleartext = app_node.get(f"{ANDROID_NS}usesCleartextTraffic")
        if debuggable == "true":
            findings.append({"finding": "android:debuggable=true found in manifest", "category": "Extraneous Functionality", "severity": "High"})
        if cleartext == "true":
            findings.append({"finding": "android:usesCleartextTraffic=true found in manifest", "category": "Insecure Communication", "severity": "High"})
        allow_backup = app_node.get(f"{ANDROID_NS}allowBackup")
        if allow_backup == "true" or allow_backup is None:
            findings.append({"finding": "android:allowBackup is true (or unset) - app data can be extracted via adb backup", "category": "Insecure Data Storage", "severity": "Medium"})
    return findings

def check_min_sdk_version(apk_obj) -> list:
    findings = []
    manifest_root = apk_obj.get_android_manifest_xml()
    sdk_node = manifest_root.find("uses-sdk")
    if sdk_node is not None:
        min_sdk = sdk_node.get(f"{ANDROID_NS}minSdkVersion")
        if min_sdk and int(min_sdk) < 21:
            findings.append({"finding": f"minSdkVersion={min_sdk} - supports old Android versions with unpatched vulnerabilities", "category": "Improper Platform Usage", "severity": "Low"})
    return findings
