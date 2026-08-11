from tabulate import tabulate
from colorama import Fore, Style, init
init(autoreset=True)

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}
SEVERITY_COLORS = {"High": "#f8d7da", "Medium": "#fff3cd", "Low": "#d4edda"}
SEVERITY_TEXT_COLORS = {"High": "#721c24", "Medium": "#856404", "Low": "#155724"}
SEVERITY_TERMINAL_COLORS = {"High": Fore.RED, "Medium": Fore.YELLOW, "Low": Fore.GREEN}

def generate_report(*finding_lists) -> dict:
    all_findings = []
    for lst in finding_lists:
        all_findings.extend(lst)
    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f.get("severity", "Low"), 3))
    summary = {"High": 0, "Medium": 0, "Low": 0}
    category_counts = {}
    for f in all_findings:
        sev = f.get("severity", "Low")
        summary[sev] = summary.get(sev, 0) + 1
        cat = f.get("category", "Uncategorized")
        category_counts[cat] = category_counts.get(cat, 0) + 1
    return {"findings": all_findings, "summary": summary, "category_counts": category_counts, "total": len(all_findings)}

def print_report(report: dict) -> None:
    rows = []
    for f in report["findings"]:
        sev = f.get("severity", "Low")
        color = SEVERITY_TERMINAL_COLORS.get(sev, "")
        rows.append([color + f.get("finding", "") + Style.RESET_ALL, f.get("category", ""), color + sev + Style.RESET_ALL])
    print(f"\n{Style.BRIGHT}=== STATIC APK SECURITY AUDIT REPORT ==={Style.RESET_ALL}")
    print(f"Total findings: {report['total']}  ({Fore.RED}High: {report['summary']['High']}{Style.RESET_ALL}, {Fore.YELLOW}Medium: {report['summary']['Medium']}{Style.RESET_ALL}, {Fore.GREEN}Low: {report['summary']['Low']}{Style.RESET_ALL})\n")
    print(f"{Style.BRIGHT}OWASP Mobile Top 10 categories found:{Style.RESET_ALL}")
    for cat, count in sorted(report["category_counts"].items(), key=lambda x: -x[1]):
        print(f"  - {cat}: {count}")
    print()
    print(tabulate(rows, headers=["Finding", "OWASP Category", "Severity"], tablefmt="grid"))

def generate_html_report(report: dict, output_path: str = "report.html") -> None:
    rows_html = ""
    for f in report["findings"]:
        sev = f.get("severity", "Low")
        bg = SEVERITY_COLORS.get(sev, "#f0f0f0")
        text = SEVERITY_TEXT_COLORS.get(sev, "#333")
        rows_html += f'<tr style="background-color:{bg}; color:{text};"><td style="padding:10px; border:1px solid #ddd;">{f.get("finding","")}</td><td style="padding:10px; border:1px solid #ddd;">{f.get("category","")}</td><td style="padding:10px; border:1px solid #ddd; font-weight:bold;">{sev}</td></tr>'
    category_rows = "".join(f"<li>{cat}: <b>{count}</b></li>" for cat, count in sorted(report["category_counts"].items(), key=lambda x: -x[1]))
    html = f"""<html><head><meta charset="utf-8"><title>Static APK Security Audit Report</title>
    <style>body {{ font-family: Arial, sans-serif; margin: 30px; background:#fafafa; color:#222; }}
    h1 {{ color: #2c3e50; }} .summary {{ margin-bottom: 20px; font-size: 16px; }}
    table {{ border-collapse: collapse; width: 100%; background:#fff; margin-top:20px; }}
    th {{ background-color: #2c3e50; color: white; padding: 10px; text-align:left; }}
    ul {{ background:#fff; padding:15px 30px; border-radius:6px; }}</style></head>
    <body><h1>Static APK Security Audit Report</h1>
    <div class="summary"><b>Total findings:</b> {report['total']} &nbsp; | &nbsp;
    <b>High:</b> {report['summary']['High']} &nbsp; <b>Medium:</b> {report['summary']['Medium']} &nbsp; <b>Low:</b> {report['summary']['Low']}</div>
    <b>OWASP Mobile Top 10 categories found:</b><ul>{category_rows}</ul>
    <table><tr><th>Finding</th><th>OWASP Category</th><th>Severity</th></tr>{rows_html}</table></body></html>"""
    with open(output_path, "w") as f:
        f.write(html)
    print(f"\nHTML report saved to: {output_path}")
