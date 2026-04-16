#!/usr/bin/env python3
"""
Beveiligingsheader Scanner
Scant één of meerdere hosts op HTTP-beveiligingsheaders en beoordeelt CSP-veiligheid.
"""

import argparse
import csv
import io
import sys
import json
from datetime import datetime

import requests
from requests.exceptions import RequestException
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

# --------------------------------------------------------------------------- #
# Configuratie
# --------------------------------------------------------------------------- #

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

REQUEST_TIMEOUT = 10  # seconden

# CSP-directives die script- en resourcelading beheren
CSP_SENSITIVE_DIRECTIVES = {"script-src", "default-src", "style-src", "object-src"}

# Waarden binnen gevoelige directives die een beleid onveilig maken
CSP_DANGEROUS_VALUES = {
    "'unsafe-inline'": "staat inline scripts/stijlen toe (XSS-aanvalsvector)",
    "'unsafe-eval'":   "staat eval() toe (code-injectie aanvalsvector)",
    "*":               "wildcard staat elke herkomst toe",
    "http:":           "staat onbeveiligde HTTP-bronnen toe (MITM-aanvalsvector)",
    "data:":           "staat data:-URI's toe in scripts/stijlen (XSS-aanvalsvector)",
}

# Verplichte directives voor een minimaal veilig CSP-beleid
CSP_REQUIRED_DIRECTIVES = {"default-src", "script-src"}


# --------------------------------------------------------------------------- #
# Hulpfuncties
# --------------------------------------------------------------------------- #

def normalize_url(host: str) -> str:
    """Zorg dat de host een volledige URL met schema is."""
    host = host.strip()
    if not host:
        return ""
    if not host.startswith(("http://", "https://")):
        host = "https://" + host
    return host


def parse_csp(csp_value: str) -> dict[str, list[str]]:
    """Parseer een CSP-headerwaarde naar {directive: [waarden]} dict."""
    policy: dict[str, list[str]] = {}
    for directive in csp_value.split(";"):
        parts = directive.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        values = [v.lower() for v in parts[1:]]
        policy[name] = values
    return policy


def evaluate_csp(csp_value: str) -> dict:
    """
    Evalueer een CSP-header en geef een gestructureerd veiligheidsrapport terug.

    Geeft terug:
        {
            "safe": bool,
            "issues": [str],
            "directives_present": [str],
            "missing_required": [str],
        }
    """
    issues: list[str] = []
    policy = parse_csp(csp_value)
    directives_present = list(policy.keys())

    # Controleer op ontbrekende verplichte directives
    missing = [d for d in CSP_REQUIRED_DIRECTIVES if d not in policy]

    # Controleer gevoelige directives op gevaarlijke waarden
    for directive, values in policy.items():
        if directive not in CSP_SENSITIVE_DIRECTIVES:
            continue
        for dangerous_val, reason in CSP_DANGEROUS_VALUES.items():
            if dangerous_val in values:
                issues.append(
                    f"'{directive}' bevat {dangerous_val} — {reason}"
                )

    # object-src moet expliciet op 'none' staan of overschreven worden
    object_src = policy.get("object-src", [])
    if not object_src or (object_src and "*" in object_src):
        if "object-src" not in policy:
            default = policy.get("default-src", [])
            if default and default != ["'none'"]:
                issues.append(
                    "'object-src' is niet expliciet ingesteld — "
                    "default-src is van toepassing en kan plug-ins toestaan"
                )

    return {
        "safe": len(issues) == 0 and len(missing) == 0,
        "issues": issues,
        "directives_present": directives_present,
        "missing_required": missing,
    }


def scan_host(url: str) -> dict:
    """
    Voer een GET-verzoek uit naar *url* en geef een scanresultaat terug.
    """
    result = {
        "target": url,
        "final_url": None,
        "status_code": None,
        "headers_found": {},
        "headers_missing": [],
        "csp_analysis": None,
        "error": None,
    }

    try:
        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
            headers={"User-Agent": "BeveiligingsheaderScanner/1.0"},
        )
        result["status_code"] = response.status_code
        result["final_url"] = response.url

        for header in SECURITY_HEADERS:
            value = response.headers.get(header)
            if value:
                result["headers_found"][header] = value
            else:
                result["headers_missing"].append(header)

        csp = response.headers.get("Content-Security-Policy")
        if csp:
            result["csp_analysis"] = evaluate_csp(csp)
        else:
            result["csp_analysis"] = {
                "safe": False,
                "issues": ["Content-Security-Policy header ontbreekt"],
                "directives_present": [],
                "missing_required": list(CSP_REQUIRED_DIRECTIVES),
            }

    except RequestException as exc:
        result["error"] = str(exc)

    return result


# --------------------------------------------------------------------------- #
# Uitvoerformattering
# --------------------------------------------------------------------------- #

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"


def color(text: str, code: str) -> str:
    return f"{code}{text}{RESET}"


def print_result(result: dict, use_color: bool = True) -> None:
    """Druk een enkel scanresultaat af naar stdout."""

    def c(text, code):
        return color(text, code) if use_color else text

    sep = "-" * 60
    print(sep)
    print(c(f"Doel        : {result['target']}", BOLD))

    if result["error"]:
        print(c(f"  FOUT: {result['error']}", RED))
        return

    print(f"  Eindbestemming : {result['final_url']}")
    print(f"  Statuscode     : {result['status_code']}")

    # ---- Aanwezige headers ------------------------------------------------- #
    if result["headers_found"]:
        print(c("\n  Gevonden beveiligingsheaders:", CYAN))
        for header, value in result["headers_found"].items():
            display_val = value if len(value) < 80 else value[:77] + "..."
            print(f"    {c('[+]', GREEN)} {header}: {display_val}")
    else:
        print(c("\n  Geen beveiligingsheaders gevonden.", RED))

    # ---- Ontbrekende headers ----------------------------------------------- #
    if result["headers_missing"]:
        print(c("\n  Ontbrekende beveiligingsheaders:", YELLOW))
        for header in result["headers_missing"]:
            print(f"    {c('[-]', RED)} {header}")

    # ---- CSP-analyse ------------------------------------------------------- #
    csp = result.get("csp_analysis")
    if csp:
        print(c("\n  CSP-analyse:", CYAN))
        if csp["safe"]:
            print(f"    {c('VEILIG', GREEN)} — geen bekende gevaarlijke patronen gevonden")
        else:
            print(f"    {c('ONVEILIG', RED)} — beleid heeft problemen:")
            for issue in csp["issues"]:
                print(f"      {c('[!]', RED)} {issue}")
            if csp["missing_required"]:
                for d in csp["missing_required"]:
                    print(f"      {c('[!]', RED)} verplichte directive ontbreekt: {d}")

        if csp["directives_present"]:
            print(f"    Directives : {', '.join(csp['directives_present'])}")

    print()


def results_to_json(results: list[dict]) -> str:
    return json.dumps(results, indent=2)


def results_to_csv(results: list[dict]) -> str:
    """Zet resultaten om naar een CSV-string, één rij per gescande host."""
    buf = io.StringIO()
    writer = csv.writer(buf)

    # Overige headers (CSP krijgt eigen status- en redenkolommen)
    other_headers = [h for h in SECURITY_HEADERS if h != "Content-Security-Policy"]

    writer.writerow(
        ["Doel", "Eindbestemming", "Statuscode", "Fout",
         "CSP", "CSP Reden"]
        + other_headers
    )

    for r in results:
        csp = r.get("csp_analysis") or {}
        if r["error"]:
            csp_status, csp_reason = "", ""
        elif "Content-Security-Policy" not in r.get("headers_found", {}):
            csp_status = "Ontbreekt"
            csp_reason = "Header niet aanwezig"
        elif csp.get("safe"):
            csp_status, csp_reason = "Aanwezig", ""
        else:
            csp_status = "Onvoldoende"
            all_issues = csp.get("issues", []) + [
                f"verplichte directive ontbreekt: {d}" for d in csp.get("missing_required", [])
            ]
            csp_reason = "; ".join(all_issues)

        row = [
            r["target"],
            r["final_url"] or "",
            r["status_code"] or "",
            r["error"] or "",
            csp_status,
            csp_reason,
        ]
        for h in other_headers:
            row.append("Aanwezig" if h in r.get("headers_found", {}) else "Ontbreekt")

        writer.writerow(row)

    return buf.getvalue()


def results_to_xlsx(results: list[dict], path: str) -> None:
    """Sla resultaten op als gekleurd Excel-werkblad (.xlsx)."""
    other_headers = [h for h in SECURITY_HEADERS if h != "Content-Security-Policy"]

    # ---- Stijlen ----------------------------------------------------------- #
    def fill(hex_color: str) -> PatternFill:
        return PatternFill("solid", fgColor=hex_color)

    def font(hex_color: str, bold: bool = False) -> Font:
        return Font(color=hex_color, bold=bold, name="Calibri", size=10)

    thin = Side(style="thin", color="D1D5DB")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    wrap = Alignment(wrap_text=True, vertical="center")
    center = Alignment(horizontal="center", vertical="center")

    HEADER_FILL  = fill("1E293B")
    HEADER_FONT  = font("E2E8F0", bold=True)
    ROW_FILL_A   = fill("FFFFFF")
    ROW_FILL_B   = fill("F8FAFC")
    ERROR_FONT   = font("B91C1C")       # rood — fout
    PRESENT_FONT = font("15803D")       # groen — aanwezig
    MISSING_FONT = font("B91C1C")       # rood — ontbreekt
    WARN_FONT    = font("C2410C")       # oranje — onvoldoende
    REASON_FONT  = font("B45309")       # amber — reden
    STATUS_FONT  = font("64748B")       # grijs — statuscode
    DEFAULT_FONT = font("1E293B")       # standaard tekst

    col_names = (
        ["Doel", "Eindbestemming", "Statuscode", "CSP", "CSP Reden"]
        + other_headers
    )

    wb = Workbook()
    ws = wb.active
    ws.title = "Scanresultaten"

    # ---- Koptekstrij ------------------------------------------------------- #
    for col_idx, name in enumerate(col_names, start=1):
        cell = ws.cell(row=1, column=col_idx, value=name)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.border = border
        cell.alignment = center

    # ---- Gegevensrijen ----------------------------------------------------- #
    for row_idx, r in enumerate(results, start=2):
        bg = ROW_FILL_A if row_idx % 2 == 0 else ROW_FILL_B
        error = r.get("error") or ""

        csp = r.get("csp_analysis") or {}
        csp_present = "Content-Security-Policy" in r.get("headers_found", {})

        if error:
            csp_label, csp_reason = "Ontbreekt", "Verbindingsfout"
            csp_font = MISSING_FONT
        elif not csp_present:
            csp_label, csp_reason = "Ontbreekt", "Header niet aanwezig"
            csp_font = MISSING_FONT
        elif csp.get("safe"):
            csp_label, csp_reason = "Aanwezig", ""
            csp_font = PRESENT_FONT
        else:
            csp_label = "Onvoldoende"
            all_issues = csp.get("issues", []) + [
                f"verplichte directive ontbreekt: {d}" for d in csp.get("missing_required", [])
            ]
            csp_reason = "; ".join(all_issues)
            csp_font = WARN_FONT

        row_data = [
            (r["target"],         DEFAULT_FONT, wrap),
            (r["final_url"] or "", DEFAULT_FONT, wrap),
            (r["status_code"] or "", STATUS_FONT, center),
            (csp_label,           csp_font,     center),
            (csp_reason,          REASON_FONT,  wrap),
        ]
        for h in other_headers:
            if error:
                row_data.append(("Ontbreekt", MISSING_FONT, center))
            elif h in r.get("headers_found", {}):
                row_data.append(("Aanwezig", PRESENT_FONT, center))
            else:
                row_data.append(("Ontbreekt", MISSING_FONT, center))

        for col_idx, (value, fnt, align) in enumerate(row_data, start=1):
            cell = ws.cell(row=row_idx, column=col_idx, value=value)
            cell.fill = bg
            cell.font = fnt
            cell.border = border
            cell.alignment = align

    # ---- Kolombreedtes ----------------------------------------------------- #
    col_widths = [40, 45, 12, 14, 55] + [22] * len(other_headers)
    for col_idx, width in enumerate(col_widths, start=1):
        ws.column_dimensions[get_column_letter(col_idx)].width = width

    ws.row_dimensions[1].height = 20
    ws.freeze_panes = "A2"  # koptekstrij vastzetten

    try:
        wb.save(path)
        print(f"Opgeslagen: {path}")
    except OSError as exc:
        print(f"Kan niet schrijven naar '{path}': {exc}", file=sys.stderr)
        sys.exit(1)


def results_to_html(results: list[dict]) -> str:
    """Genereer een volledig zelfstandig HTML-rapport."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    other_headers = [h for h in SECURITY_HEADERS if h != "Content-Security-Policy"]

    def esc(text: str) -> str:
        return (
            str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    rows_html = ""
    for r in results:
        error = r.get("error") or ""

        if error:
            colspan = 4 + len(other_headers)
            rows_html += f"""
        <tr>
          <td>{esc(r['target'])}</td>
          <td class="col-eindbestemming"><span style="color:#f87171;font-style:italic">{esc(error)}</span></td>
          <td class="col-status"></td>
          <td class="cell-missing">Ontbreekt</td>
          <td class="col-reden" style="color:#f87171;font-style:italic">Verbindingsfout</td>
          {"".join(f'<td class="cell-missing">Ontbreekt</td>' for _ in other_headers)}
        </tr>"""
            continue

        csp = r.get("csp_analysis") or {}
        csp_present = "Content-Security-Policy" in r.get("headers_found", {})

        if not csp_present:
            csp_class, csp_label = "cell-missing", "Ontbreekt"
            csp_reason = "Header niet aanwezig"
        elif csp.get("safe"):
            csp_class, csp_label = "cell-present", "Aanwezig"
            csp_reason = "&mdash;"
        else:
            csp_class, csp_label = "cell-warn", "Onvoldoende"
            all_issues = csp.get("issues", []) + [
                f"verplichte directive ontbreekt: {d}" for d in csp.get("missing_required", [])
            ]
            csp_reason = esc("; ".join(all_issues))

        other_cells = ""
        for h in other_headers:
            present = h in r.get("headers_found", {})
            cls = "cell-present" if present else "cell-missing"
            label = "Aanwezig" if present else "Ontbreekt"
            other_cells += f'<td class="{cls}">{label}</td>'

        rows_html += f"""
        <tr>
          <td><a href="{esc(r['target'])}" target="_blank">{esc(r['target'])}</a></td>
          <td class="col-eindbestemming"><a href="{esc(r['final_url'])}" target="_blank">{esc(r['final_url'])}</a></td>
          <td class="col-status cell-status">{esc(r['status_code'])}</td>
          <td class="{csp_class}">{csp_label}</td>
          <td class="col-reden cell-reason">{csp_reason}</td>
          {other_cells}
        </tr>"""

    other_col_headers = "".join(f"<th>{esc(h)}</th>" for h in other_headers)

    return f"""<!DOCTYPE html>
<html lang="nl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Beveiligingsheader Scanrapport</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f1117;
      color: #e2e8f0;
      margin: 0;
      padding: 24px;
    }}
    h1 {{ font-size: 1.4rem; margin-bottom: 4px; color: #f8fafc; }}
    .meta {{ font-size: 0.8rem; color: #94a3b8; margin-bottom: 20px; }}

    /* Kolomwisselaars */
    .toggles {{
      display: flex;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 20px;
    }}
    .toggle-label {{
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 0.82rem;
      color: #94a3b8;
      cursor: pointer;
      user-select: none;
    }}
    .toggle-label input {{ display: none; }}
    .toggle-track {{
      width: 36px;
      height: 20px;
      background: #334155;
      border-radius: 10px;
      position: relative;
      transition: background 0.2s;
      flex-shrink: 0;
    }}
    .toggle-track::after {{
      content: "";
      position: absolute;
      width: 14px;
      height: 14px;
      background: #64748b;
      border-radius: 50%;
      top: 3px;
      left: 3px;
      transition: transform 0.2s, background 0.2s;
    }}
    .toggle-label input:checked + .toggle-track {{ background: #2563eb; }}
    .toggle-label input:checked + .toggle-track::after {{
      transform: translateX(16px);
      background: #f8fafc;
    }}

    /* Tabel */
    .scroll-wrap {{ overflow-x: auto; }}
    table {{
      border-collapse: collapse;
      width: 100%;
      font-size: 0.83rem;
    }}
    thead tr {{ position: sticky; top: 0; z-index: 1; }}
    th {{
      background: #1e293b;
      color: #94a3b8;
      padding: 9px 12px;
      text-align: left;
      border-bottom: 2px solid #334155;
      font-size: 0.72rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      white-space: nowrap;
    }}
    td {{
      padding: 8px 12px;
      border-bottom: 1px solid #1e293b;
      vertical-align: middle;
    }}
    tr:hover td {{ background: rgba(255,255,255,0.03); }}
    a {{ color: #60a5fa; text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .cell-present {{ color: #4ade80; font-weight: 600; }}
    .cell-missing  {{ color: #f87171; font-weight: 600; }}
    .cell-warn     {{ color: #fb923c; font-weight: 600; }}
    .cell-status   {{ color: #94a3b8; }}
    .cell-reason   {{ color: #fbbf24; font-size: 0.78rem; max-width: 300px; }}

    /* Verborgen kolommen */
    .col-eindbestemming, th.col-eindbestemming {{ display: none; }}
    .col-status,         th.col-status         {{ display: none; }}
    .col-reden,          th.col-reden           {{ display: none; }}
    body.show-eindbestemming .col-eindbestemming,
    body.show-eindbestemming th.col-eindbestemming {{ display: table-cell; }}
    body.show-status         .col-status,
    body.show-status         th.col-status         {{ display: table-cell; }}
    body.show-reden          .col-reden,
    body.show-reden          th.col-reden           {{ display: table-cell; }}
  </style>
</head>
<body>
  <h1>Beveiligingsheader Scanrapport</h1>
  <p class="meta">Gegenereerd op {timestamp} &nbsp;&bull;&nbsp; {len(results)} host(s) gescand</p>

  <div class="toggles">
    <label class="toggle-label">
      <input type="checkbox" id="tog-eindbestemming" onchange="toggle('show-eindbestemming',this)">
      <span class="toggle-track"></span>
      Eindbestemming
    </label>
    <label class="toggle-label">
      <input type="checkbox" id="tog-status" onchange="toggle('show-status',this)">
      <span class="toggle-track"></span>
      Status
    </label>
    <label class="toggle-label">
      <input type="checkbox" id="tog-reden" onchange="toggle('show-reden',this)">
      <span class="toggle-track"></span>
      Reden
    </label>
  </div>

  <div class="scroll-wrap">
    <table>
      <thead>
        <tr>
          <th>Doel</th>
          <th class="col-eindbestemming">Eindbestemming</th>
          <th class="col-status">Status</th>
          <th>CSP</th>
          <th class="col-reden">Reden</th>
          {other_col_headers}
        </tr>
      </thead>
      <tbody>
        {rows_html}
      </tbody>
    </table>
  </div>

  <script>
    function toggle(cls, cb) {{
      document.body.classList.toggle(cls, cb.checked);
    }}
  </script>
</body>
</html>
"""


def write_output(content: str, path: str) -> None:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        print(f"Opgeslagen: {path}")
    except OSError as exc:
        print(f"Kan niet schrijven naar '{path}': {exc}", file=sys.stderr)
        sys.exit(1)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def load_hosts(args: argparse.Namespace) -> list[str]:
    hosts: list[str] = []

    if args.host:
        url = normalize_url(args.host)
        if url:
            hosts.append(url)

    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                for line in fh:
                    url = normalize_url(line)
                    if url:
                        hosts.append(url)
        except OSError as exc:
            print(f"Kan bestand '{args.file}' niet openen: {exc}", file=sys.stderr)
            sys.exit(1)

    return hosts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan één of meerdere hosts op HTTP-beveiligingsheaders.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Voorbeelden:
  python scanner.py -H example.com
  python scanner.py -H https://example.com --json
  python scanner.py -f hosts.txt
  python scanner.py -f hosts.txt --csv resultaten.csv
  python scanner.py -f hosts.txt --html rapport.html
  python scanner.py -f hosts.txt --csv resultaten.csv --html rapport.html
  python scanner.py -f hosts.txt --html rapport.html --xlsx rapport.xlsx
  python scanner.py -f hosts.txt --csv resultaten.csv --html rapport.html --xlsx rapport.xlsx
        """,
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("-H", "--host", metavar="HOST",
                        help="Enkele doelhost (schema optioneel)")
    target.add_argument("-f", "--file", metavar="BESTAND",
                        help="Bestand met één host per regel")
    parser.add_argument("--json", action="store_true",
                        help="Resultaten als JSON naar stdout afdrukken")
    parser.add_argument("--csv", metavar="BESTAND",
                        help="Resultaten exporteren naar CSV-bestand")
    parser.add_argument("--html", metavar="BESTAND",
                        help="Resultaten exporteren naar HTML-rapport")
    parser.add_argument("--xlsx", metavar="BESTAND",
                        help="Resultaten exporteren naar gekleurd Excel-werkblad (.xlsx)")
    parser.add_argument("--no-color", action="store_true",
                        help="ANSI-kleuruitvoer uitschakelen")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    hosts = load_hosts(args)
    if not hosts:
        print("Geen geldige hosts om te scannen.", file=sys.stderr)
        sys.exit(1)

    use_color = not args.no_color and sys.stdout.isatty()
    silent = bool(args.json or args.csv or args.html or args.xlsx)
    results: list[dict] = []

    for host in hosts:
        result = scan_host(host)
        results.append(result)
        if not silent:
            print_result(result, use_color=use_color)

    if args.json:
        print(results_to_json(results))
    if args.csv:
        write_output(results_to_csv(results), args.csv)
    if args.html:
        write_output(results_to_html(results), args.html)
    if args.xlsx:
        results_to_xlsx(results, args.xlsx)


if __name__ == "__main__":
    main()
