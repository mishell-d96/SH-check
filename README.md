# SH-check — Beveiligingsheader Scanner

Een Python-tool die één of meerdere hosts scant op HTTP-beveiligingsheaders, een CSP-veiligheidsbeoordeling uitvoert en de resultaten exporteert naar de terminal, CSV, HTML of Excel.

---

## Functies

- Scant op 6 essentiële beveiligingsheaders
- Beoordeelt de CSP op gevaarlijke patronen en ontbrekende directives
- Volgt redirects en toont de uiteindelijke eindbestemming en statuscode
- Exporteert naar **CSV**, **HTML** (met kolomwisselaars) en **XLSX** (met kleurcodering)
- Volledig Nederlandstalige uitvoer

---

## Gecontroleerde headers

| Header | Omschrijving |
|---|---|
| `Content-Security-Policy` | Beperkt welke bronnen geladen mogen worden |
| `Strict-Transport-Security` | Dwingt HTTPS-verbindingen af |
| `X-Frame-Options` | Beschermt tegen clickjacking |
| `X-Content-Type-Options` | Voorkomt MIME-type sniffing |
| `Referrer-Policy` | Beheert welke referrer-informatie wordt meegestuurd |
| `Permissions-Policy` | Beperkt toegang tot browser-API's |

---

## CSP-beoordeling

| Status | Betekenis |
|---|---|
| **Aanwezig** (groen) | CSP aanwezig, geen bekende gevaarlijke patronen |
| **Onvoldoende** (oranje) | CSP aanwezig maar bevat kwetsbaarheden |
| **Ontbreekt** (rood) | CSP-header afwezig |

Gedetecteerde kwetsbaarheden:

- `'unsafe-inline'` — staat inline scripts/stijlen toe (XSS-aanvalsvector)
- `'unsafe-eval'` — staat `eval()` toe (code-injectie)
- `*` — wildcard staat elke herkomst toe
- `http:` — staat onbeveiligde HTTP-bronnen toe (MITM)
- `data:` — staat `data:`-URI's toe in scripts/stijlen (XSS)
- Ontbrekende `default-src` of `script-src`

---

## Installatie

```bash
pip install -r requirements.txt
```

---

## Gebruik

```bash
# Enkele host (schema optioneel)
python scanner.py -H example.com
python scanner.py -H https://example.com

# Meerdere hosts vanuit bestand (één host per regel)
python scanner.py -f hosts.txt

# Exporteren
python scanner.py -f hosts.txt --csv resultaten.csv
python scanner.py -f hosts.txt --html rapport.html
python scanner.py -f hosts.txt --xlsx rapport.xlsx

# Alles tegelijk
python scanner.py -f hosts.txt --csv resultaten.csv --html rapport.html --xlsx rapport.xlsx

# JSON naar stdout
python scanner.py -H example.com --json

# Zonder kleur (voor logs of CI)
python scanner.py -f hosts.txt --no-color
```

### Voorbeeld hosts.txt

```
example.com
https://github.com
cloudflare.com
```

---

## Exportformaten

### Terminaluitvoer
Kleurgecodeerde uitvoer per host met gevonden/ontbrekende headers en een gedetailleerde CSP-analyse.

### CSV (`--csv`)
Plat tabelformaat met kolommen: `Doel`, `Eindbestemming`, `Statuscode`, `CSP`, `CSP Reden` en één kolom per overige header (`Aanwezig` / `Ontbreekt`).

### HTML (`--html`)
Zelfstandig HTML-rapport met:
- Kleurgecodeerde tabel (groen / oranje / rood)
- Schakelknoppen om de kolommen **Eindbestemming**, **Status** en **Reden** te tonen/verbergen
- Vaste koptekstrij bij scrollen

### Excel (`--xlsx`)
Gekleurd Excel-werkblad met:
- Donkere koptekstrij
- Kleurgecodeerde cellen die overeenkomen met het HTML-rapport
- Bevroren koptekstrij en ingestelde kolombreedtes

---

## Vereisten

- Python 3.10+
- `requests`
- `openpyxl`
