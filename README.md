# PDFWitness v2.0 — Universal Offline PDF Forensics, PKCS#7/eIDAS Signature Verifier, CVE Scanner & Redaction Auditor

<p align="center">
  <img src="https://img.shields.io/badge/License-MIT-red.svg?style=for-the-badge" alt="License: MIT">
  <img src="https://img.shields.io/badge/Security-100%25_Offline_CSP_Zero_Network-10b981.svg?style=for-the-badge" alt="Security: 100% Offline CSP">
  <img src="https://img.shields.io/badge/Locales-15_Languages_100%25_Parity-3b82f6.svg?style=for-the-badge" alt="Locales: 15 Languages">
  <img src="https://img.shields.io/badge/Forensics-PKCS%237_eIDAS_%C2%B7_29%2B_CVEs_%C2%B7_X--Ray-f59e0b.svg?style=for-the-badge" alt="Forensics: PKCS#7 eIDAS, 29+ CVEs, X-Ray">
</p>

<p align="center"><picture><source media="(max-width:600px) and (prefers-reduced-motion:reduce)" srcset="assets/readme-presentation/hero-mobile-poster.webp" /><source media="(prefers-reduced-motion:reduce)" srcset="assets/readme-presentation/hero-poster.webp" /><source media="(max-width:600px)" srcset="assets/readme-presentation/hero-mobile.webp" /><img src="assets/readme-presentation/hero.webp" width="100%" alt="PDFWitness v2.0 — Universal Offline PDF Forensics & Taylor Wessing / Valve GDPR Art. 15 Benchmark" /></picture></p>

<p align="center">
<a href="https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/"><img src="assets/readme-presentation/auditor.svg" width="238" height="56" alt="OPEN AUDITOR: Launch the offline browser workbench" /></a>
<a href="https://raw.githubusercontent.com/phishdestroy/taylor-wessing-data-breach-toolkit/main/pdf-redaction-auditor.zip"><img src="assets/readme-presentation/download.svg" width="238" height="56" alt="DOWNLOAD: Get the full offline ZIP suite" /></a>
<a href="https://phishdestroy.io/valve-profits-from-stolen-accounts"><img src="assets/readme-presentation/case.svg" width="238" height="56" alt="INVESTIGATION: Read the full PhishDestroy case study" /></a>
</p>

**100% offline, zero-network PDF DFIR workbench (`index.html`, strict `CSP connect-src 'none'`) and synchronized Python CLI (`pdfwitness.py` / `decensor.py`) built for investigative newsrooms, European Data Protection Authorities (DPAs), security researchers, and legal teams.**

Drop **any PDF** — signed eIDAS/PKCS#7 legal filings, multi-XMP corporate disclosures, 830+ page court annexes, server-rendered invoices, or suspicious attachments — and PDFWitness extracts every structural artifact, verifies cryptographic `/ByteRange` digests offline, audits **29+ PDF engine & structural CVEs** (with automatic elapsed SDK-age & unpatched-days calculations), reconstructs an **interactive SVG Artifact & Provenance Lifecycle Graph**, and exposes broken vector redactions live via 60fps Spacebar X-Ray Peel.

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## Core v2.0 Capabilities

| Forensic Capability | Offline Browser Studio (`index.html`) | Python CLI (`pdfwitness.py` / `decensor.py`) |
| :--- | :---: | :---: |
| **100% Offline Air-Gapped Execution (`0` Network Requests)** | Yes (`CSP connect-src 'none'`, PWA-ready) | Yes |
| **ASN.1 DER/BER PKCS#7, CMS, X.509v3, eIDAS QES/QSCD, ISIS-MTT & RFC 3161 TSA Parser** | Yes (`js/pdfwitness-crypto-asn1.js`) | Yes (`pdfwitness_crypto.py`) |
| **Offline Cryptographic `/ByteRange` SHA-256/384/512 & Shadow Attack (`CVE-2021-44707`) Check** | Yes | Yes |
| **Visual Signatory / Stripped-Signature Footprint Detection (when PKCS#7 is absent)** | Yes | Yes |
| **Interactive SVG Artifact & Provenance Lifecycle Graph (clickable DAG + `.svg` export)** | Yes | Yes (`provenance_graph` JSON + CLI) |
| **Authoritative `/Root /Metadata` Multi-XMP Separation (`Document Root` vs `Revisions` vs `Embedded Assets`)** | Yes | Yes |
| **Unified Software Toolchain Inventory (`/Info` + XMP + `stEvt` + `/Prop_Build` + Binary Headers)** | Yes | Yes |
| **29+ PDF Engine CVEs + Structural Threats + Dynamic SDK-Age & Unpatched-Days Calculator** | Yes (`js/pdfwitness-rules.js`) | Yes |
| **All 7 Fake-Redaction & Hidden-Text Modes (830+ pages, Two-Hand, Box-over-Box, `<1 pt` Cursor Slips)** | Yes (15-page chunked async) | Yes (PyMuPDF engine) |
| **Dual Separated PDF Outputs: Forensic Unmask vs. Self-Verified 200-DPI / PyMuPDF Destructive Scrub** | Yes (`js/pdfwitness-remediate.js`) | Yes (`--unmask` / `--true-redact`) |
| **Search & AI / GEO Discovery (`JSON-LD @graph`, 15-Locale `hreflang`, `llms.txt`, `llms-full.txt`, `sitemap.xml`)** | Yes | Yes |
| **15 Built-In UI Languages (`EN, RU, DE, UK, FR, ES, PL, IT, NL, PT, CS, SV, TR, ZH, JA`) at 100% Key Parity** | Yes (`419/419` keys = `6,285` strings) | — |

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## Quickstart

### 1. Offline Browser Forensic Studio

Launch [https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/) or open `index.html` locally in Chrome, Edge, Brave, Firefox, or Safari (works over `file://` or a local static server):

```bash
python -m http.server 8766 --bind 127.0.0.1
```

Drop 1 to 20 local PDFs onto the dropzone (or click **Load 2-PDF Calibration Bundle** to test a live eIDAS QES-signed `DocsCorp PDF` + `Adobe XMP 5.6-c015` cover filing paired with a mixed-redaction `Aspose.PDF 20.8` exhibit):
- Inspect the **Interactive SVG Artifact & Provenance Lifecycle Graph** (`AUTHORING → PDF_ENGINE → ASSETS/HISTORY → ACTIVE_THREATS → DESTRUCTIVE/FAKE PASS → %%EOF → DIGITAL_SIGNATURE`) and export it as `.svg`.
- Review **Tab 2: Signatures, Software & CVE** (auto-opens on non-redacted filings) for X.509 signer identity, eIDAS QES/QSCD status, German ISIS-MTT `Rechtsanwalt` attributes, `/Prop_Build` signing software, `/ByteRange` SHA-256 verification, full Software Toolchain Inventory, and 29+ engine & structural CVEs with exact unpatched day counts.
- Review **Tab 1: Redaction & Layer Audit** + hold **`Space`** on the canvas for instant 60fps **True Stream X-Ray Peel**.
- Export deterministic `.json`, plain `.txt`, printable HTML/PDF Evidentiary Dossiers, or run **Action B** (200-DPI destructive burn + automatic post-build 0-leak self-verification).

### 2. Python Forensic CLI & CI Policy Gate

Requires Python 3.9+ and `PyMuPDF` (`pip install pymupdf`):

```bash
# Audit a single PDF or cross-correlate an entire multi-PDF bundle
python pdfwitness.py ./case_bundle/ --json audit_report.json --extract-txt findings.txt

# Action A (Forensic Inspection Only): strip fake vector & /FRM* masks + uncrop CropBox
python pdfwitness.py exhibit.pdf --unmask exhibit.FORENSIC_INSPECTION_ONLY.pdf

# Action B (Safe Distribution Copy): destructively burn masks, scrub /Info + XMP + %%EOF & self-verify 0 leaks
python pdfwitness.py exhibit.pdf --true-redact exhibit.REDACTED_CLEAN.pdf

# Carve historical %%EOF byte slices for time-travel comparison
python pdfwitness.py exhibit.pdf --carve-revisions ./carved_revisions/

# Run automated 12-test self-verification suite (zero warnings)
python -W error test_pdfwitness.py
```

Exit codes for automated publishing / CI gates (`--fail-on {leaks,cve,opsec,any,none}`): `0` (clean), `2` (policy failure), `1` (runtime/IO error).

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## Verified 29+ Engine, Structural & Cryptographic Threat Matrix

PDFWitness strictly separates **Direct Native CVEs**, **Structural PDF Threats**, **Cryptographic Signature Risks**, and **EOL / Transitive SCA Risks**, computing automatic elapsed SDK age and unpatched exposure days relative to each document's compile timestamp:

- **Metadata & Desktop PDF SDKs**: `Adobe XMP Toolkit <= 2020.1` ([**APSB21-65**](https://helpx.adobe.com/security/products/xmp/apsb21-65.html): [`CVE-2021-36050`](https://nvd.nist.gov/vuln/detail/CVE-2021-36050)..`36055`, `CVE-2021-36045`, CVSS 7.8) and pre-2023 builds (`CVE-2021-40716`, `CVE-2021-42733`), `Adobe Acrobat / Distiller / PDFL` (`APSB23-34` / `APSB24-07`), `DocsCorp PDF / pdfDocs` ([retired March 31, 2021](https://www.litera.com/news-and-insights/press-releases/litera-acquires-docscorp) on Litera acquisition + metadata-sanitization policy audit), `Legacy MS Word 2007–2016`, `LibreOffice < 7.6.5` (`CVE-2024-3044`, `CVE-2023-2255`), `Foxit < 12.1` (`CVE-2023-27363`), `PDF-XChange < 10.1`, `Nitro PDF < 14`, `ExifTool < 12.24` (`CVE-2021-22204`).
- **Server & Programmatic Generators**: `Aspose.PDF <= 19.2` (Talos RCE `CVE-2019-5042/5066/5067`) vs. `19.3–21.1` (5+ yr EOL / transitive `System.Drawing.Common` `CVE-2021-24112`), `Ghostscript < 10.03.1` (`CVE-2024-29510`, `CVE-2023-36664`), `Chromium Skia/PDF < m117` (`CVE-2023-4863`, `CVE-2023-2136`), `wkhtmltopdf <= 0.12.6` (`CVE-2022-35583`), `ReportLab < 3.6.13` (`CVE-2023-33733`), `Dompdf < 2.0.0` (`CVE-2022-28368`), `iText / iTextSharp` (`CVE-2017-9096`, `CVE-2022-24196/24197`), `Apache PDFBox < 2.0.24` (`CVE-2021-27807`), `Apache FOP < 2.10` (`CVE-2024-28168`), `MuPDF < 1.23`, `TCPDF`, `mPDF`, `WeasyPrint`, `Poppler`.
- **Structural & Cryptographic PDF Threats**: `/JBIG2Decode` (`CVE-2021-30860` FORCEDENTRY class), `/Launch` (`CVE-2010-1240`), `/JS` + `/OpenAction` / `/AA` auto-executing scripts, `/XFA` XML forms, `/RichMedia` / `/U3D`, SMB UNC `\\server\share` & `/GoToR` Net-NTLMv2 leaks (`CVE-2018-4993`), `/ByteRange` digest tampering & Post-Signature Shadow Attacks ([`CVE-2021-44707`](https://nvd.nist.gov/vuln/detail/CVE-2021-44707)), and weak `SHA-1`/`MD5` signature hashes.

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## Documented Real-World Benchmark (GDPR Art. 15 & Art. 32 · eIDAS Art. 25(2))

See [llms-full.txt](./llms-full.txt), the `#case-study` section of [index.html](./index.html), and PhishDestroy's primary investigation ([Valve Profits from Stolen Accounts](https://phishdestroy.io/valve-profits-from-stolen-accounts)) for the complete reproducible technical benchmark of a 3-file European GDPR Art. 15 disclosure bundle (**Taylor Wessing Hamburg** for **Valve Corporation**, `VAL24.D1000`), including the **Verified Vulnerability-Age vs. Signatory-Career Chronology** measured to the filing evening (`2025-10-01`):

| Verified Artifact / Milestone | Primary-Source Date | Elapsed to `2025-10-01` | Reproducible Forensic Finding |
| :--- | :---: | :---: | :--- |
| **`Adobe XMP Core 5.6-c015` binary** | `2016-11-11` | **`3,246 days` (`8.9 yrs`)** | Embedded inside **both** 830-page `Anlage1.pdf` and signed `Letter 2` (`Dok.-Nr. 42603633`). **2+ years older than signatory Dr. Patrick Vincent Zurheide's entire 2019–2025 Taylor Wessing career**, and `11.9×` older than his `273`-day Salary Partnership (`2025-01-01`). |
| **`Aspose.PDF for .NET 20.8` engine** | `2020-08-12` | **`1,876 days` (`5.1 yrs`)** | Compiled 830 pages in **`36 seconds`** (`19:58:05→19:58:41`, `uuid:b7a76532...`), stamping `959` `/__aspose` Form XObjects and `986` fake overlays over **`1,054,182` live characters (`124,609` words)** alongside 8 `/UID` Two-Hand pages and p. 448 cursor slip `'08-1'` (`0.0003 pt`). |
| **`DocsCorp PDF` desktop plugin (`<dc:creator>A.Kusch</dc:creator>`)** | `2021-03-31` (Litera EOL) | **`1,645 days` (`4.5 yrs`)** | Retired brand still running on **`A.Kusch`** (**Andrea Kusch**, Partner Assistant in Taylor Wessing Hamburg's *Tech, Data & Law / IT-Recht & Datenschutzrecht* secretariat `-229` — a **shared multi-partner publishing workstation** serving Hamburg IT-law partners years before Dr. Zurheide became Salary Partner), compiling `Letter 2` (`20:08:16→20:08:18`, `2s`, `+577s` after `Anlage1.pdf`, matching 16-bit `uuid:b7a744e7...`, `p = 1/65,536 = 0.0015%`), leaking DMS `(42603633.1)`, `p.zurheode` typo, and `unsere Mandantin`. |
| **Adobe `APSB21-65` security patch** | `2021-08-17` (`CVE-2021-36050`) | **`1,506 days` (`4.1 yrs`) UNPATCHED** | CVSS 7.8 ACE & OOB Read stayed unpatched across **all 6** of Dr. Zurheide's 2023–2025 IT-law/GDPR publications (`DB 2025, 786` on Art. 15 DSGVO; `MMR 2025, 325`; `DB 2024`; `DB 2024, 3021`; `K&R 2024, 573`; `DSRITB 2023, 599`) despite his Certified Scrum Master & [2019 Scrum PhD](https://d-nb.info/1205328246) credentials. |
| **Control Baseline: `Letter 1` (Same Office)** | `2025-08-15` (`Dok.-Nr. 42282474`) | **`47 days` earlier** | 15-year Hamburg Partner **Dr. Tobias Schelinski** (Partner since `2010`; HAW Hamburg lecturer since `2010`, Nordakademie since `2017`) exported `Letter 1` in the **exact same Hamburg office** on modern `Microsoft® Word für Microsoft 365` (`Adobe XMP Core 9.1-c001`, 2023). |

Under **[Regulation (EU) No 910/2014 (`eIDAS`) Art. 25(2)](https://eur-lex.europa.eu/eli/reg/2014/910/oj)** and **[GDPR Art. 5(1)(f), 24 & 32](https://eur-lex.europa.eu/eli/reg/2016/679/oj)**, an assistant operates the corporate desktop image provisioned by firm IT (making the unpatched `A.Kusch` Partner Assistant hub proof of a **multi-partner, practice-wide outbound blast radius**), while 100% of legal accountability attaches strictly to Taylor Wessing's IT governance, data controller `Valve Corporation`, and qualified signatories **Dr. Patrick Vincent Zurheide** & **Dr. Tobias Schelinski**.

<details>
<summary><strong>Original repository cover artwork</strong></summary>

<p align="center"><a href="image.png"><img src="assets/readme-presentation/original-cover-1.webp" width="100%" alt="Original cover artwork" /></a></p>

</details>

---

## Repository Layout

```text
.
├── index.html                    # Offline v2.0 Web Workbench + Schema.org @graph + 15-locale hreflang
├── manifest.webmanifest          # Offline PWA desktop/mobile web app manifest
├── assets/
│   ├── og-card.png               # Crisp 1200x630 OpenGraph / Twitter Card forensic preview (102 KB)
│   ├── favicon.svg               # Vector PDF forensic shield/loupe icon (+ 180/192/512 PNG icons)
│   └── readme-presentation/      # Responsive WebP hero banner & SVG action buttons
├── css/pdfwitness.css            # Evidentiary Paper & Night Studio design tokens
├── js/
│   ├── pdfwitness-crypto-asn1.js # Pure-JS ASN.1 DER/BER PKCS#7/X.509/eIDAS/TSA + ByteRange SHA verifier
│   ├── pdfwitness-engine.js      # Universal multi-XMP, /Info, fonts, 7-mode redactions & Provenance DAG
│   ├── pdfwitness-rules.js       # 29+ PDF engine CVEs, SDK-age calculator, OPSEC & bundle correlation
│   ├── pdfwitness-remediate.js   # Action A unmask, Action B 200-DPI burn + self-verify & HTML dossier
│   ├── pdfwitness-ui.js          # Interactive SVG Provenance Graph, Spectrum Ribbon & Spacebar X-Ray
│   ├── pdfwitness-i18n.js        # EN / RU / DE localization + dynamic SEO canonical/meta sync
│   ├── pdfwitness-i18n-extra.js  # UK / PL / CS / FR / ES / IT / NL / PT / SV / TR / ZH / JA packs (100% parity)
│   └── pdfwitness-specimens.js   # Synthetic 2-PDF calibration bundle (live ASN.1 eIDAS QES + mixed redaction)
├── lib/                          # Vendored offline PDF.js v3.4.120 & pdf-lib v1.17.1
├── pdfwitness.py                 # Python CLI & library (PyMuPDF)
├── pdfwitness_crypto.py          # Pure-Python ASN.1 DER/BER PKCS#7/eIDAS + structural threat engine
├── decensor.py                   # Drop-in compatible CLI wrapper
├── test_pdfwitness.py            # 12-test automated verification suite (zero warnings)
├── llms.txt & llms-full.txt      # AI / GEO machine-readable technical & evidentiary reference
├── robots.txt & sitemap.xml      # Search engine, AI crawler & 15-language xhtml:link sitemap
└── SECURITY.md / LICENSE         # Responsible disclosure policy & MIT License
```
