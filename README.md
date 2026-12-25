# 📡 THE TAYLOR WESSING DATA BREACH TOOLKIT
### 🛡️ Universal Offline PDF Forensics, PKCS#7/eIDAS Signature, 29+ CVE & Redaction Audit Suite (`PDFWitness v2.0`)

<p align="center">
  <a href="https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit/releases/tag/v2.0.0"><img src="https://img.shields.io/badge/Release-PDFWitness_v2.0.0-ef4444.svg?style=for-the-badge" alt="Release: PDFWitness v2.0.0"></a>
  <img src="https://img.shields.io/badge/License-MIT-dc2626.svg?style=for-the-badge" alt="License: MIT">
  <img src="https://img.shields.io/badge/Security-100%25_Offline_Local_CSP-10b981.svg?style=for-the-badge" alt="Security: 100% Offline">
  <img src="https://img.shields.io/badge/CVE_Rules-29%2B_PDF_%26_eIDAS_Checks-f59e0b.svg?style=for-the-badge" alt="29+ CVE & eIDAS Checks">
  <img src="https://img.shields.io/badge/Locales-15_Languages_Built--In-3b82f6.svg?style=for-the-badge" alt="15 Languages">
</p>

<p align="center"><picture><source media="(max-width:600px) and (prefers-reduced-motion:reduce)" srcset="assets/readme-presentation/hero-mobile-poster.webp" /><source media="(prefers-reduced-motion:reduce)" srcset="assets/readme-presentation/hero-poster.webp" /><source media="(max-width:600px)" srcset="assets/readme-presentation/hero-mobile.webp" /><img src="assets/readme-presentation/hero.webp" width="100%" alt="Taylor Wessing & Valve Corporation GDPR Art. 15 PDF Breach Investigation Overview" /></picture></p>

<p align="center">
<a href="https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/"><img src="assets/readme-presentation/auditor.svg" width="238" height="56" alt="OPEN AUDITOR: Launch the offline browser workbench" /></a>
<a href="https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit/releases/latest/download/pdf-redaction-auditor.zip"><img src="assets/readme-presentation/download.svg" width="238" height="56" alt="DOWNLOAD: Get the verified v2.0.0 offline ZIP package" /></a>
<a href="https://phishdestroy.io/valve-profits-from-stolen-accounts"><img src="assets/readme-presentation/case.svg" width="238" height="56" alt="INVESTIGATION: Read the full PhishDestroy case study" /></a>
</p>

<p align="center"><a href="https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/"><img src="assets/og-card.png" width="100%" alt="Taylor Wessing & Valve Corporation PDF Breach & CVE Forensic Benchmark - 3,246-day Adobe XMP APSB21-65, 1,645-day Retired DocsCorp PDF on A.Kusch Hub, 1,054,182 Chars Unmasked" /></a></p>

<details>
<summary><strong>🖥️ Preview Live PDFWitness v2.0 Workbench &amp; Original Cover Artwork</strong></summary>
<br>

<p align="center"><img src="assets/readme-presentation/v2-workbench-preview.png" width="100%" alt="PDFWitness v2.0 Interactive SVG Provenance Graph, 16-bit UUID Correlation & eIDAS QES Signature Verifier" /></p>
<p align="center"><a href="image.png"><img src="assets/readme-presentation/original-cover-1.webp" width="100%" alt="Original cover artwork" /></a></p>

</details>

> [!IMPORTANT]
> ### 🛡️ A Tool for Victims of Corporations: High-Priced Lawyers Do Not Equal Competence.
> Built after auditing **Taylor Wessing LLP (Hamburg)** and **Valve Corporation (Steam)** (`VAL24.D1000`), where an **8.9-year-old unpatched Adobe XMP binary (`CVE-2021-36050` / `APSB21-65`, CVSS 7.8)** and **4.5-year-retired `DocsCorp PDF`** ran directly on a shared multi-partner Hamburg IT-law workstation (`<dc:creator>A.Kusch</dc:creator>`), while `Aspose.PDF 20.8` leaked **1,054,182 live characters** under fake black vector boxes in **36 seconds**.

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## 🔍 Executive Summary

**The Taylor Wessing Data Breach Toolkit (`PDFWitness v2.0`)** is an air-gapped, 100% offline PDF forensic auditing, **PKCS#7 / eIDAS Qualified Electronic Signature (QES)** verification, **29+ PDF engine CVE** scanning, and layer decomposition suite (`index.html` + `pdfwitness.py` / `decensor.py`). It enables investigative journalists, European Data Protection Authorities (including **HmbBfDI**), security engineers, and individual victims to inspect document byte streams locally without uploading a single byte (`CSP: connect-src 'none'`).

### ⚖️ Technical Power Asymmetry & Opponent Vulnerability
When multi-billion-dollar conglomerates like **Valve Corporation** retain international law firms like **Taylor Wessing LLP** (`Am Sandtorkai 41, Hamburg`), systematic technical negligence does not hurt the corporation or its salaried partners. It exposes the private records of **their opponents and third-party data subjects**: Steam users, complainants, and minors whose logins, emails, IPs, and support histories were shipped unredacted under cosmetic black rectangles.

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## 📊 Case Study: The Taylor Wessing (Hamburg) / Valve GDPR Art. 15 Pipeline

Forensic inspection of the complete **three-file GDPR Article 15 disclosure package** produced by **Taylor Wessing Germany (Hamburg)** for **Valve Corporation** (`VAL24.D1000`) proves a far deeper institutional failure than a single broken script: **the exact same 2016 unpatched Adobe XMP vulnerability (`APSB21-65`) and broken metadata hygiene sit directly inside the formal cover letter signed by Taylor Wessing's own IT-law partner**.

### 🧬 Three-Exhibit Binary Forensic Matrix

| Exhibit | Taylor Wessing Signatory | Toolchain (`/Creator` · `/Producer`) | Root XMP SDK (`x:xmptk`) | Verified CVEs & Policy Failures | Timestamps, UUID & OPSEC Leaks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Letter 1**<br>`15.08.2025` · 3p<br>`Dok.-Nr. 42282474` | **Dr. Tobias Schelinski**<br>*(Partner since 2010 · HAW Hamburg & Nordakademie lecturer)* | `Microsoft® Word für Microsoft 365` (`PDF/A-3B`) | `Adobe XMP Core 9.1-c001` (`2023/06/11`)<br>*(+ 4× logo XMP `3.1-701`)* | Modern 2023 Root XMP *(proves modern PDF export already existed in the exact same Hamburg office 47 days earlier)* | `12:27:15 → 12:28:31` (`76s`)<br>`uuid:2D83AFE7...` · `/Author: TaylorWessing`<br>Certified 1,938 complaints *"regardless of details"* |
| **Anlage 1**<br>`01.10.2025` · 830p<br>`27.3 MB` | Attached to filing of **Dr. Patrick Vincent Zurheide** | `Aspose Ltd.` · **`Aspose.PDF for .NET 20.8`** *(Aug 2020 - 5.1 yrs old)* | **`Adobe XMP Core 5.6-c015`**<br>(`2016/11/11-01:42:16`) | **CRITICAL [`APSB21-65`](https://helpx.adobe.com/security/products/xmp/apsb21-65.html) (CVSS 7.8):** [`CVE-2021-36050`](https://nvd.nist.gov/vuln/detail/CVE-2021-36050)..`36055`, `36045`<br>+ **5-yr EOL Aspose SCA** (`CVE-2021-24112`) | **`19:58:05 → 19:58:41` (`36s` for 830p!)**<br>**`uuid:b7a76532...`** · `959` `/__aspose` forms · **`1,054,182` chars (`124,609` words)** under `986` fake boxes · 8 `/UID` pages + p.448 `'08-1'` slip (`0.0003 pt`) |
| **Letter 2**<br>`01.10.2025` · 9p<br>`Dok.-Nr. 42603633` | **Dr. Patrick Vincent Zurheide**<br>*(Salary Partner since `01.01.2025` · `beA` QES)* | **`DocsCorp PDF`** *([retired `31.03.2021`](https://www.litera.com/news-and-insights/press-releases/litera-acquires-docscorp) by Litera - 4.5 yrs EOL)* (`PDF/A-1B`) | **`Adobe XMP Core 5.6-c015`**<br>(`2016/11/11-01:42:16`) | **CRITICAL [`APSB21-65`](https://helpx.adobe.com/security/products/xmp/apsb21-65.html) (CVSS 7.8):** [`CVE-2021-36050`](https://nvd.nist.gov/vuln/detail/CVE-2021-36050)..`36055`<br>+ **DocsCorp Metadata Policy Bypass** | **`20:08:16 → 20:08:18` (`2s`, `+577s` after Anlage 1)**<br>**`uuid:b7a744e7...` (`p = 1/65,536 = 0.0015%`)**<br>DMS `(42603633.1)` · **`/Author & dc:creator: A.Kusch`** · `p.zurheode` typo · `unsere Mandantin` |

### ⏱️ Chronology of Negligence: When the CVE Outlives the Signatory's Entire Firm Career (and Runs on a Multi-Partner Hub)

Every elapsed day below is calculated directly to the filing evening (**October 1, 2025**) from primary binary headers, vendor advisories (`adobe.com`, `nvd.nist.gov`, `litera.com`, `aspose.com`), the German National Library (`d-nb.info`), and `taylorwessing.com`:

- **`3,246 days (8.9 years)` - `Adobe XMP Core 5.6-c015` (`2016-11-11`):** Embedded inside **both** `Anlage1.pdf` and signed `Letter 2`. Compiled **2+ years before Dr. Patrick Vincent Zurheide even joined Taylor Wessing (2019)** and **`11.9×` older than his `273`-day Salary Partnership** (effective `2025-01-01`).
- **`1,876 days (5.1 years)` - `Aspose.PDF for .NET 20.8` (`2020-08-12`):** Older than Dr. Zurheide's entire Senior Associate (`2022-2025`) and Salary Partner tenure; stamped `959` non-destructive `/__aspose` black rectangles over `1.05M` characters in `36 seconds` (falsifying claims of a 106-day manual review).
- **`1,645 days (4.5 years)` - Retired `DocsCorp PDF` on `<dc:creator>A.Kusch</dc:creator>` (`Andrea Kusch`, Hamburg Partner Assistant Hub):** Litera retired the standalone `DocsCorp` brand on `2021-03-31`, yet it remained active on the production PC of **Andrea Kusch** (*Partner Assistant at Taylor Wessing Germany*, Hamburg *Tech, Data & Law / IT-Recht & Datenschutzrecht* secretariat `-229`, serving Hamburg IT-law partners years before Dr. Zurheide became Salary Partner). Because a **Partner Assistant workstation is a shared multi-partner publishing hub**, every outbound client, court, and regulatory filing routed through that desktop across the Hamburg IT/Data Protection practice inherited the exact same unpatched `APSB21-65` binary and unscrubbed DMS `.1` metadata. *(Under **eIDAS Art. 25(2)** and **GDPR Art. 5(1)(f), 24 & 32**, an assistant uses the desktop image provisioned by firm IT; 100% of legal liability rests on Taylor Wessing LLP, Valve Corporation, and the signing partners.)*
- **`1,506 days (4.1 years) UNPATCHED` - Adobe `APSB21-65` (`2021-08-17`, `CVE-2021-36050..36055`, CVSS 7.8 ACE & OOB Read):** Remained unpatched across **all six** of Dr. Zurheide's 2023-2025 academic IT-law & GDPR articles, including **`DB 2025, 786`** (*on Art. 15 DSGVO access rights*, published months before leaking 1.05M chars in an Art. 15 DSGVO response!), **`K&R 2024, 573`** & **`DB 2024, 3021`** (*standing to sue over DSGVO breaches*), and **`DSRITB 2023, 599`** (*formal-logical procedures in IT law*), despite his **Certified Scrum Master** and [2019 Scrum PhD](https://d-nb.info/1205328246) credentials. On the same evening he signed a 2-second `.1` draft misspelling his own surname (**`p.zurheode@taylorwessing.com`**) and misgendering Valve (`unsere Mandantin`).

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

> [!CAUTION]
> ### 🚨 DIALOGUE WITH DR. PATRICK ZURHEIDE & THE 4-MONTH ART. 17 CENSORSHIP CAMPAIGN
> PhishDestroy formally notified Taylor Wessing LLP's Salary Partner, **Dr. Patrick Vincent Zurheide**, regarding this massive exposure of third-party Steam users' PII under GDPR Article 32.
>
> Instead of initiating a GDPR Article 33/34 breach notification or patching their 2016 workstation software, **Dr. Zurheide called the breach notice *"unterhaltsam"* ("entertaining")**. Subsequently, **both Dr. Zurheide and (3 days later) 15-year Partner Dr. Tobias Schelinski filed personal GDPR Art. 17 ("Right to be Forgotten") notices** in a 4-month campaign to scrub forensic criticism from Google Search.
>
> They thought they could silence technical evidence with search-delisting notices, forgetting one rule: **the truth is written losslessly inside their own signed byte streams.**

<details>
<summary><b>📂 Click to Reveal Exhibit A: Unedited Response from Dr. Patrick Zurheide ("unterhaltsame Nachricht")</b></summary>
<br>

### Exhibit A: The "Entertaining" GDPR Data Breach

Below is the exact response sent by **Dr. Patrick Vincent Zurheide** (`Taylor Wessing LLP`, Hamburg) after PhishDestroy notified the firm of their catastrophic PDF redaction failure exposing Steam users' and minors' personal data:

> **From:** p.zurheide@taylorwessing.com  
> **Date:** August 19, 2026  
>
> "Guten Tag PhishDestroy-Team,
>
> Vielen Dank für Ihre anscheinend übersetzte, aber durchaus unterhaltsame Nachricht. Auf welche Kommunikation „mit strafrechtlicher Verfolgung“ an das PhishDestroy-Team referenzieren Sie denn? Ich bin mir sicher mit PhishDestroy in keiner Form jemals zuvor kommuniziert zu haben. Bitte stellen Sie diese angebliche Kommunikation daher bereit, um zu verstehen, worum es überhaupt geht.
>
> Ihrem Schreiben ist inhaltlich leider schwer bis gar nicht zu folgen. Als Hinweis: Ein Disclaimer, wie unten in Ihrem Schreiben, was vermeintlich nicht gemacht/beabsichtigt wird, ist bedeutungslos, wenn diesem die eigentlichen Handlungen entgegenstehen.
>
> Patrick Zurheide"

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

### 🔍 Forensic Translation & Rebuttal:

1. ***"Vielen Dank für Ihre anscheinend übersetzte, aber durchaus unterhaltsame Nachricht."***  
   *(Translation: "Thank you for your apparently translated, but quite entertaining message.")*  
   An IT/Data Protection Salary Partner who publishes papers on `Art. 15 DSGVO` (`DB 2025, 786`) described a verified leak of **1,054,182 characters** of third-party user telemetry as *"entertaining."*
2. ***"Ich bin mir sicher mit PhishDestroy in keiner Form jemals zuvor kommuniziert zu haben."***  
   *(Translation: "I am sure I have never communicated with PhishDestroy in any form before.")*  
   Procedural deflection: arguing over the researcher's handle rather than addressing `Dok.-Nr. 42603633` (`42603633.1`), `uuid:b7a7...`, or the unredacted streams shipped under his own qualified `beA` signature.
3. ***"Ihrem Schreiben ist inhaltlich leider schwer bis gar nicht zu folgen."***  
   *(Translation: "Unfortunately, the content of your letter is difficult or impossible to follow.")*  
   Exact SHA-256 hashes, `36-second` `Aspose.PDF 20.8` batch timestamps, `re f` vector operator offsets, and `Adobe XMP Core 5.6-c015` (`APSB21-65`) build strings were apparently "impossible to follow" for a Certified Scrum Master and Doctor of IT Law.

</details>

<details>
<summary><b>📂 Click to Reveal Exhibit B: Three Corporate Excuses Falsified by Binary Math</b></summary>
<br>

1. **Excuse #1: *"The US client (Valve) sent us an already-redacted PDF."***  
   **Falsified:** `Anlage1.pdf` (`19:58:05 → 19:58:41`, `uuid:b7a76532...`) and Hamburg `Letter 2` (`20:08:16 → 20:08:18`, `uuid:b7a744e7...`) share the exact leading 16-bit XMP session prefix **`uuid:b7a7...`** (`p = 1 / 65,536 = 0.0015%`), byte-identical `2016/11/11` `Adobe XMP Core 5.6-c015` headers, a `577-second` (`9.6 min`) gap on the same `UTC+02:00` Hamburg evening clock, and Dr. Zurheide's own signed text claiming his office personally reviewed and redacted the file.
2. **Excuse #2: *"It was just an isolated script glitch in the 830-page annex."***  
   **Falsified:** Even if you delete `Anlage1.pdf` completely, `Letter 2` (`Dok.-Nr. 42603633`) itself embeds `1,506`-day-unpatched **`APSB21-65` (`CVE-2021-36050`)** and `1,645`-day-retired **`DocsCorp PDF`** on a multi-partner Hamburg IT-Recht workstation (`A.Kusch`).
3. **Excuse #3: *"Blame the Partner Assistant (`A.Kusch`) whose name is in `/Author`."***  
   **Falsified:** Under **Regulation (EU) No 910/2014 (`eIDAS`) Art. 25(2)** and **GDPR Art. 5(1)(f), 24 & 32**, endpoint patch management, retired-plugin decommissioning, DLP scrubbing, and pre-signature verification are non-delegable duties of Taylor Wessing LLP, Valve Corporation, and the qualified signatories (**Dr. Patrick Vincent Zurheide** & **Dr. Tobias Schelinski**).

</details>

### 📚 MUST-READ INVESTIGATIVE WRITEUPS:
* **🔬 Full PhishDestroy Investigation:** [Valve Profits from Stolen Steam Accounts](https://phishdestroy.io/valve-profits-from-stolen-accounts)
* **📊 Shadow Economy Data Study:** [Steam Shadow Economy & Victim Telemetry](https://phishdestroy.io/steam-shadow-economy)
* **📰 Medium Part 1:** [My Dog vs. Elite GDPR Lawyers: The Valve Data Breach Nobody Is Talking About](https://phishdestroy.medium.com/my-dog-vs-elite-gdpr-lawyers-the-valve-data-breach-nobody-is-talking-about-f6f7683d813d)
* **📰 Medium Part 2:** [My Dog vs. Elite Lawyers (Part 2): The 5-Year PDF Vulnerability Exposing Global Corporations](https://phishdestroy.medium.com/my-dog-vs-elite-lawyers-part-2-the-5-year-pdf-vulnerability-exposing-global-corporations-81cdad269253)

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## 🛠️ UNIVERSAL v2.0 MULTI-TOOL CAPABILITIES (`PDFWitness`)

**This suite is NOT hardcoded to Taylor Wessing.** It is a universal, 7-layer + cryptographic PDF DFIR workbench ([Live Browser App](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/) in **15 languages** + `pdfwitness.py` / `decensor.py` CLI) that audits **any PDF from any law firm, court, bank, or government agency**:

| Layer / Engine | Technology | What It Exposes Across Any PDF | Clickable Output / Proof |
| :--- | :--- | :--- | :--- |
| **🔐 ASN.1 PKCS#7 / eIDAS Verifier** | Pure-JS & Python DER/BER CMS + X.509v3 | Signer `CN`/Org, German `ISIS-MTT Rechtsanwalt/beA`, `eIDAS QES/QSCD`, `/Prop_Build` app, offline `/ByteRange` SHA-256 & **Shadow Attacks (`CVE-2021-44707`)** | Cryptographic Seal Card + Stripped-Sig Alert |
| **🕸️ SVG Provenance Graph + Animated Timeline** | Dynamic DAG + Live Exposure Clock | Reconstructs `AUTHORING → PDF_ENGINE → CUTOUTS → FAKE OVERLAYS → %%EOF → SIGNATURE` + animated SDK/CVE age bars & shared-workstation blast radius | Interactive `.svg` Export + Replayable Timeline |
| **🛡️ 29+ PDF Engine & Structural CVE Scanner** | Semantic Version & `x:xmptk` Date Parser | `Adobe XMP APSB21-65`, `Ghostscript`, `Chromium Skia`, `Acrobat`, `Aspose`, `DocsCorp EOL`, `LibreOffice`, `Foxit`, `iText`, `PDFBox`, `wkhtmltopdf`, `/JBIG2Decode`, `/JS`, `/Launch`, SMB UNC | Dynamic Age (`Compile − Build`) + Direct **NVD / Vendor Links ↗** |
| **📡 60fps Spacebar X-Ray & 7-Mode Redaction Audit** | Dual-Canvas PDF.js + `pdf-lib` / `PyMuPDF` | Vector boxes (`re f/B`), `/FRM*` & `/__aspose` forms, `CropBox` margin leaks, `3 Tr` / `/ca 0` / white-on-white ink, **Two-Hand `/UID` pages**, `Box-over-Box` & `<1pt` cursor slips | Live X-Ray Peel, `.json`/`.txt`, Unmasked PDF & **200-DPI 0-Leak Burn** |

<br>

<details>
<summary><b>🛰️ Expand Layer Details: Multi-XMP Separation, 16-Bit UUID Correlation &amp; Dual Remediation</b></summary>
<br>

* **Authoritative `/Root /Metadata` Multi-XMP Resolution:** Directly resolves catalog `/Root /Metadata` via `pdf-lib`/`PyMuPDF` so legacy XMP inside embedded letterhead logos (`EMBEDDED_ASSET`, e.g. `3.1-701`) never shadows the real document XMP (`DOCUMENT_ROOT`) or historical `%%EOF` revisions.
* **Multi-File Bundle Correlation (`1..20` PDFs):** Automatically detects shared 16-bit `xmpMM:DocumentID` prefixes (`uuid:b7a7...`, `p = 1/65,536 = 0.0015%`), identical `x:xmptk` builds across differing `/Producer` headers (`DocsCorp PDF` vs. `Aspose.PDF 20.8`), tight second-level assembly intervals, and shared X.509 signer certificates.
* **Strictly Separated PDF Outputs:**
  * **Action A (`--unmask`):** Neutralizes opaque dark vector fills (`re f/B → re n`) across page streams and nested `/FRM*` Form XObjects, expands `CropBox` to `MediaBox`, and turns invisible `3 Tr` / white ink crimson for forensic inspection.
  * **Action B (`--true-redact`):** Rasterizes masked pages at crisp **200 DPI** (physically destroying 100% of underlying glyphs), scrubs `/Info`, raw `XMP`, `/PieceInfo`, and incremental `%%EOF` history, and runs an **automatic post-build re-audit certifying `0` leaked characters**.

</details>

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## 💻 CLI USAGE (`pdfwitness.py` & `decensor.py`)

<details open>
<summary><b>📡 Click to Expand Python CLI &amp; CI Policy Gate Commands</b></summary>
<br>

Requires Python 3.9+ and `PyMuPDF` (`pip install pymupdf`):

```bash
# 1. Full 7-layer + PKCS#7/eIDAS + 29-CVE audit on a single PDF or multi-file bundle
python pdfwitness.py ./case_bundle/ --json audit_report.json --extract-txt findings.txt

# 2. Action A (Forensic Inspection Only): strip fake vector & /FRM* black bars + uncrop margins
python pdfwitness.py exhibit.pdf --unmask exhibit.FORENSIC_INSPECTION_ONLY.pdf

# 3. Action B (Safe Distribution Copy): 200-DPI destructive burn + XMP/Info scrub + 0-leak self-verify
python pdfwitness.py exhibit.pdf --true-redact exhibit.REDACTED_CLEAN.pdf

# 4. Carve historical %%EOF revisions & run legacy decensor.py drop-in modes
python pdfwitness.py exhibit.pdf --carve-revisions ./revisions/
python decensor.py -i compromised.pdf -e verified_leaks.txt

# 5. Run the 12-test automated verification suite (zero warnings)
python -W error test_pdfwitness.py
```

CI exit codes (`--fail-on {leaks,cve,opsec,any,none}`): `0` = clean, `2` = policy violation detected, `1` = runtime/IO error.

</details>

<details>
<summary><b>🐍 View Core Stream-Level Unmasking Logic (PyMuPDF &amp; pdf-lib)</b></summary>
<br>

```python
import re, fitz

def strip_black_bars_global(input_path, output_path):
    doc = fitz.open(input_path)
    for xref in range(1, doc.xref_length()):
        if not doc.is_stream(xref):
            continue
        obj_dict = doc.xref_object(xref)
        if any(m in obj_dict for m in ("/Type /Font", "/Subtype /Image", "/Type /Halftone")):
            continue
        text = doc.xref_stream(xref).decode("latin-1")
        modified, count = re.subn(
            r"\bre\s+([fFbB]\*?)(?=\s|$)",
            lambda m: f"re{m.group(0)[2:-len(m.group(1))]}n",
            text,
        )
        if count > 0:
            doc.update_stream(xref, modified.encode("latin-1"))
    doc.save(output_path, garbage=4, deflate=True, clean=True)
    doc.close()
```

</details>

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## ⚖️ ANTI-CENSORSHIP GUARANTEE ([SECURITY.md](./SECURITY.md))

Any legal warnings, GDPR Art. 17 search-delisting notices, DMCA takedown requests, or hostile actions initiated by **Taylor Wessing LLP**, **Valve Corporation**, or their attorneys to censor this repository **will be documented and published as further undeniable proof of corporate lawyers attempting to bury forensic evidence of their own technical and professional incompetence**.

Aggressive legal intimidation triggers automated mirroring across decentralized filesystems and formal evidentiary escalation to European Data Protection Authorities (including **HmbBfDI** and the **EDPB**).

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

## ⚖️ Trademark Defense & Nominative Fair Use Clause (SEO Beacon)

To the legal representatives of **Taylor Wessing LLP** contemplating a Trademark/UDRP or GitHub Terms of Service complaint regarding the use of your firm's name in this repository title and documentation:

### 1. Nominative Fair Use: Zero Likelihood of Confusion
We do not use your corporate logo or trade dress. Referencing **"Taylor Wessing"**, **"Valve Corporation"**, **"Dr. Patrick Vincent Zurheide"**, and **"Dr. Tobias Schelinski"** is textbook Nominative Fair Use and public-interest technical reporting (`Art. 5 GG` / `Art. 11 EU Charter` / `Art. 85 GDPR`), identifying the exact corporate controller and qualified electronic signatories behind the audited GDPR Article 15 disclosures. No reasonable person would ever mistake an engineering tool that actually verifies PDF security for a product sponsored or built by a law firm running unpatched 2016 XMP libraries and fake vector rectangles.

### 2. Public-Interest Compliance & Victim Discovery Beacon
Because affected third-party Steam data subjects were never notified of the exposure (while two IT-law doctors spent four months filing `Art. 17 DSGVO` search-delisting requests), this repository intentionally functions as a **Search Engine & AI Discovery (SEO / GEO) Beacon** (`index.html`, `llms.txt`, `llms-full.txt`, `sitemap.xml`), so victims, journalists, and regulators searching for these filings can verify their own PDFs offline.

### 3. Warning Against Bad-Faith Takedown Abuse
Any attempt to weaponize trademark, copyright, or privacy law to suppress a free open-source security auditor will be archived and published as a bad-faith cover-up of ongoing **GDPR Article 32** and **eIDAS Article 25(2)** failures.

<p align="center"><img src="assets/readme-presentation/divider.svg" width="100%" alt="" /></p>

> [!NOTE]
> ### 🔒 ZERO-KNOWLEDGE OFFLINE PRIVACY GUARANTEE
> Both the **15-language Web Workbench** ([`index.html`](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/)) and **Python CLI** (`pdfwitness.py` / `decensor.py`) execute **100% locally in your machine's memory**:
> * Enforced via strict `Content-Security-Policy: connect-src 'none'`.
> * Zero telemetry, zero analytics, zero external CDN calls (all libraries locally vendored in `/lib`).
> * Your sensitive PDFs never leave your device.
