<p align="center">
  <a href="https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/">
    <img src="assets/readme-presentation/pdfwitness-hero.svg" width="1200" alt="Taylor Wessing &amp; Valve GDPR PDF Breach Auditor (PDFWitness v2.0): A black box is not redaction. Animated X-Ray scanner peeling fake Aspose overlays, 3,246-day Adobe XMP CVE-2021-36050, and 16-bit uuid:b7a7 correlation." />
  </a>
</p>

<h1 align="center">Taylor Wessing &amp; Valve PDF Breach Toolkit (<code>PDFWitness v2.0</code>)</h1>

<p align="center"><strong>Peel cosmetic PDF redactions. Verify eIDAS signatures. Audit 29+ PDF CVEs locally with zero network traffic.</strong></p>

<p align="center">
  <a href="https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/"><img src="assets/readme-presentation/btn-open-auditor.svg" width="236" height="58" alt="OPEN LIVE AUDITOR: Run offline in your browser" /></a>
  <a href="https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit/releases/latest/download/pdf-redaction-auditor.zip"><img src="assets/readme-presentation/btn-download-zip.svg" width="236" height="58" alt="DOWNLOAD v2.0.1: Verified offline ZIP + CLI" /></a>
  <a href="https://phishdestroy.io/valve-profits-from-stolen-accounts"><img src="assets/readme-presentation/btn-read-dossier.svg" width="236" height="58" alt="READ CASE STUDY: Taylor Wessing &amp; Valve leak" /></a>
</p>

<p align="center">
  <a href="https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/">Live browser workbench</a> ·
  <a href="#the-benchmark-case-taylor-wessing--valve">3-exhibit forensic chain</a> ·
  <a href="#quick-start">Python CLI</a> ·
  <a href="https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit/releases/tag/v2.0.1">Release notes (v2.0.1)</a>
</p>

<p align="center">
  <a href="https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit/releases/tag/v2.0.1"><img src="assets/readme-presentation/meta-version.svg" width="132" height="30" alt="PDFWitness v2.0.1" /></a>
  <a href="SECURITY.md"><img src="assets/readme-presentation/meta-offline.svg" width="196" height="30" alt="100% Offline · CSP Locked" /></a>
  <a href="#what-pdfwitness-exposes"><img src="assets/readme-presentation/meta-cves.svg" width="184" height="30" alt="29+ CVE &amp; eIDAS Rules" /></a>
  <a href="https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/"><img src="assets/readme-presentation/meta-languages.svg" width="168" height="30" alt="15 UI Languages" /></a>
  <a href="LICENSE"><img src="assets/readme-presentation/meta-license.svg" width="92" height="30" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/">
    <img src="assets/readme-presentation/workspace-demo-dark.webp" width="1360" alt="PDFWitness v2.0 dark-mode workbench in motion: 60fps Spacebar X-Ray Peel, dynamic CVE exposure clock (3,246 days Adobe XMP APSB21-65), and ASN.1 PKCS#7 / eIDAS QES verification." />
  </a>
</p>

<p align="center"><sub>The actual offline workbench in motion. Click to open in your browser - files stay in local RAM (<code>CSP: connect-src 'none'</code>).</sub></p>

<p align="center"><img src="assets/readme-presentation/divider-animated.svg" width="100%" alt="" /></p>

## What PDFWitness Exposes

**Not hardcoded to a single firm.** Drop in any PDF (`1..20` files) from any law firm, court, bank, or regulator to inspect every binary layer offline:

<p align="center">
  <img src="assets/readme-presentation/readme-workflows.svg" width="1200" alt="Three animated PDFWitness workflows: X-Ray Peel and 200-DPI True Burn, 29+ PDF CVEs and Dynamic Age, and eIDAS QES with 16-Bit UUID Correlation." />
</p>

| Capability | What you get |
| :--- | :--- |
| **60fps Spacebar X-Ray Peel** | Strips opaque vector rectangles (`re f/B`) and nested `/FRM*` / `/__aspose` forms on a live dual canvas, revealing copyable text, `CropBox` margin leaks, `3 Tr` invisible ink, and `< 1.0 pt` cursor slips. |
| **29+ PDF Engine & Structural CVEs** | Resolves `/Root /Metadata` XMP separately from embedded logos, computes exact elapsed SDK age (`Compile Date - Build/Patch Date`), and links straight to **NIST NVD**, **MITRE**, and vendor advisories. |
| **ASN.1 PKCS#7 / eIDAS QES Verifier** | Parses X.509v3 signer chains, German `beA` / `ISIS-MTT Rechtsanwalt` roles, `QcSSCD` flags, offline `/ByteRange` SHA-256 digests, **Shadow Attacks (`CVE-2020-9592`)**, and stripped `/Sig` claims. |
| **Provenance DAG & UUID Linker** | Reconstructs `AUTHORING -> PDF_ENGINE -> OVERLAYS -> %%EOF -> SIGNATURE` as an exportable `.svg` graph and correlates multi-file bundles (`uuid:b7a7...`, `p = 1 / 65,536`). |
| **Verified 200-DPI Destructive Burn** | Separates forensic inspection (`--unmask`) from safe public distribution (`--true-redact`): rasterizes masked pages at 200 DPI, scrubs `/Info` + `XMP` + `%%EOF`, and self-audits for `0` remaining leaked chars. |

<p align="center"><img src="assets/readme-presentation/divider-animated.svg" width="100%" alt="" /></p>

## Quick Start

**Browser (zero install):** open the [Live 15-Language Workbench](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/) or unzip [`pdf-redaction-auditor.zip`](https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit/releases/latest/download/pdf-redaction-auditor.zip) and open `index.html` offline.

**Python CLI (`Python 3.9+`):**

```bash
pip install pymupdf

# Full 7-layer + PKCS#7/eIDAS + 29-CVE audit on a PDF or multi-file folder
python pdfwitness.py ./case_bundle/ --json audit_report.json --extract-txt leaks.txt

# Action A (Forensic inspection): peel fake vector & /FRM* black bars + uncrop margins
python pdfwitness.py exhibit.pdf --unmask exhibit.FORENSIC_INSPECTION_ONLY.pdf

# Action B (Safe distribution): 200-DPI destructive burn + metadata scrub + 0-leak self-check
python pdfwitness.py exhibit.pdf --true-redact exhibit.REDACTED_CLEAN.pdf
```

<details>
<summary><strong>CI policy gates, historical <code>%%EOF</code> carving &amp; stream-unmasking snippet</strong></summary>
<br>

```bash
# Carve historical incremental-save revisions & run legacy decensor.py flags
python pdfwitness.py exhibit.pdf --carve-revisions ./revisions/
python decensor.py -i compromised.pdf -e verified_leaks.txt

# Fail CI pipelines on leaks, CVEs, or OPSEC metadata (exit 0 = clean, 2 = violation)
python pdfwitness.py ./outbound_filings/ --fail-on any

# Run the 12-test automated suite (zero warnings; needs: pip install cryptography)
python -W error test_pdfwitness.py
```

```python
import re, pymupdf

def strip_black_bars_global(input_path, output_path):
    doc = pymupdf.open(input_path)
    for xref in range(1, doc.xref_length()):
        if not doc.is_stream(xref):
            continue
        hdr = doc.xref_object(xref)
        if any(t in hdr for t in ("/Type /Font", "/Subtype /Image", "/Type /Halftone")):
            continue
        raw = doc.xref_stream(xref).decode("latin-1")
        out, n = re.subn(r"\bre\s+([fFbB]\*?)(?=\s|$)", lambda m: f"re{m.group(0)[2:-len(m.group(1))]}n", raw)
        if n:
            doc.update_stream(xref, out.encode("latin-1"))
    doc.save(output_path, garbage=4, deflate=True, clean=True)
```

</details>

<p align="center"><img src="assets/readme-presentation/divider-animated.svg" width="100%" alt="" /></p>

## The Benchmark Case: Taylor Wessing &amp; Valve

Built after auditing the three-file GDPR Article 15 package produced by **Taylor Wessing Germany (Hamburg)** for **Valve Corporation (Steam)** (`VAL24.D1000`), where an **8.9-year-old unpatched Adobe XMP binary ([`APSB21-65`](https://helpx.adobe.com/security/products/xmp/apsb21-65.html) / [`CVE-2021-36050`](https://nvd.nist.gov/vuln/detail/CVE-2021-36050), CVSS 7.8)** and **4.5-year-retired `DocsCorp PDF`** sat directly inside the partner's own signed cover letter while `Aspose.PDF 20.8` left **1,054,182 characters** of third-party Steam user data copyable under black vector boxes.

<p align="center">
  <img src="assets/readme-presentation/casework-taylor-wessing-chain.svg" width="1200" alt="Animated binary evidence chain across Taylor Wessing Hamburg and Valve Corporation VAL24.D1000 exhibits: 2016 Adobe XMP SDK, 15.08.2025 Dr. Tobias Schelinski Letter 1, 01.10.2025 Anlage 1 (1,054,182 live chars in 36s), +577s Letter 2 signed by Dr. Patrick Vincent Zurheide via shared A.Kusch Partner Assistant workstation hub (uuid:b7a7, p=1/65,536), and 2026 Art. 17 censorship push." />
</p>

| Exhibit | Signatory | Engine & Root XMP | Binary Proof & Exposure |
| :--- | :--- | :--- | :--- |
| **Letter 1**<br>`15.08.2025` · 3p · `42282474` | **Dr. Tobias Schelinski**<br>*(Partner since 2010 · Lecturer)* | `Word 365` · `Adobe XMP Core 9.1-c001` (`2023/06/11`) | `76s` build. Proves modern 2023 XMP export already existed in the Hamburg office 47 days before the breach. |
| **Anlage 1**<br>`01.10.2025` · 830p · `27.3 MB` | Filed with **Dr. Patrick Vincent Zurheide** | `Aspose.PDF 20.8` (`1,876d` old) · **`Adobe XMP 5.6-c015`** (`2016/11/11`) | **`36s` build** (`19:58:05 -> 19:58:41`) · **`1,054,182` chars (`124,609` words)** under `986` fake boxes · `uuid:b7a76532...` · [`CVE-2021-36050`](https://nvd.nist.gov/vuln/detail/CVE-2021-36050) |
| **Letter 2**<br>`01.10.2025` · 9p · `42603633` | **Dr. Patrick Vincent Zurheide**<br>*(Salary Partner · `beA` QES)* | **[`DocsCorp PDF`](https://www.litera.com/news-and-insights/press-releases/litera-acquires-docscorp)** (`1,645d` EOL) · **`Adobe XMP 5.6-c015`** (`2016/11/11`) | **`2s` export** (`20:08:16 -> 20:08:18`, `+577s` gap) · **`uuid:b7a744e7...` (`p = 1/65,536`)** · `/Author` & `dc:creator`: **`A.Kusch`** · `(42603633.1)` · `p.zurheode` |

<details>
<summary><strong>Workstation blast radius (<code>A.Kusch</code> hub) &amp; Dr. Zurheide's 6 DSGVO papers vs. 3,246-day unpatched XMP</strong></summary>
<br>

- **`3,246 days (8.9 years)` - `Adobe XMP Core 5.6-c015` (`2016-11-11`):** Embedded inside both `Anlage1.pdf` and signed `Letter 2`. Compiled 2+ years before **Dr. Patrick Vincent Zurheide** joined Taylor Wessing (2019) and **`11.9x` older than his `273`-day Salary Partnership** (`2025-01-01`).
- **`1,645 days (4.5 years)` - Retired `DocsCorp PDF` on `<dc:creator>A.Kusch</dc:creator>` (`Andrea Kusch`, Hamburg Partner Assistant Hub):** Litera retired the standalone `DocsCorp` brand on `2021-03-31`, yet it remained active on the production workstation of **Andrea Kusch** (*Partner Assistant at Taylor Wessing Germany*, Hamburg *Tech, Data & Law / IT-Recht & Datenschutzrecht* secretariat `-229`, serving multiple IT-law partners years before Dr. Zurheide's promotion). Because a Partner Assistant workstation is a **shared multi-partner publishing hub**, outbound filings routed through that PC across the Hamburg IT/Data Protection practice inherited the unpatched `APSB21-65` binary and unscrubbed `.1` DMS tags. *(Under **eIDAS Art. 25(2)** and **GDPR Art. 5(1)(f), 24 & 32**, endpoint patching and pre-signature verification are non-delegable duties of Taylor Wessing LLP, Valve Corporation, and the signing partners.)*
- **`1,506 days (4.1 years) unpatched` - Adobe `APSB21-65` (`2021-08-17`, `CVE-2021-36050..36055`, CVSS 7.8):** Stayed unpatched across all six of Dr. Zurheide's 2023-2025 IT-law & GDPR papers, including **`DB 2025, 786`** (*Art. 15 DSGVO access rights*), **`K&R 2024, 573`** & **`DB 2024, 3021`** (*standing to sue over DSGVO breaches*), and **`DSRITB 2023, 599`** (*formal-logical procedures in IT law*), despite his Certified Scrum Master and [2019 Scrum PhD](https://d-nb.info/1205328246) credentials, while he signed a 2-second `.1` draft misspelling his own email (**`p.zurheode@taylorwessing.com`**) and misgendering Valve (`unsere Mandantin`).

</details>

<details>
<summary><strong>Exhibit A: Unedited response from Dr. Patrick Zurheide (<i>"durchaus unterhaltsame Nachricht"</i>)</strong></summary>
<br>

After PhishDestroy notified Taylor Wessing LLP of the unredacted third-party Steam PII exposure under GDPR Article 32, **Dr. Patrick Vincent Zurheide** replied:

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

1. ***"durchaus unterhaltsame Nachricht" ("quite entertaining message"):*** An IT/Data Protection Salary Partner who publishes academic commentary on `Art. 15 DSGVO` (`DB 2025, 786`) called a verified leak of **1,054,182 characters** of third-party user records *"entertaining."*
2. ***"mit PhishDestroy in keiner Form jemals zuvor kommuniziert":*** Procedural deflection over the researcher's handle instead of addressing `Dok.-Nr. 42603633` (`42603633.1`), `uuid:b7a7...`, or the unredacted streams shipped under his own `beA` signature.
3. ***"inhaltlich leider schwer bis gar nicht zu folgen":*** SHA-256 hashes, `36-second` `Aspose.PDF 20.8` timestamps, `re f` vector offsets, and `Adobe XMP Core 5.6-c015` (`APSB21-65`) build headers were apparently "impossible to follow" for a Doctor of IT Law.

</details>

<details>
<summary><strong>Exhibit B: Three corporate excuses falsified by binary math</strong></summary>
<br>

1. ***"The US client (Valve) sent us an already-redacted PDF."***  
   **Falsified:** `Anlage1.pdf` (`19:58:05 -> 19:58:41`, `uuid:b7a76532...`) and Hamburg `Letter 2` (`20:08:16 -> 20:08:18`, `uuid:b7a744e7...`) share the leading 16-bit XMP session prefix **`uuid:b7a7...`** (`p = 1 / 65,536 = 0.0015%`), identical `2016/11/11` `Adobe XMP Core 5.6-c015` headers, a `577-second` gap on the same `UTC+02:00` clock, and Dr. Zurheide's own signed statement that his office personally reviewed and redacted the records.
2. ***"It was only a glitch in the 830-page annex."***  
   **Falsified:** Even without `Anlage1.pdf`, signed `Letter 2` (`Dok.-Nr. 42603633`) embeds `1,506`-day-unpatched **`APSB21-65` (`CVE-2021-36050`)** and `1,645`-day-retired **`DocsCorp PDF`**.
3. ***"Blame the Partner Assistant (`A.Kusch`) in `/Author`."***  
   **Falsified:** Under **eIDAS Art. 25(2)** and **GDPR Art. 5(1)(f), 24 & 32**, IT patch management, retired-software removal, DLP scrubbing, and pre-signature verification belong 100% to Taylor Wessing LLP, Valve Corporation, and qualified signatories **Dr. Patrick Vincent Zurheide** and **Dr. Tobias Schelinski**.

</details>

<details>
<summary><strong>Static social summary card &amp; original v1 cover artwork</strong></summary>
<br>

<p align="center"><img src="assets/og-card.png" width="100%" alt="Taylor Wessing &amp; Valve PDF Breach &amp; CVE Forensic Summary Card" /></p>
<p align="center"><a href="image.png"><img src="assets/readme-presentation/original-cover-1.webp" width="100%" alt="Original cover artwork" /></a></p>

</details>

<p align="center"><img src="assets/readme-presentation/divider-animated.svg" width="100%" alt="" /></p>

<p align="center">
  <a href="https://phishdestroy.io/valve-profits-from-stolen-accounts">
    <img src="assets/readme-presentation/readme-gdpr-impunity.svg" width="1200" alt="GDPR, violated. Doctors, unpunished. 1,054,182 leaked chars, 1,506 days unpatched CVE-2021-36050, unterhaltsame Nachricht response, 4 months of Art. 17 Google delisting notices, zero victims notified." />
  </a>
</p>

<p align="center">
  <a href="https://phishdestroy.io/valve-profits-from-stolen-accounts">Full PhishDestroy Investigation →</a> ·
  <a href="https://phishdestroy.io/steam-shadow-economy">Steam Shadow Economy Study</a> ·
  <a href="https://phishdestroy.medium.com/my-dog-vs-elite-gdpr-lawyers-the-valve-data-breach-nobody-is-talking-about-f6f7683d813d">Medium Part 1</a> ·
  <a href="https://phishdestroy.medium.com/my-dog-vs-elite-lawyers-part-2-the-5-year-pdf-vulnerability-exposing-global-corporations-81cdad269253">Medium Part 2</a>
</p>

<details>
<summary><strong>Open the auditor in your language · 15 localized interfaces</strong></summary>
<br>

[**English**](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=en) ·
[Deutsch](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=de) ·
[Русский](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=ru) ·
[Українська](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=uk) ·
[Français](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=fr) ·
[Español](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=es) ·
[Italiano](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=it) ·
[Polski](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=pl) ·
[Nederlands](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=nl) ·
[Português](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=pt) ·
[Čeština](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=cs) ·
[Svenska](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=sv) ·
[Türkçe](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=tr) ·
[简体中文](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=zh) ·
[日本語](https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/?lang=ja)

</details>

<details>
<summary><strong>Anti-censorship guarantee &amp; nominative fair use notice (SEO / GEO beacon)</strong></summary>
<br>

- **No silent takedowns ([SECURITY.md](SECURITY.md)):** Any GDPR Art. 17 search-delisting notice, DMCA claim, or legal threat by **Taylor Wessing LLP**, **Valve Corporation**, or their counsel aimed at suppressing this open-source security auditor will be archived and published as further proof of an attempt to bury forensic evidence, triggering decentralized mirroring and evidentiary submission to **HmbBfDI** and the **EDPB**.
- **Nominative Fair Use (`Art. 5 GG` / `Art. 11 EU Charter` / `Art. 85 GDPR`):** We use zero corporate logos or trade dress. Naming **Taylor Wessing LLP**, **Valve Corporation**, **Dr. Patrick Vincent Zurheide**, and **Dr. Tobias Schelinski** identifies the exact controller and qualified electronic signatories behind the audited disclosures. No reasonable person would mistake a tool that verifies PDF security for a product built by a firm running unpatched 2016 XMP libraries and fake vector rectangles.
- **Public-interest victim discovery beacon:** Because affected Steam data subjects were never notified while two IT-law doctors spent four months filing `Art. 17 DSGVO` search-delisting requests, this repository serves as an open SEO & AI discovery beacon (`index.html`, `llms.txt`, `llms-full.txt`, `sitemap.xml`).

</details>

<p align="center">
  <a href="https://phishdestroy.github.io/taylor-wessing-data-breach-toolkit/">Live Workbench</a> ·
  <a href="https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit/releases">Releases</a> ·
  <a href="SECURITY.md">Security Policy</a> ·
  <a href="LICENSE">MIT License</a> ·
  <a href="llms.txt">llms.txt</a> ·
  <a href="llms-full.txt">llms-full.txt</a>
</p>
