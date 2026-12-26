/*
 * PDFWitness v2.0 Universal Offline CVE, Structural PDF Threat, Cryptographic Signature & OPSEC Ruleset:
 *   - Layer E: 25+ PDF Engine & SDK Semantic-Version CVE Rules + Structural PDF Exploit & Signature Integrity Audit
 *              (Strictly separates DIRECT_NATIVE_CVE, STRUCTURAL_PDF_THREAT, CRYPTO_SIGNATURE_RISK, and EOL_TRANSITIVE_SCA)
 *   - Layer F: Corporate DMS (iManage / NetDocuments / Worldox .1 revision) & Workstation OPSEC Leaks
 *   - Layer G: Multi-File Case Bundle Cross-Correlation (16-bit UUID prefix p=1/65536, shared x:xmptk, /ID[0], Signer Cert & Author)
 */
(function (global) {
  'use strict';

  function parseVerTuple(verStr, padLen = 4) {
    const nums = (String(verStr || '').match(/\d+/g) || []).slice(0, padLen).map(n => parseInt(n, 10));
    while (nums.length < padLen) nums.push(0);
    return nums;
  }

  function cmpTuple(a, b) {
    const len = Math.max(a.length, b.length);
    for (let i = 0; i < len; i++) {
      const av = a[i] || 0;
      const bv = b[i] || 0;
      if (av < bv) return -1;
      if (av > bv) return 1;
    }
    return 0;
  }

  const RULE_PRIMARY_SOURCES = {
    ADOBE_XMP_APSB21_65: { url: 'https://helpx.adobe.com/security/products/xmp/apsb21-65.html', label: 'Adobe Security Bulletin APSB21-65' },
    ADOBE_XMP_APSB21_65_ASSET: { url: 'https://helpx.adobe.com/security/products/xmp/apsb21-65.html', label: 'Adobe Security Bulletin APSB21-65' },
    ADOBE_XMP_PRE2023: { url: 'https://github.com/adobe/XMP-Toolkit-SDK/security/advisories', label: 'Adobe XMP SDK Security Advisories' },
    ADOBE_XMP_PRE2023_ASSET: { url: 'https://github.com/adobe/XMP-Toolkit-SDK/security/advisories', label: 'Adobe XMP SDK Security Advisories' },
    ADOBE_XMP_LEGACY: { url: 'https://helpx.adobe.com/security/products/xmp/apsb21-65.html', label: 'Adobe XMP Toolkit APSB21-65' },
    ADOBE_XMP_LEGACY_ASSET: { url: 'https://helpx.adobe.com/security/products/xmp/apsb21-65.html', label: 'Adobe XMP Toolkit APSB21-65' },
    GHOSTSCRIPT_RCE: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-29510', label: 'NVD CVE-2024-29510 (Ghostscript RCE)' },
    CHROMIUM_SKIA_CRITICAL: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-4863', label: 'NVD CVE-2023-4863 (Chromium Skia/WebP)' },
    CHROMIUM_SKIA_OUTDATED: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-7965', label: 'Chromium PDF Runtime Advisories' },
    ADOBE_ACROBAT_PDFL_OUTDATED: { url: 'https://helpx.adobe.com/security/products/acrobat/apsb24-07.html', label: 'Adobe Acrobat Bulletin APSB24-07' },
    ASPOSE_NATIVE_TALOS_RCE: { url: 'https://talosintelligence.com/vulnerability_reports/TALOS-2019-0809', label: 'Cisco Talos TALOS-2019-0809' },
    ASPOSE_EOL_TRANSITIVE_SCA: { url: 'https://releases.aspose.com/pdf/net/release-notes/2020/aspose-pdf-for-net-20-8-release-notes/', label: 'Aspose.PDF Release Notes & Lifecycle' },
    ASPOSE_OUTDATED_BRANCH: { url: 'https://releases.aspose.com/pdf/net/release-notes/', label: 'Aspose.PDF Release Lifecycle' },
    EXIFTOOL_RCE: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-22204', label: 'NVD CVE-2021-22204 (ExifTool RCE)' },
    WKHTMLTOPDF_SSRF: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-35583', label: 'NVD CVE-2022-35583 (wkhtmltopdf SSRF)' },
    ITEXT_VULN: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-24196', label: 'iText Security Advisories' },
    PDFBOX_DOS: { url: 'https://pdfbox.apache.org/security.html', label: 'Apache PDFBox Security Reports' },
    REPORTLAB_RCE: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-33733', label: 'NVD CVE-2023-33733 (ReportLab RCE)' },
    DOMPDF_RCE: { url: 'https://github.com/dompdf/dompdf/security/advisories/GHSA-ch33-vf7f-66q9', label: 'Dompdf GHSA-ch33-vf7f-66q9' },
    TCPDF_VULN: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-56519', label: 'NVD CVE-2024-56519 (TCPDF)' },
    MPDF_VULN: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2019-1000005', label: 'NVD CVE-2019-1000005 (mPDF)' },
    WEASYPRINT_SSRF: { url: 'https://github.com/Kozea/WeasyPrint/security/advisories/GHSA-j263-46g4-3v33', label: 'WeasyPrint Security Advisory' },
    LIBREOFFICE_OUTDATED: { url: 'https://www.libreoffice.org/about-us/security/advisories/', label: 'LibreOffice Security Advisories' },
    MS_WORD_LEGACY_EOL: { url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21716', label: 'Microsoft MSRC CVE-2023-21716' },
    FOXIT_VULN: { url: 'https://www.foxit.com/support/security-bulletins.html', label: 'Foxit Security Bulletins' },
    POPPLER_VULN: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-34872', label: 'NVD CVE-2023-34872 (Poppler)' },
    APACHE_FOP_XXE: { url: 'https://xmlgraphics.apache.org/security.html', label: 'Apache XML Graphics Security' },
    MUPDF_OUTDATED: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-3407', label: 'NVD CVE-2021-3407 (MuPDF)' },
    PDFXCHANGE_VULN: { url: 'https://www.pdf-xchange.com/security-bulletins', label: 'PDF-XChange Security Bulletins' },
    NITRO_PDF_VULN: { url: 'https://www.gonitro.com/product-details/security-updates', label: 'Nitro PDF Security Updates' },
    DOCSCORP_EOL_POLICY: { url: 'https://www.litera.com/news-and-insights/press-releases/litera-acquires-docscorp', label: 'Litera Acquisition of DocsCorp (2021-03-31)' },
    STRUCT_JBIG2_DECODE: { url: 'https://googleprojectzero.blogspot.com/2021/12/a-deep-dive-into-nso-zero-click.html', label: 'Google Project Zero FORCEDENTRY (CVE-2021-30860)' },
    STRUCT_LAUNCH_ACTION: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2010-1240', label: 'NVD CVE-2010-1240 (/Launch Execution)' },
    STRUCT_EMBEDDED_JS: { url: 'https://helpx.adobe.com/security/products/acrobat/apsb24-07.html', label: 'Adobe PDF JavaScript Security Bulletin' },
    STRUCT_XFA_FORMS: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2017-9096', label: 'NVD CVE-2017-9096 (XFA XXE)' },
    STRUCT_NTLM_EXFIL: { url: 'https://helpx.adobe.com/security/products/acrobat/apsb18-09.html', label: 'Adobe APSB18-09 (SMB UNC CVE-2018-4993)' },
    STRUCT_RICHMEDIA_3D: { url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-26369', label: 'NVD CVE-2023-26369 (RichMedia/3D)' }
  };

  function resolveRulePrimarySource(ruleId, cves) {
    if (RULE_PRIMARY_SOURCES[ruleId]) return RULE_PRIMARY_SOURCES[ruleId];
    if (/^SIG_TAMPERED_|^SIG_SHADOW_APPEND_/.test(ruleId)) {
      return { url: 'https://pdf-insecurity.org/signature-shadow/shadow-attacks.html', label: 'PDF Insecurity: Shadow Attacks (CVE-2020-9592 / CVE-2020-9596)' };
    }
    if (/^SIG_WEAK_HASH_/.test(ruleId)) {
      return { url: 'https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html', label: 'BSI TR-02102-1 Cryptographic Guideline' };
    }
    if (cves && cves.length) {
      return { url: `https://nvd.nist.gov/vuln/detail/${cves[0]}`, label: `NIST NVD ${cves[0]}` };
    }
    return null;
  }

  // Layer E: Universal 29+ PDF Engine & Structural / Cryptographic Threat Evaluator
  function evaluateLayerECves(layerB, signatures = [], threats = {}, layerC = {}, layerA = {}) {
    const info = (layerB && layerB.info) || {};
    const xmp = (layerB && layerB.xmp) || {};
    const findings = [];
    const seen = new Set();

    const docRefEpoch = (info.creationDate && info.creationDate.epochSec)
      || (xmp.createDateParsed && xmp.createDateParsed.epochSec)
      || (info.modDate && info.modDate.epochSec)
      || (xmp.modifyDateParsed && xmp.modifyDateParsed.epochSec)
      || null;
    const docCompileDate = docRefEpoch ? new Date(docRefEpoch * 1000).toISOString().slice(0, 10) : null;

    const pushRule = (rule) => {
      if (seen.has(rule.ruleId)) return;
      seen.add(rule.ruleId);
      const srcInfo = resolveRulePrimarySource(rule.ruleId, rule.cves);
      rule.advisoryUrl = rule.advisoryUrl || (srcInfo ? srcInfo.url : null);
      rule.advisoryLabel = rule.advisoryLabel || (srcInfo ? srcInfo.label : rule.advisory);
      rule.docCompileDate = docCompileDate;
      rule.cveLinks = (rule.cves || []).map(id => ({
        id,
        nvdUrl: `https://nvd.nist.gov/vuln/detail/${id}`,
        cveOrgUrl: `https://www.cve.org/CVERecord?id=${id}`
      }));
      findings.push(rule);
    };

    // Collect EVERY software / SDK string across the entire PDF (Document Root, /Info, Historical Revisions, Embedded Assets, Signatures)
    const sources = [];
    const addSrc = (label, val, scope = 'DOCUMENT') => {
      const s = String(val || '').trim();
      if (s) sources.push([label, s, scope]);
    };

    addSrc('Root XMP x:xmptk', xmp.xmptk, 'DOCUMENT');
    addSrc('/Info /Producer', info.producer, 'DOCUMENT');
    addSrc('/Info /Creator', info.creator, 'DOCUMENT');
    addSrc('Root XMP pdf:Producer', xmp.producer, 'DOCUMENT');
    addSrc('Root XMP xmp:CreatorTool', xmp.creatorTool, 'DOCUMENT');
    if (info.custom && info.custom['PTEX.Fullbanner']) addSrc('/Info /PTEX.Fullbanner', info.custom['PTEX.Fullbanner'], 'DOCUMENT');
    (xmp.history || []).forEach((h, i) => {
      if (h.softwareAgent) addSrc(`xmpMM:History[${i + 1}]`, h.softwareAgent, 'DOCUMENT');
    });
    (xmp.historicalPackets || []).forEach((hp, i) => {
      addSrc(`Historical XMP #${i + 1} x:xmptk`, hp.xmptk, 'HISTORICAL_REVISION');
      addSrc(`Historical XMP #${i + 1} Producer`, hp.producer, 'HISTORICAL_REVISION');
      addSrc(`Historical XMP #${i + 1} CreatorTool`, hp.creatorTool, 'HISTORICAL_REVISION');
    });
    (xmp.embeddedAssetPackets || []).forEach((ep, i) => {
      addSrc(`Embedded Asset XMP #${i + 1} x:xmptk`, ep.xmptk, 'EMBEDDED_ASSET');
      addSrc(`Embedded Asset XMP #${i + 1} CreatorTool`, ep.creatorTool, 'EMBEDDED_ASSET');
    });
    (signatures || []).forEach(sg => {
      if (sg.signingSoftware) addSrc(`Signature #${sg.index} /Prop_Build`, sg.signingSoftware, 'SIGNATURE');
    });

    function computeElapsedFromDate(y, mo, d) {
      if (!docRefEpoch) return null;
      const startSec = Date.UTC(y, mo - 1, d) / 1000;
      const days = Math.floor((docRefEpoch - startSec) / 86400);
      if (days < 1) return null;
      return { days, years: (days / 365.25).toFixed(1) };
    }

    // -------------------------------------------------------------------------
    // 1. Adobe XMP Toolkit SDK (<= 2020.1 APSB21-65; < 2023 pre-9.0; legacy 3.x/4.x!)
    // -------------------------------------------------------------------------
    for (const [srcLabel, val, scope] of sources) {
      const isXmpField = /xmptk/i.test(srcLabel) || /adobe xmp core/i.test(val);
      if (!isXmpField) continue;

      const dateM = val.match(/(20\d{2})\/(\d{2})\/(\d{2})/);
      const coreVerM = val.match(/Adobe XMP Core\s+(\d+)\.(\d+)/i);
      const legacyVerM = !coreVerM && /^(\d+)\.(\d+)[-\s]\d+/.exec(val.trim());

      const isAsset = scope === 'EMBEDDED_ASSET';
      const scopeNote = isAsset
        ? 'Found inside an embedded image/graphic asset XMP stream (not the outer PDF catalog XMP). Indicates a legacy asset created with pre-2008/unpatched Adobe XMP software.'
        : 'High enterprise workstation risk when unpatched Adobe XMP SDK desktop utilities parse untrusted external PDFs.';

      if (dateM) {
        const dtTuple = [parseInt(dateM[1], 10), parseInt(dateM[2], 10), parseInt(dateM[3], 10)];
        if (cmpTuple(dtTuple, [2020, 12, 31]) <= 0) {
          const sdkAge = computeElapsedFromDate(dtTuple[0], dtTuple[1], dtTuple[2]);
          const unpatched = computeElapsedFromDate(2021, 8, 17);
          const metricParts = [];
          if (sdkAge) metricParts.push(`SDK age at compile: ${sdkAge.days.toLocaleString()}d (${sdkAge.years} yrs since ${dateM[1]}-${dateM[2]}-${dateM[3]})`);
          if (unpatched) metricParts.push(`Unpatched: ${unpatched.days.toLocaleString()}d (${unpatched.years} yrs past APSB21-65 on 2021-08-17)`);
          pushRule({
            ruleId: isAsset ? 'ADOBE_XMP_APSB21_65_ASSET' : 'ADOBE_XMP_APSB21_65',
            classification: 'DIRECT_NATIVE_CVE',
            scope,
            component: isAsset ? 'Adobe XMP Toolkit SDK (<= 2020.1 · Embedded Asset)' : 'Adobe XMP Toolkit SDK (<= 2020.1)',
            detectedVersion: val,
            evidenceSource: srcLabel,
            severity: isAsset ? 'MEDIUM' : 'CRITICAL',
            cvss: '7.8',
            advisory: 'Adobe Security Bulletin APSB21-65 (2021-08-17)',
            cves: ['CVE-2021-36050', 'CVE-2021-36051', 'CVE-2021-36052', 'CVE-2021-36055', 'CVE-2021-36045'],
            sdkBuildDate: `${dateM[1]}-${dateM[2]}-${dateM[3]}`,
            advisoryDate: '2021-08-17',
            sdkAgeAtCompileDays: sdkAge ? sdkAge.days : null,
            unpatchedExposureDays: unpatched ? unpatched.days : null,
            exposureMetric: metricParts.join(' · ') || null,
            summary: 'Unpatched Adobe XMP Toolkit SDK (<= 2020.1) vulnerable to Arbitrary Code Execution (buffer overflow, memory corruption, use-after-free) and Out-of-bounds Read.',
            operationalNote: scopeNote
          });
        } else if (cmpTuple(dtTuple, [2023, 1, 1]) < 0) {
          pushRule({
            ruleId: isAsset ? 'ADOBE_XMP_PRE2023_ASSET' : 'ADOBE_XMP_PRE2023',
            classification: 'DIRECT_NATIVE_CVE',
            scope,
            component: 'Adobe XMP Toolkit SDK (2021–2022 Build)',
            detectedVersion: val,
            evidenceSource: srcLabel,
            severity: 'MEDIUM',
            cvss: '5.5',
            advisory: 'Adobe XMP SDK Out-of-Bounds Read Advisories',
            cves: ['CVE-2021-40716'],
            summary: 'Pre-2023 Adobe XMP Toolkit SDK build susceptible to out-of-bounds memory disclosure / DoS on malformed XMP packets.',
            operationalNote: scopeNote
          });
        }
      } else if (coreVerM) {
        const vt = [parseInt(coreVerM[1], 10), parseInt(coreVerM[2], 10)];
        if (cmpTuple(vt, [6, 0]) <= 0) {
          pushRule({
            ruleId: isAsset ? 'ADOBE_XMP_APSB21_65_ASSET' : 'ADOBE_XMP_APSB21_65',
            classification: 'DIRECT_NATIVE_CVE',
            scope,
            component: 'Adobe XMP Toolkit SDK (<= 6.0)',
            detectedVersion: val,
            evidenceSource: srcLabel,
            severity: isAsset ? 'MEDIUM' : 'CRITICAL',
            cvss: '7.8',
            advisory: 'Adobe Security Bulletin APSB21-65',
            cves: ['CVE-2021-36050', 'CVE-2021-36051', 'CVE-2021-36055'],
            summary: 'Legacy Adobe XMP Core <= 6.0 vulnerable to memory corruption / ACE on crafted metadata packets.',
            operationalNote: scopeNote
          });
        }
      } else if (legacyVerM) {
        const maj = parseInt(legacyVerM[1], 10);
        if (maj <= 5) {
          pushRule({
            ruleId: isAsset ? 'ADOBE_XMP_LEGACY_ASSET' : 'ADOBE_XMP_LEGACY',
            classification: 'EOL_TRANSITIVE_SCA',
            scope,
            component: `Legacy Adobe XMP Toolkit ${legacyVerM[1]}.${legacyVerM[2]} (${isAsset ? 'Embedded Graphic Asset' : 'Document'})`,
            detectedVersion: val,
            evidenceSource: srcLabel,
            severity: isAsset ? 'LOW' : 'HIGH',
            cvss: 'Legacy EOL',
            advisory: 'Legacy XMP Toolkit 3.x–5.x Stream Fingerprint',
            cves: ['CVE-2021-36050'],
            summary: `Pre-2015 Adobe XMP Toolkit signature '${val}' detected.`,
            operationalNote: scopeNote
          });
        }
      }
    }

    // -------------------------------------------------------------------------
    // 2. Artifex Ghostscript (< 10.03.1)
    // -------------------------------------------------------------------------
    for (const [srcLabel, val, scope] of sources) {
      const m = val.match(/Ghostscript\s+(\d+\.\d+(?:\.\d+)?)/i);
      if (m && cmpTuple(parseVerTuple(m[1], 3), [10, 3, 1]) < 0) {
        pushRule({
          ruleId: 'GHOSTSCRIPT_RCE',
          classification: 'DIRECT_NATIVE_CVE',
          scope,
          component: 'Artifex Ghostscript (< 10.03.1)',
          detectedVersion: m[0],
          evidenceSource: srcLabel,
          severity: 'CRITICAL',
          cvss: '9.8',
          advisory: 'Ghostscript Format-String & -dSAFER Sandbox Bypass RCE',
          cves: ['CVE-2024-29510', 'CVE-2023-36664', 'CVE-2023-43115'],
          summary: 'Remote Code Execution via PostScript/PDF format-string injection and %pipe% / -dSAFER sandbox escape.',
          operationalNote: 'Directly exploitable in server and workstation PDF conversion/rasterization pipelines.'
        });
      }
    }

    // -------------------------------------------------------------------------
    // 3. Chromium / Skia/PDF / Electron / PDFium
    // -------------------------------------------------------------------------
    for (const [srcLabel, val, scope] of sources) {
      const m = val.match(/Skia\/PDF\s+m(\d+)/i);
      if (!m) continue;
      const ms = parseInt(m[1], 10);
      if (ms < 117) {
        pushRule({
          ruleId: 'CHROMIUM_SKIA_CRITICAL',
          classification: 'DIRECT_NATIVE_CVE',
          scope,
          component: `Chromium Skia/PDF m${ms} (< m117)`,
          detectedVersion: m[0],
          evidenceSource: srcLabel,
          severity: 'CRITICAL',
          cvss: '8.8',
          advisory: 'Chromium Skia & libwebp Exploited-in-the-Wild Heap Overflow',
          cves: ['CVE-2023-4863', 'CVE-2023-2136', 'CVE-2023-6345'],
          summary: `PDF compiled by unpatched Chromium/Electron Skia milestone m${ms}, affected by critical Skia/libwebp integer & heap buffer overflows.`,
          operationalNote: 'Common in outdated headless Chrome, Puppeteer, Playwright, or Electron PDF export microservices.'
        });
      } else if (ms < 128) {
        pushRule({
          ruleId: 'CHROMIUM_SKIA_OUTDATED',
          classification: 'EOL_TRANSITIVE_SCA',
          scope,
          component: `Chromium Skia/PDF m${ms} (< m128)`,
          detectedVersion: m[0],
          evidenceSource: srcLabel,
          severity: 'MEDIUM',
          cvss: '6.5',
          advisory: 'Outdated Chromium PDF Export Runtime',
          cves: ['CVE-2024-7965', 'CVE-2024-1283'],
          summary: `Server or desktop Chromium milestone m${ms} lags behind current security baselines.`,
          operationalNote: 'Verify whether the PDF rendering host processes untrusted HTML/CSS/SVG inputs.'
        });
      }
    }

    // -------------------------------------------------------------------------
    // 4. Adobe Acrobat / Distiller / Adobe PDF Library
    // -------------------------------------------------------------------------
    for (const [srcLabel, val, scope] of sources) {
      const m = val.match(/(?:Adobe PDF Library|Acrobat Distiller|Adobe Acrobat(?:\s+Pro|\s+DC)?)\s+(\d+\.\d+(?:\.\d+)?)/i);
      if (!m) continue;
      const vt = parseVerTuple(m[1], 2);
      if (vt[0] <= 17 || (vt[0] >= 18 && vt[0] <= 22)) {
        pushRule({
          ruleId: 'ADOBE_ACROBAT_PDFL_OUTDATED',
          classification: 'DIRECT_NATIVE_CVE',
          scope,
          component: `${m[0]} (Outdated Adobe Engine)`,
          detectedVersion: m[0],
          evidenceSource: srcLabel,
          severity: vt[0] <= 15 ? 'CRITICAL' : 'HIGH',
          cvss: '7.8',
          advisory: 'Adobe Acrobat / PDF Library Security Advisories (APSB23-34 / APSB24-07)',
          cves: ['CVE-2023-26369', 'CVE-2023-21608', 'CVE-2024-20731'],
          summary: 'Outdated Adobe Acrobat / Distiller / Adobe PDF Library engine affected by out-of-bounds write and UAF memory corruption flaws.',
          operationalNote: 'Verify patch level of the workstation or server generating/signing PDFs with this Adobe library.'
        });
      }
    }

    // -------------------------------------------------------------------------
    // 5. Aspose.PDF (Strict Split: <= 19.2 Talos RCE vs 19.3–21.1 EOL/SCA vs 21.2–22.12 Outdated)
    // -------------------------------------------------------------------------
    for (const [srcLabel, val, scope] of sources) {
      const m = val.match(/Aspose\.PDF(?:\s+for\s+(?:\.NET|Java|C\+\+))?\s+(\d+\.\d+(?:\.\d+)?)/i);
      if (!m) continue;
      const vt = parseVerTuple(m[1], 2);
      if (cmpTuple(vt, [19, 2]) <= 0) {
        pushRule({
          ruleId: 'ASPOSE_NATIVE_TALOS_RCE',
          classification: 'DIRECT_NATIVE_CVE',
          scope,
          component: 'Aspose.PDF (<= 19.2)',
          detectedVersion: m[0],
          evidenceSource: srcLabel,
          severity: 'CRITICAL',
          cvss: '8.8',
          advisory: 'Cisco Talos TALOS-2019-0809 / 0855 / 0856',
          cves: ['CVE-2019-5042', 'CVE-2019-5066', 'CVE-2019-5067'],
          summary: 'Native memory corruption and heap buffer overflow RCE in FunctionType 0 and LZW stream parsers.',
          operationalNote: 'Directly exploitable via crafted PDF object streams.'
        });
      } else if (cmpTuple(vt, [21, 1]) <= 0) {
        const relY = 2000 + vt[0];
        const relM = Math.max(1, Math.min(12, vt[1] || 1));
        const relD = (vt[0] === 20 && vt[1] === 8) ? 12 : 15;
        const aspAge = computeElapsedFromDate(relY, relM, relD);
        const relIso = `${relY}-${String(relM).padStart(2, '0')}-${String(relD).padStart(2, '0')}`;
        pushRule({
          ruleId: 'ASPOSE_EOL_TRANSITIVE_SCA',
          classification: 'EOL_TRANSITIVE_SCA',
          scope,
          component: `Aspose.PDF ${m[1]} (Unpatched 2019–2021 EOL SDK)`,
          detectedVersion: m[0],
          evidenceSource: srcLabel,
          severity: 'HIGH',
          cvss: 'SCA / EOL',
          advisory: 'Unpatched EOL SDK / Transitive System.Drawing.Common SCA Alert',
          cves: ['CVE-2021-24112'],
          sdkBuildDate: relIso,
          sdkAgeAtCompileDays: aspAge ? aspAge.days : null,
          exposureMetric: aspAge ? `SDK age at compile: ${aspAge.days.toLocaleString()}d (${aspAge.years} yrs since ${relIso} release)` : null,
          summary: '5+ years unpatched EOL SDK build. Triggers enterprise SCA alerts for transitive System.Drawing.Common CVE-2021-24112.',
          operationalNote: 'Forensic precision: CVE-2021-24112 affects non-Windows libgdiplus runtimes, while confirming expired vendor maintenance and ISO/IEC 27001 / NIS-2 patch-management failure.'
        });
      } else if (cmpTuple(vt, [23, 1]) < 0) {
        pushRule({
          ruleId: 'ASPOSE_OUTDATED_BRANCH',
          classification: 'EOL_TRANSITIVE_SCA',
          scope,
          component: `Aspose.PDF ${m[1]} (Outdated Release)`,
          detectedVersion: m[0],
          evidenceSource: srcLabel,
          severity: 'MEDIUM',
          cvss: 'EOL',
          advisory: 'Outdated Commercial PDF SDK Build',
          cves: [],
          summary: 'Multi-year outdated Aspose.PDF runtime detected in document pipeline.',
          operationalNote: 'Audit whether RedactionAnnotation.Redact() is used instead of visual Form XObject overlays.'
        });
      }
    }

    // -------------------------------------------------------------------------
    // 6. ExifTool, wkhtmltopdf, iText, PDFBox, ReportLab, Dompdf, TCPDF, mPDF, WeasyPrint
    // -------------------------------------------------------------------------
    for (const [srcLabel, val, scope] of sources) {
      let m;
      if ((m = val.match(/ExifTool\s+(\d+\.\d+)/i)) && cmpTuple(parseVerTuple(m[1], 2), [12, 24]) < 0) {
        pushRule({
          ruleId: 'EXIFTOOL_RCE', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'ExifTool (< 12.24)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'CRITICAL', cvss: '7.8', advisory: 'CVE-2021-22204 Eval Injection',
          cves: ['CVE-2021-22204'],
          summary: 'Arbitrary Code Execution via DjVu embedded metadata parser.',
          operationalNote: 'Exploitable in automated metadata triage pipelines.'
        });
      }
      if ((m = val.match(/wkhtmltopdf\s+(\d+\.\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 3), [0, 12, 6]) <= 0) {
        pushRule({
          ruleId: 'WKHTMLTOPDF_SSRF', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'wkhtmltopdf (<= 0.12.6, Archived EOL)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '9.8', advisory: 'Unmaintained QtWebKit SSRF / Local File Read',
          cves: ['CVE-2022-35583'],
          summary: 'SSRF and arbitrary local file disclosure via archived QtWebKit rendering engine.',
          operationalNote: 'Upstream repository archived; replace with sandboxed Chromium/WeasyPrint.'
        });
      }
      if ((m = val.match(/iText(?:Sharp|®|\(R\))?\s*(?:Core\s*)?(\d+\.\d+(?:\.\d+){0,2})/i))) {
        const vt = parseVerTuple(m[1], 4);
        if (vt[0] < 5 || (vt[0] === 5 && cmpTuple(vt, [5, 5, 13, 2]) <= 0) || (vt[0] === 7 && cmpTuple(vt.slice(0, 3), [7, 1, 18]) < 0)) {
          pushRule({
            ruleId: 'ITEXT_VULN', classification: 'DIRECT_NATIVE_CVE', scope,
            component: 'iText / iTextSharp PDF Library', detectedVersion: m[0], evidenceSource: srcLabel,
            severity: 'HIGH', cvss: '7.5', advisory: 'iText Legacy XXE & Parser Advisories',
            cves: vt[0] <= 5 ? ['CVE-2017-9096', 'CVE-2021-43113'] : ['CVE-2022-24196', 'CVE-2022-24197'],
            summary: 'Legacy iText branch susceptible to XXE in XFA/XMP parsing or malformed stream DoS.',
            operationalNote: 'Upgrade to supported iText 8.x / 7.2+.'
          });
        }
      }
      if ((m = val.match(/PDFBox\s+(\d+\.\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 3), [2, 0, 24]) < 0) {
        pushRule({
          ruleId: 'PDFBOX_DOS', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'Apache PDFBox (< 2.0.24)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '7.5', advisory: 'Apache PDFBox Infinite Loop & OOM Advisories',
          cves: ['CVE-2021-27807', 'CVE-2021-31811', 'CVE-2021-31812'],
          summary: 'Crafted PDF streams trigger infinite loops or heap exhaustion in Apache PDFBox < 2.0.24.',
          operationalNote: 'Update Java PDFBox dependency to >= 2.0.32 or 3.x.'
        });
      }
      if ((m = val.match(/ReportLab[^\d]{0,20}(\d+\.\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 3), [3, 6, 13]) < 0) {
        pushRule({
          ruleId: 'REPORTLAB_RCE', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'ReportLab (< 3.6.13)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'CRITICAL', cvss: '9.8', advisory: 'ReportLab rl_safe_eval Sandbox Bypass RCE',
          cves: ['CVE-2023-33733'],
          summary: 'Remote Code Execution via crafted HTML/XML color attributes in ReportLab < 3.6.13.',
          operationalNote: 'Upgrade Python ReportLab package immediately.'
        });
      }
      if ((m = val.match(/dompdf\s+(\d+\.\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 3), [2, 0, 0]) < 0) {
        pushRule({
          ruleId: 'DOMPDF_RCE', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'Dompdf (< 2.0.0)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'CRITICAL', cvss: '9.8', advisory: 'Dompdf Remote Font Cache PHP RCE',
          cves: ['CVE-2022-28368'],
          summary: 'Arbitrary PHP execution via remote font caching in Dompdf < 2.0.0.',
          operationalNote: 'Upgrade Dompdf to >= 2.0.4.'
        });
      }
      if ((m = val.match(/TCPDF\s+(\d+\.\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 3), [6, 7, 5]) < 0) {
        pushRule({
          ruleId: 'TCPDF_VULN', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'TCPDF (< 6.7.5)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '7.5', advisory: 'TCPDF Serialization & SVG Parsing Advisories',
          cves: ['CVE-2024-56519', 'CVE-2017-6100'],
          summary: 'Outdated PHP TCPDF library susceptible to SSRF/SVG injection and ReDoS.',
          operationalNote: 'Update TCPDF to >= 6.7.5.'
        });
      }
      if ((m = val.match(/mPDF\s+(\d+\.\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 3), [7, 1, 7]) <= 0) {
        pushRule({
          ruleId: 'MPDF_VULN', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'mPDF (<= 7.1.7)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '8.8', advisory: 'mPDF Phar Deserialization in getImage()',
          cves: ['CVE-2019-1000005'],
          summary: 'PHP mPDF <= 7.1.7 deserializes untrusted phar:// data in ImageProcessor::getImage() when rendering untrusted HTML.',
          operationalNote: 'Upgrade mPDF to >= 8.2.'
        });
      }
      if ((m = val.match(/WeasyPrint\s+(\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 2), [61, 2]) < 0) {
        pushRule({
          ruleId: 'WEASYPRINT_SSRF', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'WeasyPrint (< 61.2)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '7.5', advisory: 'WeasyPrint Local File Attachment Bypass',
          cves: ['CVE-2024-28184'],
          summary: 'Local filesystem files can be attached to generated PDFs via crafted HTML links in WeasyPrint < 61.2.',
          operationalNote: 'Upgrade WeasyPrint and restrict custom url_fetcher.'
        });
      }
      if ((m = val.match(/LibreOffice\s+(\d+\.\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 3), [7, 6, 5]) < 0) {
        pushRule({
          ruleId: 'LIBREOFFICE_OUTDATED', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'LibreOffice (< 7.6.5)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '7.8', advisory: 'LibreOffice Script/Link Execution Advisories',
          cves: ['CVE-2024-3044', 'CVE-2023-2255'],
          summary: 'Outdated LibreOffice export suite affected by arbitrary script/floating-frame execution vulnerabilities.',
          operationalNote: 'Update office suite to LibreOffice 24.8+.'
        });
      }
      if ((m = val.match(/Microsoft(?:®|\(R\))?\s+(?:Office\s+)?Word\s+(2007|2010|2013|2016)\b/i))) {
        pushRule({
          ruleId: 'MS_WORD_LEGACY_EOL', classification: 'EOL_TRANSITIVE_SCA', scope,
          component: `Microsoft Word ${m[1]} (Legacy / EOL Office)`, detectedVersion: m[0], evidenceSource: srcLabel,
          severity: parseInt(m[1], 10) <= 2013 ? 'HIGH' : 'MEDIUM', cvss: 'EOL',
          advisory: 'End-of-Life Microsoft Office Desktop Generation Host',
          cves: ['CVE-2023-21716', 'CVE-2021-40444'],
          summary: `PDF authored on legacy Microsoft Word ${m[1]} release (out of mainstream security support).`,
          operationalNote: 'Indicates unmodernized endpoint office software.'
        });
      }
      if ((m = val.match(/Foxit(?:\s+PhantomPDF|\s+PDF\s+Editor)?\s+(\d+\.\d+)/i)) && cmpTuple(parseVerTuple(m[1], 2), [12, 1]) < 0) {
        pushRule({
          ruleId: 'FOXIT_VULN', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'Foxit PDF (< 12.1)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '7.8', advisory: 'Foxit PDF Flawed Signature / AcroForm RCE',
          cves: ['CVE-2023-27363'],
          summary: 'Legacy Foxit PDF Editor/PhantomPDF build affected by JavaScript/AcroForm memory corruption.',
          operationalNote: 'Update Foxit installation to latest 2024+ build.'
        });
      }
      if ((m = val.match(/poppler[^\d]{0,12}(\d+\.\d+)/i)) && cmpTuple(parseVerTuple(m[1], 2), [24, 2]) < 0) {
        pushRule({
          ruleId: 'POPPLER_VULN', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'Poppler (< 24.02)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'MEDIUM', cvss: '6.5', advisory: 'Poppler PDF Parser Heap Buffer / DoS',
          cves: ['CVE-2023-34872'],
          summary: 'Outdated Poppler rendering engine detected in PDF pipeline.',
          operationalNote: 'Upgrade system poppler-utils / libpoppler.'
        });
      }
      if ((m = val.match(/Apache\s+FOP[^\d]{0,12}(\d+\.\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 2), [2, 9]) < 0) {
        pushRule({
          ruleId: 'APACHE_FOP_XXE', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'Apache FOP (< 2.9)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '7.5', advisory: 'Apache FOP XXE & External Entity Injection',
          cves: ['CVE-2024-28168', 'CVE-2017-5661'],
          summary: 'Outdated Java Apache FOP XSL-FO renderer susceptible to XXE / SSRF during XML-to-PDF conversion.',
          operationalNote: 'Upgrade Apache FOP to >= 2.9 and disable external DTDs.'
        });
      }
      if ((m = val.match(/MuPDF\s+(\d+\.\d+(?:\.\d+)?)/i)) && cmpTuple(parseVerTuple(m[1], 2), [1, 18]) <= 0) {
        pushRule({
          ruleId: 'MUPDF_OUTDATED', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'MuPDF (<= 1.18)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '7.8', advisory: 'MuPDF Double Free During Linearization',
          cves: ['CVE-2021-3407'],
          summary: 'MuPDF <= 1.18 affected by a double free during linearization that may corrupt memory.',
          operationalNote: 'Update PyMuPDF / MuPDF runtime to >= 1.24.'
        });
      }
      if ((m = val.match(/PDF-XChange[^\d]{0,18}(\d+\.\d+)/i)) && cmpTuple(parseVerTuple(m[1], 2), [9, 5]) <= 0) {
        pushRule({
          ruleId: 'PDFXCHANGE_VULN', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'PDF-XChange (<= 9.5)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'MEDIUM', cvss: '5.5', advisory: 'PDF-XChange Editor EMF Parsing Use-After-Free',
          cves: ['CVE-2023-42050'],
          summary: 'Unpatched desktop PDF-XChange build affected by a use-after-free information disclosure in EMF parsing.',
          operationalNote: 'Update desktop PDF-XChange Editor to current v10+ release.'
        });
      }
      if ((m = val.match(/Nitro\s+(?:Pro|PDF)[^\d]{0,16}(\d+\.\d+)/i)) && cmpTuple(parseVerTuple(m[1], 2), [13, 33]) <= 0) {
        pushRule({
          ruleId: 'NITRO_PDF_VULN', classification: 'DIRECT_NATIVE_CVE', scope,
          component: 'Nitro PDF Pro (<= 13.33)', detectedVersion: m[0], evidenceSource: srcLabel,
          severity: 'HIGH', cvss: '7.8', advisory: 'Nitro PDF Pro JavaScript Engine Memory Corruption RCE (Cisco Talos)',
          cves: ['CVE-2021-21796', 'CVE-2021-21797', 'CVE-2021-21798'],
          summary: 'Unpatched Nitro PDF desktop suite affected by remote code execution flaws.',
          operationalNote: 'Update Nitro PDF Pro to latest supported build.'
        });
      }
      if ((m = val.match(/\b(DocsCorp\s*PDF[^\s,;]*|pdfDocs[^\s,;]*)\b/i))) {
        const leakedMeta = Boolean(info.author || info.title || (xmp.dcCreators && xmp.dcCreators.length) || xmp.xmptk);
        const eolAge = computeElapsedFromDate(2021, 3, 31);
        pushRule({
          ruleId: 'DOCSCORP_EOL_POLICY', classification: 'EOL_TRANSITIVE_SCA', scope,
          component: 'DocsCorp PDF / pdfDocs (Retired Pre-2021 Brand)', detectedVersion: m[1], evidenceSource: srcLabel,
          severity: leakedMeta ? 'HIGH' : 'MEDIUM', cvss: 'Policy / EOL',
          advisory: 'Pre-Litera Retired Desktop Suite (2021-03-31) & Metadata Policy Check',
          cves: [],
          advisoryDate: '2021-03-31',
          unpatchedExposureDays: eolAge ? eolAge.days : null,
          exposureMetric: eolAge ? `Retired brand: ${eolAge.days.toLocaleString()}d (${eolAge.years} yrs past Litera acquisition on 2021-03-31)` : null,
          summary: 'Pre-2021 EOL DocsCorp brand (retired following Litera acquisition on 2021-03-31). ' +
            (leakedMeta ? 'Metadata-sanitization policy failed or was bypassed: staff author, DMS title, or upstream XMP tags remain exposed.' : 'No residual /Info author or title fields detected.'),
          operationalNote: 'Indicates an unmodernized desktop legal publishing image (frequently paired with unpatched Adobe XMP 5.6).'
        });
      }
    }

    // -------------------------------------------------------------------------
    // 7. Structural PDF Exploit & Active Threat Surface (Universal across ALL PDFs!)
    // -------------------------------------------------------------------------
    const ap = (threats && threats.activePrimitives) || {};
    if (ap.jbig2Streams > 0) {
      pushRule({
        ruleId: 'STRUCT_JBIG2_DECODE', classification: 'STRUCTURAL_PDF_THREAT', scope: 'STRUCTURE',
        component: `/JBIG2Decode Image Streams (${ap.jbig2Streams})`, detectedVersion: `${ap.jbig2Streams} stream(s)`,
        evidenceSource: 'PDF Stream Dictionary', severity: 'HIGH', cvss: '9.8 (Class)',
        advisory: 'JBIG2 Zero-Click Decoder Attack Surface (FORCEDENTRY Class)',
        cves: ['CVE-2021-30860', 'CVE-2023-26369'],
        summary: 'PDF embeds JBIG2 compressed streams — historically targeted for zero-click memory corruption in Apple CoreGraphics, Xpdf, Poppler, and Adobe PDFium.',
        operationalNote: 'Inspect scanned attachments containing /JBIG2Decode inside isolated viewers.'
      });
    }
    if (ap.launchAction > 0) {
      pushRule({
        ruleId: 'STRUCT_LAUNCH_ACTION', classification: 'STRUCTURAL_PDF_THREAT', scope: 'STRUCTURE',
        component: `/Launch Action Trigger (${ap.launchAction})`, detectedVersion: '/Launch',
        evidenceSource: 'PDF Action Dictionary', severity: 'CRITICAL', cvss: '8.8',
        advisory: 'Embedded OS Command / Executable Launch Action',
        cves: ['CVE-2010-1240'],
        summary: 'PDF contains /Launch action directives capable of invoking external OS executables or shell commands when opened in permissive viewers.',
        operationalNote: 'Treat as high-risk active document payload; never open outside sandboxed read-only viewer.'
      });
    }
    if (ap.javascript > 0) {
      const autoExec = (ap.openAction || 0) + (ap.additionalActions || 0) > 0;
      pushRule({
        ruleId: 'STRUCT_EMBEDDED_JS', classification: 'STRUCTURAL_PDF_THREAT', scope: 'STRUCTURE',
        component: `Embedded PDF JavaScript (${ap.javascript} ref${ap.javascript > 1 ? 's' : ''})`,
        detectedVersion: autoExec ? '/JS + /OpenAction or /AA' : '/JS',
        evidenceSource: 'PDF Action / Names Tree',
        severity: autoExec ? 'CRITICAL' : 'HIGH',
        cvss: autoExec ? '8.8' : '6.5',
        advisory: autoExec ? 'Auto-Executing Embedded JavaScript Payload' : 'Active JavaScript Code in PDF',
        cves: ['CVE-2023-21608', 'CVE-2024-20731'],
        summary: autoExec
          ? 'PDF embeds JavaScript paired with /OpenAction or /AA automatic execution triggers.'
          : 'PDF embeds active JavaScript code inside document actions or form fields.',
        operationalNote: (threats.jsSnippets && threats.jsSnippets.length)
          ? `Extracted JS preview: ${threats.jsSnippets[0].slice(0, 140)}`
          : 'Disable PDF JavaScript execution in desktop viewers before inspection.'
      });
    }
    if (ap.xfaForms > 0) {
      pushRule({
        ruleId: 'STRUCT_XFA_FORMS', classification: 'STRUCTURAL_PDF_THREAT', scope: 'STRUCTURE',
        component: `Dynamic XFA XML Forms (${ap.xfaForms})`, detectedVersion: '/XFA',
        evidenceSource: 'AcroForm Dictionary', severity: 'MEDIUM', cvss: '6.8',
        advisory: 'Deprecated XML Forms Architecture (XXE & Parser Attack Surface)',
        cves: ['CVE-2017-9096', 'CVE-2023-27363'],
        summary: 'PDF embeds deprecated XFA XML forms, frequently exploited for XXE injection and AcroForm memory corruption.',
        operationalNote: 'XFA is deprecated in ISO 32000-2 (PDF 2.0).'
      });
    }
    if ((threats.uncPaths && threats.uncPaths.length > 0) || ap.gotoRemote > 0 || ap.submitForm > 0) {
      pushRule({
        ruleId: 'STRUCT_NTLM_EXFIL', classification: 'STRUCTURAL_PDF_THREAT', scope: 'STRUCTURE',
        component: 'Remote / SMB UNC Path Exfiltration Surface',
        detectedVersion: [(threats.uncPaths || [])[0], ap.gotoRemote ? '/GoToR' : '', ap.submitForm ? '/SubmitForm' : ''].filter(Boolean).join(' · '),
        evidenceSource: 'PDF Actions / Streams', severity: 'HIGH', cvss: '7.5',
        advisory: 'Windows SMB / NTLM Credential Leak & Remote Form Submission',
        cves: ['CVE-2018-4993'],
        summary: 'Document references SMB UNC paths (\\\\server\\share) or remote actions (/GoToR, /SubmitForm) that can leak Windows Net-NTLMv2 hashes or contact external servers.',
        operationalNote: (threats.uncPaths || []).length ? `Detected UNC path(s): ${threats.uncPaths.slice(0, 2).join(', ')}` : 'Audit all external form submission endpoints.'
      });
    }
    if (ap.richMedia3d > 0) {
      pushRule({
        ruleId: 'STRUCT_RICHMEDIA_3D', classification: 'STRUCTURAL_PDF_THREAT', scope: 'STRUCTURE',
        component: `RichMedia / 3D / U3D Annotations (${ap.richMedia3d})`, detectedVersion: '/RichMedia /U3D',
        evidenceSource: 'PDF Annotation Dictionary', severity: 'HIGH', cvss: '7.8',
        advisory: 'Legacy 3D / RichMedia Parser Attack Surface',
        cves: ['CVE-2023-26369'],
        summary: 'PDF contains embedded 3D/RichMedia streams — a common legacy exploit vector in desktop PDF readers.',
        operationalNote: 'Verify whether 3D objects are legitimately required.'
      });
    }

    // -------------------------------------------------------------------------
    // 8. Cryptographic Digital Signature Integrity & Shadow Attack Audit
    // -------------------------------------------------------------------------
    (signatures || []).forEach((sg) => {
      if (sg.digestStatus === 'DIGEST_MISMATCH_TAMPERED') {
        pushRule({
          ruleId: `SIG_TAMPERED_${sg.index}`, classification: 'CRYPTO_SIGNATURE_RISK', scope: 'SIGNATURE',
          component: `Signature #${sg.index} (${sg.signerName}) — DIGEST MISMATCH`,
          detectedVersion: `${sg.digestAlgorithm} mismatch`, evidenceSource: '/ByteRange vs CMS messageDigest',
          severity: 'CRITICAL', cvss: '9.1',
          advisory: 'Cryptographic Tampering: Signed Bytes Altered Post-Signature',
          cves: [],
          summary: `Computed ${sg.digestAlgorithm} over /ByteRange [${(sg.byteRange || []).join(' ')}] does NOT match the CMS SignerInfo messageDigest attribute.`,
          operationalNote: 'The signed PDF byte range has been modified or corrupted after signature creation.'
        });
      } else if (sg.trailingClassification === 'SUSPICIOUS_POST_SIGNATURE_MODIFICATION') {
        pushRule({
          ruleId: `SIG_SHADOW_APPEND_${sg.index}`, classification: 'CRYPTO_SIGNATURE_RISK', scope: 'SIGNATURE',
          component: `Signature #${sg.index} (${sg.signerName}) — Unsigned Trailing Modification`,
          detectedVersion: `+${sg.unsignedTrailingBytes} trailing bytes`, evidenceSource: '/ByteRange Coverage Check',
          severity: 'HIGH', cvss: '7.5',
          advisory: 'PDF Signature Shadow Attack / Post-Signature Incremental Edit',
          cves: ['CVE-2020-9592', 'CVE-2020-9596'],
          summary: `${sg.unsignedTrailingBytes.toLocaleString()} unsigned bytes containing page/content/annotation objects were appended after Signature #${sg.index}.`,
          operationalNote: 'Carve the signed revision via %%EOF Time-Travel to compare the document before vs. after signing.'
        });
      }
      if (/^(?:SHA-1|MD5)/i.test(sg.digestAlgorithm || '') || /^(?:SHA1|MD5)/i.test(sg.signatureAlgorithm || '')) {
        pushRule({
          ruleId: `SIG_WEAK_HASH_${sg.index}`, classification: 'CRYPTO_SIGNATURE_RISK', scope: 'SIGNATURE',
          component: `Signature #${sg.index} Uses Deprecated ${sg.digestAlgorithm || sg.signatureAlgorithm}`,
          detectedVersion: sg.digestAlgorithm || sg.signatureAlgorithm, evidenceSource: 'CMS SignerInfo / X.509 Cert',
          severity: 'MEDIUM', cvss: '5.3',
          advisory: 'Deprecated Cryptographic Digest Algorithm (Collision Risk)',
          cves: [],
          summary: 'Digital signature relies on cryptographically broken SHA-1 or MD5 digest algorithms instead of SHA-256/384/512.',
          operationalNote: 'Does not meet modern eIDAS / BSI TR-02102 cryptographic requirements.'
        });
      }
    });

    return findings;
  }

  // Layer F: Corporate DMS & Workstation OPSEC Leak Detector
  const DMS_REGEXES = [
    /^(.*?)\((\d{5,12})\.(\d{1,3})\)(?:\.[A-Za-z0-9]{2,5})?$/i,
    /^(.*?)\b(\d{4}-\d{4}-\d{4})\s*(?:v\.?|\.)(\d{1,3})\b/i,
    /^(.*?)(?:DOCS-)?#(\d{5,12})[-_ ]?v\.?(\d{1,3})\b/i
  ];

  function evaluateLayerFOpsec(layerB, rawTextSample) {
    const info = (layerB && layerB.info) || {};
    const xmp = (layerB && layerB.xmp) || {};
    const leaks = [];
    const seen = new Set();

    const add = (kind, severity, source, value, detail, extra = {}) => {
      const k = `${kind}::${value}`;
      if (!value || seen.has(k)) return;
      seen.add(k);
      leaks.push({ kind, severity, source, value, detail, ...extra });
    };

    const authors = [];
    if (info.author) authors.push(['/Info /Author', info.author]);
    (xmp.dcCreators || []).forEach(c => authors.push(['XMP <dc:creator>', c]));

    for (const [src, rawAuth] of authors) {
      const a = String(rawAuth).trim();
      if (!a) continue;
      const isHandle =
        /^[A-Za-z0-9_.-]+\\[A-Za-z0-9_.-]+$/.test(a) ||
        /^[A-Z]\.[A-Za-z-]{2,}$/.test(a) ||
        /^[a-z]{1,3}\.[a-z0-9_-]{2,}$/.test(a) ||
        /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(a);
      add(
        isHandle ? 'STAFF_AUTHOR_ACCOUNT' : 'UNSCRUBBED_AUTHOR_IDENTITY',
        isHandle ? 'HIGH' : 'MEDIUM',
        src,
        a,
        isHandle
          ? 'Internal Windows / Active Directory or staff account handle exposed in document metadata.'
          : 'Unscrubbed author name retained in published PDF container.'
      );
    }

    const titles = [];
    if (info.title) titles.push(['/Info /Title', info.title]);
    if (xmp.dcTitle) titles.push(['XMP <dc:title>', xmp.dcTitle]);

    for (const [src, rawTitle] of titles) {
      const t = String(rawTitle).trim();
      if (!t) continue;
      let matchedDms = false;
      for (const rx of DMS_REGEXES) {
        const m = t.match(rx);
        if (m) {
          matchedDms = true;
          const docId = m[2];
          const rev = parseInt(m[3], 10);
          add(
            'DMS_DOCUMENT_REVISION_LEAK',
            'HIGH',
            src,
            t,
            `Internal Legal DMS title exposes Document ID '${docId}' at revision '.${rev}'.` +
              (rev === 1
                ? " Revision '.1' indicates an initial draft exported with zero subsequent partner revision cycles logged in DMS."
                : ''),
            { dmsDocumentId: docId, dmsRevision: rev, isInitialRevisionOne: rev === 1 }
          );
          break;
        }
      }
      if (!matchedDms && /^microsoft word\s*-/i.test(t)) {
        add('SPOOL_FILENAME_TITLE_LEAK', 'MEDIUM', src, t, 'Unscrubbed Microsoft Word print/export spool filename retained in /Title.');
      }
    }

    const blob = [
      info.title,
      info.subject,
      info.keywords,
      xmp.rawXml,
      xmp.derivedFrom && xmp.derivedFrom.filePath,
      rawTextSample || ''
    ].filter(Boolean).join('\n');

    const winRe = /\b([A-Za-z]:\\(?:[^\\/:*?"<>|\r\n\x00-\x1f]{1,64}\\)+[^\\/:*?"<>|\r\n\x00-\x1f)]{2,96})/g;
    let m;
    while ((m = winRe.exec(blob)) !== null) {
      add('LOCAL_WORKSTATION_PATH', 'HIGH', 'Metadata / Object Strings', m[1].replace(/[',;\]">]+$/, ''), 'Local Windows workstation drive path leaked in container.');
    }

    const uncRe = /(\\\\[A-Za-z0-9._-]{2,48}\\[A-Za-z0-9$._-]{2,48}(?:\\[^\\/:*?"<>|\r\n\x00-\x1f\s)]{1,80})+)/g;
    while ((m = uncRe.exec(blob)) !== null) {
      add('UNC_NETWORK_SHARE_PATH', 'HIGH', 'Metadata / Object Strings', m[1].replace(/[',;\]">]+$/, ''), 'Internal SMB/UNC corporate network share path leaked.');
    }

    return leaks;
  }

  // Layer G: Multi-File Case Bundle Cross-Correlation
  function extractUuidHex(rawId) {
    if (!rawId) return null;
    const clean = String(rawId).trim().replace(/^(?:urn:)?uuid:/i, '').replace(/[^0-9a-fA-F]/g, '').toLowerCase();
    return clean.length >= 16 ? clean : null;
  }

  function correlateBundle(reports) {
    if (!reports || !reports.length) {
      return { fileCount: reports ? reports.length : 0, alerts: [], timeline: [] };
    }

    const alerts = [];
    const uuidItems = [];

    for (const r of reports) {
      const docId = r.layerB.xmp.documentId;
      const hex = extractUuidHex(docId);
      if (hex) uuidItems.push({ fileName: r.fileName, rawId: docId, hex });
    }

    // 1. 16-bit UUID Session Prefix Match (1 / 65,536 ~= 0.0015%)
    for (let i = 0; i < uuidItems.length; i++) {
      for (let j = i + 1; j < uuidItems.length; j++) {
        const a = uuidItems[i];
        const b = uuidItems[j];
        if (a.hex.slice(0, 4) === b.hex.slice(0, 4)) {
          let nibbles = 0;
          while (nibbles < a.hex.length && a.hex[nibbles] === b.hex[nibbles]) nibbles++;
          alerts.push({
            code: 'UUID_SESSION_PREFIX_CORRELATION',
            severity: 'HIGH',
            files: [a.fileName, b.fileName],
            sharedPrefix: `uuid:${a.hex.slice(0, 4)}...`,
            matchedHexChars: nibbles,
            probabilityDisplay: '1 / 65,536 (0.0015%)',
            detail: `'${a.fileName}' (${a.rawId}) and '${b.fileName}' (${b.rawId}) share the leading 16-bit XMP DocumentID prefix 'uuid:${a.hex.slice(0, 4)}...' (uniform-random coincidence probability 1 / 65,536 = 0.0015%).`
          });
        }
      }
    }

    // 2. Shared Root XMP Binary Footprint across differing /Producer tools
    const xmptkMap = new Map();
    for (const r of reports) {
      const tk = r.layerB.xmp.xmptk;
      if (!tk) continue;
      if (!xmptkMap.has(tk)) xmptkMap.set(tk, []);
      xmptkMap.get(tk).push({
        fileName: r.fileName,
        producer: r.layerB.info.producer || r.layerB.xmp.producer || 'Unspecified'
      });
    }
    for (const [tk, list] of xmptkMap.entries()) {
      if (list.length >= 2) {
        const producers = Array.from(new Set(list.map(x => x.producer)));
        alerts.push({
          code: 'SHARED_XMP_BINARY_FOOTPRINT',
          severity: producers.length > 1 ? 'HIGH' : 'MEDIUM',
          files: list.map(x => x.fileName),
          xmptk: tk,
          producers,
          detail: `${list.length} files share identical raw XMP toolkit build '${tk}'` +
            (producers.length > 1
              ? ` despite differing /Producer headers (${producers.join(' vs. ')}).`
              : ', confirming a shared XMP SDK runtime.')
        });
      }
    }

    // 3. Shared Signer X.509 Certificate Fingerprint or Trailer /ID[0] Birth Fingerprint
    const sigCertMap = new Map();
    const id0Map = new Map();
    for (const r of reports) {
      (r.signatures || []).forEach(sg => {
        if (sg.certFingerprintSha256) {
          const k = sg.certFingerprintSha256;
          if (!sigCertMap.has(k)) sigCertMap.set(k, { signer: sg.signerName, files: [] });
          if (!sigCertMap.get(k).files.includes(r.fileName)) sigCertMap.get(k).files.push(r.fileName);
        }
      });
      if (r.layerA && r.layerA.latestTrailerId && r.layerA.latestTrailerId.birthId) {
        const bId = r.layerA.latestTrailerId.birthId;
        if (!id0Map.has(bId)) id0Map.set(bId, []);
        id0Map.get(bId).push(r.fileName);
      }
    }
    for (const [fp, entry] of sigCertMap.entries()) {
      if (entry.files.length >= 2) {
        alerts.push({
          code: 'SHARED_SIGNER_CERTIFICATE',
          severity: 'MEDIUM',
          files: entry.files,
          detail: `Signed with identical X.509 certificate (${entry.signer}, SHA-256 ${fp.slice(0, 14)}…) across: ${entry.files.join(', ')}.`
        });
      }
    }
    for (const [bId, files] of id0Map.entries()) {
      if (files.length >= 2) {
        alerts.push({
          code: 'SHARED_TRAILER_BIRTH_ID',
          severity: 'HIGH',
          files,
          detail: `Identical trailer /ID[0] origin fingerprint '${bId}' proves derived lineage across: ${files.join(', ')}.`
        });
      }
    }

    // 4. Unified Chronological Build Timeline & Sequential Assembly Gap
    const timeline = [];
    for (const r of reports) {
      const cTs = r.layerB.info.creationDate || r.layerB.xmp.createDateParsed;
      const mTs = r.layerB.info.modDate || r.layerB.xmp.modifyDateParsed;
      const prod = r.layerB.info.producer || r.layerB.xmp.producer || 'Unknown';
      const author = r.layerB.info.author || (r.layerB.xmp.dcCreators && r.layerB.xmp.dcCreators[0]) || null;
      if (cTs) {
        timeline.push({
          fileName: r.fileName,
          event: 'CreateDate',
          isoUtc: cTs.isoUtc,
          display: cTs.display,
          epochSec: cTs.epochSec,
          producer: prod,
          author
        });
      }
      if (mTs) {
        timeline.push({
          fileName: r.fileName,
          event: 'ModifyDate',
          isoUtc: mTs.isoUtc,
          display: mTs.display,
          epochSec: mTs.epochSec,
          producer: prod,
          author
        });
      }
    }
    timeline.sort((a, b) => a.epochSec - b.epochSec || a.event.localeCompare(b.event));

    for (let i = 1; i < timeline.length; i++) {
      const prev = timeline[i - 1];
      const curr = timeline[i];
      if (prev.fileName !== curr.fileName) {
        const gap = curr.epochSec - prev.epochSec;
        if (gap >= 0 && gap <= 1800) {
          alerts.push({
            code: 'TIGHT_CROSS_FILE_ASSEMBLY_SEQUENCE',
            severity: 'MEDIUM',
            files: [prev.fileName, curr.fileName],
            gapSeconds: gap,
            detail: `'${curr.fileName}' (${curr.event}) occurred ${gap}s after '${prev.fileName}' (${prev.event}).`
          });
        }
      }
    }

    return { fileCount: reports.length, alerts, timeline };
  }

  global.PDFWitnessRules = {
    RULE_PRIMARY_SOURCES,
    evaluateLayerECves,
    evaluateLayerFOpsec,
    correlateBundle
  };
})(typeof window !== 'undefined' ? window : globalThis);
