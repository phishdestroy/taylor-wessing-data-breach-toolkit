/*
 * PDFWitness Dual PDF Output & Evidentiary Report Pipelines:
 *   - Action A (`buildUnmaskedInspectionBytes`): Forensic Inspection Only - neutralizes opaque dark vector
 *     fills across page /Contents and nested /Subtype /Form XObjects, expands CropBox to MediaBox,
 *     and reveals 3 Tr / white-on-white text.
 *   - Action B (`buildTrueDestructiveSanitizedPdf`): Safe Distribution Copy - rasterizes masked/affected
 *     pages at crisp 200 DPI with burned opaque masks, rebuilds a zero-metadata pdf-lib container
 *     (purging /Info, raw XMP, /PieceInfo, /Thumb, and %%EOF history), and runs an automatic post-build
 *     PDF.js self-verification pass certifying 0 leaked characters before download.
 *   - Printable Evidentiary Court Brief generator (respecting GDPR Privacy-Safe Masking).
 */
(function (global) {
  'use strict';

  function bytesToLatin1(bytes) {
    const CHUNK = 32768;
    const parts = [];
    for (let i = 0; i < bytes.length; i += CHUNK) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + CHUNK, bytes.length))));
    }
    return parts.join('');
  }

  function latin1ToBytes(str) {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
    return out;
  }

  function neutralizeDarkVectorFillsInStream(streamText) {
    let count = 0;

    // 1. Flip invisible 3 Tr -> visible crimson ink
    let out = streamText.replace(/\b3(\s+)Tr\b/g, (_, ws) => {
      count++;
      return `0${ws}Tr 0.78 0.12 0.23 rg`;
    });

    // 2. Reveal near-white text fills inside BT..ET blocks
    out = out.replace(/\bBT\b[\s\S]*?\bET\b/g, (blk) => {
      let b2 = blk.replace(/\b(?:0\.9[89]\d*|1(?:\.0+)?)\s+(?:0\.9[89]\d*|1(?:\.0+)?)\s+(?:0\.9[89]\d*|1(?:\.0+)?)(\s+)rg\b/g, (_, ws) => {
        count++;
        return `0.78 0.12 0.23${ws}rg`;
      });
      b2 = b2.replace(/\b(?:0\.9[89]\d*|1(?:\.0+)?)(\s+)g\b/g, (_, ws) => {
        count++;
        return `0.78 0.12 0.23${ws}rg`;
      });
      return b2;
    });

    // 3. Tokenize and convert dark opaque path fills (f/F/b/B) -> n / S, and reveal white ink set prior to BT
    const tokenRe = /(?:\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>|\/[^\s()<>[\]{}/%]+|%[^\r\n]*|\[|\]|[+-]?(?:\d+\.?\d*|\.\d+)|[A-Za-z*'"]+|\s+)/g;
    const tokens = out.match(tokenRe);
    if (!tokens) return { text: out, count };

    const stack = [];
    let fillLum = 0.0;
    let fillNearWhite = false;
    let inText = false;
    let hasPath = false;
    const nums = [];

    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (/^\s+$/.test(tok) || tok.startsWith('%')) continue;
      if (/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(tok)) {
        nums.push(parseFloat(tok));
        if (nums.length > 8) nums.shift();
        continue;
      }
      if (tok.startsWith('/') || tok.startsWith('(') || tok.startsWith('<') || tok === '[' || tok === ']') {
        nums.length = 0;
        continue;
      }

      if (tok === 'q') stack.push({ fillLum, fillNearWhite });
      else if (tok === 'Q') {
        if (stack.length) {
          const prev = stack.pop();
          fillLum = prev.fillLum;
          fillNearWhite = prev.fillNearWhite;
        }
        hasPath = false;
      } else if (tok === 'BT') {
        inText = true;
        if (fillNearWhite) {
          tokens[i] = 'BT 0.78 0.12 0.23 rg';
          count++;
        }
      } else if (tok === 'ET') {
        inText = false;
      } else if (tok === 'g' && nums.length >= 1) {
        const g = nums[nums.length - 1];
        fillLum = g;
        fillNearWhite = g >= 0.97;
      } else if ((tok === 'rg' || tok === 'sc' || tok === 'scn') && nums.length >= 3) {
        const r = nums[nums.length - 3], g = nums[nums.length - 2], b = nums[nums.length - 1];
        fillLum = Math.max(r, g, b);
        fillNearWhite = Math.min(r, g, b) >= 0.97;
      } else if (tok === 'k' && nums.length >= 4) {
        const c = nums[nums.length - 4], m = nums[nums.length - 3], y = nums[nums.length - 2], k = nums[nums.length - 1];
        const r = (1 - c) * (1 - k), g = (1 - m) * (1 - k), b = (1 - y) * (1 - k);
        fillLum = Math.max(r, g, b);
        fillNearWhite = Math.min(r, g, b) >= 0.97;
      } else if (['re', 'm', 'l', 'c', 'v', 'y', 'h'].includes(tok)) {
        if (!inText) hasPath = true;
      } else if (['f', 'F', 'f*', 'b', 'B', 'b*', 'B*'].includes(tok)) {
        if (!inText && hasPath && fillLum <= 0.22) {
          tokens[i] = (tok[0] === 'b' || tok[0] === 'B') ? 'S' : 'n';
          count++;
        }
        hasPath = false;
      } else if (tok === 'S' || tok === 's' || tok === 'n') {
        hasPath = false;
      }
      nums.length = 0;
    }

    return { text: count > 0 ? tokens.join('') : out, count };
  }

  // Action A: Forensic Inspection Copy (Exposes Hidden Text)
  async function buildUnmaskedInspectionBytes(rawPdfBytes, options = {}) {
    const expandCrop = options.expandCrop !== false;
    const { PDFDocument, PDFName, PDFDict, decodePDFRawStream } = PDFLib;
    const doc = await PDFDocument.load(rawPdfBytes, { ignoreEncryption: true, updateMetadata: false });
    const ctx = doc.context;

    let streamsModified = 0;
    let opsNeutralized = 0;

    if (expandCrop) {
      for (const p of doc.getPages()) {
        const mb = p.getMediaBox();
        p.setCropBox(mb.x, mb.y, mb.width, mb.height);
        p.node.delete(PDFName.of('TrimBox'));
      }
    }

    // Remove dark overlay annotations (/Redact, dark /Square)
    for (const p of doc.getPages()) {
      const annots = ctx.lookup(p.node.get(PDFName.of('Annots')));
      if (annots && typeof annots.asArray === 'function') {
        const kept = [];
        for (const aRef of annots.asArray()) {
          const ao = ctx.lookup(aRef);
          if (ao instanceof PDFDict) {
            const sub = ao.get(PDFName.of('Subtype'));
            const sStr = sub ? sub.toString() : '';
            if (sStr === '/Redact' || sStr === '/Square') continue;
          }
          kept.push(aRef);
        }
        p.node.set(PDFName.of('Annots'), ctx.obj(kept));
      }
    }

    // Rewrite page /Contents AND nested /Subtype /Form XObject streams
    for (const [ref, obj] of ctx.enumerateIndirectObjects()) {
      if (!obj || typeof obj.getContents !== 'function' || !obj.dict) continue;
      const tVal = obj.dict.get(PDFName.of('Type'));
      const sVal = obj.dict.get(PDFName.of('Subtype'));
      const tStr = tVal ? tVal.toString() : '';
      const sStr = sVal ? sVal.toString() : '';
      if (tStr === '/Font' || tStr === '/Metadata' || sStr === '/Image' || sStr === '/XML') continue;

      try {
        const raw = decodePDFRawStream(obj).decode();
        const txt = bytesToLatin1(raw);
        const res = neutralizeDarkVectorFillsInStream(txt);
        if (res.count > 0) {
          const newBytes = latin1ToBytes(res.text);
          if (sStr === '/Form') {
            const formStream = ctx.flateStream(newBytes, {
              Type: 'XObject',
              Subtype: 'Form',
              BBox: obj.dict.get(PDFName.of('BBox')) || [0, 0, 595.28, 841.89]
            });
            const origRes = obj.dict.get(PDFName.of('Resources'));
            const origMat = obj.dict.get(PDFName.of('Matrix'));
            if (origRes) formStream.dict.set(PDFName.of('Resources'), origRes);
            if (origMat) formStream.dict.set(PDFName.of('Matrix'), origMat);
            ctx.assign(ref, formStream);
          } else {
            ctx.assign(ref, ctx.flateStream(newBytes));
          }
          streamsModified++;
          opsNeutralized += res.count;
        }
      } catch (_) {}
    }

    const bytes = await doc.save({ useObjectStreams: false });
    return { bytes, streamsModified, opsNeutralized };
  }

  function dataUrlToUint8Array(dataUrl) {
    const base64 = dataUrl.split(',')[1];
    const bin = atob(base64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  // Action B: True Destructive Redact & Full Metadata Scrub (200 DPI Bitmap Rebuild + Automatic Self-Verification)
  async function buildTrueDestructiveSanitizedPdf(report, onProgress) {
    const { PDFDocument, PDFName } = PDFLib;
    const pdfProxy = report.pdfProxy || await global.PDFWitnessEngine.openPdfJsDocument(report.rawBytes);
    const srcDoc = await PDFDocument.load(report.rawBytes, { ignoreEncryption: true, updateMetadata: false });
    const outDoc = await PDFDocument.create();

    const numPages = report.layerD.pageCount;
    const masksByPage = new Map();
    for (const m of report.layerD.masks) {
      if (!masksByPage.has(m.page)) masksByPage.set(m.page, []);
      masksByPage.get(m.page).push(m.rect);
    }

    const dpiScale = 200 / 72; // Crisp 200 DPI print-grade rasterization on redacted/affected pages
    let rasterizedPageCount = 0;

    for (let p = 1; p <= numPages; p++) {
      if (onProgress) onProgress({ stage: 'rasterizing', current: p, total: numPages });
      const pSummary = report.layerD.pages[p - 1];
      const pageMasks = masksByPage.get(p) || [];
      const needsDestructiveRaster =
        pageMasks.length > 0 ||
        pSummary.hiddenVectorCount > 0 ||
        pSummary.offCropWordCount > 0 ||
        pSummary.isCropped;

      if (needsDestructiveRaster) {
        const jsPage = await pdfProxy.getPage(p);
        const vp1 = jsPage.getViewport({ scale: 1.0 });
        const vpHi = jsPage.getViewport({ scale: dpiScale });

        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(vpHi.width));
        canvas.height = Math.max(1, Math.round(vpHi.height));
        const ctx2d = canvas.getContext('2d', { alpha: false });
        ctx2d.fillStyle = '#ffffff';
        ctx2d.fillRect(0, 0, canvas.width, canvas.height);

        await jsPage.render({ canvasContext: ctx2d, viewport: vpHi }).promise;

        // Burn opaque black fills over every detected visual mask rectangle directly onto bitmap pixels
        ctx2d.fillStyle = '#000000';
        for (const mr of pageMasks) {
          const rectVp = vpHi.convertToViewportRectangle(mr);
          const x0 = Math.min(rectVp[0], rectVp[2]);
          const y0 = Math.min(rectVp[1], rectVp[3]);
          const w = Math.abs(rectVp[2] - rectVp[0]);
          const h = Math.abs(rectVp[3] - rectVp[1]);
          ctx2d.fillRect(Math.floor(x0), Math.floor(y0), Math.ceil(w), Math.ceil(h));
        }

        const pngBytes = dataUrlToUint8Array(canvas.toDataURL('image/png'));
        const pngImg = await outDoc.embedPng(pngBytes);
        const outPage = outDoc.addPage([vp1.width, vp1.height]);
        outPage.drawImage(pngImg, { x: 0, y: 0, width: vp1.width, height: vp1.height });
        rasterizedPageCount++;
      } else {
        // Unmasked clean page: copy page into fresh zero-metadata container and strip annotations/PieceInfo/Thumb/UID
        const [copied] = await outDoc.copyPages(srcDoc, [p - 1]);
        copied.node.delete(PDFName.of('Annots'));
        copied.node.delete(PDFName.of('PieceInfo'));
        copied.node.delete(PDFName.of('Thumb'));
        copied.node.delete(PDFName.of('UID'));
        copied.node.delete(PDFName.of('AA'));
        outDoc.addPage(copied);
      }

      if (p % 5 === 0) {
        await new Promise(r => setTimeout(r, 0));
      }
    }

    // Explicitly purge all /Info & Catalog /Metadata XMP fields on outDoc
    outDoc.setTitle('');
    outDoc.setAuthor('');
    outDoc.setSubject('');
    outDoc.setKeywords([]);
    outDoc.setCreator('');
    outDoc.setProducer('');
    outDoc.catalog.delete(PDFName.of('Metadata'));
    outDoc.catalog.delete(PDFName.of('PieceInfo'));
    outDoc.catalog.delete(PDFName.of('OpenAction'));
    outDoc.catalog.delete(PDFName.of('AA'));

    const cleanBytes = await outDoc.save({ useObjectStreams: false, updateMetadata: false });

    // Automatic Post-Build Self-Verification Audit via PDF.js + 7-Layer Engine
    if (onProgress) onProgress({ stage: 'verifying', current: numPages, total: numPages });
    const postAudit = await global.PDFWitnessEngine.auditPdfBytes(
      cleanBytes,
      report.fileName.replace(/\.pdf$/i, '') + '.sanitized.pdf',
      { keepPdfProxy: false }
    );

    const passed =
      postAudit.summary.leakedChars === 0 &&
      postAudit.summary.croppedMarginLeaks === 0 &&
      postAudit.summary.hiddenTextVectors === 0 &&
      postAudit.summary.opsecLeakCount === 0;

    if (!passed) {
      throw new Error(
        `Self-verification failed: leakedChars=${postAudit.summary.leakedChars}, opsec=${postAudit.summary.opsecLeakCount}`
      );
    }

    return {
      bytes: cleanBytes,
      rasterizedPageCount,
      outputSha256: postAudit.summary.sha256,
      postAuditSummary: postAudit.summary,
      verifiedZeroLeaks: true
    };
  }

  function escapeHtml(s) {
    return String(s === null || s === undefined ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // Generate Printable Evidentiary Court / DPA Dossier HTML (respecting GDPR Privacy-Safe Masking)
  function buildPrintableDossierHtml(reports, bundleCorrelation, gdprMask = false) {
    const maskFn = (txt) => global.PDFWitnessEngine.maskGdprPreview(txt, gdprMask);
    const nowIso = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';

    const corrHtml = (bundleCorrelation && bundleCorrelation.alerts && bundleCorrelation.alerts.length)
      ? `<section class="card">
          <h2>Multi-File Case Bundle Cross-Correlation (${reports.length} PDFs)</h2>
          <ul>
            ${bundleCorrelation.alerts.map(a => `<li><strong>[${escapeHtml(a.severity)}] ${escapeHtml(a.code)}:</strong> ${escapeHtml(a.detail)}</li>`).join('')}
          </ul>
        </section>`
      : '';

    const filesHtml = reports.map((rep, idx) => {
      const s = rep.summary;
      const maskRows = rep.layerD.masks.map(m => `
        <tr>
          <td>${m.page}</td>
          <td><span class="pill ${m.classification === 'FAKE_LEAKING_OVERLAY' ? 'crimson' : 'emerald'}">${escapeHtml(m.classification)}</span><br><small>${escapeHtml(m.source)}</small></td>
          <td class="mono">[${m.rect.join(', ')}]</td>
          <td class="mono">${m.charCount} ch / ${m.wordCount} w</td>
          <td class="mono">${m.charCount > 0 ? escapeHtml(maskFn(m.rawText)) : 'No text found'}</td>
        </tr>`).join('');

      const cveRows = rep.layerE.map(c => `
        <div class="subcard">
          <div><strong>[${escapeHtml(c.severity)} · ${escapeHtml(c.classification)}]</strong> ${escapeHtml(c.component)} — <span class="mono">${escapeHtml(c.detectedVersion)}</span></div>
          <div><strong>Advisory:</strong> ${escapeHtml(c.advisory)} ${c.cves.length ? '· <span class="mono">' + escapeHtml(c.cves.join(', ')) + '</span>' : ''}</div>
          <div>${escapeHtml(c.summary)} <em>${escapeHtml(c.operationalNote)}</em></div>
        </div>`).join('') || '<p class="muted">No vulnerable or EOL SDK signatures matched.</p>';

      const opsecRows = rep.layerF.map(o => `
        <li><strong>[${escapeHtml(o.severity)}] ${escapeHtml(o.kind)}</strong> (${escapeHtml(o.source)}): <span class="mono">${escapeHtml(o.value)}</span> — ${escapeHtml(o.detail)}</li>
      `).join('');

      const sigRows = (rep.signatures || []).map(sg => `
        <div class="subcard" style="border-left-color:${sg.digestStatus === 'DIGEST_MISMATCH_TAMPERED' ? '#c81e3a' : '#0f766e'};">
          <div><strong>Signature #${sg.index}: ${escapeHtml(sg.signerName)}</strong> · <span class="pill ${sg.digestStatus === 'DIGEST_MATCH_FULL_FILE' ? 'emerald' : 'amber'}">${escapeHtml(sg.digestStatus)}</span>${sg.isEidasQualified ? ' <span class="pill emerald">eIDAS QES</span>' : ''}</div>
          <div class="mono">Org: ${escapeHtml(sg.organization || '—')} · CA: ${escapeHtml(sg.issuerCN || '—')} · App (/Prop_Build): ${escapeHtml(sg.signingSoftware || sg.filter || '—')} · Time: ${escapeHtml((sg.tsaTimestamp && sg.tsaTimestamp.genTime) || sg.signingTimeCms || sg.signingTimeDict || '—')}</div>
          ${sg.certFingerprintSha256 ? `<div class="mono">Cert SHA-256: ${escapeHtml(sg.certFingerprintSha256)}</div>` : ''}
        </div>`).join('');

      const swRows = (rep.layerB.softwareInventory || []).map(sw => `
        <tr><td><strong>${escapeHtml(sw.role)}</strong></td><td class="mono">${escapeHtml(sw.name)}</td><td class="mono">${escapeHtml(sw.source)}</td></tr>
      `).join('');

      const provChain = ((rep.provenanceGraph && rep.provenanceGraph.nodes) || [])
        .map(n => `<span class="pill ${n.status === 'critical' ? 'crimson' : (n.status === 'ok' ? 'emerald' : 'amber')}">${escapeHtml(n.stage)}: ${escapeHtml(n.title)}</span>`)
        .join(' &rarr; ');

      return `
      <section class="card">
        <div class="file-head">
          <h2>Exhibit ${idx + 1}: ${escapeHtml(rep.fileName)}</h2>
          <span class="pill ${rep.verdict === 'CRITICAL_REDACTION_FAILURE' ? 'crimson' : (rep.verdict === 'CLEAN' ? 'emerald' : 'amber')}">${escapeHtml(rep.verdict)}</span>
        </div>
        <p class="mono">SHA-256: ${escapeHtml(s.sha256)} · Pages: ${s.pageCount} · %%EOF Revisions: ${s.eofCount} · Signatures: ${s.signatureCount || 0} · Software Detected: ${s.softwareCount || 0} · Create->Mod Delta: ${rep.layerB.creationToModSeconds !== null ? rep.layerB.creationToModSeconds + 's' : 'N/A'}</p>
        ${provChain ? `<h3>Artifact &amp; Provenance Lifecycle Chain</h3><p style="line-height:2;">${provChain}</p>` : ''}
        <div class="kpi-grid">
          <div><strong>Fake Leaking Masks</strong><span>${s.fakeLeakingMasks} (${s.leakedChars} chars / ${s.leakedWords} words)</span></div>
          <div><strong>Masks without extractable text</strong><span>${s.trueDestructiveMasks} (0 glyphs)</span></div>
          <div><strong>Two-Hand Mixed / Box-over-Box</strong><span>${s.isTwoHandMixed ? 'YES' : 'NO'} (${s.boxOverBoxCollisions} collisions)</span></div>
          <div><strong>Signatures / CVEs / OPSEC</strong><span>${s.signatureCount || 0} sig · ${s.cveAndEolCount} CVE · ${s.opsecLeakCount} OPSEC</span></div>
        </div>

        ${sigRows ? `<h3>Digital Signatures, X.509 Certificates &amp; eIDAS Verification</h3>${sigRows}` : ''}
        ${swRows ? `<h3>Detected Software Toolchain Inventory</h3><table><thead><tr><th>Role</th><th>Software / Build</th><th>Evidence Source</th></tr></thead><tbody>${swRows}</tbody></table>` : ''}

        <h3>Verified CVE, Structural Threat &amp; EOL SDK Findings</h3>
        ${cveRows}

        ${opsecRows ? `<h3>Corporate DMS & Workstation OPSEC Findings</h3><ul>${opsecRows}</ul>` : ''}

        <p>Created · ${escapeHtml(rep.layerB.info.creationDateRaw || rep.layerB.xmp.createDate || '—')} · Modified · ${escapeHtml(rep.layerB.info.modDateRaw || rep.layerB.xmp.modifyDate || '—')} · Audited · ${escapeHtml(rep.auditedAt)}</p>
        <h3>Extracted artifacts</h3>
        ${global.PDFWitnessEngine.collectArtifacts(rep, gdprMask).map(a =>
          `<p style="overflow-wrap:anywhere"><b>p. ${a.page} · ${escapeHtml(a.source)}</b><br>${escapeHtml(a.text)}</p>`).join('')}
        <h3>Visual Redaction & Layer Coordinate Table</h3>
        <table>
          <thead><tr><th>Pg</th><th>Classification</th><th>BBox (pt)</th><th>Volume</th><th>Preview (GDPR Safe Masking: ${gdprMask ? 'ON' : 'OFF'})</th></tr></thead>
          <tbody>${maskRows || '<tr><td colspan="5">No visual masks detected.</td></tr>'}</tbody>
        </table>
      </section>`;
    }).join('');

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PDFWitness Evidentiary Forensic Dossier</title>
<style>
  body { font-family: "Segoe UI", system-ui, -apple-system, sans-serif; color: #142135; background: #f7f8fa; margin: 0; padding: 28px; line-height: 1.5; }
  .wrap { max-width: 1080px; margin: 0 auto; }
  header { background: #0b1120; color: #eef3ff; padding: 22px 26px; border-radius: 10px; margin-bottom: 20px; }
  header h1 { margin: 0 0 6px; font-size: 21px; letter-spacing: -0.02em; }
  header p { margin: 0; color: #a7b6d0; font-size: 13px; }
  .card { background: #ffffff; border: 1px solid #dce2eb; border-radius: 10px; padding: 20px 24px; margin-bottom: 18px; break-inside: avoid; }
  .file-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
  h2 { font-size: 17px; margin: 0 0 8px; }
  h3 { font-size: 14px; margin: 18px 0 8px; border-bottom: 1px solid #dce2eb; padding-bottom: 4px; }
  .mono { font-family: "Cascadia Code", Consolas, monospace; font-size: 12px; word-break: break-all; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 12px 0; }
  .kpi-grid > div { background: #f7f8fa; border: 1px solid #dce2eb; border-radius: 8px; padding: 10px; font-size: 12px; }
  .kpi-grid strong { display: block; color: #566277; margin-bottom: 3px; }
  .kpi-grid span { font-weight: 650; font-size: 14px; }
  .subcard { background: #f7f8fa; border-left: 3px solid #c81e3a; padding: 10px 12px; margin-bottom: 8px; font-size: 12.5px; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 650; }
  .pill.crimson { background: #fde8ec; color: #c81e3a; }
  .pill.amber { background: #fef3c7; color: #b45309; }
  .pill.emerald { background: #ccfbf1; color: #0f766e; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border-bottom: 1px solid #dce2eb; text-align: left; padding: 7px 8px; vertical-align: top; }
  th { background: #f7f8fa; font-weight: 650; color: #566277; }
  @media print { body { background: #fff; padding: 0; } .no-print { display: none; } }
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <h1>PDFWitness · Digital Evidence & Redaction Forensics Dossier</h1>
      <p>Generated ${escapeHtml(nowIso)} · 100% Local Offline Inspection · GDPR Privacy-Safe Masking: ${gdprMask ? 'ENABLED (ON)' : 'DISABLED (LOCAL AUTHORIZED VIEW)'}</p>
    </header>
    <p class="no-print"><button onclick="window.print()" style="padding:8px 16px;background:#245ce5;color:#fff;border:0;border-radius:6px;font-weight:600;cursor:pointer;">Print / Save as PDF</button></p>
    ${corrHtml}
    ${filesHtml}
  </div>
</body>
</html>`;
  }

  async function buildUncroppedOnlyBytes(rawPdfBytes) {
    const { PDFDocument, PDFName } = PDFLib;
    const doc = await PDFDocument.load(rawPdfBytes, { ignoreEncryption: true, updateMetadata: false });
    for (const p of doc.getPages()) {
      const mb = p.getMediaBox();
      p.setCropBox(mb.x, mb.y, mb.width, mb.height);
      p.node.delete(PDFName.of('TrimBox'));
    }
    return await doc.save({ useObjectStreams: false });
  }

  global.PDFWitnessRemediate = {
    buildUncroppedOnlyBytes,
    buildUnmaskedInspectionBytes,
    buildTrueDestructiveSanitizedPdf,
    buildPrintableDossierHtml
  };
})(window);
