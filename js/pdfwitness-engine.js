/*
 * PDFWitness Client-Side 7-Layer PDF Forensic Engine.
 * Runs 100% in local browser memory using PDF.js, pdf-lib, and WebCrypto (with pure-JS SHA-256 fallback for file://).
 * Audits every single page (zero 100-page truncation) using chunked async yielding every 15 pages.
 */
(function (global) {
  'use strict';

  const VERSION = '2.0.0';

  function maskGdprPreview(text, enabled = false) {
    const raw = String(text || '');
    const cleaned = raw.replace(/\s+/g, ' ').trim();
    if (!cleaned) return '';
    if (!enabled) return raw.trim();
    const words = cleaned.split(' ').length;
    const chars = countNonSpaceChars(cleaned);
    return `[REDACTED · ${words}w · ${chars}c]`;
  }

  function countNonSpaceChars(text) {
    return String(text || '').replace(/\s+/g, '').length;
  }

  function countWords(text) {
    const cleaned = String(text || '').replace(/\s+/g, ' ').trim();
    return cleaned ? cleaned.split(' ').length : 0;
  }

  function sha256PureJS(bytes) {
    const K = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const len = bytes.length;
    const bitHi = Math.floor((len * 8) / 0x100000000);
    const bitLo = (len * 8) >>> 0;
    const padLen = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(bytes);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, bitHi, false);
    dv.setUint32(padLen - 4, bitLo, false);
    const W = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7].map(v => v.toString(16).padStart(8, '0')).join('');
  }

  async function computeSHA256(bytes) {
    try {
      if (global.crypto && global.crypto.subtle) {
        const digest = await global.crypto.subtle.digest('SHA-256', bytes);
        return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
      }
    } catch (_) {}
    return sha256PureJS(bytes);
  }

  function bytesToLatin1(bytes) {
    const CHUNK = 32768;
    const parts = [];
    for (let i = 0; i < bytes.length; i += CHUNK) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + CHUNK, bytes.length))));
    }
    return parts.join('');
  }

  function yieldToBrowser() {
    return new Promise(resolve => {
      if (typeof requestAnimationFrame === 'function') {
        requestAnimationFrame(() => setTimeout(resolve, 0));
      } else {
        setTimeout(resolve, 0);
      }
    });
  }

  function parseTimestamp(raw) {
    if (!raw) return null;
    const s = String(raw).trim();
    if (!s) return null;

    if (s.startsWith('D:') || /^\d{8,14}/.test(s)) {
      const clean = s.startsWith('D:') ? s.slice(2) : s;
      const m = clean.match(/^(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(?:(Z|[+-])(?:(\d{2})'?(\d{2})?'?)?)?$/);
      if (!m) return null;
      const yr = parseInt(m[1], 10);
      const mo = parseInt(m[2] || '01', 10);
      const dy = parseInt(m[3] || '01', 10);
      const hr = parseInt(m[4] || '00', 10);
      const mi = parseInt(m[5] || '00', 10);
      const sc = parseInt(m[6] || '00', 10);
      const sign = m[7];
      if (!sign || !m[6] || (sign === 'Z' ? m[8] : !m[8])) return null;
      const tzh = parseInt(m[8] || '0', 10);
      const tzm = parseInt(m[9] || '0', 10);
      let offMin = 0;
      let tzStr = 'UTC';
      if (sign === '+' || sign === '-') {
        offMin = (sign === '+' ? 1 : -1) * (tzh * 60 + tzm);
        tzStr = `${sign}${String(tzh).padStart(2, '0')}:${String(tzm).padStart(2, '0')}`;
      }
      const utcMs = Date.UTC(yr, mo - 1, dy, hr, mi, sc) - offMin * 60000;
      const check = new Date(utcMs + offMin * 60000);
      if (tzh > 23 || tzm > 59 || check.getUTCFullYear() !== yr || check.getUTCMonth() !== mo - 1 ||
          check.getUTCDate() !== dy || hr > 23 || mi > 59 || sc > 59) return null;
      return {
        raw: s,
        epochSec: Math.floor(utcMs / 1000),
        isoUtc: new Date(utcMs).toISOString().replace('.000Z', 'Z'),
        display: `${String(yr).padStart(4, '0')}-${String(mo).padStart(2, '0')}-${String(dy).padStart(2, '0')} ${String(hr).padStart(2, '0')}:${String(mi).padStart(2, '0')}:${String(sc).padStart(2, '0')} (${tzStr})`
      };
    }

    if (!/(Z|[+-]\d{2}:?\d{2})$/i.test(s)) return null;
    const d = new Date(s);
    if (isNaN(d.getTime())) return null;
    return {
      raw: s,
      epochSec: Math.floor(d.getTime() / 1000),
      isoUtc: d.toISOString().replace('.000Z', 'Z'),
      display: s.replace('T', ' ')
    };
  }

  function decodeHexIdAscii(hexStr) {
    const clean = String(hexStr || '').replace(/[^0-9A-Fa-f]/g, '');
    if (clean.length < 8 || clean.length % 2 !== 0) return null;
    let printable = 0;
    let chars = '';
    for (let i = 0; i < clean.length; i += 2) {
      const b = parseInt(clean.slice(i, i + 2), 16);
      if (b >= 32 && b <= 126) {
        printable++;
        chars += String.fromCharCode(b);
      } else {
        chars += '.';
      }
    }
    const ratio = printable / (clean.length / 2);
    if (ratio >= 0.65 || /[A-Za-z0-9_./:\\-]{5,}/.test(chars)) return chars;
    return null;
  }

  // ---------------------------------------------------------------------------
  // Layer A: Binary Container, %%EOF Revision Time-Travel & Linearization
  // ---------------------------------------------------------------------------
  async function analyzeLayerABinary(bytes, latin1) {
    const sha256 = await computeSHA256(bytes);
    const head = latin1.slice(0, 4096);
    const verM = head.slice(0, 1024).match(/%PDF-(\d+\.\d+)/);
    const pdfVersion = verM ? verM[1] : 'unknown';
    const isLinearized = /\/Linearized\b/.test(head);
    const usesObjStm = /\/Type\s*\/ObjStm\b/.test(latin1);
    const usesXRefStm = /\/Type\s*\/XRef\b/.test(latin1);

    const eofRe = /%%EOF(?:\r\n|\r|\n|$)/g;
    const eofs = [];
    let m;
    while ((m = eofRe.exec(latin1)) !== null) {
      eofs.push({ markerOffset: m.index, endOffset: m.index + m[0].length });
    }

    const revisions = [];
    const objHistory = {};
    let prevEnd = 0;

    eofs.forEach((eof, idx) => {
      const chunk = latin1.slice(prevEnd, eof.endOffset);
      const objNums = [];
      const objRe = /(?:^|\r|\n)\s*(\d+)\s+(\d+)\s+obj\b/g;
      let om;
      while ((om = objRe.exec(chunk)) !== null) {
        const num = parseInt(om[1], 10);
        objNums.push(num);
        if (!objHistory[num]) objHistory[num] = [];
        objHistory[num].push(idx + 1);
      }

      const idM = chunk.match(/\/ID\s*\[\s*<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>\s*\]/);
      let trailerId = null;
      if (idM) {
        const h1 = idM[1].replace(/\s+/g, '').toUpperCase();
        const h2 = idM[2].replace(/\s+/g, '').toUpperCase();
        trailerId = {
          birthId: h1,
          updateId: h2,
          mutated: h1 !== h2,
          birthAscii: decodeHexIdAscii(h1),
          updateAscii: decodeHexIdAscii(h2)
        };
      }

      const isLinFront = isLinearized && idx === 0 && eofs.length >= 2;
      const isLinMain = isLinearized && idx === 1;
      const isIncremental = !isLinFront && !isLinMain && idx > 0;
      const canCarve = eof.endOffset < bytes.length && !isLinFront;

      let role = 'Initial Save';
      if (isLinFront) role = 'Linearized Front Header';
      else if (isLinMain) role = 'Linearized Main Body';
      else if (isIncremental) role = `Incremental Revision #${isLinearized ? idx : idx + 1}`;

      revisions.push({
        revisionIndex: idx + 1,
        startOffset: prevEnd,
        endOffset: eof.endOffset,
        deltaBytes: eof.endOffset - prevEnd,
        cumulativeBytes: eof.endOffset,
        role,
        isIncremental,
        canCarve,
        objectCount: objNums.length,
        sampleObjects: objNums.slice(0, 20),
        trailerId
      });
      prevEnd = eof.endOffset;
    });

    let latestTrailerId = null;
    for (let i = revisions.length - 1; i >= 0; i--) {
      if (revisions[i].trailerId) { latestTrailerId = revisions[i].trailerId; break; }
    }
    if (!latestTrailerId) {
      const gid = latin1.match(/\/ID\s*\[\s*<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>\s*\]/);
      if (gid) {
        const h1 = gid[1].replace(/\s+/g, '').toUpperCase();
        const h2 = gid[2].replace(/\s+/g, '').toUpperCase();
        latestTrailerId = {
          birthId: h1,
          updateId: h2,
          mutated: h1 !== h2,
          birthAscii: decodeHexIdAscii(h1),
          updateAscii: decodeHexIdAscii(h2)
        };
      }
    }

    const overriddenObjects = [];
    for (const [k, revs] of Object.entries(objHistory)) {
      if (revs.length > 1) overriddenObjects.push({ objNumber: parseInt(k, 10), revisions: revs });
    }

    return {
      sha256,
      fileSizeBytes: bytes.length,
      pdfVersion,
      isLinearized,
      usesObjStm,
      usesXRefStm,
      eofCount: eofs.length,
      incrementalSaveCount: revisions.filter(r => r.isIncremental).length,
      carvableRevisionCount: revisions.filter(r => r.canCarve).length,
      latestTrailerId,
      overriddenObjects,
      revisions
    };
  }

  // ---------------------------------------------------------------------------
  // Layer C + Structural Pre-Scan via pdf-lib (Fonts, TrueType `name`, /UID, /FRM*, /ca 0, XMP streams)
  // ---------------------------------------------------------------------------
  function parseTrueTypeNameTable(bytes) {
    const out = {};
    if (!bytes || bytes.length < 16) return out;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const sig = dv.getUint32(0, false);
    if (sig !== 0x00010000 && sig !== 0x4f54544f && sig !== 0x74727565) return out;
    try {
      const numTables = dv.getUint16(4, false);
      let nameOff = 0, nameLen = 0;
      for (let i = 0; i < Math.min(numTables, 64); i++) {
        const rec = 12 + i * 16;
        if (rec + 16 > bytes.length) break;
        const tag = String.fromCharCode(bytes[rec], bytes[rec + 1], bytes[rec + 2], bytes[rec + 3]);
        if (tag === 'name') {
          nameOff = dv.getUint32(rec + 8, false);
          nameLen = dv.getUint32(rec + 12, false);
          break;
        }
      }
      if (!nameOff || nameOff + 6 > bytes.length) return out;
      const count = dv.getUint16(nameOff + 2, false);
      const strOff = dv.getUint16(nameOff + 4, false);
      const targets = { 0: 'copyright', 1: 'family', 3: 'uniqueId', 5: 'version' };
      for (let i = 0; i < Math.min(count, 200); i++) {
        const ro = nameOff + 6 + i * 12;
        if (ro + 12 > bytes.length || ro + 12 > nameOff + nameLen) break;
        const platformId = dv.getUint16(ro, false);
        const nameId = dv.getUint16(ro + 6, false);
        if (!(nameId in targets)) continue;
        const len = dv.getUint16(ro + 8, false);
        const off = dv.getUint16(ro + 10, false);
        const sStart = nameOff + strOff + off;
        const sEnd = sStart + len;
        if (sEnd > bytes.length) continue;
        let decoded = '';
        if (platformId === 0 || platformId === 3) {
          for (let b = sStart; b + 1 < sEnd; b += 2) {
            const ch = (bytes[b] << 8) | bytes[b + 1];
            if (ch >= 32) decoded += String.fromCharCode(ch);
          }
        } else if (platformId === 1) {
          for (let b = sStart; b < sEnd; b++) {
            if (bytes[b] >= 32 && bytes[b] <= 126) decoded += String.fromCharCode(bytes[b]);
          }
        }
        decoded = decoded.trim();
        if (decoded && !out[targets[nameId]]) out[targets[nameId]] = decoded.slice(0, 140);
      }
    } catch (_) {}
    return out;
  }

  async function inspectStructureAndLayerC(bytes, latin1) {
    const xmpPackets = []; // { xml, role, offset, source }
    const seenXmp = new Set();
    const pushXmp = (xml, role = 'RAW_STREAM', offset = -1, source = 'Raw Scan') => {
      const cleaned = String(xml || '')
        .replace(/\uFEFF/g, '')
        .replace(/ï»¿/g, '')
        .trim();
      if (!cleaned) return;
      const k = `${cleaned.length}:${cleaned.slice(0, 180)}`;
      if (!seenXmp.has(k)) {
        seenXmp.add(k);
        xmpPackets.push({ xml: cleaned, role, offset, source });
      }
    };

    let rootXmpXml = null;
    const pdfLibInfo = { custom: {} };
    const revisionSoftwareHints = [];
    let signatures = [];
    const embeddedFiles = [];
    const jsSnippets = [];

    let expandedBytes = null;
    const pageStruct = {}; // pageNum -> { mediaRect, cropRect, isCropped, uid, hasC2Font, formOverlayTags, hasZeroAlphaGs, hasClippingCutouts, streamBytes }
    const fonts = [];
    const htmlQtSubsets = [];
    const word365Subsets = [];
    const uidPages = [];
    const c2RebuildPages = [];
    const vendorFormPages = [];

    // Scan raw binary for all XMP packets (with exact byte offsets so we can separate embedded assets vs document root!)
    const rawXmpRe = /<\?xpacket\b[\s\S]*?<\/x:xmpmeta>\s*(?:<\?xpacket[^>]*\?>)?|<x:xmpmeta\b[\s\S]*?<\/x:xmpmeta>/gi;
    let xm;
    const utf8Dec = new TextDecoder('utf-8', { fatal: false });
    const rawXmpRawList = [];
    while ((xm = rawXmpRe.exec(latin1)) !== null) {
      const sliceBytes = bytes.subarray(xm.index, xm.index + xm[0].length);
      const xmlText = utf8Dec.decode(sliceBytes).replace(/\uFEFF/g, '').replace(/ï»¿/g, '').trim();
      if (xmlText) rawXmpRawList.push({ xml: xmlText, offset: xm.index });
    }

    // Scan raw bytes for structural threats, image codecs, external URLs & software comments
    const countRe = (rx) => {
      const m = latin1.match(rx);
      return m ? m.length : 0;
    };
    const activePrimitives = {
      javascript: countRe(/\/(?:JS|JavaScript)\b/g),
      openAction: countRe(/\/OpenAction\b/g),
      additionalActions: countRe(/\/AA\b/g),
      launchAction: countRe(/\/Launch\b/g),
      submitForm: countRe(/\/SubmitForm\b/g),
      gotoRemote: countRe(/\/GoTo(?:R|E)\b/g),
      uriActions: countRe(/\/URI\b/g),
      acroForm: countRe(/\/AcroForm\b/g),
      xfaForms: countRe(/\/XFA\b/g),
      embeddedFilesCount: countRe(/\/EmbeddedFiles\b/g) + countRe(/\/EF\s*<</g),
      richMedia3d: countRe(/\/(?:RichMedia|U3D|PRC)\b/g),
      jbig2Streams: countRe(/\/JBIG2Decode\b/g),
      jpxStreams: countRe(/\/JPXDecode\b/g),
      dctJpegStreams: countRe(/\/DCTDecode\b/g),
      ccittFaxStreams: countRe(/\/CCITTFaxDecode\b/g),
      encrypted: countRe(/\/Encrypt\b/g),
      objectStreams: countRe(/\/ObjStm\b/g)
    };

    // Extract external URLs & SMB UNC paths (excluding XML schema namespace URIs)
    const externalUrls = Array.from(new Set(
      (latin1.match(/https?:\/\/[^\s<>()"'\\]{5,180}/g) || [])
        .map(u => u.replace(/[)>.,;'"\]]+$/, ''))
        .filter(u => !/ns\.adobe\.com|www\.w3\.org|purl\.org|www\.aiim\.org|ns\.useplus\.org|iptc\.org|schemas\.openxmlformats\.org/i.test(u))
    )).slice(0, 40);

    const uncPaths = Array.from(new Set(
      (latin1.match(/\\\\[A-Za-z0-9._-]{2,48}\\[A-Za-z0-9$._-]{2,48}(?:\\[^\s<>()"'\x00-\x1f]{1,100})?/g) || [])
        .map(u => u.replace(/[)>.,;'"\]]+$/, ''))
    )).slice(0, 20);

    // Extract inline raw JS snippets if present
    const jsLitRe = /\/JS\s*\(((?:\\.|[^\\()]){2,400})\)/g;
    let jm;
    while ((jm = jsLitRe.exec(latin1)) !== null && jsSnippets.length < 8) {
      const decJs = global.PDFWitnessCrypto ? global.PDFWitnessCrypto.decodePdfLiteralString(jm[1]) : jm[1];
      if (decJs) jsSnippets.push(decJs.slice(0, 300));
    }

    // Extract raw software comments & historical /Producer /Creator strings across incremental revisions (skip encrypted ciphertext!)
    const isEncryptedContainer = activePrimitives.encrypted > 0;
    const isPlausibleText = (s) => {
      if (!s || !s.length) return false;
      if (/[\x00-\x08\x0e-\x1f\x7f]/.test(s)) return false;
      let weird = 0;
      for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        if (c === 0xfffd || (c >= 0x80 && c <= 0x9f)) weird++;
      }
      return (weird / s.length) < 0.15;
    };
    const headChunk = latin1.slice(0, 4096);
    const commentSwRe = /%(ReportLab[^\r\n]{0,80}|PyPDF[^\r\n]{0,80}|TCPDF[^\r\n]{0,80}|FPDF[^\r\n]{0,80}|Generated by[^\r\n]{0,80})/gi;
    let cm;
    while ((cm = commentSwRe.exec(headChunk)) !== null) {
      if (isPlausibleText(cm[1].trim())) revisionSoftwareHints.push({ source: 'PDF Header Comment', value: cm[1].trim() });
    }
    if (!isEncryptedContainer) {
      const rawInfoFieldRe = /\/(Producer|Creator|Author|PTEX\.Fullbanner)\s*(?:\(((?:\\.|[^\\()]){1,200})\)|<([0-9A-Fa-f\s]{2,400})>)/g;
      let rim;
      const seenRawSw = new Set();
      while ((rim = rawInfoFieldRe.exec(latin1)) !== null) {
        const key = rim[1];
        const val = rim[2]
          ? (global.PDFWitnessCrypto ? global.PDFWitnessCrypto.decodePdfLiteralString(rim[2]) : rim[2])
          : (global.PDFWitnessCrypto ? global.PDFWitnessCrypto.decodePdfStringBytes(new Uint8Array((rim[3].replace(/\s+/g, '').match(/.{2}/g) || []).map(h => parseInt(h, 16)))) : '');
        const k = `${key}::${val}`;
        if (val && isPlausibleText(val) && !seenRawSw.has(k)) {
          seenRawSw.add(k);
          revisionSoftwareHints.push({ source: `Raw /${key}`, key, value: val });
        }
      }
    }

    let pdfLibDoc = null;
    if (typeof PDFLib !== 'undefined') {
      try {
        const { PDFDocument, PDFName, PDFDict, decodePDFRawStream } = PDFLib;
        pdfLibDoc = await PDFDocument.load(bytes, { ignoreEncryption: true, updateMetadata: false });
        const ctx = pdfLibDoc.context;

        // 1. Authoritatively resolve /Root /Metadata (fixes the xmpPackets[0] embedded-logo bug!)
        try {
          const catMetaRef = pdfLibDoc.catalog.get(PDFName.of('Metadata'));
          if (catMetaRef) {
            const catMetaObj = ctx.lookup(catMetaRef);
            if (catMetaObj && typeof catMetaObj.getContents === 'function') {
              const dec = decodePDFRawStream(catMetaObj).decode();
              const xml = new TextDecoder('utf-8', { fatal: false }).decode(dec).replace(/\uFEFF/g, '').replace(/ï»¿/g, '').trim();
              if (xml.includes('xmpmeta') || xml.includes('rdf:RDF')) {
                rootXmpXml = xml;
                pushXmp(xml, 'DOCUMENT_ROOT', bytes.length, '/Root /Metadata');
              }
            }
          }
        } catch (_) {}

        // 2. Directly read /Info dictionary from PDFLib Trailer (only when NOT encrypted — PDFLib ignoreEncryption returns raw ciphertext!)
        if (!isEncryptedContainer && !pdfLibDoc.isEncrypted) {
          try {
            const infoRef = ctx.trailerInfo && ctx.trailerInfo.Info;
            const infoDict = infoRef ? ctx.lookup(infoRef) : null;
            if (infoDict && infoDict instanceof PDFDict) {
              const stdMap = {
                Title: 'title', Author: 'author', Subject: 'subject', Keywords: 'keywords',
                Creator: 'creator', Producer: 'producer', CreationDate: 'creationDateRaw',
                ModDate: 'modDateRaw', Trapped: 'trapped'
              };
              for (const kObj of infoDict.keys()) {
                const kName = kObj.toString().replace(/^\//, '');
                const vObj = ctx.lookup(infoDict.get(kObj));
                const vStr = global.PDFWitnessCrypto ? global.PDFWitnessCrypto.decodePdfObjString(vObj) : (vObj ? vObj.toString() : '');
                if (!vStr || !isPlausibleText(vStr)) continue;
                if (stdMap[kName]) pdfLibInfo[stdMap[kName]] = vStr;
                else pdfLibInfo.custom[kName] = vStr;
              }
            }
          } catch (_) {}
        }

        // 3. Check all other decompressed XML/Metadata streams, Embedded Files, /JS streams & FontFile2 streams
        const fontFile2Map = new Map();
        const rootMetaRefStr = pdfLibDoc.catalog.get(PDFName.of('Metadata')) ? pdfLibDoc.catalog.get(PDFName.of('Metadata')).toString() : '';

        for (const [ref, obj] of ctx.enumerateIndirectObjects()) {
          const dict = obj && obj.dict ? obj.dict : (obj instanceof PDFDict ? obj : null);
          if (!dict) continue;
          const typeVal = dict.get(PDFName.of('Type'));
          const subVal = dict.get(PDFName.of('Subtype'));
          const tStr = typeVal ? typeVal.toString() : '';
          const sStr = subVal ? subVal.toString() : '';

          if ((tStr === '/Metadata' || sStr === '/XML') && typeof obj.getContents === 'function') {
            try {
              const dec = decodePDFRawStream(obj).decode();
              const xml = new TextDecoder('utf-8', { fatal: false }).decode(dec);
              if (xml.includes('xmpmeta') || xml.includes('rdf:RDF')) {
                const isRoot = ref.toString() === rootMetaRefStr;
                pushXmp(xml, isRoot ? 'DOCUMENT_ROOT' : 'EMBEDDED_ASSET', -1, isRoot ? '/Root /Metadata' : `Object ${ref.toString()}`);
              }
            } catch (_) {}
          }

          // Collect Embedded File names & sizes
          if (tStr === '/Filespec' || dict.get(PDFName.of('EF'))) {
            const fnObj = dict.get(PDFName.of('UF')) || dict.get(PDFName.of('F'));
            const fName = fnObj && global.PDFWitnessCrypto ? global.PDFWitnessCrypto.decodePdfObjString(fnObj) : '';
            if (fName && !embeddedFiles.some(e => e.name === fName)) {
              let fSize = null;
              const efDict = ctx.lookup(dict.get(PDFName.of('EF')));
              if (efDict instanceof PDFDict) {
                const fStream = ctx.lookup(efDict.get(PDFName.of('UF')) || efDict.get(PDFName.of('F')));
                if (fStream && typeof fStream.getContents === 'function') {
                  try { fSize = decodePDFRawStream(fStream).decode().length; } catch (_) {}
                }
              }
              embeddedFiles.push({ name: fName, sizeBytes: fSize });
            }
          }

          // Collect /JS stream contents
          const jsRef = dict.get(PDFName.of('JS'));
          if (jsRef && jsSnippets.length < 8) {
            const jsObj = ctx.lookup(jsRef);
            if (jsObj && typeof jsObj.getContents === 'function') {
              try {
                const jsTxt = new TextDecoder('utf-8', { fatal: false }).decode(decodePDFRawStream(jsObj).decode()).trim();
                if (jsTxt) jsSnippets.push(jsTxt.slice(0, 300));
              } catch (_) {}
            } else if (jsObj && global.PDFWitnessCrypto) {
              const jsTxt = global.PDFWitnessCrypto.decodePdfObjString(jsObj);
              if (jsTxt && !jsSnippets.includes(jsTxt.slice(0, 300))) jsSnippets.push(jsTxt.slice(0, 300));
            }
          }

          if (tStr === '/FontDescriptor') {
            const ff2Ref = dict.get(PDFName.of('FontFile2'));
            if (ff2Ref) {
              try {
                const ff2Obj = ctx.lookup(ff2Ref);
                if (ff2Obj && typeof ff2Obj.getContents === 'function') {
                  const fBytes = decodePDFRawStream(ff2Obj).decode();
                  fontFile2Map.set(ref.toString(), parseTrueTypeNameTable(fBytes));
                }
              } catch (_) {}
            }
          }
        }

        const seenFontRefs = new Set();
        const pages = pdfLibDoc.getPages();

        pages.forEach((p, idx) => {
          const pNum = idx + 1;
          const mb = p.getMediaBox();
          const cb = p.getCropBox();
          const mediaRect = [mb.x, mb.y, mb.x + mb.width, mb.y + mb.height];
          const cropRect = [cb.x, cb.y, cb.x + cb.width, cb.y + cb.height];
          const isCropped =
            Math.abs(cropRect[0] - mediaRect[0]) > 2 ||
            Math.abs(cropRect[1] - mediaRect[1]) > 2 ||
            Math.abs(cropRect[2] - mediaRect[2]) > 2 ||
            Math.abs(cropRect[3] - mediaRect[3]) > 2;

          let uid = null;
          const uidObj = p.node.get(PDFName.of('UID'));
          if (uidObj) {
            uid = uidObj.toString().replace(/^\(|\)$/g, '');
            uidPages.push({ page: pNum, uid });
          }

          let hasC2Font = false;
          const formOverlayTags = [];
          let hasZeroAlphaGs = false;
          let hasClippingCutouts = false;
          let hasTr3InRawStream = false;
          const tr3RecoveredStrings = [];
          let streamBytes = 0;

          const contentsEntry = p.node.get(PDFName.of('Contents'));
          const contentObjs = [];
          if (contentsEntry) {
            const looked = ctx.lookup(contentsEntry);
            if (looked && typeof looked.asArray === 'function') {
              looked.asArray().forEach(item => { const o = ctx.lookup(item); if (o) contentObjs.push(o); });
            } else if (looked) {
              contentObjs.push(looked);
            }
          }

          const scanStreamForOps = (sObj) => {
            if (!sObj || typeof sObj.getContents !== 'function') return;
            try {
              const dec = decodePDFRawStream(sObj).decode();
              streamBytes += dec.length;
              const st = bytesToLatin1(dec);
              if (/\bW\*?\s+n\b/.test(st)) hasClippingCutouts = true;
              if (/\b3\s+Tr\b/.test(st)) {
                hasTr3InRawStream = true;
                const btRe = /\bBT\b([\s\S]*?)\bET\b/g;
                let bm;
                while ((bm = btRe.exec(st)) !== null) {
                  if (/\b3\s+Tr\b/.test(bm[1])) {
                    const lits = bm[1].match(/\((?:\\.|[^\\()])*\)/g) || [];
                    lits.forEach(l => tr3RecoveredStrings.push(l.slice(1, -1)));
                  }
                }
              }
            } catch (_) {}
          };
          contentObjs.forEach(scanStreamForOps);

          const res = p.node.lookup(PDFName.of('Resources'));
          if (res && res instanceof PDFDict) {
            const fontDict = ctx.lookup(res.get(PDFName.of('Font')));
            if (fontDict && fontDict instanceof PDFDict) {
              for (const fKey of Array.from(fontDict.keys(), k => k.toString())) {
                const cleanKey = fKey.replace(/^\//, '');
                if (/^C2_\d+$/.test(cleanKey) || (/^TT\d+$/.test(cleanKey) && uid)) {
                  hasC2Font = true;
                }
                const fRef = fontDict.get(PDFName.of(cleanKey));
                const refKey = fRef ? fRef.toString() : `${pNum}:${cleanKey}`;
                if (!seenFontRefs.has(refKey)) {
                  seenFontRefs.add(refKey);
                  const fObj = ctx.lookup(fRef);
                  if (fObj && fObj instanceof PDFDict) {
                    const bf = fObj.get(PDFName.of('BaseFont'));
                    const st = fObj.get(PDFName.of('Subtype'));
                    const fdRef = fObj.get(PDFName.of('FontDescriptor'));
                    const baseFont = bf ? bf.toString().replace(/^\//, '') : '';
                    const subType = st ? st.toString().replace(/^\//, '') : '';
                    const subM = baseFont.match(/^([A-Z]{6})\+(.+)$/);
                    const subsetPrefix = subM ? subM[1] : null;
                    if (subsetPrefix && subsetPrefix.startsWith('FAA')) htmlQtSubsets.push(baseFont);
                    if (subsetPrefix && subsetPrefix.startsWith('BCD')) word365Subsets.push(baseFont);

                    const ttNames = (fdRef && fontFile2Map.get(fdRef.toString())) || {};
                    fonts.push({
                      resourceName: cleanKey,
                      baseFont,
                      subtype: subType,
                      subsetPrefix,
                      truetypeNames: ttNames
                    });
                  }
                }
              }
            }

            if (hasC2Font) c2RebuildPages.push(pNum);

            const xobjDict = ctx.lookup(res.get(PDFName.of('XObject')));
            if (xobjDict && xobjDict instanceof PDFDict) {
              for (const xKey of Array.from(xobjDict.keys(), k => k.toString())) {
                const cleanX = xKey.replace(/^\//, '');
                const xo = ctx.lookup(xobjDict.get(PDFName.of(cleanX)));
                const xoDict = xo && xo.dict ? xo.dict : (xo instanceof PDFDict ? xo : null);
                if (!xoDict) continue;
                const xoSub = xoDict.get(PDFName.of('Subtype'));
                if (xoSub && xoSub.toString() === '/Form') {
                  const keys = Array.from(xoDict.keys(), k => k.toString());
                  const hasAspose = keys.some(k => k.toLowerCase() === '/__aspose');
                  if (hasAspose && !vendorFormPages.includes(pNum)) vendorFormPages.push(pNum);
                  if (hasAspose || /^FRM\d*$/i.test(cleanX)) {
                    formOverlayTags.push(`/${cleanX}${hasAspose ? ' (/__aspose)' : ''}`);
                  }
                  scanStreamForOps(xo);
                }
              }
            }

            const gsDict = ctx.lookup(res.get(PDFName.of('ExtGState')));
            if (gsDict && gsDict instanceof PDFDict) {
              for (const gKey of Array.from(gsDict.keys(), k => k.toString())) {
                const go = ctx.lookup(gsDict.get(PDFName.of(gKey.replace(/^\//, ''))));
                if (go && go instanceof PDFDict) {
                  const caVal = go.get(PDFName.of('ca'));
                  if (caVal && Number(caVal.toString()) === 0) hasZeroAlphaGs = true;
                }
              }
            }
          }

          if (isCropped) p.setCropBox(mb.x, mb.y, mb.width, mb.height);
          pageStruct[pNum] = {
            mediaRect,
            cropRect,
            isCropped,
            uid,
            hasC2Font,
            formOverlayTags,
            hasZeroAlphaGs,
            hasClippingCutouts,
            hasTr3InRawStream,
            tr3RecoveredText: tr3RecoveredStrings.join(' ').trim(),
            streamBytes
          };
        });
        if (Object.values(pageStruct).some(p => p.isCropped)) {
          expandedBytes = await pdfLibDoc.save({ useObjectStreams: false, updateMetadata: false });
        }
      } catch (err) {
        if (Object.values(pageStruct).some(p => p.isCropped)) throw err;
      }
    }

    // Add remaining raw XMP packets (classifying embedded asset XMPs vs historical document revisions!)
    for (const rItem of rawXmpRawList) {
      const looksLikeDoc = /CreatorTool|pdf:Producer|DocumentID|pdfaid:part/i.test(rItem.xml);
      const role = rootXmpXml
        ? (looksLikeDoc ? 'HISTORICAL_REVISION' : 'EMBEDDED_ASSET')
        : (looksLikeDoc ? 'DOCUMENT_CANDIDATE' : 'EMBEDDED_ASSET');
      pushXmp(rItem.xml, role, rItem.offset, `Byte @${rItem.offset}`);
    }

    // 4. Extract Digital Signatures (PKCS#7 / CMS / PAdES / eIDAS QES / RFC 3161 TSA + ByteRange SHA-256!)
    if (global.PDFWitnessCrypto && typeof global.PDFWitnessCrypto.extractDigitalSignatures === 'function') {
      try {
        signatures = await global.PDFWitnessCrypto.extractDigitalSignatures(bytes, latin1, pdfLibDoc, sha256PureJS);
      } catch (_) {
        signatures = [];
      }
    }

    const inferredPipelines = [];
    if (htmlQtSubsets.length > 0) {
      inferredPipelines.push({
        code: 'HTML_QT_CHROMIUM_SUBSET_PIPELINE',
        detail: `Detected ${htmlQtSubsets.length} sequential /FAA*+ 6-letter font subsets characteristic of HTML/Qt/Chromium report generators.`,
        samples: htmlQtSubsets.slice(0, 5)
      });
    }
    if (word365Subsets.length > 0) {
      inferredPipelines.push({
        code: 'MS_WORD_365_EXPORT_SUBSETS',
        detail: `Detected ${word365Subsets.length} /BCD*+ font subsets characteristic of Microsoft Word / Office 365 PDF export.`,
        samples: word365Subsets.slice(0, 5)
      });
    }
    if (uidPages.length > 0 || c2RebuildPages.length > 0) {
      inferredPipelines.push({
        code: 'DESTRUCTIVE_REDACTION_PAGE_REBUILD',
        detail: `Detected /UID page rebuild tags on ${uidPages.length} page(s) and /C2_* renamed font keys on ${c2RebuildPages.length} page(s) (Adobe PDF Library / DocsCorp pdfDocs destructive pass).`,
        samples: uidPages.slice(0, 8).map(u => `Page ${u.page}: ${u.uid}`)
      });
    }
    if (vendorFormPages.length > 0) {
      inferredPipelines.push({
        code: 'VENDOR_FORM_XOBJECT_OVERLAY',
        detail: `Detected nested Form XObjects (/FRM*) carrying private '/__aspose' tags on ${vendorFormPages.length} page(s).`,
        samples: vendorFormPages.slice(0, 12).map(p => `Page ${p}`)
      });
    }

    return {
      rootXmpXml,
      xmpPackets,
      pdfLibInfo,
      revisionSoftwareHints,
      signatures,
      threats: {
        activePrimitives,
        externalUrls,
        uncPaths,
        embeddedFiles,
        jsSnippets
      },
      expandedBytes,
      pageStruct,
      layerC: {
        totalUniqueFonts: fonts.length,
        fonts,
        uidPages,
        c2RebuildPages,
        vendorFormPages,
        inferredPipelines
      }
    };
  }

  // ---------------------------------------------------------------------------
  // Layer B: Dual Metadata Reconciliation (/Info vs Raw XMP Stream)
  // ---------------------------------------------------------------------------
  function parseXmpPacket(rawXml) {
    const out = {
      rawXml: rawXml || null,
      xmptk: null,
      creatorTool: null,
      producer: null,
      createDate: null,
      modifyDate: null,
      metadataDate: null,
      documentId: null,
      instanceId: null,
      originalDocumentId: null,
      dcCreators: [],
      dcTitle: null,
      pdfaidPart: null,
      pdfaidConformance: null,
      derivedFrom: null,
      history: []
    };
    if (!rawXml) return out;

    const tkM = rawXml.match(/\bx:xmptk\s*=\s*["']([^"']+)["']/i);
    if (tkM) out.xmptk = tkM[1].trim();

    try {
      const cleanXml = rawXml.replace(/<\?xpacket[^>]*\?>/gi, '').trim();
      const xmlDoc = new DOMParser().parseFromString(cleanXml, 'application/xml');
      const els = xmlDoc.getElementsByTagName('*');

      for (let i = 0; i < els.length; i++) {
        const el = els[i];
        const ln = el.localName || el.tagName.split(':').pop();

        if (el.attributes) {
          for (let a = 0; a < el.attributes.length; a++) {
            const attr = el.attributes[a];
            const aln = attr.localName || attr.name.split(':').pop();
            const v = (attr.value || '').trim();
            if (!v) continue;
            if (aln === 'xmptk' && !out.xmptk) out.xmptk = v;
            else if (aln === 'CreatorTool' && !out.creatorTool) out.creatorTool = v;
            else if (aln === 'Producer' && !out.producer) out.producer = v;
            else if (aln === 'CreateDate' && !out.createDate) out.createDate = v;
            else if (aln === 'ModifyDate' && !out.modifyDate) out.modifyDate = v;
            else if (aln === 'MetadataDate' && !out.metadataDate) out.metadataDate = v;
            else if (aln === 'DocumentID' && !out.documentId) out.documentId = v;
            else if (aln === 'InstanceID' && !out.instanceId) out.instanceId = v;
            else if (aln === 'OriginalDocumentID' && !out.originalDocumentId) out.originalDocumentId = v;
            else if (aln === 'part' && /pdfaid/i.test(attr.name)) out.pdfaidPart = v;
            else if (aln === 'conformance' && /pdfaid/i.test(attr.name)) out.pdfaidConformance = v;
          }
        }

        const txt = (el.textContent || '').trim();
        if (el.children.length === 0 && txt) {
          if (ln === 'CreatorTool' && !out.creatorTool) out.creatorTool = txt;
          else if (ln === 'Producer' && !out.producer) out.producer = txt;
          else if (ln === 'CreateDate' && !out.createDate) out.createDate = txt;
          else if (ln === 'ModifyDate' && !out.modifyDate) out.modifyDate = txt;
          else if (ln === 'MetadataDate' && !out.metadataDate) out.metadataDate = txt;
          else if (ln === 'DocumentID' && !out.documentId) out.documentId = txt;
          else if (ln === 'InstanceID' && !out.instanceId) out.instanceId = txt;
          else if (ln === 'OriginalDocumentID' && !out.originalDocumentId) out.originalDocumentId = txt;
          else if (ln === 'part' && !out.pdfaidPart) out.pdfaidPart = txt;
          else if (ln === 'conformance' && !out.pdfaidConformance) out.pdfaidConformance = txt;
        }

        if (ln === 'creator') {
          const lis = Array.from(el.getElementsByTagName('*'))
            .filter(x => (x.localName || x.tagName.split(':').pop()) === 'li')
            .map(x => (x.textContent || '').trim())
            .filter(Boolean);
          if (lis.length) lis.forEach(v => { if (!out.dcCreators.includes(v)) out.dcCreators.push(v); });
          else if (txt && !out.dcCreators.includes(txt)) out.dcCreators.push(txt);
        } else if (ln === 'title' && !out.dcTitle) {
          const lis = Array.from(el.getElementsByTagName('*'))
            .filter(x => (x.localName || x.tagName.split(':').pop()) === 'li')
            .map(x => (x.textContent || '').trim())
            .filter(Boolean);
          out.dcTitle = lis[0] || txt || null;
        } else if (ln === 'DerivedFrom') {
          const df = {};
          Array.from(el.getElementsByTagName('*')).forEach(k => {
            const kl = k.localName || k.tagName.split(':').pop();
            if (k.textContent && k.textContent.trim()) df[kl] = k.textContent.trim();
          });
          if (Object.keys(df).length) out.derivedFrom = df;
        } else if (ln === 'History') {
          Array.from(el.getElementsByTagName('*')).forEach(li => {
            if ((li.localName || li.tagName.split(':').pop()) !== 'li') return;
            const evt = {};
            if (li.attributes) {
              for (let a = 0; a < li.attributes.length; a++) {
                const at = li.attributes[a];
                const al = at.localName || at.name.split(':').pop();
                if (al !== 'parseType' && at.value) evt[al] = at.value;
              }
            }
            Array.from(li.children).forEach(ch => {
              const cl = ch.localName || ch.tagName.split(':').pop();
              if (ch.textContent) evt[cl] = ch.textContent.trim();
            });
            if (Object.keys(evt).length) out.history.push(evt);
          });
        }
      }
    } catch (_) {}

    // Fault-tolerant regex fallback (recovers tags/attributes even when XML contains unescaped '&' or broken namespaces)
    const rxTagOrAttr = (name) => {
      const m1 = rawXml.match(new RegExp(`<[A-Za-z0-9_-]+:${name}\\b[^>]*>([^<]+)<\\/[A-Za-z0-9_-]+:${name}>`, 'i'));
      if (m1 && m1[1].trim()) return m1[1].trim();
      const m2 = rawXml.match(new RegExp(`\\b[A-Za-z0-9_-]+:${name}\\s*=\\s*["']([^"']+)["']`, 'i'));
      return m2 && m2[1].trim() ? m2[1].trim() : null;
    };
    if (!out.creatorTool) out.creatorTool = rxTagOrAttr('CreatorTool');
    if (!out.producer) out.producer = rxTagOrAttr('Producer');
    if (!out.createDate) out.createDate = rxTagOrAttr('CreateDate');
    if (!out.modifyDate) out.modifyDate = rxTagOrAttr('ModifyDate');
    if (!out.metadataDate) out.metadataDate = rxTagOrAttr('MetadataDate');
    if (!out.documentId) out.documentId = rxTagOrAttr('DocumentID');
    if (!out.instanceId) out.instanceId = rxTagOrAttr('InstanceID');
    if (!out.originalDocumentId) out.originalDocumentId = rxTagOrAttr('OriginalDocumentID');
    if (!out.pdfaidPart) out.pdfaidPart = rxTagOrAttr('part');
    if (!out.pdfaidConformance) out.pdfaidConformance = rxTagOrAttr('conformance');

    out.createDateParsed = parseTimestamp(out.createDate);
    out.modifyDateParsed = parseTimestamp(out.modifyDate);
    return out;
  }

  function analyzeLayerBMetadata(pdfJsMeta, structData) {
    const rawInfo = (pdfJsMeta && pdfJsMeta.info) || {};
    const plInfo = (structData && structData.pdfLibInfo) || { custom: {} };
    const xmpPackets = (structData && structData.xmpPackets) || [];
    const pick = (...vals) => {
      for (const v of vals) {
        const s = String(v || '').trim();
        if (s) return s;
      }
      return null;
    };

    const info = {
      title: pick(plInfo.title, rawInfo.Title),
      author: pick(plInfo.author, rawInfo.Author),
      subject: pick(plInfo.subject, rawInfo.Subject),
      keywords: pick(plInfo.keywords, rawInfo.Keywords),
      creator: pick(plInfo.creator, rawInfo.Creator),
      producer: pick(plInfo.producer, rawInfo.Producer),
      creationDateRaw: pick(plInfo.creationDateRaw, rawInfo.CreationDate),
      modDateRaw: pick(plInfo.modDateRaw, rawInfo.ModDate),
      trapped: pick(plInfo.trapped, rawInfo.Trapped),
      custom: { ...(rawInfo.Custom || {}), ...(plInfo.custom || {}) }
    };
    info.creationDate = parseTimestamp(info.creationDateRaw);
    info.modDate = parseTimestamp(info.modDateRaw);

    // Parse ALL XMP packets separately (Document Root vs Historical Revision vs Embedded Asset!)
    const parsedPackets = xmpPackets.map((pkt, i) => {
      const p = parseXmpPacket(pkt.xml);
      return {
        index: i + 1,
        role: pkt.role,
        source: pkt.source,
        offset: pkt.offset,
        ...p
      };
    });

    // Authoritative Document XMP priority:
    // 1. /Root /Metadata resolved via PDFLib
    // 2. PDF.js catalog metadata.getRaw()
    // 3. Last document-like XMP packet (having CreatorTool/Producer/DocumentID) — NEVER blindly embedded image XMP#1!
    let xmp = parsedPackets.find(p => p.role === 'DOCUMENT_ROOT') || null;
    if (!xmp && pdfJsMeta && pdfJsMeta.metadata && typeof pdfJsMeta.metadata.getRaw === 'function') {
      const jsRaw = pdfJsMeta.metadata.getRaw();
      if (jsRaw) xmp = { index: 0, role: 'DOCUMENT_ROOT', source: 'PDF.js /Root /Metadata', offset: -1, ...parseXmpPacket(jsRaw) };
    }
    if (!xmp) {
      const docCandidates = parsedPackets.filter(p => p.creatorTool || p.producer || p.documentId || p.pdfaidPart);
      xmp = docCandidates.length ? docCandidates[docCandidates.length - 1] : (parsedPackets[parsedPackets.length - 1] || parseXmpPacket(null));
    }

    xmp.packetCount = parsedPackets.length || (xmp.rawXml ? 1 : 0);
    xmp.allPackets = parsedPackets;
    xmp.embeddedAssetPackets = parsedPackets.filter(p => p !== xmp && p.role === 'EMBEDDED_ASSET');
    xmp.historicalPackets = parsedPackets.filter(p => p !== xmp && p.role === 'HISTORICAL_REVISION');

    // Build complete Software Toolchain Inventory across ALL layers (zero missed software, clean deduplication!)
    const softwareInventory = [];
    const seenSw = new Set();
    const seenSwNames = new Set();
    const addSw = (role, name, source, detail = '', skipIfNameExists = false) => {
      const clean = String(name || '').trim();
      if (!clean) return;
      const lower = clean.toLowerCase();
      if (skipIfNameExists && seenSwNames.has(lower)) return;
      const key = `${role}::${lower}`;
      if (seenSw.has(key)) return;
      seenSw.add(key);
      seenSwNames.add(lower);
      softwareInventory.push({ role, name: clean, source, detail });
    };

    if (info.creator) addSw('Authoring App', info.creator, '/Info /Creator');
    if (info.producer) addSw('PDF Producer', info.producer, '/Info /Producer');
    if (xmp.creatorTool) addSw('Authoring App', xmp.creatorTool, 'Root XMP xmp:CreatorTool');
    if (xmp.producer) addSw('PDF Producer', xmp.producer, 'Root XMP pdf:Producer');
    if (xmp.xmptk) addSw('XMP Toolkit SDK', xmp.xmptk, 'Root XMP x:xmptk');
    if (xmp.pdfaidPart) addSw('Archival Standard', `PDF/A-${xmp.pdfaidPart}${xmp.pdfaidConformance || ''}`, 'Root XMP pdfaid');
    if (info.custom && info.custom['PTEX.Fullbanner']) addSw('TeX Engine', info.custom['PTEX.Fullbanner'], '/Info /PTEX.Fullbanner');

    (xmp.history || []).forEach((h, i) => {
      if (h.softwareAgent) addSw('XMP History Agent', h.softwareAgent, `xmpMM:History[${i + 1}]`, h.when || h.action || '');
    });
    xmp.historicalPackets.forEach((hp, i) => {
      if (hp.producer) addSw('Earlier Revision Producer', hp.producer, `Historical XMP #${i + 1} (${hp.source})`);
      if (hp.creatorTool) addSw('Earlier Revision Creator', hp.creatorTool, `Historical XMP #${i + 1} (${hp.source})`);
      if (hp.xmptk) addSw('Earlier Revision XMP SDK', hp.xmptk, `Historical XMP #${i + 1} (${hp.source})`);
    });
    xmp.embeddedAssetPackets.forEach((ep, i) => {
      if (ep.creatorTool) addSw('Embedded Asset Tool', ep.creatorTool, `Embedded Asset XMP #${i + 1} (${ep.source})`);
      if (ep.xmptk) addSw('Embedded Asset XMP SDK', ep.xmptk, `Embedded Asset XMP #${i + 1} (${ep.source})`);
    });
    ((structData && structData.revisionSoftwareHints) || []).forEach(rh => {
      if (rh.key === 'Author') return;
      addSw('Binary Stream Fingerprint', rh.value, rh.source, '', true);
    });
    ((structData && structData.signatures) || []).forEach(sg => {
      if (sg.signingSoftware) addSw('Digital Signing App', sg.signingSoftware, `Signature #${sg.index} /Prop_Build`);
      if (sg.filter || sg.subFilter) addSw('Signature Handler', [sg.filter, sg.subFilter].filter(Boolean).join(' · '), `Signature #${sg.index}`);
    });
    if (structData && structData.layerC && structData.layerC.vendorFormPages && structData.layerC.vendorFormPages.length) {
      addSw('Form XObject Tag', '/__aspose (Aspose.PDF Overlay)', `${structData.layerC.vendorFormPages.length} page(s)`);
    }

    const discrepancies = [];
    const xmptk = xmp.xmptk || '';
    const prodCombined = [info.producer, info.creator, xmp.producer, xmp.creatorTool].filter(Boolean).join(' ');

    if (/adobe xmp core/i.test(xmptk)) {
      const m = prodCombined.match(/\b(Aspose\.[A-Za-z]+|DocsCorp[^\s,;]*|pdfDocs|iText[^\s,;]*|Ghostscript|wkhtmltopdf|PyPDF\d*|pypdf|PDFsharp|ReportLab|Skia|Chromium|LibreOffice)\b/i);
      if (m) {
        discrepancies.push({
          code: 'PIPELINE_XMP_TOOLKIT_OVERWRITE',
          severity: 'HIGH',
          summary: `Downstream library '${m[1]}' overwrote /Producer or CreatorTool, while raw XMP header x:xmptk still preserves upstream toolkit '${xmptk}'.`,
          infoValue: info.producer || info.creator,
          xmpValue: xmptk
        });
      }
    }

    const xmpAuthor = xmp.dcCreators.join(', ') || null;
    if (xmpAuthor && !info.author) {
      discrepancies.push({
        code: 'RESIDUAL_XMP_CREATOR_AFTER_INFO_SCRUB',
        severity: 'HIGH',
        summary: `Trailer /Info /Author was cleared, but raw XMP <dc:creator> still exposes '${xmpAuthor}'.`,
        infoValue: null,
        xmpValue: xmpAuthor
      });
    } else if (info.author && xmpAuthor && info.author.toLowerCase() !== xmpAuthor.toLowerCase()) {
      discrepancies.push({
        code: 'AUTHOR_MISMATCH_INFO_VS_XMP',
        severity: 'MEDIUM',
        summary: `Trailer /Info /Author ('${info.author}') differs from XMP <dc:creator> ('${xmpAuthor}').`,
        infoValue: info.author,
        xmpValue: xmpAuthor
      });
    }

    if (xmp.dcTitle && !info.title) {
      discrepancies.push({
        code: 'RESIDUAL_XMP_TITLE_AFTER_INFO_SCRUB',
        severity: 'HIGH',
        summary: `Trailer /Info /Title is blank, but raw XMP <dc:title> still exposes '${xmp.dcTitle}'.`,
        infoValue: null,
        xmpValue: xmp.dcTitle
      });
    }

    const cTs = info.creationDate || xmp.createDateParsed;
    const mTs = info.modDate || xmp.modifyDateParsed;
    const creationToModSeconds = (cTs && mTs) ? (mTs.epochSec - cTs.epochSec) : null;

    if (info.modDate && xmp.modifyDateParsed) {
      const skew = Math.abs(info.modDate.epochSec - xmp.modifyDateParsed.epochSec);
      if (skew > 2) {
        discrepancies.push({
          code: 'TIMESTAMP_DESYNC_INFO_VS_XMP',
          severity: 'MEDIUM',
          summary: `/Info /ModDate and XMP xmp:ModifyDate diverge by ${skew}s.`,
          infoValue: info.modDate.raw,
          xmpValue: xmp.modifyDateParsed.raw
        });
      }
    }

    return { info, xmp, softwareInventory, creationToModSeconds, discrepancies };
  }

  // ---------------------------------------------------------------------------
  // Layer D: Geometry & Operator Audit for a Single Page
  // ---------------------------------------------------------------------------
  function mulMat(m1, m2) {
    return [
      m1[0] * m2[0] + m1[2] * m2[1],
      m1[1] * m2[0] + m1[3] * m2[1],
      m1[0] * m2[2] + m1[2] * m2[3],
      m1[1] * m2[2] + m1[3] * m2[3],
      m1[0] * m2[4] + m1[2] * m2[5] + m1[4],
      m1[1] * m2[4] + m1[3] * m2[5] + m1[5]
    ];
  }

  function applyPt(m, x, y) {
    return [m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]];
  }

  function rectArea(r) {
    return Math.max(0, r[2] - r[0]) * Math.max(0, r[3] - r[1]);
  }

  function rectOverlap(a, b) {
    const ix0 = Math.max(a[0], b[0]);
    const iy0 = Math.max(a[1], b[1]);
    const ix1 = Math.min(a[2], b[2]);
    const iy1 = Math.min(a[3], b[3]);
    return (ix1 > ix0 && iy1 > iy0) ? (ix1 - ix0) * (iy1 - iy0) : 0;
  }

  function parseRgb255(args) {
    if (!args || !args.length) return [0, 0, 0];
    if (typeof args[0] === 'string') {
      const hex = args[0].replace('#', '');
      if (hex.length === 6) {
        return [parseInt(hex.slice(0, 2), 16), parseInt(hex.slice(2, 4), 16), parseInt(hex.slice(4, 6), 16)];
      }
    }
    const src = (Array.isArray(args[0]) || ArrayBuffer.isView(args[0])) ? args[0] : args;
    if (src.length >= 3) {
      const maxVal = Math.max(Number(src[0]) || 0, Number(src[1]) || 0, Number(src[2]) || 0);
      const scale = maxVal <= 1.001 && (src[0] % 1 !== 0 || src[1] % 1 !== 0 || src[2] % 1 !== 0 || maxVal === 1) ? 255 : 1;
      // PDF.js OPS.setFillRGBColor normally passes 0..255 integers (or #rrggbb string in newer builds)
      const isZeroToOne = maxVal <= 1 && args.length >= 3 && typeof args[0] === 'number' && !Number.isInteger(args[0]);
      const mult = isZeroToOne ? 255 : 1;
      return [Math.round((Number(src[0]) || 0) * mult), Math.round((Number(src[1]) || 0) * mult), Math.round((Number(src[2]) || 0) * mult)];
    }
    return [0, 0, 0];
  }

  function cmykToRgb255(args) {
    const c = Number(args[0]) || 0, m = Number(args[1]) || 0, y = Number(args[2]) || 0, k = Number(args[3]) || 0;
    return [
      Math.round(255 * (1 - c) * (1 - k)),
      Math.round(255 * (1 - m) * (1 - k)),
      Math.round(255 * (1 - y) * (1 - k))
    ];
  }

  const CURSOR_SLIP_RE = /^(?:\d{4}-\d{1,2}-\d?|\d{2}-\d{1,2}-?|\d{4}-\d{1,2}-|[0-3]?\d\.[01]?\d\.(?:\d{1,3})?|[A-Za-z0-9._%+-]{1,24}@)$/;

  async function analyzeSinglePageLayerD(page, pNum, pStruct) {
    const OPS = global.pdfjsLib.OPS;
    const view = page.view || [0, 0, 595.28, 841.89];
    const cropRect = (pStruct && pStruct.cropRect) || [
      Math.min(view[0], view[2]),
      Math.min(view[1], view[3]),
      Math.max(view[0], view[2]),
      Math.max(view[1], view[3])
    ];
    const mediaRect = (pStruct && pStruct.mediaRect) || cropRect;
    const pageArea = Math.max(1, rectArea(cropRect));
    const darkMax255 = 56; // ~0.22 luminance threshold

    const [opList, textContent, annotations] = await Promise.all([
      page.getOperatorList(),
      page.getTextContent(),
      page.getAnnotations().catch(() => [])
    ]);

    const candidateMasks = [];
    const nonWhiteBgs = [];
    const textPaints = [];
    let sawTr3 = Boolean(pStruct && pStruct.hasTr3InRawStream);
    const invisibleRuns = [];
    const zeroAlphaRuns = [];

    const stack = [];
    let st = {
      ctm: [1, 0, 0, 1, 0, 0],
      fillRgb: [0, 0, 0],
      strokeRgb: [0, 0, 0],
      fillAlpha: 1,
      lineWidth: 1,
      trMode: 0,
      formDepth: 0,
      annotDepth: 0
    };
    let inText = false;
    let pendingPath = null;

    const fillSet = new Set([OPS.fill, OPS.eoFill, OPS.fillStroke, OPS.eoFillStroke, OPS.closeFillStroke, OPS.closeEOFillStroke]);
    const strokeSet = new Set([OPS.stroke, OPS.closeStroke]);

    for (let i = 0; i < opList.fnArray.length; i++) {
      const fn = opList.fnArray[i];
      const args = opList.argsArray[i];

      if (fn === OPS.save) {
        stack.push({
          ctm: st.ctm.slice(),
          fillRgb: st.fillRgb.slice(),
          strokeRgb: st.strokeRgb.slice(),
          fillAlpha: st.fillAlpha,
          lineWidth: st.lineWidth,
          trMode: st.trMode,
          formDepth: st.formDepth,
          annotDepth: st.annotDepth
        });
      } else if (fn === OPS.restore) {
        if (stack.length) st = stack.pop();
      } else if (fn === OPS.setGState && Array.isArray(args && args[0])) {
        for (const pair of args[0]) {
          if (Array.isArray(pair) && pair[0] === 'ca' && typeof pair[1] === 'number') {
            st.fillAlpha = pair[1];
          }
        }
      } else if (fn === OPS.beginAnnotation) {
        st.annotDepth++;
      } else if (fn === OPS.endAnnotation) {
        st.annotDepth = Math.max(0, st.annotDepth - 1);
      } else if (fn === OPS.beginText) {
        inText = true;
      } else if (fn === OPS.endText) {
        inText = false;
      } else if (fn === OPS.setTextRenderingMode && args) {
        st.trMode = Number(args[0]) || 0;
        if (st.trMode === 3) sawTr3 = true;
      } else if (fn === OPS.setLineWidth && args) {
        st.lineWidth = Number(args[0]) || 1;
      } else if (fn === OPS.transform && args && args.length >= 6) {
        st.ctm = mulMat(st.ctm, args);
      } else if (fn === OPS.paintFormXObjectBegin) {
        stack.push({
          ctm: st.ctm.slice(),
          fillRgb: st.fillRgb.slice(),
          strokeRgb: st.strokeRgb.slice(),
          fillAlpha: st.fillAlpha,
          lineWidth: st.lineWidth,
          trMode: st.trMode,
          formDepth: st.formDepth,
          annotDepth: st.annotDepth
        });
        if (args && Array.isArray(args[0]) && args[0].length >= 6) {
          st.ctm = mulMat(st.ctm, args[0]);
        }
        st.formDepth++;
      } else if (fn === OPS.paintFormXObjectEnd) {
        if (stack.length) st = stack.pop();
      } else if (fn === OPS.setFillRGBColor) {
        st.fillRgb = parseRgb255(args);
      } else if (fn === OPS.setFillGray && args) {
        const g = args[0] <= 1 ? Math.round(Number(args[0]) * 255) : Math.round(Number(args[0]));
        st.fillRgb = [g, g, g];
      } else if (fn === OPS.setFillCMYKColor && args) {
        st.fillRgb = cmykToRgb255(args);
      } else if (fn === OPS.setStrokeRGBColor) {
        st.strokeRgb = parseRgb255(args);
      } else if (fn === OPS.setStrokeGray && args) {
        const g = args[0] <= 1 ? Math.round(Number(args[0]) * 255) : Math.round(Number(args[0]));
        st.strokeRgb = [g, g, g];
      } else if (fn === OPS.setStrokeCMYKColor && args) {
        st.strokeRgb = cmykToRgb255(args);
      } else if (fn === OPS.showText || fn === OPS.showSpacedText) {
        const glyphs = args && args[0];
        const run = Array.isArray(glyphs) ? glyphs.map(g => g?.unicode || '').join('').trim() : '';
        if (inText && run && !st.annotDepth) {
          if (st.trMode === 3) invisibleRuns.push(run);
          if (st.fillAlpha <= 0.02) zeroAlphaRuns.push(run);
          textPaints.push({ letters: run.normalize('NFKC').replace(/\s/g, ''), opIndex: i,
            white: st.trMode === 0 && Math.min(...st.fillRgb) >= 250 });
        }
      } else if ((fn === OPS.paintImageXObject || fn === OPS.paintInlineImageXObject) && st.annotDepth === 0) {
        const p1 = applyPt(st.ctm, 0, 0), p2 = applyPt(st.ctm, 1, 0), p3 = applyPt(st.ctm, 1, 1), p4 = applyPt(st.ctm, 0, 1);
        const r = [
          Math.min(p1[0], p2[0], p3[0], p4[0]),
          Math.min(p1[1], p2[1], p3[1], p4[1]),
          Math.max(p1[0], p2[0], p3[0], p4[0]),
          Math.max(p1[1], p2[1], p3[1], p4[1])
        ];
        const w = r[2] - r[0], h = r[3] - r[1];
        if (w >= 8 && h >= 4 && (w * h) < pageArea * 0.65) {
          candidateMasks.push({ source: 'Raster Image Patch (/Image)', rect: r, isRasterOnlyIfOverText: true, opIndex: i });
        }
      } else if (fn === OPS.constructPath && args && args.length >= 2) {
        const subOps = args[0];
        const coords = args[1];
        let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
        let ci = 0;
        const pt = (x, y) => {
          const [tx, ty] = applyPt(st.ctm, x, y);
          if (tx < minX) minX = tx;
          if (ty < minY) minY = ty;
          if (tx > maxX) maxX = tx;
          if (ty > maxY) maxY = ty;
        };
        for (let s = 0; s < subOps.length; s++) {
          const sop = subOps[s];
          if (sop === OPS.rectangle) {
            const rx = coords[ci++], ry = coords[ci++], rw = coords[ci++], rh = coords[ci++];
            pt(rx, ry); pt(rx + rw, ry); pt(rx + rw, ry + rh); pt(rx, ry + rh);
          } else if (sop === OPS.moveTo || sop === OPS.lineTo) {
            pt(coords[ci++], coords[ci++]);
          } else if (sop === OPS.curveTo) {
            pt(coords[ci++], coords[ci++]); pt(coords[ci++], coords[ci++]); pt(coords[ci++], coords[ci++]);
          } else if (sop === OPS.curveTo2 || sop === OPS.curveTo3) {
            pt(coords[ci++], coords[ci++]); pt(coords[ci++], coords[ci++]);
          }
        }
        pendingPath = (isFinite(minX) && isFinite(maxX)) ? [minX, minY, maxX, maxY] : null;
      } else if (fillSet.has(fn)) {
        if (pendingPath && st.annotDepth === 0) {
          const r = pendingPath;
          const w = r[2] - r[0], h = r[3] - r[1], area = w * h;
          const isDark = Math.max(st.fillRgb[0], st.fillRgb[1], st.fillRgb[2]) <= darkMax255;
          if (Math.min(st.fillRgb[0], st.fillRgb[1], st.fillRgb[2]) < 244) {
            nonWhiteBgs.push({ rect: r, opIndex: i, isDark });
          }
          if (isDark && w >= 6.0 && h >= 3.2 && area < pageArea * 0.80) {
            const formTags = pStruct && pStruct.formOverlayTags && pStruct.formOverlayTags.length
              ? ` (${pStruct.formOverlayTags.slice(0, 2).join(', ')})`
              : '';
            const srcName = st.formDepth > 0 ? `Form XObject Vector Mask${formTags}` : 'Vector Fill Mask (re/f)';
            candidateMasks.push({ source: srcName, rect: r, opIndex: i });
          }
        }
        pendingPath = null;
      } else if (strokeSet.has(fn)) {
        if (pendingPath && st.annotDepth === 0) {
          const scaleApprox = Math.hypot(st.ctm[0], st.ctm[1]) || 1;
          const effLw = st.lineWidth * scaleApprox;
          const isDarkStroke = Math.max(st.strokeRgb[0], st.strokeRgb[1], st.strokeRgb[2]) <= darkMax255;
          if (effLw >= 8.0 && isDarkStroke) {
            let r = pendingPath.slice();
            if (r[3] - r[1] < effLw) {
              const ym = (r[1] + r[3]) * 0.5;
              r = [r[0], ym - effLw * 0.5, r[2], ym + effLw * 0.5];
            }
            if ((r[2] - r[0]) >= 6.0) {
              candidateMasks.push({ source: `Thick Marker Stroke (${effLw.toFixed(1)}pt)`, rect: r, opIndex: i });
            }
          }
        }
        pendingPath = null;
      } else if (fn === OPS.endPath) {
        pendingPath = null;
      }
    }

    // Annotations & Action URIs
    const annotationFindings = [];
    for (const an of annotations) {
      if (!an || an.subtype === 'Popup') continue;
      const sub = an.subtype || 'Annot';
      const author = (an.titleObj && an.titleObj.str) || an.title || null;
      const note = ((an.contentsObj && an.contentsObj.str) || an.contents || '').trim();
      const uri = (an.url || an.unsafeUrl || '').trim();
      const ar = an.rect && an.rect.length >= 4
        ? [Math.min(an.rect[0], an.rect[2]), Math.min(an.rect[1], an.rect[3]), Math.max(an.rect[0], an.rect[2]), Math.max(an.rect[1], an.rect[3])]
        : null;

      const createdAt = an.creationDate || null;
      const modifiedAt = an.modificationDate || null;
      if (note) {
        annotationFindings.push({ page: pNum, kind: `Annotation Comment (/${sub})`, author, createdAt, modifiedAt, rect: ar, rawText: note });
      }
      if (uri) {
        annotationFindings.push({ page: pNum, kind: 'Action URI (/Link)', author: null, createdAt, modifiedAt, rect: ar, rawText: uri, isMailto: /^mailto:/i.test(uri) });
      }
      if (!ar || sub === 'Link' || sub === 'Popup') continue;
      const c = an.color ? [an.color[0], an.color[1], an.color[2]] : null;
      const isDarkA = c && Math.max(c[0], c[1], c[2]) <= darkMax255;
      if (sub === 'Redact' || (isDarkA && ['Square', 'Highlight', 'Ink', 'Polygon', 'FreeText'].includes(sub))) {
        if ((ar[2] - ar[0]) >= 6 && (ar[3] - ar[1]) >= 3.2) {
          candidateMasks.push({ source: `Unflattened /${sub} Annotation`, rect: ar, opIndex: 999999 });
        }
      }
    }

    // Tokenize text items into word-level boxes in PDF user space (so both mask intersections and <1pt cursor slips work identically)
    const wordBoxes = [];
    const offCropWords = [];
    const isCropped = Boolean(pStruct && pStruct.isCropped);

    // PDF.js may join adjacent paint operations or split a run into words.
    // Match in stream order so repeated labels keep their own color and order.
    const letters = textPaints.map(p => p.letters).join('');
    let offset = 0, paintIndex = 0, paintEnd = textPaints[0]?.letters.length || 0;
    function paintFor(word) {
      const normalized = word.normalize('NFKC');
      if (!letters.startsWith(normalized, offset)) return null;
      while (paintEnd <= offset && paintIndex + 1 < textPaints.length) {
        paintEnd += textPaints[++paintIndex].letters.length;
      }
      offset += normalized.length;
      return textPaints[paintIndex];
    }

    for (let idx = 0; idx < textContent.items.length; idx++) {
      const item = textContent.items[idx];
      const rawStr = item.str || '';
      if (!rawStr.trim()) continue;
      const tr = item.transform;
      const fontH = Math.max(Math.hypot(tr[2], tr[3]), Math.hypot(tr[0], tr[1]), item.height || 0, 4);
      const totalW = Math.max(item.width || (rawStr.length * fontH * 0.5), 2);
      const baseX = tr[4];
      const y0 = tr[5] - fontH * 0.18;
      const y1 = tr[5] + fontH * 0.84;

      // Split multi-word runs proportionally by character offsets for precise sub-box & cursor-slip matching
      const tokenRe = /\S+/g;
      let tm;
      const len = Math.max(rawStr.length, 1);
      while ((tm = tokenRe.exec(rawStr)) !== null) {
        const tok = tm[0];
        const x0 = baseX + (tm.index / len) * totalW;
        const x1 = baseX + ((tm.index + tok.length) / len) * totalW;
        const rect = [x0, y0, x1, y1];
        const outsideCrop = isCropped && (
          x1 < cropRect[0] - 1.5 ||
          x0 > cropRect[2] + 1.5 ||
          y1 < cropRect[1] - 1.5 ||
          y0 > cropRect[3] + 1.5
        );
        if (outsideCrop) offCropWords.push({ text: tok, rect });
        wordBoxes.push({ text: tok, rect, paint: paintFor(tok), outsideCrop, area: Math.max(rectArea(rect), 1) });
      }
    }

    const croppedMarginFindings = [];
    if (offCropWords.length > 0) {
      const rawCropText = offCropWords.map(w => w.text).join(' ');
      croppedMarginFindings.push({
        page: pNum,
        cropRect: cropRect.map(v => Number(v.toFixed(2))),
        mediaRect: mediaRect.map(v => Number(v.toFixed(2))),
        rect: offCropWords[0].rect.map(v => Number(v.toFixed(2))),
        wordCount: offCropWords.length,
        charCount: countNonSpaceChars(rawCropText),
        rawText: rawCropText
      });
    }

    const hiddenTextFindings = [];
    // Match white glyphs to text outside colored backgrounds, excluding headings.
    const whiteWords = wordBoxes.filter(w => !w.outsideCrop && w.paint?.white &&
      !nonWhiteBgs.some(bg => bg.opIndex < w.paint.opIndex && rectOverlap(w.rect, bg.rect) / w.area >= 0.45));
    if (whiteWords.length) {
      hiddenTextFindings.push({ page: pNum, kind: 'WHITE_ON_WHITE_TEXT',
        rawText: whiteWords.map(w => w.text).join(' ') });
    }
    if (sawTr3) {
      hiddenTextFindings.push({
        page: pNum,
        kind: 'INVISIBLE_RENDER_MODE_TR3',
        rawText: invisibleRuns.join(' ') || (pStruct && pStruct.tr3RecoveredText) || 'Invisible text rendering operator (3 Tr) active in page stream.'
      });
    }
    if (zeroAlphaRuns.length > 0) {
      hiddenTextFindings.push({
        page: pNum,
        kind: 'ZERO_OPACITY_EXTGSTATE_CA0',
        rawText: zeroAlphaRuns.join(' ')
      });
    }

    // Deduplicate geometrically identical candidate masks
    const deduped = [];
    for (const cm of candidateMasks) {
      const r = cm.rect;
      if (deduped.some(ex =>
        Math.abs(ex.rect[0] - r[0]) < 0.8 &&
        Math.abs(ex.rect[1] - r[1]) < 0.8 &&
        Math.abs(ex.rect[2] - r[2]) < 0.8 &&
        Math.abs(ex.rect[3] - r[3]) < 0.8
      )) continue;
      deduped.push(cm);
    }

    const pageMasks = [];
    let pageFakeCount = 0;
    let pageDestructiveCount = 0;
    let pageLeakedChars = 0;
    let pageLeakedWords = 0;

    for (const cm of deduped) {
      const mr = cm.rect;
      const hits = [];
      for (const wb of wordBoxes) {
        const ov = rectOverlap(mr, wb.rect);
        if (ov <= 0) continue;
        const cx = (wb.rect[0] + wb.rect[2]) * 0.5;
        const cy = (wb.rect[1] + wb.rect[3]) * 0.5;
        if ((ov / wb.area) >= 0.30 || (cx >= mr[0] && cx <= mr[2] && cy >= mr[1] && cy <= mr[3])) {
          hits.push(wb);
        }
      }

      if (cm.isRasterOnlyIfOverText && hits.length === 0) continue;

      // Exclude text painted visibly on top of a background. Only rely on
      // operator order when a text item has a matching glyph run.
      if (hits.length && hits.every(w => w.paint && w.paint.opIndex > cm.opIndex)) continue;
      for (let i = hits.length - 1; i >= 0; i--) {
        if (hits[i].paint?.opIndex > cm.opIndex) hits.splice(i, 1);
      }

      hits.sort((a, b) => (Math.abs(b.rect[1] - a.rect[1]) > 4 ? b.rect[1] - a.rect[1] : a.rect[0] - b.rect[0]));
      const rawHitText = hits.map(h => h.text).join(' ').trim();
      const cCount = countNonSpaceChars(rawHitText);
      const wCount = countWords(rawHitText);

      const classification = cCount > 0 ? 'FAKE_LEAKING_OVERLAY' : 'NO_EXTRACTABLE_TEXT';
      if (cCount > 0) {
        pageFakeCount++;
        pageLeakedChars += cCount;
        pageLeakedWords += wCount;
      } else {
        pageDestructiveCount++;
      }

      pageMasks.push({
        maskId: `P${pNum}-M${pageMasks.length + 1}`,
        page: pNum,
        classification,
        source: cm.source,
        rect: mr.map(v => Number(v.toFixed(2))),
        charCount: cCount,
        wordCount: wCount,
        rawText: rawHitText
      });
    }

    // Box-over-Box Stacked Collisions
    const pageBoxCollisions = [];
    for (let i = 0; i < pageMasks.length; i++) {
      const outer = pageMasks[i];
      const ao = rectArea(outer.rect);
      for (let j = 0; j < pageMasks.length; j++) {
        if (i === j) continue;
        const inner = pageMasks[j];
        const ai = rectArea(inner.rect);
        if (ao <= ai * 1.15 || ai <= 0) continue;
        const ov = rectOverlap(outer.rect, inner.rect);
        if ((ov / ai) >= 0.55 && outer.classification !== inner.classification) {
          outer.isBoxOverBoxOuter = true;
          inner.isBoxOverBoxInner = true;
          pageBoxCollisions.push({
            page: pNum,
            outerMaskId: outer.maskId,
            outerClassification: outer.classification,
            outerRect: outer.rect,
            innerMaskId: inner.maskId,
            innerClassification: inner.classification,
            innerRect: inner.rect,
            overlapRatio: Number((ov / ai).toFixed(3))
          });
        }
      }
    }

    // Manual Text-Cursor Slip Detector (< 1.0 pt / tight baseline-aligned surviving fragment next to NO_EXTRACTABLE_TEXT)
    const pageCursorSlips = [];
    for (const dm of pageMasks) {
      if (dm.classification !== 'NO_EXTRACTABLE_TEXT') continue;
      const mr = dm.rect;
      const mh = Math.max(1, mr[3] - mr[1]);
      for (const wb of wordBoxes) {
        if (rectOverlap(mr, wb.rect) / wb.area > 0.25) continue;
        const vOv = Math.min(mr[3], wb.rect[3]) - Math.max(mr[1], wb.rect[1]);
        if (vOv < mh * 0.40) continue;
        const leftGap = mr[0] - wb.rect[2];
        const rightGap = wb.rect[0] - mr[2];
        let gap = null, side = '';
        if (leftGap >= -1.5 && leftGap <= 3.5) { gap = leftGap; side = 'left_prefix'; }
        else if (rightGap >= -1.5 && rightGap <= 3.5) { gap = rightGap; side = 'right_suffix'; }
        if (gap === null) continue;

        const tok = wb.text;
        const isFrag = CURSOR_SLIP_RE.test(tok);
        const isSubPt = Math.abs(gap) < 1.0 && /[A-Za-z0-9-]$/.test(tok);
        if (isFrag || isSubPt) {
          dm.hasCursorSlip = true;
          pageCursorSlips.push({
            page: pNum,
            maskId: dm.maskId,
            maskRect: mr,
            wordRect: wb.rect.map(v => Number(v.toFixed(2))),
            adjacentSide: side,
            gapPt: Number(Math.max(0, gap).toFixed(3)),
            rawFragment: tok
          });
        }
      }
    }

    const hasUid = Boolean(pStruct && pStruct.uid);
    const hasC2 = Boolean(pStruct && pStruct.hasC2Font);
    const hasCutouts = Boolean(pStruct && pStruct.hasClippingCutouts);
    const isTwoHandPage =
      (pageFakeCount > 0 && pageDestructiveCount > 0) ||
      (pageFakeCount > 0 && (hasUid || hasC2)) ||
      pageBoxCollisions.length > 0;

    let spectrumState = 'UNMASKED';
    if (isTwoHandPage) spectrumState = 'TWO_HAND_MIXED';
    else if (pageFakeCount > 0) spectrumState = 'LEAKING_FAKE_REDACTION';
    else if (pageCursorSlips.length > 0 || croppedMarginFindings.length > 0 || hiddenTextFindings.length > 0) {
      spectrumState = 'HIDDEN_OR_SLIP_ANOMALY';
    } else if (pageDestructiveCount > 0 || hasUid) {
      spectrumState = 'NO_EXTRACTABLE_TEXT';
    }

    return {
      pageSummary: {
        page: pNum,
        cropRect,
        mediaRect,
        isCropped,
        spectrumState,
        fakeMaskCount: pageFakeCount,
        destructiveMaskCount: pageDestructiveCount,
        leakedCharCount: pageLeakedChars,
        leakedWordCount: pageLeakedWords,
        boxOverBoxCount: pageBoxCollisions.length,
        cursorSlipCount: pageCursorSlips.length,
        hasUidRebuildTag: hasUid,
        uidValue: pStruct ? pStruct.uid : null,
        hasC2FontTag: hasC2,
        hasClippingCutouts: hasCutouts,
        streamBytes: pStruct ? pStruct.streamBytes : 0,
        streamFragmentationBloat: Boolean(pStruct && pStruct.streamBytes > 500000),
        offCropWordCount: offCropWords.length,
        hiddenVectorCount: hiddenTextFindings.length + croppedMarginFindings.length
      },
      pageText: textContent.items.map(it => (it.str || '') + (it.hasEOL ? '\n' : '')).join('').trim(),
      pageMasks,
      pageBoxCollisions,
      pageCursorSlips,
      croppedMarginFindings,
      hiddenTextFindings,
      annotationFindings
    };
  }

  // ---------------------------------------------------------------------------
  // Open PDF.js Document Safely (works on both https:// and file://)
  // ---------------------------------------------------------------------------
  async function openPdfJsDocument(bytes) {
    const copy = new Uint8Array(bytes.length);
    copy.set(bytes);
    try {
      return await global.pdfjsLib.getDocument({
        data: copy,
        isEvalSupported: false,
        disableAutoFetch: true
      }).promise;
    } catch (_) {
      const retryCopy = new Uint8Array(bytes.length);
      retryCopy.set(bytes);
      return await global.pdfjsLib.getDocument({
        data: retryCopy,
        disableWorker: true,
        isEvalSupported: false
      }).promise;
    }
  }

  // ---------------------------------------------------------------------------
  // Master 7-Layer Audit Entrypoint (Chunked Async Scanning Across ALL Pages)
  // ---------------------------------------------------------------------------
  async function auditPdfBytes(rawBytes, fileName, options = {}) {
    const bytes = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
    const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
    const keepPdfProxy = options.keepPdfProxy !== false;

    const latin1 = bytesToLatin1(bytes);
    const [layerA, structData, pdfDoc] = await Promise.all([
      analyzeLayerABinary(bytes, latin1),
      inspectStructureAndLayerC(bytes, latin1),
      openPdfJsDocument(bytes)
    ]);

    const pdfJsMeta = await pdfDoc.getMetadata().catch(() => ({ info: {}, metadata: null }));
    const layerB = analyzeLayerBMetadata(pdfJsMeta, structData);
    const layerC = structData.layerC;
    const signatures = structData.signatures || [];
    const threats = structData.threats || { activePrimitives: {}, externalUrls: [], uncPaths: [], embeddedFiles: [], jsSnippets: [] };

    const numPages = pdfDoc.numPages;
    const pages = [];
    const masks = [];
    const boxOverBoxCollisions = [];
    const manualCursorSlips = [];
    const croppedMarginLeaks = [];
    const hiddenTextFindings = [];
    const annotationAndUriFindings = [];

    let fakeLeakingMaskCount = 0;
    let trueDestructiveMaskCount = 0;
    let totalLeakedChars = 0;
    let totalLeakedWords = 0;

    const pageTexts = [];
    const expanded = structData.expandedBytes ? await openPdfJsDocument(structData.expandedBytes) : null;
    try {
      // Audit EVERY page 1..numPages without any 100-page truncation, yielding every 15 pages
      for (let p = 1; p <= numPages; p++) {
        if (onProgress && (p === 1 || p % 5 === 0 || p === numPages)) {
          onProgress({ current: p, total: numPages, fileName });
        }
        const page = await (expanded || pdfDoc).getPage(p);
        const pRes = await analyzeSinglePageLayerD(page, p, structData.pageStruct[p] || null);

        pages.push(pRes.pageSummary);
        pageTexts.push(pRes.pageText);
        pRes.pageMasks.forEach(m => masks.push(m));
        pRes.pageBoxCollisions.forEach(b => boxOverBoxCollisions.push(b));
        pRes.pageCursorSlips.forEach(s => manualCursorSlips.push(s));
        pRes.croppedMarginFindings.forEach(c => croppedMarginLeaks.push(c));
        pRes.hiddenTextFindings.forEach(h => hiddenTextFindings.push(h));
        pRes.annotationFindings.forEach(a => annotationAndUriFindings.push(a));

        fakeLeakingMaskCount += pRes.pageSummary.fakeMaskCount;
        trueDestructiveMaskCount += pRes.pageSummary.destructiveMaskCount;
        totalLeakedChars += pRes.pageSummary.leakedCharCount;
        totalLeakedWords += pRes.pageSummary.leakedWordCount;

        if (p > 1 && numPages > 40) {
          try { page.cleanup(); } catch (_) {}
        }
        if (p % 15 === 0) {
          await yieldToBrowser();
        }
      }
    } finally {
      if (expanded) await expanded.destroy();
    }

    // Batch Timing vs Manual Review Anomaly (Layer D7)
    const timingAnomalies = [];
    const deltaSec = layerB.creationToModSeconds;
    const totalMasks = fakeLeakingMaskCount + trueDestructiveMaskCount;
    const titleStr = layerB.info.title || layerB.xmp.dcTitle || '';
    const hasRevOne = /\(\d{5,12}\.1\)/.test(titleStr);

    if (deltaSec !== null) {
      if (deltaSec < 0) {
        timingAnomalies.push({
          code: 'NEGATIVE_TIMESTAMP_CAUSALITY',
          severity: 'HIGH',
          deltaSeconds: deltaSec,
          detail: `ModifyDate precedes CreateDate by ${Math.abs(deltaSec)}s.`
        });
      } else if ((numPages >= 50 || totalMasks >= 20) && deltaSec <= 120) {
        timingAnomalies.push({
          code: 'AUTOMATED_BULK_ASSEMBLY_WINDOW',
          severity: 'HIGH',
          deltaSeconds: deltaSec,
          detail: `${numPages} page(s) with ${totalMasks} visual mask(s) were created and modified within ${deltaSec}s, according to the document timestamps.`
        });
      } else if (hasRevOne && deltaSec <= 5) {
        timingAnomalies.push({
          code: 'INSTANT_REVISION_ONE_EXPORT',
          severity: 'MEDIUM',
          deltaSeconds: deltaSec,
          detail: `DMS revision '.1' document exported in ${deltaSec}s between CreateDate and ModifyDate.`
        });
      }
    }

    const twoHandMixedPages = pages.filter(pg => pg.spectrumState === 'TWO_HAND_MIXED').map(pg => pg.page);
    const isTwoHandMixedDocument =
      twoHandMixedPages.length > 0 ||
      (fakeLeakingMaskCount > 0 && (trueDestructiveMaskCount > 0 || layerC.uidPages.length > 0));

    const layerD = {
      pageCount: numPages,
      totalVisualMasks: totalMasks,
      fakeLeakingMaskCount,
      trueDestructiveMaskCount,
      totalLeakedChars,
      totalLeakedWords,
      isTwoHandMixedDocument,
      twoHandMixedPages,
      boxOverBoxCollisions,
      manualCursorSlips,
      croppedMarginLeaks,
      hiddenTextFindings,
      annotationAndUriFindings,
      timingAnomalies,
      pages,
      masks
    };

    const rawHeadTail = latin1.slice(0, 200000) + '\n' + (latin1.length > 200000 ? latin1.slice(-200000) : '');
    const visualSignatories = (global.PDFWitnessCrypto && typeof global.PDFWitnessCrypto.extractVisualSignatoryFootprints === 'function')
      ? global.PDFWitnessCrypto.extractVisualSignatoryFootprints(pageTexts, latin1)
      : [];
    const layerE = global.PDFWitnessRules.evaluateLayerECves(layerB, signatures, threats, layerC, layerA);
    const layerF = global.PDFWitnessRules.evaluateLayerFOpsec(layerB, rawHeadTail);

    // Reconstruct Universal Artifact & Provenance Lifecycle Graph (adapts dynamically to ANY PDF!)
    const provNodes = [];
    const provEdges = [];
    const pushNode = (node, edgeLabel = null) => {
      if (provNodes.length > 0 && edgeLabel) {
        provEdges.push({ from: provNodes[provNodes.length - 1].id, to: node.id, label: edgeLabel });
      }
      provNodes.push(node);
    };

    const authorActor = layerB.info.author || (layerB.xmp.dcCreators && layerB.xmp.dcCreators[0]) || 'Unattributed Host';
    const creatorApp = layerB.info.creator || layerB.xmp.creatorTool || 'Unknown Authoring App';
    const producerApp = layerB.info.producer || layerB.xmp.producer || 'Unknown PDF Producer';
    const createDisp = (layerB.info.creationDate && layerB.info.creationDate.display) || (layerB.xmp.createDateParsed && layerB.xmp.createDateParsed.display) || layerB.info.creationDateRaw || layerB.xmp.createDate || '';
    const modDisp = (layerB.info.modDate && layerB.info.modDate.display) || (layerB.xmp.modifyDateParsed && layerB.xmp.modifyDateParsed.display) || layerB.info.modDateRaw || layerB.xmp.modifyDate || '';

    pushNode({
      id: 'origin',
      stage: 'AUTHORING',
      title: creatorApp,
      subtitle: authorActor,
      timestamp: createDisp,
      status: layerF.length > 0 ? 'warn' : 'info',
      details: [
        ['Author / Account', authorActor],
        ['Creator Application', creatorApp],
        ['Original Title', layerB.info.title || layerB.xmp.dcTitle || fileName],
        ['CreateDate', createDisp || '—'],
        ['Fonts Sampled', `${layerC.totalUniqueFonts} (${layerC.inferredPipelines.map(p => p.code).join(', ') || 'Standard'})`]
      ]
    });

    const sdkCves = layerE.filter(c => c.classification === 'DIRECT_NATIVE_CVE' || c.classification === 'EOL_TRANSITIVE_SCA');
    pushNode({
      id: 'compiler',
      stage: 'PDF_ENGINE',
      title: producerApp,
      subtitle: layerB.xmp.xmptk || `PDF-${layerA.pdfVersion}`,
      timestamp: createDisp,
      status: sdkCves.some(c => c.severity === 'CRITICAL') ? 'critical' : (sdkCves.length ? 'warn' : 'ok'),
      details: [
        ['PDF Producer', producerApp],
        ['Root XMP SDK (x:xmptk)', layerB.xmp.xmptk || 'None'],
        ['PDF Version / Archival', `PDF-${layerA.pdfVersion}${layerB.xmp.pdfaidPart ? ` · PDF/A-${layerB.xmp.pdfaidPart}${layerB.xmp.pdfaidConformance || ''}` : ''}`],
        ['DocumentID UUID', layerB.xmp.documentId || '—'],
        ['Trailer /ID[0]', layerA.latestTrailerId ? layerA.latestTrailerId.birthId : '—'],
        ['SDK Advisories', sdkCves.length ? sdkCves.map(c => `${c.component} (${c.cves.slice(0, 2).join(', ') || c.advisory})`).join('; ') : 'None triggered']
      ]
    }, 'compiled via');

    if ((layerB.xmp.embeddedAssetPackets && layerB.xmp.embeddedAssetPackets.length) || (layerB.xmp.history && layerB.xmp.history.length)) {
      const assetTks = Array.from(new Set((layerB.xmp.embeddedAssetPackets || []).map(p => p.xmptk || p.creatorTool).filter(Boolean)));
      const histCount = (layerB.xmp.history || []).length;
      pushNode({
        id: 'assets_history',
        stage: 'ASSETS_HISTORY',
        title: `${(layerB.xmp.embeddedAssetPackets || []).length} Embedded XMP · ${histCount} stEvt`,
        subtitle: assetTks[0] || ((layerB.xmp.history || [])[0] && layerB.xmp.history[0].softwareAgent) || 'Embedded Asset / History Trail',
        timestamp: ((layerB.xmp.history || [])[0] && layerB.xmp.history[0].when) || '',
        status: 'info',
        details: [
          ['Total XMP Streams', String(layerB.xmp.packetCount)],
          ['Embedded Asset Toolkits', assetTks.join(' · ') || 'None'],
          ['xmpMM:History Events', histCount ? layerB.xmp.history.slice(0, 5).map(h => `${h.action || 'edit'} @ ${h.when || '?'} (${h.softwareAgent || '?'})`).join(' | ') : 'None']
        ]
      }, 'embeds / edits');
    }

    const ap = threats.activePrimitives || {};
    const activeThreatCount = (ap.javascript || 0) + (ap.launchAction || 0) + (ap.jbig2Streams || 0) + (ap.xfaForms || 0) + (threats.embeddedFiles || []).length + (threats.uncPaths || []).length;
    if (activeThreatCount > 0) {
      const threatLabels = [];
      if (ap.javascript) threatLabels.push(`/JS (${ap.javascript})`);
      if (ap.openAction) threatLabels.push(`/OpenAction (${ap.openAction})`);
      if (ap.launchAction) threatLabels.push(`/Launch (${ap.launchAction})`);
      if (ap.jbig2Streams) threatLabels.push(`/JBIG2 (${ap.jbig2Streams})`);
      if (ap.xfaForms) threatLabels.push(`/XFA (${ap.xfaForms})`);
      if ((threats.embeddedFiles || []).length) threatLabels.push(`Attachments (${threats.embeddedFiles.length})`);
      if ((threats.uncPaths || []).length) threatLabels.push(`UNC (${threats.uncPaths.length})`);
      pushNode({
        id: 'active_threats',
        stage: 'ACTIVE_THREATS',
        title: threatLabels.slice(0, 3).join(' · ') || 'Active PDF Objects',
        subtitle: `${threats.externalUrls.length} external URL(s)`,
        timestamp: '',
        status: (ap.launchAction || ap.jbig2Streams || (ap.javascript && (ap.openAction || ap.additionalActions)) || (threats.uncPaths || []).length) ? 'critical' : 'warn',
        details: [
          ['Active Triggers', threatLabels.join(', ') || 'None'],
          ['Embedded Files', (threats.embeddedFiles || []).map(f => f.name).join(', ') || 'None'],
          ['SMB UNC Paths', (threats.uncPaths || []).join(', ') || 'None'],
          ['External URLs', (threats.externalUrls || []).slice(0, 4).join(', ') || 'None']
        ]
      }, 'active objects');
    }

    if (trueDestructiveMaskCount > 0 || layerC.uidPages.length > 0) {
      pushNode({
        id: 'pass_true',
        stage: 'DESTRUCTIVE_PASS',
        title: `${trueDestructiveMaskCount} Destructive Cutout(s)`,
        subtitle: layerC.uidPages.length ? `/UID rebuild on ${layerC.uidPages.length} pg(s)` : '0 extractable glyphs under box',
        timestamp: '',
        status: manualCursorSlips.length > 0 ? 'warn' : 'ok',
        details: [
          ['Destructive Masks (0 chars)', String(trueDestructiveMaskCount)],
          ['/UID Rebuilt Pages', layerC.uidPages.map(u => u.page).slice(0, 10).join(', ') || 'None'],
          ['Manual Cursor Slips', String(manualCursorSlips.length)]
        ]
      }, 'pass 1 burn');
    }

    if (fakeLeakingMaskCount > 0 || croppedMarginLeaks.length > 0 || hiddenTextFindings.length > 0) {
      pushNode({
        id: 'pass_fake',
        stage: 'FAKE_REDACTION_LEAK',
        title: `${fakeLeakingMaskCount} Leaking Overlay(s)`,
        subtitle: `${totalLeakedChars.toLocaleString()} chars (${totalLeakedWords.toLocaleString()} words) live`,
        timestamp: modDisp,
        status: 'critical',
        details: [
          ['Fake Overlays', String(fakeLeakingMaskCount)],
          ['Leaked Volume', `${totalLeakedChars.toLocaleString()} chars / ${totalLeakedWords.toLocaleString()} words`],
          ['Vendor Form XObjects', layerC.vendorFormPages.length ? `/__aspose on ${layerC.vendorFormPages.length} pg(s)` : 'Inline vector/raster'],
          ['Cropped / Invisible Vectors', `${croppedMarginLeaks.length} CropBox · ${hiddenTextFindings.length} hidden`],
          ['Build Window', deltaSec !== null ? `${deltaSec}s (${createDisp} -> ${modDisp})` : '—']
        ]
      }, deltaSec !== null ? `${deltaSec}s batch` : 'overlay pass');
    }

    if (layerA.eofCount > 1) {
      pushNode({
        id: 'eof_revisions',
        stage: 'EOF_REVISIONS',
        title: `${layerA.eofCount} %%EOF Revisions`,
        subtitle: `${layerA.incrementalSaveCount} incremental · ${layerA.overriddenObjects.length} overridden obj`,
        timestamp: modDisp,
        status: layerA.incrementalSaveCount > 0 ? 'warn' : 'info',
        details: [
          ['%%EOF Markers', String(layerA.eofCount)],
          ['Linearized', layerA.isLinearized ? 'Yes' : 'No'],
          ['Carvable Earlier Revisions', String(layerA.carvableRevisionCount)],
          ['Trailer /ID Mutated', layerA.latestTrailerId ? (layerA.latestTrailerId.mutated ? 'Yes (ID[0] != ID[1])' : 'No') : '—']
        ]
      }, 'appended save');
    }

    signatures.forEach((sg, idx) => {
      const isBadSig = sg.digestStatus === 'DIGEST_MISMATCH_TAMPERED' || sg.trailingClassification === 'SUSPICIOUS_POST_SIGNATURE_MODIFICATION' || sg.digestStatus === 'INVALID_BYTERANGE_BOUNDS';
      const isWarnSig = !isBadSig && (!sg.coversEntireFile || /SHA-1|MD5/i.test(sg.digestAlgorithm || ''));
      const sigTime = (sg.tsaTimestamp && sg.tsaTimestamp.genTime) || sg.signingTimeCms || sg.signingTimeDict || '';
      pushNode({
        id: `sig_${idx + 1}`,
        stage: sg.isDocTimeStamp ? 'DOC_TIMESTAMP' : 'DIGITAL_SIGNATURE',
        title: sg.signerName,
        subtitle: [sg.isEidasQualified ? 'eIDAS QES' : sg.subFilter, sg.issuerCN].filter(Boolean).join(' · ') || 'PKCS#7',
        timestamp: sigTime,
        status: isBadSig ? 'critical' : (isWarnSig ? 'warn' : 'ok'),
        details: [
          ['Signer Identity (X.509 CN)', sg.signerName],
          ['Organization / Role', [sg.organization, ...sg.professionalRoles].filter(Boolean).join(' · ') || '—'],
          ['Certificate Issuer (CA)', sg.issuerCN || sg.issuerDn || '—'],
          ['eIDAS Qualification', sg.isEidasQualified ? `Qualified (${sg.qcFlags.join(', ')})` : 'Standard / Non-QES'],
          ['Signing Software (/Prop_Build)', sg.signingSoftware || sg.filter || '—'],
          ['Signing / TSA Time', sigTime || '—'],
          ['ByteRange Integrity', `${sg.digestStatus}${sg.unsignedTrailingBytes ? ` (+${sg.unsignedTrailingBytes} trailing B: ${sg.trailingClassification})` : ' (100% file covered)'}`]
        ]
      }, sg.isDocTimeStamp ? 'timestamped' : 'signed by');
    });

    const provenanceGraph = { nodes: provNodes, edges: provEdges };

    let verdict = 'CLEAN';
    const hasCriticalCryptoOrThreat = layerE.some(c => c.severity === 'CRITICAL');
    if (totalLeakedChars > 0 || croppedMarginLeaks.length > 0 || hiddenTextFindings.length > 0) {
      verdict = 'CRITICAL_REDACTION_FAILURE';
    } else if (hasCriticalCryptoOrThreat || manualCursorSlips.length > 0 || layerF.length > 0) {
      verdict = 'HIGH_RISK_METADATA_OR_OPSEC_EXPOSURE';
    } else if (layerE.length > 0 || layerB.discrepancies.length > 0) {
      verdict = 'ADVISORY_FINDINGS';
    }

    if (!keepPdfProxy) {
      try { await pdfDoc.destroy(); } catch (_) {}
    }

    return {
      tool: 'PDFWitness',
      version: VERSION,
      fileName,
      auditedAt: new Date().toISOString(),
      pageTexts,
      rawBytes: bytes,
      pdfProxy: keepPdfProxy ? pdfDoc : null,
      unmaskedPdfProxy: null,
      verdict,
      summary: {
        sha256: layerA.sha256,
        fileSizeBytes: layerA.fileSizeBytes,
        pageCount: numPages,
        fakeLeakingMasks: fakeLeakingMaskCount,
        trueDestructiveMasks: trueDestructiveMaskCount,
        leakedChars: totalLeakedChars,
        leakedWords: totalLeakedWords,
        isTwoHandMixed: isTwoHandMixedDocument,
        twoHandPageCount: twoHandMixedPages.length,
        boxOverBoxCollisions: boxOverBoxCollisions.length,
        manualCursorSlips: manualCursorSlips.length,
        croppedMarginLeaks: croppedMarginLeaks.length,
        hiddenTextVectors: hiddenTextFindings.length,
        signatureCount: signatures.length,
        primarySigner: signatures.length ? signatures[0].signerName : null,
        softwareCount: layerB.softwareInventory.length,
        cveAndEolCount: layerE.length,
        opsecLeakCount: layerF.length,
        eofCount: layerA.eofCount
      },
      layerA,
      layerB,
      layerC,
      layerD,
      layerE,
      layerF,
      signatures,
      visualSignatories,
      threats,
      provenanceGraph
    };
  }

  // Format deterministic JSON payload respecting the active `gdprMask` toggle
  // Repeatable evidence records shared by the reader, TXT, JSON and print.
  function collectArtifacts(rep, masked = false) {
    const d = rep.layerD;
    const rows = [];
    function add(a, kind, text, extra = {}) {
      rows.push({ page: a.page, kind, text: maskGdprPreview(text, masked), rect: a.rect || null, ...extra });
    }
    for (const m of d.masks) {
      if (m.charCount) add(m, 'overlay', m.rawText, { source: m.source, mask_id: m.maskId });
    }
    for (const a of d.croppedMarginLeaks) add(a, 'margin', a.rawText, { source: 'MediaBox / CropBox', cropbox: a.cropRect, mediabox: a.mediaRect, rect: null });
    for (const h of d.hiddenTextFindings) add(h, h.kind, h.rawText, { source: h.kind });
    for (const a of d.annotationAndUriFindings) {
      add(a, a.kind.startsWith('Annotation') ? 'comment' : 'uri', a.rawText, {
        source: a.kind, author: maskGdprPreview(a.author, masked),
        created_at: a.createdAt, modified_at: a.modifiedAt
      });
    }
    for (const g of d.manualCursorSlips) add(g, 'adjacent', g.rawFragment, {
      source: `${g.maskId} · ${g.gapPt} pt`, mask_id: g.maskId, rect: g.wordRect
    });
    if (!masked) {
      const timePattern = /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?: ?(?:UTC|Z|[+-]\d{2}:?\d{2}))?(?!\d)/g;
      rep.pageTexts.forEach((text,i) => {
        for (const line of text.split('\n')) {
          for (const match of line.matchAll(timePattern)) {
            add({ page: i + 1 }, 'timestamp', line, { timestamp_raw: match[0], source: 'Page text' });
          }
        }
      });
    }
    return rows.sort((a,b) => a.page - b.page);
  }

  function serializeReportForExport(reports, bundleCorrelation, gdprMask = false) {
    const cleanFiles = reports.map(rep => ({
      file_name: rep.fileName,
      audited_at_utc: rep.auditedAt,
      artifacts: collectArtifacts(rep, gdprMask),
      ...(!gdprMask && { page_texts: rep.pageTexts }),
      verdict: rep.verdict,
      summary: rep.summary,
      layer_a_binary: rep.layerA,
      layer_b_metadata: {
        info: rep.layerB.info,
        xmp: { ...rep.layerB.xmp, rawXml: gdprMask ? null : rep.layerB.xmp.rawXml, allPackets: (rep.layerB.xmp.allPackets || []).map(p => ({ index: p.index, role: p.role, source: p.source, xmptk: p.xmptk, producer: p.producer, creatorTool: p.creatorTool, documentId: p.documentId })) },
        software_inventory: rep.layerB.softwareInventory || [],
        creation_to_mod_seconds: rep.layerB.creationToModSeconds,
        discrepancies: rep.layerB.discrepancies
      },
      digital_signatures: rep.signatures || [],
      visual_signatory_footprints: rep.visualSignatories || [],
      structural_threats: rep.threats || {},
      provenance_graph: rep.provenanceGraph || { nodes: [], edges: [] },
      layer_c_fonts: rep.layerC,
      layer_d_redactions: {
        page_count: rep.layerD.pageCount,
        total_visual_masks: rep.layerD.totalVisualMasks,
        fake_leaking_mask_count: rep.layerD.fakeLeakingMaskCount,
        true_destructive_mask_count: rep.layerD.trueDestructiveMaskCount,
        total_leaked_chars: rep.layerD.totalLeakedChars,
        total_leaked_words: rep.layerD.totalLeakedWords,
        is_two_hand_mixed_document: rep.layerD.isTwoHandMixedDocument,
        two_hand_mixed_pages: rep.layerD.twoHandMixedPages,
        box_over_box_collisions: rep.layerD.boxOverBoxCollisions,
        manual_cursor_slips: rep.layerD.manualCursorSlips.map(s => ({
          page: s.page,
          mask_id: s.maskId,
          mask_rect: s.maskRect,
          gap_pt: s.gapPt,
          fragment_preview: maskGdprPreview(s.rawFragment, gdprMask)
        })),
        cropped_margin_leaks: rep.layerD.croppedMarginLeaks.map(c => ({
          page: c.page,
          cropbox: c.cropRect,
          mediabox: c.mediaRect,
          word_count: c.wordCount,
          char_count: c.charCount,
          preview: maskGdprPreview(c.rawText, gdprMask)
        })),
        hidden_text_findings: rep.layerD.hiddenTextFindings.map(h => ({
          page: h.page,
          kind: h.kind,
          preview: maskGdprPreview(h.rawText, gdprMask)
        })),
        annotation_and_uri_findings: rep.layerD.annotationAndUriFindings.map(a => ({
          page: a.page,
          kind: a.kind,
          author: maskGdprPreview(a.author, gdprMask),
          created_at: a.createdAt,
          modified_at: a.modifiedAt,
          rect: a.rect,
          preview: maskGdprPreview(a.rawText, gdprMask)
        })),
        timing_anomalies: rep.layerD.timingAnomalies,
        pages: rep.layerD.pages,
        masks: rep.layerD.masks.map(m => ({
          mask_id: m.maskId,
          page: m.page,
          classification: m.classification,
          source: m.source,
          rect: m.rect,
          char_count: m.charCount,
          word_count: m.wordCount,
          preview: m.charCount > 0 ? maskGdprPreview(m.rawText, gdprMask) : 'No text found'
        }))
      },
      layer_e_cves: rep.layerE,
      layer_f_opsec: rep.layerF
    }));

    return {
      tool: 'PDFWitness',
      version: VERSION,
      generated_at_utc: new Date().toISOString(),
      gdpr_privacy_masking: gdprMask,
      file_count: cleanFiles.length,
      files: cleanFiles,
      bundle_correlation: bundleCorrelation
    };
  }

  global.PDFWitnessEngine = {
    VERSION,
    parseTimestamp,
    maskGdprPreview,
    computeSHA256,
    openPdfJsDocument,
    auditPdfBytes,
    collectArtifacts,
    serializeReportForExport
  };
})(window);
