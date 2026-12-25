/*
 * PDFWitness Universal ASN.1 DER / BER, CMS (PKCS#7), PAdES / eIDAS QES, X.509v3 & RFC 3161 TSA Parser.
 * 100% offline, zero external dependencies. Works in browser (WebCrypto + pure-JS SHA-256 fallback) & Node.
 * Extracts:
 *   - All /Type /Sig, /Type /DocTimeStamp & /FT /Sig dictionaries (PDFLib indirect objects + raw byte fallback)
 *   - /Prop_Build signing application name, version, OS & handler metadata
 *   - Full X.509v3 certificate chain (Leaf Signer vs. CA vs. TSA) with UTF-8/BMPString/Printable/T61 DN decoding
 *   - Subject & Issuer DN (CN, givenName, surname, title, O, OU, serialNumber, orgId, L, C, email)
 *   - eIDAS Qualified Signature (QES/QSeal) QCStatements & German beA/Rechtsanwalt admission OIDs
 *   - Claimed CMS signingTime & embedded RFC 3161 TSTInfo TSA timestamp
 *   - Offline cryptographic /ByteRange hash verification against CMS SignerInfo messageDigest
 *   - Post-signature unsigned trailing bytes & Shadow Attack (CVE-2021-44707) detection
 */
(function (global) {
  'use strict';

  const OID_NAMES = {
    // Subject / Issuer DN attributes
    '2.5.4.3': 'CN',
    '2.5.4.4': 'SN',
    '2.5.4.5': 'serialNumber',
    '2.5.4.6': 'C',
    '2.5.4.7': 'L',
    '2.5.4.8': 'ST',
    '2.5.4.9': 'street',
    '2.5.4.10': 'O',
    '2.5.4.11': 'OU',
    '2.5.4.12': 'title',
    '2.5.4.15': 'businessCategory',
    '2.5.4.42': 'GN',
    '2.5.4.65': 'pseudonym',
    '2.5.4.97': 'organizationIdentifier',
    '1.2.840.113549.1.9.1': 'email',
    '0.9.2342.19200300.100.1.25': 'DC',

    // CMS / PKCS#7 / RFC 3161
    '1.2.840.113549.1.7.1': 'data',
    '1.2.840.113549.1.7.2': 'signedData',
    '1.2.840.113549.1.9.3': 'contentType',
    '1.2.840.113549.1.9.4': 'messageDigest',
    '1.2.840.113549.1.9.5': 'signingTime',
    '1.2.840.113549.1.9.16.1.4': 'id-ct-TSTInfo',
    '1.2.840.113549.1.9.16.2.14': 'id-aa-signatureTimeStampToken',
    '1.2.840.113549.1.9.16.2.15': 'id-aa-ets-sigPolicyId',
    '1.2.840.113549.1.9.16.2.47': 'id-aa-signingCertificateV2',

    // Digest & Signature Algorithms
    '1.3.14.3.2.26': 'SHA-1',
    '1.2.840.113549.2.5': 'MD5',
    '2.16.840.1.101.3.4.2.1': 'SHA-256',
    '2.16.840.1.101.3.4.2.2': 'SHA-384',
    '2.16.840.1.101.3.4.2.3': 'SHA-512',
    '2.16.840.1.101.3.4.2.4': 'SHA-224',
    '1.2.840.113549.1.1.1': 'RSA',
    '1.2.840.113549.1.1.4': 'MD5-RSA',
    '1.2.840.113549.1.1.5': 'SHA1-RSA',
    '1.2.840.113549.1.1.10': 'RSASSA-PSS',
    '1.2.840.113549.1.1.11': 'SHA256-RSA',
    '1.2.840.113549.1.1.12': 'SHA384-RSA',
    '1.2.840.113549.1.1.13': 'SHA512-RSA',
    '1.2.840.10045.2.1': 'EC',
    '1.2.840.10045.4.1': 'SHA1-ECDSA',
    '1.2.840.10045.4.3.2': 'SHA256-ECDSA',
    '1.2.840.10045.4.3.3': 'SHA384-ECDSA',
    '1.2.840.10045.4.3.4': 'SHA512-ECDSA',
    '1.3.101.112': 'Ed25519',

    // X.509 Extensions & eIDAS QCStatements & German ISIS-MTT Admission
    '2.5.29.15': 'keyUsage',
    '2.5.29.17': 'subjectAltName',
    '2.5.29.19': 'basicConstraints',
    '2.5.29.37': 'extKeyUsage',
    '1.3.6.1.5.5.7.1.3': 'qcStatements',
    '0.4.0.1862.1.1': 'eIDAS-QcCompliance',
    '0.4.0.1862.1.4': 'eIDAS-QcSSCD',
    '0.4.0.1862.1.6': 'eIDAS-QcType',
    '0.4.0.1862.1.6.1': 'eIDAS-QES-esign',
    '0.4.0.1862.1.6.2': 'eIDAS-QSeal-eseal',
    '0.4.0.1862.1.6.3': 'eIDAS-QWAC-web',
    '1.3.36.8.3.3': 'ISIS-MTT-Admission'
  };

  function toHex(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
    return s;
  }

  function hexToBytes(hexStr) {
    const clean = String(hexStr || '').replace(/[^0-9A-Fa-f]/g, '');
    const len = Math.floor(clean.length / 2);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  // Decode PDF literal (...) or hex <...> strings including UTF-16BE BOM & octal escapes
  function decodePdfStringBytes(rawBytes) {
    if (!rawBytes || !rawBytes.length) return '';
    // UTF-16BE BOM (0xFE 0xFF)
    if (rawBytes.length >= 2 && rawBytes[0] === 0xfe && rawBytes[1] === 0xff) {
      let s = '';
      for (let i = 2; i + 1 < rawBytes.length; i += 2) {
        const code = (rawBytes[i] << 8) | rawBytes[i + 1];
        if (code !== 0) s += String.fromCharCode(code);
      }
      return s.trim();
    }
    // UTF-16LE BOM (0xFF 0xFE)
    if (rawBytes.length >= 2 && rawBytes[0] === 0xff && rawBytes[1] === 0xfe) {
      let s = '';
      for (let i = 2; i + 1 < rawBytes.length; i += 2) {
        const code = rawBytes[i] | (rawBytes[i + 1] << 8);
        if (code !== 0) s += String.fromCharCode(code);
      }
      return s.trim();
    }
    // UTF-8 BOM (0xEF 0xBB 0xBF)
    if (rawBytes.length >= 3 && rawBytes[0] === 0xef && rawBytes[1] === 0xbb && rawBytes[2] === 0xbf) {
      try {
        return new TextDecoder('utf-8', { fatal: false }).decode(rawBytes.subarray(3)).trim();
      } catch (_) {}
    }
    // Try UTF-8 if valid multi-byte, else Latin-1/PDFDocEncoding
    try {
      const u8 = new TextDecoder('utf-8', { fatal: true }).decode(rawBytes);
      return u8.replace(/\x00/g, '').trim();
    } catch (_) {
      let s = '';
      for (let i = 0; i < rawBytes.length; i++) {
        if (rawBytes[i] !== 0) s += String.fromCharCode(rawBytes[i]);
      }
      return s.trim();
    }
  }

  function decodePdfLiteralString(lit) {
    if (!lit) return '';
    const bytes = [];
    for (let i = 0; i < lit.length; i++) {
      const ch = lit[i];
      if (ch === '\\' && i + 1 < lit.length) {
        const nxt = lit[++i];
        if (nxt >= '0' && nxt <= '7') {
          let oct = nxt;
          if (i + 1 < lit.length && lit[i + 1] >= '0' && lit[i + 1] <= '7') oct += lit[++i];
          if (i + 1 < lit.length && lit[i + 1] >= '0' && lit[i + 1] <= '7') oct += lit[++i];
          bytes.push(parseInt(oct, 8) & 0xff);
        } else if (nxt === 'n') bytes.push(10);
        else if (nxt === 'r') bytes.push(13);
        else if (nxt === 't') bytes.push(9);
        else if (nxt === 'b') bytes.push(8);
        else if (nxt === 'f') bytes.push(12);
        else if (nxt === '\r') { if (lit[i + 1] === '\n') i++; }
        else if (nxt === '\n') { /* line continuation */ }
        else bytes.push(nxt.charCodeAt(0) & 0xff);
      } else {
        bytes.push(ch.charCodeAt(0) & 0xff);
      }
    }
    return decodePdfStringBytes(new Uint8Array(bytes));
  }

  function decodePdfObjString(pdfLibObj) {
    if (!pdfLibObj) return '';
    try {
      if (typeof pdfLibObj.decodeText === 'function') {
        const t = pdfLibObj.decodeText();
        if (t) return String(t).replace(/\x00/g, '').trim();
      }
      if (typeof pdfLibObj.asBytes === 'function') {
        return decodePdfStringBytes(pdfLibObj.asBytes());
      }
    } catch (_) {}
    const s = String(pdfLibObj.toString ? pdfLibObj.toString() : pdfLibObj).trim();
    if (s.startsWith('<') && s.endsWith('>')) {
      return decodePdfStringBytes(hexToBytes(s.slice(1, -1)));
    }
    if (s.startsWith('(') && s.endsWith(')')) {
      return decodePdfLiteralString(s.slice(1, -1));
    }
    return s.replace(/^\//, '');
  }

  // ---------------------------------------------------------------------------
  // ASN.1 DER / BER TLV Parser (Supports Definite & Indefinite-Length BER!)
  // ---------------------------------------------------------------------------
  function parseAsn1(bytes, offset = 0, limit = bytes.length, depth = 0) {
    if (depth > 48 || offset >= limit || offset < 0) return null;
    const start = offset;
    const tagByte = bytes[offset++];
    const tagClass = (tagByte >> 6) & 0x03; // 0=Univ, 1=App, 2=Ctx, 3=Priv
    const constructed = Boolean(tagByte & 0x20);
    let tagNum = tagByte & 0x1f;

    if (tagNum === 0x1f) {
      tagNum = 0;
      let guard = 0;
      while (offset < limit && guard++ < 6) {
        const b = bytes[offset++];
        tagNum = (tagNum << 7) | (b & 0x7f);
        if ((b & 0x80) === 0) break;
      }
    }
    if (offset >= limit) return null;

    const lenByte = bytes[offset++];
    let length = 0;
    let indefinite = false;
    if (lenByte === 0x80) {
      indefinite = true;
    } else if ((lenByte & 0x80) === 0) {
      length = lenByte;
    } else {
      const numBytes = lenByte & 0x7f;
      if (numBytes > 4 || offset + numBytes > limit) return null;
      for (let i = 0; i < numBytes; i++) {
        length = (length * 256) + bytes[offset++];
      }
    }

    const contentStart = offset;
    let contentEnd = indefinite ? limit : Math.min(limit, contentStart + length);
    let totalEnd = contentEnd;
    const children = [];

    if (constructed) {
      let cur = contentStart;
      while (cur < contentEnd) {
        if (indefinite && cur + 1 < limit && bytes[cur] === 0x00 && bytes[cur + 1] === 0x00) {
          contentEnd = cur;
          totalEnd = cur + 2;
          break;
        }
        const child = parseAsn1(bytes, cur, contentEnd, depth + 1);
        if (!child || child.end <= cur) break;
        children.push(child);
        cur = child.end;
      }
      if (indefinite && totalEnd === limit) totalEnd = cur;
    }

    return {
      tagClass,
      constructed,
      tagNum,
      start,
      contentStart,
      contentEnd,
      end: totalEnd,
      bytes: bytes.subarray(contentStart, contentEnd),
      raw: bytes.subarray(start, totalEnd),
      children
    };
  }

  function decodeOid(bytes) {
    if (!bytes || !bytes.length) return '';
    const first = bytes[0];
    const parts = [Math.floor(first / 40), first % 40];
    let val = 0;
    for (let i = 1; i < bytes.length; i++) {
      val = (val * 128) + (bytes[i] & 0x7f);
      if ((bytes[i] & 0x80) === 0) {
        parts.push(val);
        val = 0;
      }
    }
    return parts.join('.');
  }

  function decodeAsn1String(node) {
    if (!node) return '';
    const b = node.bytes;
    if (!b || !b.length) return '';
    if (node.tagClass === 0) {
      if (node.tagNum === 0x0c) { // UTF8String
        return new TextDecoder('utf-8', { fatal: false }).decode(b).trim();
      }
      if (node.tagNum === 0x1e) { // BMPString (UTF-16BE)
        let s = '';
        for (let i = 0; i + 1 < b.length; i += 2) {
          s += String.fromCharCode((b[i] << 8) | b[i + 1]);
        }
        return s.trim();
      }
      if (node.tagNum === 0x1c) { // UniversalString (UTF-32BE)
        let s = '';
        for (let i = 0; i + 3 < b.length; i += 4) {
          const cp = ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
          try { s += String.fromCodePoint(cp); } catch (_) {}
        }
        return s.trim();
      }
      if (node.tagNum === 0x13 || node.tagNum === 0x16 || node.tagNum === 0x14 || node.tagNum === 0x1a) {
        // PrintableString, IA5String, T61String, VisibleString
        try {
          return new TextDecoder('utf-8', { fatal: true }).decode(b).trim();
        } catch (_) {
          let s = '';
          for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
          return s.trim();
        }
      }
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(b).replace(/[\x00-\x1f]/g, '').trim();
  }

  function decodeAsn1Time(node) {
    if (!node || !node.bytes) return null;
    let s = '';
    for (let i = 0; i < node.bytes.length; i++) s += String.fromCharCode(node.bytes[i]);
    s = s.trim();
    if (node.tagNum === 0x17) { // UTCTime YYMMDDHHMMSSZ
      const m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z?$/);
      if (!m) return s;
      const yy = parseInt(m[1], 10);
      const yr = yy >= 50 ? 1900 + yy : 2000 + yy;
      return `${yr}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}Z`;
    }
    if (node.tagNum === 0x18) { // GeneralizedTime YYYYMMDDHHMMSS(.sss)Z
      const m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z?$/);
      if (!m) return s;
      return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}Z`;
    }
    return s || null;
  }

  function getOctetBytes(node) {
    if (!node) return new Uint8Array(0);
    if (!node.constructed) return node.bytes;
    // Constructed OCTET STRING (BER) -> concatenate child octet strings
    const parts = [];
    let total = 0;
    const collect = (n) => {
      if (!n.constructed && n.tagClass === 0 && n.tagNum === 4) {
        parts.push(n.bytes);
        total += n.bytes.length;
      } else if (n.children) {
        n.children.forEach(collect);
      }
    };
    collect(node);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }

  function parseNameDn(seqNode) {
    const attrs = {};
    const parts = [];
    if (!seqNode || !seqNode.children) return { attrs, formatted: '' };
    for (const rdnSet of seqNode.children) {
      if (!rdnSet.children) continue;
      for (const atv of rdnSet.children) {
        if (!atv.children || atv.children.length < 2) continue;
        const oid = decodeOid(atv.children[0].bytes);
        const key = OID_NAMES[oid] || oid;
        const val = decodeAsn1String(atv.children[1]);
        if (!val) continue;
        if (!attrs[key]) attrs[key] = val;
        else if (Array.isArray(attrs[key])) attrs[key].push(val);
        else attrs[key] = [attrs[key], val];
        parts.push(`${key}=${val}`);
      }
    }
    return { attrs, formatted: parts.join(', ') };
  }

  function parseX509Certificate(certNode) {
    if (!certNode || certNode.tagClass !== 0 || certNode.tagNum !== 0x10 || certNode.children.length < 2) {
      return null;
    }
    const tbs = certNode.children[0];
    if (!tbs || !tbs.children || tbs.children.length < 6) return null;

    let idx = 0;
    // Optional [0] EXPLICIT version
    if (tbs.children[0].tagClass === 2 && tbs.children[0].tagNum === 0) idx = 1;

    const serialNode = tbs.children[idx++];
    const sigAlgNode = tbs.children[idx++];
    const issuerNode = tbs.children[idx++];
    const validityNode = tbs.children[idx++];
    const subjectNode = tbs.children[idx++];
    const spkiNode = tbs.children[idx++];

    const serialHex = serialNode ? toHex(serialNode.bytes).toUpperCase() : '';
    const sigAlgOid = sigAlgNode && sigAlgNode.children[0] ? decodeOid(sigAlgNode.children[0].bytes) : '';
    const sigAlgName = OID_NAMES[sigAlgOid] || sigAlgOid;
    const issuer = parseNameDn(issuerNode);
    const subject = parseNameDn(subjectNode);
    const notBefore = validityNode && validityNode.children[0] ? decodeAsn1Time(validityNode.children[0]) : null;
    const notAfter = validityNode && validityNode.children[1] ? decodeAsn1Time(validityNode.children[1]) : null;

    let pubKeyAlg = '';
    if (spkiNode && spkiNode.children[0] && spkiNode.children[0].children[0]) {
      const pkOid = decodeOid(spkiNode.children[0].children[0].bytes);
      pubKeyAlg = OID_NAMES[pkOid] || pkOid;
    }

    // Parse Extensions ([3] EXPLICIT SEQUENCE OF Extension)
    let isCA = false;
    let isTimestampCert = false;
    const qcFlags = [];
    const professionalRoles = [];
    const emails = [];
    if (subject.attrs.email) emails.push(String(subject.attrs.email));

    for (let i = idx; i < tbs.children.length; i++) {
      const ch = tbs.children[i];
      if (ch.tagClass === 2 && ch.tagNum === 3 && ch.children[0] && ch.children[0].children) {
        for (const ext of ch.children[0].children) {
          if (!ext.children || ext.children.length < 2) continue;
          const extOid = decodeOid(ext.children[0].bytes);
          const extValNode = ext.children[ext.children.length - 1];
          const extBytes = getOctetBytes(extValNode);

          if (extOid === '2.5.29.19') { // BasicConstraints
            const bc = parseAsn1(extBytes);
            if (bc && bc.children && bc.children[0] && bc.children[0].tagNum === 0x01 && bc.children[0].bytes[0] !== 0) {
              isCA = true;
            }
          } else if (extOid === '2.5.29.37') { // ExtKeyUsage
            const eku = parseAsn1(extBytes);
            if (eku && eku.children) {
              for (const u of eku.children) {
                const uOid = decodeOid(u.bytes);
                if (uOid === '1.3.6.1.5.5.7.3.8') isTimestampCert = true;
              }
            }
          } else if (extOid === '2.5.29.17') { // SubjectAltName
            const san = parseAsn1(extBytes);
            if (san && san.children) {
              for (const gn of san.children) {
                if (gn.tagClass === 2 && gn.tagNum === 1) { // rfc822Name email
                  const em = decodeAsn1String(gn);
                  if (em && !emails.includes(em)) emails.push(em);
                }
              }
            }
          } else if (extOid === '1.3.6.1.5.5.7.1.3') { // eIDAS QCStatements
            const qcs = parseAsn1(extBytes);
            const walkQc = (n) => {
              if (!n) return;
              if (n.tagClass === 0 && n.tagNum === 0x06) {
                const qOid = decodeOid(n.bytes);
                const label = OID_NAMES[qOid];
                if (label && !qcFlags.includes(label)) qcFlags.push(label);
              }
              if (n.children) n.children.forEach(walkQc);
            };
            walkQc(qcs);
          } else if (extOid === '1.3.36.8.3.3') { // German ISIS-MTT Admission (beA / Rechtsanwalt / BNotK)
            const adm = parseAsn1(extBytes);
            const walkAdm = (n) => {
              if (!n) return;
              if (n.tagClass === 0 && (n.tagNum === 0x0c || n.tagNum === 0x13 || n.tagNum === 0x16 || n.tagNum === 0x1e)) {
                const txt = decodeAsn1String(n);
                if (txt && txt.length >= 3 && !professionalRoles.includes(txt)) professionalRoles.push(txt);
              }
              if (n.children) n.children.forEach(walkAdm);
            };
            walkAdm(adm);
          }
        }
      }
    }

    // Build best human-readable signer display name
    const sAttr = subject.attrs;
    const firstStr = (v) => Array.isArray(v) ? v[0] : (v || '');
    const cn = firstStr(sAttr.CN);
    const gn = firstStr(sAttr.GN);
    const sn = firstStr(sAttr.SN);
    const title = firstStr(sAttr.title);
    const fullName = cn || [title, gn, sn].filter(Boolean).join(' ') || firstStr(sAttr.pseudonym) || firstStr(sAttr.O) || subject.formatted;
    const isSelfSigned = Boolean(subject.formatted && issuer.formatted && subject.formatted === issuer.formatted);

    return {
      fullName,
      cn,
      givenName: gn,
      surname: sn,
      title,
      organization: firstStr(sAttr.O),
      organizationalUnit: firstStr(sAttr.OU),
      country: firstStr(sAttr.C),
      locality: firstStr(sAttr.L),
      serialNumberAttr: firstStr(sAttr.serialNumber),
      certSerialHex: serialHex,
      subjectDn: subject.formatted,
      issuerDn: issuer.formatted,
      issuerCN: firstStr(issuer.attrs.CN) || firstStr(issuer.attrs.O),
      issuerOrg: firstStr(issuer.attrs.O),
      notBefore,
      notAfter,
      signatureAlgorithm: sigAlgName,
      publicKeyAlgorithm: pubKeyAlg,
      isCA,
      isSelfSigned,
      isTimestampCert,
      isEidasQualified: qcFlags.includes('eIDAS-QcCompliance') || qcFlags.includes('eIDAS-QES-esign') || qcFlags.includes('eIDAS-QSeal-eseal'),
      isEidasQscd: qcFlags.includes('eIDAS-QcSSCD'),
      qcFlags,
      professionalRoles,
      emails,
      rawDer: certNode.raw
    };
  }

  function parseTstInfoBytes(tstBytes) {
    const root = parseAsn1(tstBytes);
    if (!root || !root.children) return null;
    let genTime = null;
    let digestAlg = null;
    const walk = (n) => {
      if (!n) return;
      if (n.tagClass === 0 && n.tagNum === 0x18 && !genTime) {
        genTime = decodeAsn1Time(n);
      } else if (n.tagClass === 0 && n.tagNum === 0x06 && !digestAlg) {
        const oid = decodeOid(n.bytes);
        if (['SHA-256', 'SHA-384', 'SHA-512', 'SHA-1', 'SHA-224'].includes(OID_NAMES[oid])) {
          digestAlg = OID_NAMES[oid];
        }
      }
      if (n.children) n.children.forEach(walk);
    };
    walk(root);
    return genTime ? { genTime, digestAlgorithm: digestAlg } : null;
  }

  function parseCmsSignedData(derBytes) {
    const root = parseAsn1(derBytes);
    if (!root || !root.children || root.children.length < 2) return null;

    // ContentInfo: SEQUENCE { contentType OID, [0] EXPLICIT SignedData }
    let signedData = root;
    const maybeOid = root.children[0];
    if (maybeOid && maybeOid.tagClass === 0 && maybeOid.tagNum === 0x06) {
      const cType = decodeOid(maybeOid.bytes);
      if (cType === '1.2.840.113549.1.7.2' && root.children[1] && root.children[1].children[0]) {
        signedData = root.children[1].children[0];
      }
    }
    if (!signedData || !signedData.children || signedData.children.length < 3) return null;

    const certs = [];
    const digestAlgs = [];
    let signerSerialHex = null;
    let signerDigestAlg = null;
    let messageDigestHex = null;
    let claimedSigningTime = null;
    let tsaTimestamp = null;
    let tstInfoDirect = null;

    // SignedData fields: version, digestAlgorithms SET, encapContentInfo SEQ, [0] certs, [1] crls, signerInfos SET
    const sdKids = signedData.children;
    if (sdKids[1] && sdKids[1].children) {
      for (const alg of sdKids[1].children) {
        if (alg.children && alg.children[0]) {
          const oid = decodeOid(alg.children[0].bytes);
          digestAlgs.push(OID_NAMES[oid] || oid);
        }
      }
    }

    // Check if encapContentInfo directly contains TSTInfo (RFC 3161 Document Timestamp)
    if (sdKids[2] && sdKids[2].children && sdKids[2].children[0]) {
      const eType = decodeOid(sdKids[2].children[0].bytes);
      if (eType === '1.2.840.113549.1.9.16.1.4' && sdKids[2].children[1] && sdKids[2].children[1].children[0]) {
        tstInfoDirect = parseTstInfoBytes(getOctetBytes(sdKids[2].children[1].children[0]));
      }
    }

    for (let i = 3; i < sdKids.length; i++) {
      const ch = sdKids[i];
      if (ch.tagClass === 2 && ch.tagNum === 0) {
        // [0] IMPLICIT CertificateSet
        for (const cNode of ch.children) {
          const parsed = parseX509Certificate(cNode);
          if (parsed) certs.push(parsed);
        }
      } else if (ch.tagClass === 0 && ch.tagNum === 0x11) {
        // SignerInfos SET OF SignerInfo
        const si = ch.children[0];
        if (si && si.children && si.children.length >= 4) {
          // sid (IssuerAndSerialNumber SEQUENCE -> [issuer, serialNumber])
          const sid = si.children[1];
          if (sid && sid.tagClass === 0 && sid.tagNum === 0x10 && sid.children.length >= 2) {
            signerSerialHex = toHex(sid.children[1].bytes).toUpperCase();
          }
          // digestAlgorithm
          const dAlgNode = si.children[2];
          if (dAlgNode && dAlgNode.children && dAlgNode.children[0]) {
            const oid = decodeOid(dAlgNode.children[0].bytes);
            signerDigestAlg = OID_NAMES[oid] || oid;
          }
          // Walk signedAttrs [0] & unsignedAttrs [1]
          for (let j = 3; j < si.children.length; j++) {
            const attrGroup = si.children[j];
            if (attrGroup.tagClass === 2 && attrGroup.tagNum === 0) {
              // signedAttrs
              for (const attr of attrGroup.children) {
                if (!attr.children || attr.children.length < 2) continue;
                const aOid = decodeOid(attr.children[0].bytes);
                const valSet = attr.children[1];
                const firstVal = valSet && valSet.children ? valSet.children[0] : null;
                if (aOid === '1.2.840.113549.1.9.4' && firstVal) {
                  messageDigestHex = toHex(getOctetBytes(firstVal)).toLowerCase();
                } else if (aOid === '1.2.840.113549.1.9.5' && firstVal) {
                  claimedSigningTime = decodeAsn1Time(firstVal);
                }
              }
            } else if (attrGroup.tagClass === 2 && attrGroup.tagNum === 1) {
              // unsignedAttrs (look for RFC 3161 signatureTimeStampToken)
              for (const attr of attrGroup.children) {
                if (!attr.children || attr.children.length < 2) continue;
                const aOid = decodeOid(attr.children[0].bytes);
                if (aOid === '1.2.840.113549.1.9.16.2.14' && attr.children[1] && attr.children[1].children[0]) {
                  const tsCms = parseCmsSignedData(attr.children[1].children[0].raw);
                  if (tsCms && tsCms.tstInfoDirect) {
                    const tsaLeaf = tsCms.certificates.find(c => c.isTimestampCert) || tsCms.certificates.find(c => !c.isCA) || tsCms.certificates[0];
                    tsaTimestamp = {
                      genTime: tsCms.tstInfoDirect.genTime,
                      tsaName: tsaLeaf ? (tsaLeaf.fullName || tsaLeaf.issuerCN) : 'RFC 3161 TSA',
                      tsaOrg: tsaLeaf ? tsaLeaf.organization : ''
                    };
                  }
                }
              }
            }
          }
        }
      }
    }

    // Match Signer Leaf Certificate precisely by serialNumber first, then non-CA non-TSA cert
    let signerCert = null;
    if (signerSerialHex) {
      signerCert = certs.find(c => c.certSerialHex === signerSerialHex) || null;
    }
    if (!signerCert) {
      signerCert = certs.find(c => !c.isCA && !c.isTimestampCert) || certs.find(c => !c.isCA) || certs[0] || null;
    }

    return {
      certificates: certs,
      signerCert,
      digestAlgorithms: digestAlgs,
      signerDigestAlgorithm: signerDigestAlg || digestAlgs[0] || null,
      messageDigestHex,
      claimedSigningTime,
      tsaTimestamp,
      tstInfoDirect
    };
  }

  async function computeDigestByAlg(algName, dataBytes, fallbackSha256Fn) {
    const map = {
      'SHA-256': 'SHA-256',
      'SHA-384': 'SHA-384',
      'SHA-512': 'SHA-512',
      'SHA-1': 'SHA-1'
    };
    const subtleAlg = map[algName];
    if (subtleAlg && global.crypto && global.crypto.subtle) {
      try {
        const d = await global.crypto.subtle.digest(subtleAlg, dataBytes);
        return toHex(new Uint8Array(d));
      } catch (_) {}
    }
    if (algName === 'SHA-256' && typeof fallbackSha256Fn === 'function') {
      return fallbackSha256Fn(dataBytes);
    }
    return null;
  }

  function extractPropBuild(dict, ctx, PDFName, PDFDict) {
    const out = {};
    try {
      const pb = ctx.lookup(dict.get(PDFName.of('Prop_Build')));
      if (!pb || !(pb instanceof PDFDict)) return out;
      const readSub = (name) => {
        const sub = ctx.lookup(pb.get(PDFName.of(name)));
        if (!sub || !(sub instanceof PDFDict)) return null;
        const res = {};
        const nObj = sub.get(PDFName.of('Name'));
        const rObj = sub.get(PDFName.of('REx')) || sub.get(PDFName.of('R'));
        const dObj = sub.get(PDFName.of('Date'));
        const osObj = sub.get(PDFName.of('OS'));
        if (nObj) res.name = decodePdfObjString(nObj);
        if (rObj) res.version = decodePdfObjString(rObj);
        if (dObj) res.date = decodePdfObjString(dObj);
        if (osObj) res.os = String(osObj.toString()).replace(/[\[\]\/]/g, '').trim();
        return Object.keys(res).length ? res : null;
      };
      const app = readSub('App');
      const filter = readSub('Filter');
      const pubSec = readSub('PubSec');
      if (app) out.app = app;
      if (filter) out.filter = filter;
      if (pubSec) out.pubSec = pubSec;
    } catch (_) {}
    return out;
  }

  function extractRawPropBuild(chunk) {
    const out = {};
    const pbM = chunk.match(/\/Prop_Build\s*<<([\s\S]{0,1200})>>/);
    if (!pbM) return out;
    const body = pbM[1];
    const appM = body.match(/\/App\s*<<([\s\S]{0,400})>>/);
    if (appM) {
      const nm = appM[1].match(/\/Name\s*\/([^\s\/<>()[\]]+)/);
      const rx = appM[1].match(/\/REx\s*\(([^)]{1,80})\)/);
      const os = appM[1].match(/\/OS\s*\[\s*\/([^\]]+)\]/);
      out.app = {};
      if (nm) out.app.name = nm[1];
      if (rx) out.app.version = decodePdfLiteralString(rx[1]);
      if (os) out.app.os = os[1].replace(/\//g, '').trim();
    }
    return out;
  }

  function extractRawPdfField(chunk, key) {
    // Handle literal string (...) with escaped parens OR hex <...>
    const litRe = new RegExp(`\\/${key}\\s*\\(((?:\\\\.|[^\\\\()])*)\\)`);
    const lm = chunk.match(litRe);
    if (lm) return decodePdfLiteralString(lm[1]);
    const hexRe = new RegExp(`\\/${key}\\s*<([0-9A-Fa-f\\s]{2,2000})>`);
    const hm = chunk.match(hexRe);
    if (hm) return decodePdfStringBytes(hexToBytes(hm[1]));
    return '';
  }

  // ---------------------------------------------------------------------------
  // Master Digital Signature Extractor (PDFLib Object Graph + Raw Byte Fallback)
  // ---------------------------------------------------------------------------
  async function extractDigitalSignatures(rawBytes, latin1, pdfLibDoc, fallbackSha256Fn) {
    const candidates = [];
    const seenKeys = new Set();

    const addCandidate = (cand) => {
      const key = cand.byteRange ? cand.byteRange.join(',') : `field:${cand.fieldName}:${cand.dictName}:${cand.signingTimeRaw}`;
      if (seenKeys.has(key)) return;
      seenKeys.add(key);
      candidates.push(cand);
    };

    // 1. Walk PDFLib Indirect Objects (works seamlessly even inside /ObjStm compressed streams!)
    if (pdfLibDoc && typeof PDFLib !== 'undefined') {
      try {
        const { PDFName, PDFDict, PDFArray } = PDFLib;
        const ctx = pdfLibDoc.context;

        // Map /V ref -> field /T name from /FT /Sig annotations/fields
        const fieldNameBySigRef = new Map();
        for (const [, obj] of ctx.enumerateIndirectObjects()) {
          if (!(obj instanceof PDFDict)) continue;
          const ft = obj.get(PDFName.of('FT'));
          if (ft && ft.toString() === '/Sig') {
            const vRef = obj.get(PDFName.of('V'));
            const tObj = obj.get(PDFName.of('T'));
            const fName = tObj ? decodePdfObjString(tObj) : '';
            if (vRef) fieldNameBySigRef.set(vRef.toString(), fName);
          }
        }

        for (const [ref, obj] of ctx.enumerateIndirectObjects()) {
          if (!(obj instanceof PDFDict)) continue;
          const typeVal = obj.get(PDFName.of('Type'));
          const subVal = obj.get(PDFName.of('SubFilter'));
          const brVal = obj.get(PDFName.of('ByteRange'));
          const tStr = typeVal ? typeVal.toString() : '';
          const isSigDict = tStr === '/Sig' || tStr === '/DocTimeStamp' || Boolean(brVal) || (subVal && /pkcs7|cades|rfc3161|x509/i.test(subVal.toString()));
          if (!isSigDict) continue;

          let byteRange = null;
          if (brVal) {
            const brArr = ctx.lookup(brVal);
            if (brArr instanceof PDFArray && brArr.size() >= 4) {
              byteRange = [0, 1, 2, 3].map(i => Number(brArr.get(i).toString()));
            }
          }

          let contentsHex = '';
          const cObj = obj.get(PDFName.of('Contents'));
          if (cObj) {
            const s = cObj.toString();
            if (s.startsWith('<') && s.endsWith('>')) {
              contentsHex = s.slice(1, -1);
            } else if (typeof cObj.asBytes === 'function') {
              contentsHex = toHex(cObj.asBytes());
            } else if (s.startsWith('(') && s.endsWith(')')) {
              // ISO 32000-1 allows literal (...) binary string for /Contents
              const rawLit = s.slice(1, -1);
              const outB = [];
              for (let bi = 0; bi < rawLit.length; bi++) {
                const ch = rawLit[bi];
                if (ch === '\\' && bi + 1 < rawLit.length) {
                  const nx = rawLit[++bi];
                  if (nx >= '0' && nx <= '7') {
                    let oct = nx;
                    if (bi + 1 < rawLit.length && rawLit[bi + 1] >= '0' && rawLit[bi + 1] <= '7') oct += rawLit[++bi];
                    if (bi + 1 < rawLit.length && rawLit[bi + 1] >= '0' && rawLit[bi + 1] <= '7') oct += rawLit[++bi];
                    outB.push(parseInt(oct, 8) & 0xff);
                  } else if (nx === 'n') outB.push(10);
                  else if (nx === 'r') outB.push(13);
                  else if (nx === 't') outB.push(9);
                  else if (nx === 'b') outB.push(8);
                  else if (nx === 'f') outB.push(12);
                  else outB.push(nx.charCodeAt(0) & 0xff);
                } else {
                  outB.push(ch.charCodeAt(0) & 0xff);
                }
              }
              contentsHex = toHex(new Uint8Array(outB));
            }
          }

          let docMdpPermission = null;
          const refArr = ctx.lookup(obj.get(PDFName.of('Reference')));
          if (refArr instanceof PDFArray) {
            for (let ri = 0; ri < refArr.size(); ri++) {
              const rDict = ctx.lookup(refArr.get(ri));
              if (rDict instanceof PDFDict) {
                const tp = ctx.lookup(rDict.get(PDFName.of('TransformParams')));
                if (tp instanceof PDFDict && tp.get(PDFName.of('P'))) {
                  docMdpPermission = Number(tp.get(PDFName.of('P')).toString());
                }
              }
            }
          }

          addCandidate({
            source: 'PDFLib',
            isDocTimeStamp: tStr === '/DocTimeStamp' || (subVal && /rfc3161/i.test(subVal.toString())),
            fieldName: fieldNameBySigRef.get(ref.toString()) || '',
            filter: decodePdfObjString(obj.get(PDFName.of('Filter'))),
            subFilter: decodePdfObjString(subVal),
            dictName: decodePdfObjString(obj.get(PDFName.of('Name'))),
            reason: decodePdfObjString(obj.get(PDFName.of('Reason'))),
            location: decodePdfObjString(obj.get(PDFName.of('Location'))),
            contactInfo: decodePdfObjString(obj.get(PDFName.of('ContactInfo'))),
            signingTimeRaw: decodePdfObjString(obj.get(PDFName.of('M'))),
            byteRange,
            contentsHex,
            docMdpPermission,
            propBuild: extractPropBuild(obj, ctx, PDFName, PDFDict)
          });
        }
      } catch (_) {}
    }

    // 2. Raw Byte Fallback (catches orphaned/historical revision signatures or broken xref streams; NO 32KB cap!)
    const brRegex = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g;
    let m;
    while ((m = brRegex.exec(latin1)) !== null) {
      const byteRange = [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10), parseInt(m[4], 10)];
      const key = byteRange.join(',');
      if (seenKeys.has(key)) continue;

      const winStart = Math.max(0, m.index - 2048);
      const winEnd = Math.min(latin1.length, m.index + 2048);
      const dictWin = latin1.slice(winStart, winEnd);

      // Extract exact /Contents <hex> located between byteRange[0]+byteRange[1] and byteRange[2]!
      let contentsHex = '';
      const gapStart = byteRange[0] + byteRange[1];
      const gapEnd = byteRange[2];
      if (gapStart > 0 && gapEnd > gapStart && gapEnd <= rawBytes.length && (gapEnd - gapStart) <= 1048576) {
        const gapStr = latin1.slice(gapStart, gapEnd).trim();
        if (gapStr.startsWith('<') && gapStr.endsWith('>')) {
          contentsHex = gapStr.slice(1, -1);
        } else {
          const hm = gapStr.match(/<([0-9A-Fa-f\s]+)>/);
          if (hm) contentsHex = hm[1];
        }
      }

      const subM = dictWin.match(/\/SubFilter\s*\/([^\s\/<>()[\]]+)/);
      const filM = dictWin.match(/\/Filter\s*\/([^\s\/<>()[\]]+)/);
      const subFilter = subM ? subM[1] : '';
      addCandidate({
        source: 'RawStream',
        isDocTimeStamp: /\/Type\s*\/DocTimeStamp\b/.test(dictWin) || /rfc3161/i.test(subFilter),
        fieldName: '',
        filter: filM ? filM[1] : '',
        subFilter,
        dictName: extractRawPdfField(dictWin, 'Name'),
        reason: extractRawPdfField(dictWin, 'Reason'),
        location: extractRawPdfField(dictWin, 'Location'),
        contactInfo: extractRawPdfField(dictWin, 'ContactInfo'),
        signingTimeRaw: extractRawPdfField(dictWin, 'M'),
        byteRange,
        contentsHex,
        docMdpPermission: null,
        propBuild: extractRawPropBuild(dictWin)
      });
    }

    // 3. Parse ASN.1 DER CMS/X.509/TSA + Cryptographically Verify /ByteRange Digest for every candidate
    const results = [];
    for (let idx = 0; idx < candidates.length; idx++) {
      const c = candidates[idx];
      let cms = null;
      let certFingerprintSha256 = null;

      // Always prefer extracting exact /Contents hex or literal bytes from ByteRange gap if PDFLib truncated or left empty
      let hexBlob = c.contentsHex || '';
      if ((!hexBlob || hexBlob.length < 32) && c.byteRange && c.byteRange.length === 4) {
        const gs = c.byteRange[0] + c.byteRange[1];
        const ge = c.byteRange[2];
        if (gs > 0 && ge > gs && ge <= rawBytes.length && (ge - gs) <= 1048576) {
          const sliceStr = latin1.slice(gs, ge).trim();
          const hm = sliceStr.match(/<([0-9A-Fa-f\s]+)>/);
          if (hm) {
            hexBlob = hm[1];
          } else if (sliceStr.startsWith('(') && sliceStr.endsWith(')')) {
            const litB = [];
            const inner = sliceStr.slice(1, -1);
            for (let bi = 0; bi < inner.length; bi++) {
              const ch = inner[bi];
              if (ch === '\\' && bi + 1 < inner.length) {
                const nx = inner[++bi];
                if (nx >= '0' && nx <= '7') {
                  let oct = nx;
                  if (bi + 1 < inner.length && inner[bi + 1] >= '0' && inner[bi + 1] <= '7') oct += inner[++bi];
                  if (bi + 1 < inner.length && inner[bi + 1] >= '0' && inner[bi + 1] <= '7') oct += inner[++bi];
                  litB.push(parseInt(oct, 8) & 0xff);
                } else if (nx === 'n') litB.push(10);
                else if (nx === 'r') litB.push(13);
                else if (nx === 't') litB.push(9);
                else litB.push(nx.charCodeAt(0) & 0xff);
              } else {
                litB.push(ch.charCodeAt(0) & 0xff);
              }
            }
            hexBlob = toHex(new Uint8Array(litB));
          }
        }
      }

      if (hexBlob && hexBlob.length >= 32) {
        const derRaw = hexToBytes(hexBlob);
        // Trim trailing 0x00 PDF signature placeholder padding
        let endIdx = derRaw.length;
        while (endIdx > 0 && derRaw[endIdx - 1] === 0x00) endIdx--;
        if (endIdx > 16) {
          try {
            cms = parseCmsSignedData(derRaw.subarray(0, endIdx));
          } catch (_) {}
        }
      }

      const sc = cms && cms.signerCert ? cms.signerCert : null;
      if (sc && sc.rawDer) {
        certFingerprintSha256 = await computeDigestByAlg('SHA-256', sc.rawDer, fallbackSha256Fn);
      }

      // ByteRange bounds + Offline Cryptographic Hash Verification
      let coversEntireFile = false;
      let unsignedTrailingBytes = 0;
      let byteRangeValid = false;
      let computedDigestHex = null;
      let digestStatus = 'UNVERIFIED';
      const digestAlg = (cms && cms.signerDigestAlgorithm) || 'SHA-256';

      if (c.byteRange && c.byteRange.length === 4) {
        const [b0, l0, b1, l1] = c.byteRange;
        if (b0 >= 0 && l0 > 0 && b1 >= b0 + l0 && l1 > 0 && (b1 + l1) <= rawBytes.length) {
          byteRangeValid = true;
          const coveredEnd = b1 + l1;
          unsignedTrailingBytes = Math.max(0, rawBytes.length - coveredEnd);
          coversEntireFile = unsignedTrailingBytes === 0 && b0 === 0;

          if (cms && cms.messageDigestHex) {
            const signedBuf = new Uint8Array(l0 + l1);
            signedBuf.set(rawBytes.subarray(b0, b0 + l0), 0);
            signedBuf.set(rawBytes.subarray(b1, b1 + l1), l0);
            computedDigestHex = await computeDigestByAlg(digestAlg, signedBuf, fallbackSha256Fn);
            if (computedDigestHex) {
              if (computedDigestHex === cms.messageDigestHex) {
                digestStatus = coversEntireFile ? 'DIGEST_MATCH_FULL_FILE' : 'DIGEST_MATCH_WITH_TRAILING_BYTES';
              } else {
                digestStatus = 'DIGEST_MISMATCH_TAMPERED';
              }
            }
          } else {
            digestStatus = coversEntireFile ? 'BYTERANGE_FULL_NO_DIGEST_ATTR' : 'BYTERANGE_PARTIAL_TRAILING_BYTES';
          }
        } else {
          digestStatus = 'INVALID_BYTERANGE_BOUNDS';
        }
      }

      // Check if trailing bytes after this signature are another signature/DSS/LTV or potentially modified content
      let trailingClassification = null;
      if (unsignedTrailingBytes > 0 && c.byteRange) {
        const tailStr = latin1.slice(c.byteRange[2] + c.byteRange[3]);
        const hasDss = /\/DSS\b|\/VRI\b|\/Certs\b|\/OCSPs\b|\/CRLs\b/.test(tailStr);
        const hasAnotherSig = /\/Type\s*\/(?:Sig|DocTimeStamp)\b|\/ByteRange\b/.test(tailStr);
        const hasNewPagesOrContents = /\/Type\s*\/Page\b|\/Contents\b|\/Annot\b/.test(tailStr);
        if (hasAnotherSig && !hasNewPagesOrContents) trailingClassification = 'SUBSEQUENT_SIGNATURE_OR_TIMESTAMP';
        else if (hasDss && !hasNewPagesOrContents) trailingClassification = 'LTV_DSS_VALIDATION_UPDATE';
        else trailingClassification = 'SUSPICIOUS_POST_SIGNATURE_MODIFICATION';
      }

      // Resolve best Signer Name: X.509 Leaf CN/GN+SN ALWAYS wins over blank or generic /Name!
      const signerName = (sc && sc.fullName) || c.dictName || (c.isDocTimeStamp ? 'Document Timestamp (RFC 3161)' : 'Unknown Signer');
      const signingSoftware = [
        c.propBuild && c.propBuild.app && c.propBuild.app.name,
        c.propBuild && c.propBuild.app && c.propBuild.app.version,
        c.propBuild && c.propBuild.filter && c.propBuild.filter.name
      ].filter(Boolean).join(' ') || null;

      results.push({
        index: idx + 1,
        source: c.source,
        isDocTimeStamp: c.isDocTimeStamp,
        fieldName: c.fieldName || null,
        signerName,
        dictName: c.dictName || null,
        organization: (sc && sc.organization) || null,
        organizationalUnit: (sc && sc.organizationalUnit) || null,
        country: (sc && sc.country) || null,
        subjectDn: (sc && sc.subjectDn) || null,
        issuerCN: (sc && sc.issuerCN) || null,
        issuerOrg: (sc && sc.issuerOrg) || null,
        issuerDn: (sc && sc.issuerDn) || null,
        certSerialHex: (sc && sc.certSerialHex) || null,
        certNotBefore: (sc && sc.notBefore) || null,
        certNotAfter: (sc && sc.notAfter) || null,
        certFingerprintSha256,
        signatureAlgorithm: (sc && sc.signatureAlgorithm) || null,
        publicKeyAlgorithm: (sc && sc.publicKeyAlgorithm) || null,
        digestAlgorithm: digestAlg,
        isEidasQualified: Boolean(sc && sc.isEidasQualified),
        isEidasQscd: Boolean(sc && sc.isEidasQscd),
        isSelfSigned: Boolean(sc && sc.isSelfSigned),
        hasDssLtvStore: /\/DSS\b/.test(latin1) && /\/(?:Certs|OCSPs|CRLs|VRI)\b/.test(latin1),
        qcFlags: (sc && sc.qcFlags) || [],
        professionalRoles: (sc && sc.professionalRoles) || [],
        emails: (sc && sc.emails) || [],
        certificateChainCount: cms ? cms.certificates.length : 0,
        certificateChain: cms ? cms.certificates.map(x => ({
          fullName: x.fullName,
          issuerCN: x.issuerCN,
          organization: x.organization,
          isCA: x.isCA,
          isTimestampCert: x.isTimestampCert,
          notBefore: x.notBefore,
          notAfter: x.notAfter
        })) : [],
        filter: c.filter || null,
        subFilter: c.subFilter || null,
        reason: c.reason || null,
        location: c.location || null,
        contactInfo: c.contactInfo || null,
        signingTimeDict: c.signingTimeRaw || null,
        signingTimeCms: (cms && cms.claimedSigningTime) || null,
        tsaTimestamp: (cms && cms.tsaTimestamp) || (cms && cms.tstInfoDirect ? { genTime: cms.tstInfoDirect.genTime, tsaName: signerName } : null),
        docMdpPermission: c.docMdpPermission,
        propBuild: c.propBuild,
        signingSoftware,
        byteRange: c.byteRange,
        byteRangeValid,
        coversEntireFile,
        unsignedTrailingBytes,
        trailingClassification,
        digestStatus,
        expectedDigestHex: (cms && cms.messageDigestHex) || null,
        computedDigestHex
      });
    }

    return results;
  }

  // Detect visual / textual signatory blocks & electronic signing stamps (when PKCS#7 container was stripped or flattened)
  function extractVisualSignatoryFootprints(pageTexts = [], latin1 = '') {
    const hints = [];
    const seen = new Set();
    const pushHint = (kind, value, page) => {
      const v = String(value || '').replace(/\s+/g, ' ').trim();
      if (!v || v.length < 3) return;
      const k = `${kind}::${v.toLowerCase()}`;
      if (seen.has(k)) return;
      seen.add(k);
      hints.push({ kind, value: v, page });
    };

    const hasUnsignedSigField = /\/FT\s*\/Sig\b/.test(latin1) && !/\/ByteRange\s*\[/.test(latin1);
    if (hasUnsignedSigField) {
      pushHint('UNSIGNED_SIG_FIELD', 'Empty /FT /Sig signature form field present without signed /ByteRange', 1);
    }

    const patterns = [
      ['ELECTRONIC_SIGN_STAMP', /(?:Qualifiziert\s+elektronisch\s+signiert|Digital\s+unterschrieben\s+von|Digitally\s+signed\s+by|Signiert\s+von|Signed\s+electronically\s+by|DocuSign\s+Envelope\s+ID)[:\s]*([^\n]{2,110})/gi],
      ['LEGAL_SIGNATORY_LINE', /\b((?:Prof\.\s*)?Dr\.\s+[A-ZÄÖÜ][a-zäöüß-]{1,28}(?:\s+[A-ZÄÖÜ][a-zäöüß-]{1,28}){1,3})\b/g],
      ['SIGNATORY_ROLE_BLOCK', /\b((?:Rechtsanwalt|Rechtsanwältin|Fachanwalt|Notar|Partner|Salary\s+Partner|Senior\s+Associate|Managing\s+Partner|General\s+Counsel|Geschäftsführer)[^\n]{0,60})/gi],
      ['SIGNED_LETTERHEAD_EMAIL', /\b([a-z]\.[a-zäöüß-]{3,28}@[a-z0-9.-]+\.[a-z]{2,8})\b/gi]
    ];

    (pageTexts || []).forEach((txt, idx) => {
      if (!txt) return;
      // Scan first & last pages (letterhead + signature block) to avoid noisy bulk annex bodies
      if (pageTexts.length > 15 && idx >= 2 && idx < pageTexts.length - 2) return;
      const pNum = idx + 1;
      for (const [kind, rx] of patterns) {
        rx.lastIndex = 0;
        let m;
        let cap = 0;
        while ((m = rx.exec(txt)) !== null && cap++ < 6) {
          pushHint(kind, m[1] || m[0], pNum);
        }
      }
    });

    return hints.slice(0, 14);
  }

  global.PDFWitnessCrypto = {
    parseAsn1,
    parseCmsSignedData,
    decodePdfStringBytes,
    decodePdfLiteralString,
    decodePdfObjString,
    extractDigitalSignatures,
    extractVisualSignatoryFootprints
  };
})(typeof window !== 'undefined' ? window : globalThis);
