/*
 * PDFWitness Synthetic 2-File Calibration Bundle Generator (100% RFC 2606 / RFC 5737 test tokens).
 * Builds two linked PDFs in browser memory via pdf-lib to demonstrate all 7 forensic layers:
 *   1. `01_Cover_Filing_DMS.pdf`: DocsCorp PDF cover letter with DMS revision `.1` title,
 *      `A.Operator` staff author, vulnerable `Adobe XMP Core 5.6-c015 (2016/11/11)` XMP packet,
 *      `mailto:` action URI, `uuid:b7a7...` DocumentID, AND an embedded cryptographic ASN.1 DER
 *      PKCS#7 / eIDAS QES + QSCD + ISIS-MTT `Rechtsanwalt` digital signature (`secSigner 6.2.4`)
 *      verified over exact `/ByteRange` SHA-256 slices (`DIGEST_MATCH_FULL_FILE`).
 *   2. `02_Exhibit_Mixed_Redaction.pdf`: Multi-page exhibit (`Aspose.PDF for .NET 20.8`, 36s build window,
 *      matching `uuid:b7a7...` session prefix & identical `Adobe XMP Core 5.6-c015` build) containing:
 *      - Page 1: Off-CropBox hidden margin header + nested `/FRM0` (`/__aspose /aspose`) fake vector mask over text
 *                + styled dark banner with white title (negative control).
 *      - Page 2: Two-Hand Mixed Page (`/UID` + `/C2_0` destructive rebuild markers) with true destructive cutouts
 *                (`0` glyphs), a `< 1.0 pt` manual cursor-slip date fragment (`2025-08-1`), and a `Box-over-Box`
 *                stacked second-pass fake vector overlay.
 *      - Page 3: Camouflaged white-on-white (`1 1 1 rg`) text, invisible `3 Tr` text, reviewer annotation,
 *                and a genuine 2nd `%%EOF` incremental revision append.
 */
(function (global) {
  'use strict';

  function appendIncrementalStamp(baseBytes, stampText, id0, id1) {
    const latin1 = Array.from(baseBytes, b => String.fromCharCode(b)).join('');
    const startXrefM = latin1.match(/startxref\s+(\d+)\s+%%EOF\s*$/);
    const sizeM = latin1.match(/\/Size\s+(\d+)/);
    const rootM = latin1.match(/\/Root\s+(\d+\s+\d+\s+R)/);
    const infoM = latin1.match(/\/Info\s+(\d+\s+\d+\s+R)/);
    if (!startXrefM || !sizeM || !rootM) return baseBytes;

    const prevXref = parseInt(startXrefM[1], 10);
    const prevSize = parseInt(sizeM[1], 10);
    const objNum = prevSize;
    const revOffset = baseBytes.length;

    const objBody = `\n${objNum} 0 obj\n<< /Type /IncrementalAuditMarker /StampNote (${stampText}) >>\nendobj\n`;
    const xrefOffset = revOffset + objBody.length;
    const paddedOff = String(revOffset + 1).padStart(10, '0');

    const trailer =
      `xref\n0 1\n0000000000 65535 f \n${objNum} 1\n${paddedOff} 00000 n \n` +
      `trailer\n<< /Size ${objNum + 1} /Root ${rootM[1]}${infoM ? ' /Info ' + infoM[1] : ''} ` +
      `/Prev ${prevXref} /ID [<${id0}> <${id1}>] >>\n` +
      `startxref\n${xrefOffset}\n%%EOF\n`;

    const tail = objBody + trailer;
    const out = new Uint8Array(baseBytes.length + tail.length);
    out.set(baseBytes, 0);
    for (let i = 0; i < tail.length; i++) out[baseBytes.length + i] = tail.charCodeAt(i) & 0xff;
    return out;
  }

  // Minimal pure-JS ASN.1 DER encoder for live offline PKCS#7 / eIDAS QES calibration specimen signing
  function derLen(n) {
    if (n < 0x80) return [n];
    const bytes = [];
    let v = n;
    while (v > 0) { bytes.unshift(v & 0xff); v >>>= 8; }
    return [0x80 | bytes.length, ...bytes];
  }
  function derTlv(tag, bodyBytes) {
    const len = derLen(bodyBytes.length);
    const out = new Uint8Array(1 + len.length + bodyBytes.length);
    out[0] = tag;
    out.set(len, 1);
    out.set(bodyBytes, 1 + len.length);
    return out;
  }
  function derConcat(parts) {
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }
  function derSeq(parts) { return derTlv(0x30, derConcat(parts)); }
  function derSet(parts) { return derTlv(0x31, derConcat(parts)); }
  function derOid(oidStr) {
    const arcs = oidStr.split('.').map(Number);
    const out = [40 * arcs[0] + arcs[1]];
    for (let i = 2; i < arcs.length; i++) {
      let v = arcs[i];
      if (v === 0) { out.push(0); continue; }
      const enc = [];
      while (v > 0) { enc.unshift((v & 0x7f) | (enc.length ? 0x80 : 0)); v = Math.floor(v / 128); }
      out.push(...enc);
    }
    return derTlv(0x06, new Uint8Array(out));
  }
  function derUtf8(str) { return derTlv(0x0c, new TextEncoder().encode(str)); }
  function derPrintable(str) { return derTlv(0x13, new TextEncoder().encode(str)); }
  function derUtcTime(str) { return derTlv(0x17, new TextEncoder().encode(str)); }
  function derIntBytes(bytes) {
    const lead = bytes[0] >= 0x80 ? new Uint8Array([0, ...bytes]) : new Uint8Array(bytes);
    return derTlv(0x02, lead);
  }
  function derRdn(oid, valNode) { return derSet([derSeq([derOid(oid), valNode])]); }

  async function appendSyntheticEidasQesSignature(baseBytes) {
    const placeholderHexLen = 4096;
    const sigPrefix =
      '\n90 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached ' +
      '/M (D:20251001200825+02\'00\') ' +
      '/Prop_Build << /App << /Name /secSigner /REx (6.2.4) /OS [/Win] >> >> ' +
      '/ByteRange [0000000000 0000000000 0000000000 0000000000] /Contents <';
    const sigSuffix = '> >>\nendobj\n%%EOF\n';

    const tailStr = sigPrefix + '0'.repeat(placeholderHexLen) + sigSuffix;
    const buf = new Uint8Array(baseBytes.length + tailStr.length);
    buf.set(baseBytes, 0);
    for (let i = 0; i < tailStr.length; i++) buf[baseBytes.length + i] = tailStr.charCodeAt(i) & 0xff;

    const cLt = baseBytes.length + sigPrefix.length - 1; // index of '<'
    const cGt = cLt + 1 + placeholderHexLen;             // index of '>'
    const b0 = 0;
    const l0 = cLt;
    const b1 = cGt + 1;
    const l1 = buf.length - b1;

    const brMarker = '/ByteRange ';
    const brPos = baseBytes.length + sigPrefix.indexOf(brMarker) + brMarker.length;
    const brPlaceholderLen = '[0000000000 0000000000 0000000000 0000000000]'.length;
    const brReal = `[${b0} ${l0} ${b1} ${l1}]`.padEnd(brPlaceholderLen, ' ');
    for (let i = 0; i < brPlaceholderLen; i++) buf[brPos + i] = brReal.charCodeAt(i) & 0xff;

    const signedDataSlice = new Uint8Array(l0 + l1);
    signedDataSlice.set(buf.subarray(b0, b0 + l0), 0);
    signedDataSlice.set(buf.subarray(b1, b1 + l1), l0);

    let msgDigest;
    if (global.crypto && global.crypto.subtle) {
      msgDigest = new Uint8Array(await global.crypto.subtle.digest('SHA-256', signedDataSlice));
    } else if (global.PDFWitnessCrypto && global.PDFWitnessCrypto.sha256Bytes) {
      msgDigest = global.PDFWitnessCrypto.sha256Bytes(signedDataSlice);
    } else {
      throw new Error('SHA-256 implementation unavailable');
    }

    // Generate or synthesize SubjectPublicKeyInfo & RSA signature
    let spkiDer = null;
    let rsaKeyPair = null;
    if (global.crypto && global.crypto.subtle && global.crypto.subtle.generateKey) {
      try {
        rsaKeyPair = await global.crypto.subtle.generateKey(
          { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
          true,
          ['sign', 'verify']
        );
        spkiDer = new Uint8Array(await global.crypto.subtle.exportKey('spki', rsaKeyPair.publicKey));
      } catch (_) {}
    }
    if (!spkiDer) {
      const fakeMod = new Uint8Array(64);
      fakeMod[0] = 0xc5; fakeMod[63] = 0x91;
      const rsaPk = derSeq([derIntBytes(fakeMod), derIntBytes([0x01, 0x00, 0x01])]);
      const bitStr = new Uint8Array(1 + rsaPk.length);
      bitStr.set(rsaPk, 1);
      spkiDer = derSeq([derSeq([derOid('1.2.840.113549.1.1.1'), derTlv(0x05, new Uint8Array(0))]), derTlv(0x03, bitStr)]);
    }

    const serialBytes = [0x42, 0x60, 0x36, 0x33, 0x01];
    const sha256RsaAlg = derSeq([derOid('1.2.840.113549.1.1.11'), derTlv(0x05, new Uint8Array(0))]);
    const sha256Alg = derSeq([derOid('2.16.840.1.101.3.4.2.1'), derTlv(0x05, new Uint8Array(0))]);
    const rsaEncAlg = derSeq([derOid('1.2.840.113549.1.1.1'), derTlv(0x05, new Uint8Array(0))]);

    const issuerDn = derSeq([
      derRdn('2.5.4.6', derPrintable('DE')),
      derRdn('2.5.4.10', derUtf8('D-Trust GmbH (Synthetic Calibration Fixture)')),
      derRdn('2.5.4.3', derUtf8('D-TRUST Qualified CA (Calibration)'))
    ]);
    const subjectDn = derSeq([
      derRdn('2.5.4.6', derPrintable('DE')),
      derRdn('2.5.4.7', derUtf8('Hamburg')),
      derRdn('2.5.4.10', derUtf8('Synthetic Legal Partners LLP')),
      derRdn('2.5.4.12', derUtf8('Dr.')),
      derRdn('2.5.4.42', derUtf8('Synthetic')),
      derRdn('2.5.4.4', derUtf8('Counsel')),
      derRdn('2.5.4.3', derUtf8('Dr. Synthetic Counsel (QES Calibration)'))
    ]);
    const validity = derSeq([derUtcTime('250101000000Z'), derUtcTime('281231235959Z')]);

    // Extensions: BasicConstraints(ca=false), eIDAS QCStatements (QES + QSCD), German ISIS-MTT Rechtsanwalt Admission
    const extBasic = derSeq([derOid('2.5.29.19'), derTlv(0x01, new Uint8Array([0xff])), derTlv(0x04, derSeq([]))]);
    const qcInner = derSeq([
      derSeq([derOid('0.4.0.1862.1.1')]),
      derSeq([derOid('0.4.0.1862.1.4')]),
      derSeq([derOid('0.4.0.1862.1.6'), derSeq([derOid('0.4.0.1862.1.6.1')])])
    ]);
    const extQc = derSeq([derOid('1.3.6.1.5.5.7.1.3'), derTlv(0x04, qcInner)]);
    const isisInner = derSeq([derSeq([derUtf8('Rechtsanwalt (beA Calibration)')])]);
    const extIsis = derSeq([derOid('1.3.36.8.3.3'), derTlv(0x04, isisInner)]);
    const extensions = derTlv(0xa3, derSeq([extBasic, extQc, extIsis]));

    const tbsCert = derSeq([
      derTlv(0xa0, derIntBytes([0x02])), // X.509 v3
      derIntBytes(serialBytes),
      sha256RsaAlg,
      issuerDn,
      validity,
      subjectDn,
      spkiDer,
      extensions
    ]);

    let certSigBytes = new Uint8Array(64);
    if (rsaKeyPair) {
      certSigBytes = new Uint8Array(await global.crypto.subtle.sign('RSASSA-PKCS1-v1_5', rsaKeyPair.privateKey, tbsCert));
    }
    const certBitStr = new Uint8Array(1 + certSigBytes.length);
    certBitStr.set(certSigBytes, 1);
    const certDer = derSeq([tbsCert, sha256RsaAlg, derTlv(0x03, certBitStr)]);

    const attrList = [
      derSeq([derOid('1.2.840.113549.1.9.3'), derSet([derOid('1.2.840.113549.1.7.1')])]),
      derSeq([derOid('1.2.840.113549.1.9.5'), derSet([derUtcTime('251001180825Z')])]),
      derSeq([derOid('1.2.840.113549.1.9.4'), derSet([derTlv(0x04, msgDigest)])])
    ];
    const signedAttrsForSig = derSet(attrList);
    const signedAttrsImplicit = derTlv(0xa0, derConcat(attrList));

    let cmsSigBytes = new Uint8Array(64);
    if (rsaKeyPair) {
      cmsSigBytes = new Uint8Array(await global.crypto.subtle.sign('RSASSA-PKCS1-v1_5', rsaKeyPair.privateKey, signedAttrsForSig));
    }

    const signerInfo = derSeq([
      derIntBytes([0x01]),
      derSeq([issuerDn, derIntBytes(serialBytes)]),
      sha256Alg,
      signedAttrsImplicit,
      rsaEncAlg,
      derTlv(0x04, cmsSigBytes)
    ]);

    const signedData = derSeq([
      derIntBytes([0x01]),
      derSet([sha256Alg]),
      derSeq([derOid('1.2.840.113549.1.7.1')]),
      derTlv(0xa0, certDer),
      derSet([signerInfo])
    ]);
    const contentInfo = derSeq([derOid('1.2.840.113549.1.7.2'), derTlv(0xa0, signedData)]);

    let hex = '';
    for (let i = 0; i < contentInfo.length; i++) hex += contentInfo[i].toString(16).padStart(2, '0');
    if (hex.length > placeholderHexLen) throw new Error('CMS DER exceeds /Contents placeholder');
    for (let i = 0; i < hex.length; i++) buf[cLt + 1 + i] = hex.charCodeAt(i) & 0xff;
    return buf;
  }

  async function buildCalibrationBundle() {
    if (typeof PDFLib === 'undefined') throw new Error('pdf-lib is required.');
    const { PDFDocument, StandardFonts, rgb, PDFName, PDFString, PDFOperator } = PDFLib;

    // -------------------------------------------------------------------------
    // File 1: Cover Filing (`01_Cover_Filing_DMS.pdf`)
    // -------------------------------------------------------------------------
    const doc1 = await PDFDocument.create();
    const fBold1 = await doc1.embedFont(StandardFonts.HelveticaBold);
    const fReg1 = await doc1.embedFont(StandardFonts.Helvetica);
    const fMono1 = await doc1.embedFont(StandardFonts.Courier);

    doc1.setTitle('Microsoft Word - Regulatory_Submission_Cover_final(12345678.1)');
    doc1.setAuthor('A.Operator');
    doc1.setCreator('Microsoft® Word for Microsoft 365');
    doc1.setProducer('DocsCorp PDF');
    doc1.setCreationDate(new Date('2025-10-01T17:59:10Z'));
    doc1.setModificationDate(new Date('2025-10-01T17:59:12Z'));

    const xmp1 = `<?xpacket begin="\uFEFF" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/" x:xmptk="Adobe XMP Core 5.6-c015 81.159809, 2016/11/11-01:42:16        ">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:xmp="http://ns.adobe.com/xap/1.0/"
    xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:pdf="http://ns.adobe.com/pdf/1.3/"
    xmp:CreatorTool="DocsCorp pdfDocs"
    xmp:CreateDate="2025-10-01T19:59:10+02:00"
    xmp:ModifyDate="2025-10-01T19:59:12+02:00"
    pdf:Producer="DocsCorp PDF"
    xmpMM:DocumentID="uuid:b7a71104-84f2-4c10-9a22-001122334455"
    xmpMM:InstanceID="uuid:c9102201-84f2-4c10-9a22-001122334455">
   <dc:creator><rdf:Seq><rdf:li>A.Operator</rdf:li></rdf:Seq></dc:creator>
   <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Microsoft Word - Regulatory_Submission_Cover_final(12345678.1)</rdf:li></rdf:Alt></dc:title>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta><?xpacket end="w"?>`;
    const xmpBytes1 = new TextEncoder().encode(xmp1);
    doc1.catalog.set(
      PDFName.of('Metadata'),
      doc1.context.register(doc1.context.stream(xmpBytes1, { Type: 'Metadata', Subtype: 'XML', Length: xmpBytes1.length }))
    );

    const cPage = doc1.addPage([595.28, 841.89]);
    cPage.drawRectangle({ x: 48, y: 748, width: 499, height: 48, color: rgb(0.95, 0.96, 0.98), borderColor: rgb(0.82, 0.85, 0.90), borderWidth: 1 });
    cPage.drawText('SYNTHETIC CALIBRATION FILING #01 - COVER SUBMISSION', { x: 60, y: 775, size: 11, font: fBold1, color: rgb(0.08, 0.13, 0.21) });
    cPage.drawText('DMS Ref: 12345678.1  |  RFC 2606 Synthetic Fixture  |  Signed Electronically (QES Demo)', { x: 60, y: 759, size: 8, font: fReg1, color: rgb(0.33, 0.39, 0.48) });

    cPage.drawText('Counsel Contact (URI Action): dispatch.contact@example.test', { x: 48, y: 710, size: 9.2, font: fMono1, color: rgb(0.14, 0.36, 0.90) });
    cPage.drawText('Enclosed please find Exhibit 1 (compiled 29 seconds prior on matching XMP session uuid:b7a7...).', { x: 48, y: 684, size: 9.2, font: fReg1, color: rgb(0.15, 0.20, 0.28) });

    cPage.drawText('Redacted Subject Reference (True Destructive Cutout - 0 glyphs underneath):', { x: 48, y: 642, size: 8.8, font: fBold1, color: rgb(0.15, 0.20, 0.28) });
    cPage.drawRectangle({ x: 48, y: 618, width: 245, height: 16, color: rgb(0, 0, 0) });

    const mailLink = doc1.context.register(doc1.context.obj({
      Type: 'Annot', Subtype: 'Link', Rect: [48, 706, 365, 722], Border: [0, 0, 0],
      A: doc1.context.obj({ Type: 'Action', S: 'URI', URI: PDFString.of('mailto:dispatch.contact@example.test') })
    }));
    cPage.node.set(PDFName.of('Annots'), doc1.context.obj([mailLink]));

    const rawBytes1 = await doc1.save({ useObjectStreams: false });
    const bytes1 = await appendSyntheticEidasQesSignature(rawBytes1);

    // -------------------------------------------------------------------------
    // File 2: Multi-Page Mixed-Redaction Exhibit (`02_Exhibit_Mixed_Redaction.pdf`)
    // -------------------------------------------------------------------------
    const doc2 = await PDFDocument.create();
    const fBold2 = await doc2.embedFont(StandardFonts.HelveticaBold);
    const fReg2 = await doc2.embedFont(StandardFonts.Helvetica);
    const fMono2 = await doc2.embedFont(StandardFonts.Courier);

    doc2.setTitle('');
    doc2.setAuthor('');
    doc2.setCreator('Aspose Ltd.');
    doc2.setProducer('Aspose.PDF for .NET 20.8');
    doc2.setCreationDate(new Date('2025-10-01T17:58:05Z'));
    doc2.setModificationDate(new Date('2025-10-01T17:58:41Z'));

    const xmp2 = `<?xpacket begin="\uFEFF" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/" x:xmptk="Adobe XMP Core 5.6-c015 81.159809, 2016/11/11-01:42:16        ">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:xmp="http://ns.adobe.com/xap/1.0/"
    xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:pdf="http://ns.adobe.com/pdf/1.3/"
    xmp:CreatorTool="Aspose Ltd."
    xmp:CreateDate="2025-10-01T19:58:05+02:00"
    xmp:ModifyDate="2025-10-01T19:58:41+02:00"
    pdf:Producer="Aspose.PDF for .NET 20.8"
    xmpMM:DocumentID="uuid:b7a799e0-31d4-4b21-8c11-998877665544"
    xmpMM:InstanceID="uuid:f12399e0-31d4-4b21-8c11-998877665544">
   <xmpMM:DerivedFrom rdf:parseType="Resource">
    <stRef:filePath xmlns:stRef="http://ns.adobe.com/xap/1.0/sType/ResourceRef#">C:\\Users\\a.operator\\Staging\\Export_Batch_01\\telemetry_dump.docx</stRef:filePath>
   </xmpMM:DerivedFrom>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta><?xpacket end="w"?>`;
    const xmpBytes2 = new TextEncoder().encode(xmp2);
    doc2.catalog.set(
      PDFName.of('Metadata'),
      doc2.context.register(doc2.context.stream(xmpBytes2, { Type: 'Metadata', Subtype: 'XML', Length: xmpBytes2.length }))
    );

    // --- Page 1: Off-CropBox Margin Leak + Nested /FRM0 (/__aspose) Fake Overlay + Dark Styled Banner ---
    const p1 = doc2.addPage([595.28, 880]);
    p1.setCropBox(0, 0, 595.28, 841.89);

    // Outside CropBox (y = 856 > 841.89)
    p1.drawText('OFF_CROPBOX_STAGING_HEADER: \\\\fileserver.lab.invalid\\exports$\\raw_telemetry_unredacted.csv', {
      x: 48, y: 856, size: 7.8, font: fMono2, color: rgb(0.75, 0.08, 0.18)
    });

    // Dark styled banner with white text (Negative control: NOT a redaction leak)
    p1.drawRectangle({ x: 48, y: 774, width: 499, height: 38, color: rgb(0.08, 0.13, 0.21) });
    p1.drawText('EXHIBIT 1 - ACCOUNT TELEMETRY LOGS (CALIBRATION FIXTURE)', { x: 60, y: 789, size: 10.2, font: fBold2, color: rgb(1, 1, 1) });

    p1.drawText('1. NESTED FORM XOBJECT (/FRM0 + /__aspose) COSMETIC VECTOR OVERLAYS', { x: 48, y: 742, size: 9.5, font: fBold2, color: rgb(0.10, 0.14, 0.22) });

    const p1Rows = [
      ['Account Identifier', '76561190000000042  (handle: synthetic_subject_alpha)'],
      ['Registered Email', 'subject.alpha@example.test'],
      ['Session Endpoint', '198.51.100.24 -> 203.0.113.88 (TEST-NET-2)']
    ];
    let ry = 706;
    for (const [label, secret] of p1Rows) {
      p1.drawRectangle({ x: 48, y: ry - 6, width: 499, height: 26, color: rgb(0.98, 0.985, 0.995), borderColor: rgb(0.85, 0.88, 0.92), borderWidth: 0.6 });
      p1.drawText(label, { x: 56, y: ry + 3, size: 8.5, font: fBold2, color: rgb(0.20, 0.25, 0.34) });
      p1.drawText(secret, { x: 192, y: ry + 3, size: 8.6, font: fMono2, color: rgb(0.08, 0.08, 0.10) });
      ry -= 32;
    }

    // Create nested /Subtype /Form XObject `/FRM0` with `/__aspose /aspose` painting black boxes over those 3 rows!
    const frmStreamStr = [
      'q 0 0 0 rg',
      '188 704 345 17 re f',
      '188 672 345 17 re f',
      '188 640 345 17 re f',
      'Q'
    ].join('\n');
    const frmBytes = new TextEncoder().encode(frmStreamStr);
    const frmRef = doc2.context.register(
      doc2.context.stream(frmBytes, {
        Type: 'XObject',
        Subtype: 'Form',
        BBox: [0, 0, 595.28, 880],
        __aspose: PDFName.of('aspose'),
        Length: frmBytes.length
      })
    );
    let p1Res = p1.node.lookup(PDFName.of('Resources'));
    if (!p1Res) {
      p1Res = doc2.context.obj({});
      p1.node.set(PDFName.of('Resources'), p1Res);
    }
    let xObjDict = p1Res.lookup(PDFName.of('XObject'));
    if (!xObjDict) {
      xObjDict = doc2.context.obj({});
      p1Res.set(PDFName.of('XObject'), xObjDict);
    }
    xObjDict.set(PDFName.of('FRM0'), frmRef);
    if (PDFOperator) {
      p1.pushOperators(PDFOperator.of('q'), PDFOperator.of('/FRM0 Do'), PDFOperator.of('Q'));
    }

    // --- Page 2: Two-Hand Mixed Page (/UID + /C2_0 + True Destructive + <1pt Cursor Slip + Box-over-Box) ---
    const p2 = doc2.addPage([595.28, 841.89]);
    p2.node.set(PDFName.of('UID'), PDFString.of('8911a0bc-1122-4a00-9900-000000000002'));

    p2.drawText('2. TWO-HAND MIXED REDACTION PAGE (/UID REBUILD + STACKED OVERLAY + CURSOR SLIP)', {
      x: 48, y: 786, size: 9.5, font: fBold2, color: rgb(0.10, 0.14, 0.22)
    });
    let p2Res = p2.node.lookup(PDFName.of('Resources'));
    if (!p2Res) {
      p2Res = doc2.context.obj({});
      p2.node.set(PDFName.of('Resources'), p2Res);
    }
    let p2FontDict = p2Res.lookup(PDFName.of('Font'));
    if (!p2FontDict) {
      p2FontDict = doc2.context.obj({});
      p2Res.set(PDFName.of('Font'), p2FontDict);
    }
    p2FontDict.set(PDFName.of('C2_0'), fMono2.ref);

    // 2a) True Destructive Cutout #1 (`0` glyphs underneath)
    p2.drawText('Row A - Verified Destructive Cutout (0 underlying chars):', { x: 48, y: 748, size: 8.5, font: fBold2, color: rgb(0.20, 0.25, 0.34) });
    p2.drawRectangle({ x: 48, y: 724, width: 240, height: 16, color: rgb(0, 0, 0) });

    // 2b) Manual Text-Cursor Slip: surviving `2025-08-1` within 0.4pt of a True Destructive Cutout
    p2.drawText('Row B - Manual Cursor-Selection Slip (< 1.0 pt gap next to destructive cutout):', { x: 48, y: 690, size: 8.5, font: fBold2, color: rgb(0.20, 0.25, 0.34) });
    const slipToken = '2025-08-1';
    const slipSize = 9.5;
    const slipWidth = fMono2.widthOfTextAtSize(slipToken, slipSize);
    p2.drawText(slipToken, { x: 54, y: 666, size: slipSize, font: fMono2, color: rgb(0.10, 0.10, 0.12) });
    // True destructive box positioned 0.4pt after `2025-08-1`
    p2.drawRectangle({ x: 54 + slipWidth + 0.4, y: 663, width: 118, height: 15, color: rgb(0, 0, 0) });

    // 2c) Box-over-Box Stacked Collision: inner burned-out cell (0 glyphs) + live reporter text covered by wide fake overlay
    p2.drawText('Row C - Box-over-Box Stacked Pass (outer fake sheet over inner destructive cutout):', { x: 48, y: 628, size: 8.5, font: fBold2, color: rgb(0.20, 0.25, 0.34) });
    p2.drawRectangle({ x: 54, y: 598, width: 92, height: 15, color: rgb(0, 0, 0) }); // Inner destructive cutout
    p2.drawText('synthetic_reporter_bot_44132   reason=unredacted_token_sample', {
      x: 162, y: 601, size: 8.8, font: fMono2, color: rgb(0.08, 0.08, 0.10)
    });
    // Outer second-pass fake sheet covering both!
    p2.drawRectangle({ x: 48, y: 595, width: 472, height: 21, color: rgb(0, 0, 0) });

    // --- Page 3: White-on-White (1 1 1 rg) + Invisible 3 Tr + Reviewer Comment Annotation ---
    const p3 = doc2.addPage([595.28, 841.89]);
    p3.drawText('3. HIDDEN TEXT LAYERS (WHITE-ON-WHITE & 3 Tr INVISIBLE STREAM) & ANNOTATIONS', {
      x: 48, y: 786, size: 9.5, font: fBold2, color: rgb(0.10, 0.14, 0.22)
    });
    p3.drawText('The blank region below contains both white-on-white (1 1 1 rg) and invisible (3 Tr) text streams.', {
      x: 48, y: 762, size: 8.5, font: fReg2, color: rgb(0.32, 0.38, 0.46)
    });

    p3.drawText('WHITE_ON_WHITE_HIDDEN_TRACE: build_host=NODE-07.lab.invalid | token=SYNTH-9901', {
      x: 48, y: 722, size: 8.8, font: fMono2, color: rgb(1, 1, 1)
    });

    if (PDFOperator) {
      const invKey = p3.node.newFontDictionary('FInv', fMono2.ref);
      p3.pushOperators(
        PDFOperator.of('q'),
        PDFOperator.of('BT'),
        PDFOperator.of('3 Tr'),
        PDFOperator.of(`${invKey.toString()} 8.8 Tf`),
        PDFOperator.of('48 692 Td'),
        PDFOperator.of('(INVISIBLE_3TR_STREAM_TOKEN: operator_session=b7a7_calibration_only) Tj'),
        PDFOperator.of('ET'),
        PDFOperator.of('Q')
      );
    }

    const noteAnnot = doc2.context.register(doc2.context.obj({
      Type: 'Annot', Subtype: 'Text',
      Rect: [48, 636, 70, 658],
      Contents: PDFString.of('Internal draft note: verify row masking before electronic signature'),
      T: PDFString.of('A.Operator')
    }));
    p3.node.set(PDFName.of('Annots'), doc2.context.obj([noteAnnot]));

    // Add 3 clean / destructive continuation pages so the All-Pages Spectrum Ribbon shows every state clearly!
    const p4 = doc2.addPage([595.28, 841.89]);
    p4.drawText('CONTINUATION PAGE 4 - VERIFIED DESTRUCTIVE REDACTION ONLY (0 UNDERLYING CHARS)', {
      x: 48, y: 786, size: 9.5, font: fBold2, color: rgb(0.10, 0.14, 0.22)
    });
    p4.drawRectangle({ x: 48, y: 744, width: 290, height: 18, color: rgb(0, 0, 0) });
    p4.drawRectangle({ x: 48, y: 714, width: 240, height: 18, color: rgb(0, 0, 0) });

    const p5 = doc2.addPage([595.28, 841.89]);
    p5.drawText('CONTINUATION PAGE 5 - UNMASKED TELEMETRY SUMMARY PAGE', {
      x: 48, y: 786, size: 9.5, font: fBold2, color: rgb(0.10, 0.14, 0.22)
    });
    p5.drawText('All entries on this page contain standard visible text with zero mask overlays.', {
      x: 48, y: 760, size: 8.8, font: fReg2, color: rgb(0.28, 0.34, 0.42)
    });

    const base2 = await doc2.save({ useObjectStreams: false });
    const bytes2 = appendIncrementalStamp(
      base2,
      'Exhibit 1 Post-Export Header Stamp Pass',
      '41554449545F53455353494F4E5F4237', // ASCII: AUDIT_SESSION_B7
      '524556325F5354414D505F415050454E'  // ASCII: REV2_STAMP_APPEN
    );

    return [
      { fileName: '01_Cover_Filing_DMS.pdf', bytes: bytes1 },
      { fileName: '02_Exhibit_Mixed_Redaction.pdf', bytes: bytes2 }
    ];
  }

  global.PDFWitnessSpecimens = { buildCalibrationBundle };
})(window);
