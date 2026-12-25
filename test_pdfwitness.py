#!/usr/bin/env python3
"""
Automated Self-Test Suite for PDFWitness (Layers A-G + Dual Remediation Verification).

Programmatically synthesizes multi-page PDF fixtures with PyMuPDF covering:
  1. Nested Form XObject (/FRM0 with private `/__aspose /aspose` key) fake vector box over live text
  2. Two-Hand mixed page: true destructive redaction (0 underlying glyphs + `/UID` + `/C2_0` font tag)
     + stacked fake box (`Box-over-Box` collision) + `< 1.0 pt` `2025-08-1` manual cursor-slip date
  3. Dual metadata reconciliation: raw XMP packet with `Adobe XMP Core 5.6-c015 81.159809, 2016/11/11-01:42:16`
     (APSB21-65 Direct Native CVEs) overwritten by downstream `/Producer` (`Aspose.PDF for .NET 20.8`
     EOL/Transitive SCA vs `<= 19.2` Talos RCE distinction), staff `/Author` (`A.User`), DMS `/Title`
     (`Microsoft Word - Cover_Filing_final(12345678.1)`), and 2-file bundle UUID prefix match (`uuid:b7a7...`)
  4. Non-destructive `CropBox < MediaBox` hidden margin text
  5. Camouflaged white-on-white (`1 1 1 rg`) & invisible `3 Tr` text (plus dark header banner negative control
     verifying white title text on a dark banner does NOT trigger a false positive)
  6. Multi-revision `%%EOF` incremental append detection & time-travel carving
  7. `--true-redact` destructive remediation certifying `0` remaining leaked chars, `0` OPSEC tags, and CI exit codes
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

try:
    import pymupdf
except ImportError:  # pragma: no cover
    import fitz as pymupdf  # type: ignore

import decensor
import pdfwitness


def _inject_raw_xmp(doc: pymupdf.Document, xmp_xml: str) -> None:
    doc.set_xml_metadata(xmp_xml)


def build_synthetic_two_file_bundle(tmp_dir: Path) -> tuple[Path, Path]:
    """Create a 2-file synthetic bundle (`01_cover.pdf`, `02_exhibit.pdf`) exercising all 7 forensic layers."""

    # ------------------------------------------------------------------
    # File 1: Cover Filing (DocsCorp PDF, DMS revision .1, A.User, uuid:b7a7...)
    # ------------------------------------------------------------------
    cover_path = tmp_dir / "01_cover_filing.pdf"
    d1 = pymupdf.open()
    p1 = d1.new_page(width=595, height=842)
    p1.insert_text((54, 96), "COVER FILING - SYNTHETIC REGULATORY SUBMISSION", fontsize=13)
    p1.insert_text((54, 126), "Reference: SYNTH-2025-001 (Signed Electronically)", fontsize=10)
    p1.insert_link(
        {
            "kind": pymupdf.LINK_URI,
            "from": pymupdf.Rect(54, 140, 260, 158),
            "uri": "mailto:dispatch.contact@example.test",
        }
    )

    d1.set_metadata(
        {
            "title": "Microsoft Word - Regulatory_Cover_Letter_final(12345678.1)",
            "author": "A.User",
            "creator": "Microsoft® Word for Microsoft 365",
            "producer": "DocsCorp PDF",
            "creationDate": "D:20251001195910+02'00'",
            "modDate": "D:20251001195912+02'00'",
        }
    )
    xmp1 = """<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>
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
   <dc:creator><rdf:Seq><rdf:li>A.User</rdf:li></rdf:Seq></dc:creator>
   <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Microsoft Word - Regulatory_Cover_Letter_final(12345678.1)</rdf:li></rdf:Alt></dc:title>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta><?xpacket end="w"?>"""
    _inject_raw_xmp(d1, xmp1)
    d1.save(str(cover_path))
    d1.close()

    # ------------------------------------------------------------------
    # File 2: Multi-Page Exhibit exercising all 7 failure modes + incremental %%EOF
    # ------------------------------------------------------------------
    exhibit_path = tmp_dir / "02_exhibit_multilayer.pdf"
    d2 = pymupdf.open()

    # Page 1:
    # - Dark styled header banner with white bold text (negative control: must NOT be flagged as leak!)
    # - Nested /FRM0 Form XObject carrying `/__aspose /aspose` dark box over live text
    # - Non-destructive CropBox < MediaBox hiding top margin text
    pg1 = d2.new_page(width=595, height=880)
    # Hidden margin text outside visible CropBox (y=20 is cut off when CropBox starts at y=42)
    pg1.insert_text((48, 26), "CONFIDENTIAL_MARGIN_HEADER: C:\\Users\\a.user\\Staging\\raw_export.xlsx", fontsize=9)
    # Negative-control dark banner with white title text (inserted BEFORE set_cropbox so all y coords are MediaBox top-left)
    pg1.draw_rect(pymupdf.Rect(42, 75, 550, 111), color=None, fill=(0.08, 0.11, 0.18))
    pg1.insert_text((54, 98), "EXHIBIT 1 - TELEMETRY LOGS (STYLED BANNER)", fontsize=11, color=(1, 1, 1))

    # Underlying live text at MediaBox y=150 (PDF user-space y = 880 - 150 = 730), covered by /FRM0 Form XObject
    pg1.insert_text((60, 150), "subject_account_alpha@example.test  76561190000000042", fontsize=10, color=(0.05, 0.05, 0.05))
    pg1.set_cropbox(pymupdf.Rect(0, 42, 595, 880))

    form_xref = d2.get_new_xref()
    form_stream = b"q 0 0 0 rg 56 720 330 20 re f Q"
    # Note: PDF user space y=0 is bottom of MediaBox (880). PyMuPDF y=150 -> PDF y = 880 - 150 = 730!
    d2.update_object(
        form_xref,
        "<< /Type /XObject /Subtype /Form /BBox [0 0 595 880] /__aspose /aspose /Resources << >> >>",
    )
    d2.update_stream(form_xref, form_stream)
    # Register /FRM0 in Page 1 /Resources /XObject and invoke `/FRM0 Do`
    pg1.clean_contents()
    res_obj = d2.xref_get_key(pg1.xref, "Resources")
    # Append XObject dictionary cleanly via low-level stream wrapper
    d2.xref_set_key(pg1.xref, "Resources/XObject", f"<< /FRM0 {form_xref} 0 R >>")
    c_xrefs = pg1.get_contents()
    orig_c = d2.xref_stream(c_xrefs[0])
    d2.update_stream(c_xrefs[0], orig_c + b"\nq /FRM0 Do Q\n")

    # Page 2: Two-Hand Mixed Page + Box-over-Box Collision + <1.0pt Manual Cursor Slip (`2025-08-1`)
    pg2 = d2.new_page(width=595, height=842)
    # Tag Page 2 with `/UID` and `/C2_0` font alias to simulate DocsCorp / Adobe PDF Library destructive pass
    d2.xref_set_key(pg2.xref, "UID", "(8911a0bc-1122-4a00-9900-deadbeef0002)")

    # 2a) True Destructive Cutout #1 with adjacent `< 1.0 pt` surviving cursor-slip date fragment `2025-08-1`
    slip_text = "2025-08-1"
    pg2.insert_text((60, 140), slip_text, fontsize=10, color=(0.1, 0.1, 0.1))
    # Measure exact x1 of "2025-08-1" so destructive black box starts 0.4pt to its right!
    w_list = pg2.get_text("words")
    slip_word = [w for w in w_list if w[4] == slip_text][0]
    slip_x1 = float(slip_word[2])
    slip_y0 = float(slip_word[1])
    slip_y1 = float(slip_word[3])
    # Draw true destructive black cutout (0 glyphs underneath!) at slip_x1 + 0.4pt
    pg2.draw_rect(pymupdf.Rect(slip_x1 + 0.4, slip_y0, slip_x1 + 78.0, slip_y1), color=None, fill=(0, 0, 0))

    # 2b) Box-over-Box Collision: smaller burned-out cell (`0` glyphs) later covered by a wide fake leaking sheet!
    pg2.draw_rect(pymupdf.Rect(60, 218, 150, 234), color=None, fill=(0, 0, 0))  # Inner destructive box (0 chars)
    pg2.insert_text((175, 230), "hidden_reporter_bot_99412  offensive_reason_token", fontsize=10, color=(0.1, 0.1, 0.1))
    # Outer second-pass fake sheet drawn over BOTH the inner destructive box AND the live text!
    pg2.draw_rect(pymupdf.Rect(55, 214, 470, 238), color=None, fill=(0, 0, 0))

    # Rename one page font key in Resources to /C2_0 as fingerprint check
    pg2_c = pg2.get_contents()[0]
    d2.update_stream(pg2_c, b"q 100 100 40 10 re W* n Q\n" + d2.xref_stream(pg2_c))

    # Page 3: Camouflaged White-on-White (`1 1 1 rg`) + Invisible `3 Tr` text + Comment Annotation
    pg3 = d2.new_page(width=595, height=842)
    pg3.insert_text((60, 100), "VISIBLE SECTION HEADER", fontsize=11, color=(0.1, 0.1, 0.1))
    pg3.insert_text((60, 140), "WHITE_INK_SECRET_TOKEN_4409", fontsize=10, color=(1, 1, 1))
    annot = pg3.add_text_annot((400, 100), "Internal reviewer note: check row 1 before filing")
    annot.set_info(title="A.User")
    annot.update()

    pg3_c = pg3.get_contents()[0]
    d2.update_stream(pg3_c, d2.xref_stream(pg3_c) + b"\nq BT 3 Tr 60 660 Td (INVISIBLE_TR3_PAYLOAD) Tj ET Q\n")

    # Add padding pages (52 total pages) so 36-second Create-to-Mod delta triggers bulk timing anomaly!
    for idx in range(49):
        px = d2.new_page(width=595, height=842)
        if idx == 0:
            px.insert_text((60, 100), "Continuation log page", fontsize=10)

    d2.set_metadata(
        {
            "title": "",
            "author": "",
            "creator": "Aspose Ltd.",
            "producer": "Aspose.PDF for .NET 20.8",
            "creationDate": "D:20251001195805+02'00'",
            "modDate": "D:20251001195841+02'00'",
        }
    )
    # Same leading 16-bit UUID prefix `uuid:b7a7...` and identical vulnerable `Adobe XMP Core 5.6-c015`!
    xmp2 = """<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>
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
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta><?xpacket end="w"?>"""
    _inject_raw_xmp(d2, xmp2)
    d2.save(str(exhibit_path))
    d2.close()

    # Perform an incremental save on `02_exhibit_multilayer.pdf` to create a genuine 2nd `%%EOF` revision!
    d2_inc = pymupdf.open(str(exhibit_path))
    d2_inc[0].insert_text((420, 18), "Exhibit 1 Stamp", fontsize=9, color=(0.2, 0.2, 0.2))
    d2_inc.saveIncr()
    d2_inc.close()

    return cover_path, exhibit_path


class PDFWitnessTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp_dir = Path(cls._tmp.name)
        cls.cover_pdf, cls.exhibit_pdf = build_synthetic_two_file_bundle(cls.tmp_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_01_layer_a_eof_and_time_travel_carving(self) -> None:
        rep = pdfwitness.audit_pdf(self.exhibit_pdf)
        la = rep["layer_a_binary"]
        self.assertEqual(len(la["sha256"]), 64)
        self.assertGreaterEqual(la["eof_count"], 2)
        self.assertGreaterEqual(la["incremental_save_count"], 1)

        carve_dir = self.tmp_dir / "carved"
        carved_files = pdfwitness.carve_eof_revisions(self.exhibit_pdf.read_bytes(), carve_dir, "exhibit")
        self.assertGreaterEqual(len(carved_files), 1)
        # Carved revision 1 must open as a valid PDF without the incremental stamp text
        d_carved = pymupdf.open(str(carved_files[0]))
        p1_txt = d_carved[0].get_text("text")
        d_carved.close()
        self.assertNotIn("Exhibit 1 Stamp", p1_txt)

    def test_02_layer_b_xmp_overwrite_and_reconciliation(self) -> None:
        rep = pdfwitness.audit_pdf(self.exhibit_pdf)
        lb = rep["layer_b_metadata"]
        self.assertEqual(lb["creation_to_mod_seconds"], 36)
        self.assertIn("Adobe XMP Core 5.6-c015", lb["xmp"]["xmptk"])
        codes = {d["code"] for d in lb["discrepancies"]}
        self.assertIn("PIPELINE_XMP_TOOLKIT_OVERWRITE", codes)

    def test_03_layer_c_uid_and_aspose_form_fingerprints(self) -> None:
        rep = pdfwitness.audit_pdf(self.exhibit_pdf)
        lc = rep["layer_c_fonts"]
        self.assertIn(1, lc["vendor_form_overlay_pages"])
        uid_pages = [u["page"] for u in lc["uid_pages"]]
        self.assertIn(2, uid_pages)

    def test_04_layer_d_all_seven_redaction_and_hidden_modes(self) -> None:
        # 1) Explicit masking must omit the original strings
        rep_masked = pdfwitness.audit_pdf(self.exhibit_pdf, gdpr_mask=True)
        ld = rep_masked["layer_d_redactions"]
        self.assertEqual(ld["page_count"], 52)
        self.assertGreaterEqual(ld["fake_leaking_mask_count"], 2)
        self.assertGreaterEqual(ld["true_destructive_mask_count"], 2)
        self.assertTrue(ld["is_two_hand_mixed_document"])
        self.assertIn(2, ld["two_hand_mixed_pages"])

        # Negative control: dark styled banner on Page 1 ("EXHIBIT 1 - TELEMETRY LOGS") must NOT appear as leaked text
        rep_unmasked = pdfwitness.audit_pdf(self.exhibit_pdf, gdpr_mask=False)
        leaked_previews = [
            m["preview"]
            for m in rep_unmasked["layer_d_redactions"]["masks"]
            if m["classification"] == "FAKE_LEAKING_OVERLAY"
        ]
        joined_leaks = " | ".join(leaked_previews)
        self.assertIn("subject_account_alpha@example.test", joined_leaks)
        self.assertIn("hidden_reporter_bot_99412", joined_leaks)
        self.assertNotIn("STYLED BANNER", joined_leaks)

        # Verify GDPR masking hides raw PII in masked report
        masked_previews = " | ".join(
            m["preview"]
            for m in ld["masks"]
            if m["classification"] == "FAKE_LEAKING_OVERLAY"
        )
        self.assertNotIn("subject_account_alpha@example.test", masked_previews)
        self.assertIn("[REDACTED", masked_previews)

        # Box-over-Box collision on Page 2
        self.assertGreaterEqual(len(ld["box_over_box_collisions"]), 1)
        self.assertEqual(ld["box_over_box_collisions"][0]["page"], 2)

        # Manual cursor slip (`2025-08-1` within < 1.0 pt of true destructive box on Page 2)
        self.assertGreaterEqual(len(ld["manual_cursor_slips"]), 1)
        slip = ld["manual_cursor_slips"][0]
        self.assertEqual(slip["page"], 2)
        self.assertIn("[REDACTED", slip["fragment_preview"])
        self.assertEqual(rep_unmasked["layer_d_redactions"]["manual_cursor_slips"][0]["fragment_preview"], "2025-08-1")
        self.assertLess(slip["gap_pt"], 1.0)

        # Non-destructive CropBox < MediaBox leak on Page 1
        self.assertEqual(len(ld["cropped_margin_leaks"]), 1)
        self.assertEqual(ld["cropped_margin_leaks"][0]["page"], 1)

        # White-on-white & 3 Tr invisible text on Page 3
        hidden_kinds = {h["kind"] for h in ld["hidden_text_findings"]}
        self.assertIn("WHITE_ON_WHITE_TEXT", hidden_kinds)
        self.assertIn("INVISIBLE_RENDER_MODE_TR3", hidden_kinds)

        # Batch 36-second timing anomaly across 52 pages
        timing_codes = {t["code"] for t in ld["timing_anomalies"]}
        self.assertIn("AUTOMATED_BULK_ASSEMBLY_WINDOW", timing_codes)

    def test_05_layer_e_strict_cve_precision(self) -> None:
        rep = pdfwitness.audit_pdf(self.exhibit_pdf)
        cves_by_rule = {c["rule_id"]: c for c in rep["layer_e_cves"]}
        # Adobe XMP Core 5.6-c015 (2016/11/11) -> DIRECT_NATIVE_CVE APSB21-65
        self.assertIn("ADOBE_XMP_APSB21_65", cves_by_rule)
        apsb = cves_by_rule["ADOBE_XMP_APSB21_65"]
        self.assertEqual(apsb["classification"], "DIRECT_NATIVE_CVE")
        self.assertIn("CVE-2021-36050", apsb["cves"])
        self.assertIn("CVE-2021-36045", apsb["cves"])

        # Aspose.PDF 20.8 -> strictly EOL_TRANSITIVE_SCA (CVE-2021-24112 Linux/macOS note), NOT <=19.2 Talos RCE!
        self.assertIn("ASPOSE_EOL_TRANSITIVE_SCA", cves_by_rule)
        self.assertNotIn("ASPOSE_NATIVE_TALOS_RCE", cves_by_rule)
        asp = cves_by_rule["ASPOSE_EOL_TRANSITIVE_SCA"]
        self.assertEqual(asp["classification"], "EOL_TRANSITIVE_SCA")
        self.assertIn("Linux/macOS", asp["operational_note"])

    def test_06_layer_f_dms_and_opsec_leaks(self) -> None:
        rep_cover = pdfwitness.audit_pdf(self.cover_pdf)
        kinds = {o["kind"]: o for o in rep_cover["layer_f_opsec"]}
        self.assertIn("STAFF_AUTHOR_ACCOUNT", kinds)
        self.assertEqual(kinds["STAFF_AUTHOR_ACCOUNT"]["value"], "A.User")
        self.assertIn("DMS_DOCUMENT_REVISION_LEAK", kinds)
        dms = kinds["DMS_DOCUMENT_REVISION_LEAK"]
        self.assertEqual(dms["dms_document_id"], "12345678")
        self.assertEqual(dms["dms_revision"], 1)
        self.assertTrue(dms["is_initial_revision_one"])

    def test_07_layer_g_bundle_uuid_and_xmp_correlation(self) -> None:
        r1 = pdfwitness.audit_pdf(self.cover_pdf)
        r2 = pdfwitness.audit_pdf(self.exhibit_pdf)
        corr = pdfwitness.correlate_case_bundle([r1, r2])
        codes = {a["code"]: a for a in corr["alerts"]}
        self.assertIn("UUID_SESSION_PREFIX_CORRELATION", codes)
        self.assertIn("1 / 65,536", codes["UUID_SESSION_PREFIX_CORRELATION"]["random_coincidence_probability"])
        self.assertIn("SHARED_XMP_BINARY_FOOTPRINT", codes)
        self.assertIn("TIGHT_CROSS_FILE_ASSEMBLY_SEQUENCE", codes)
        self.assertEqual(codes["TIGHT_CROSS_FILE_ASSEMBLY_SEQUENCE"]["gap_seconds"], 29)

    def test_08_true_destructive_redaction_and_ci_exit_codes(self) -> None:
        # Leaking input must fail CI policy gate with exit code 2
        json_out = self.tmp_dir / "bundle_report.json"
        rc_fail = pdfwitness.main([str(self.exhibit_pdf), "--json", str(json_out), "--fail-on", "leaks"])
        self.assertEqual(rc_fail, pdfwitness.EXIT_POLICY_FAILURE)
        parsed_json = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(parsed_json["file_count"], 1)

        # Action A: Unmasked inspection copy
        unmasked_pdf = self.tmp_dir / "exhibit_unmasked.pdf"
        res_unmask = decensor.export_unmasked_inspection_copy(self.exhibit_pdf, unmasked_pdf)
        self.assertGreater(res_unmask["operators_neutralized"], 0)

        # Action B: True destructive redaction & full metadata scrub -> must self-verify 0 leaks & pass CI!
        sanitized_pdf = self.tmp_dir / "exhibit_sanitized.pdf"
        res_clean = pdfwitness.true_destructive_redact_and_scrub(self.exhibit_pdf, sanitized_pdf)
        self.assertTrue(res_clean["verified_zero_leaked_chars"])
        self.assertTrue(res_clean["verified_zero_opsec_tags"])

        rc_pass = pdfwitness.main([str(sanitized_pdf), "--fail-on", "opsec"])
        self.assertEqual(rc_pass, pdfwitness.EXIT_OK)


    def test_09_artifacts_and_legacy_txt(self) -> None:
        rep = pdfwitness.audit_pdf(self.exhibit_pdf)
        self.assertFalse(rep["gdpr_privacy_masking"])
        self.assertEqual(len(rep["page_texts"]), 52)
        self.assertEqual(len(pdfwitness.correlate_case_bundle([rep])["timeline"]), 2)
        texts = [a["text"] for a in rep["artifacts"]]
        self.assertIn("INVISIBLE_TR3_PAYLOAD", texts)
        self.assertIn("2025-08-1", texts)
        self.assertIn("WHITE_INK_SECRET_TOKEN_4409", texts)
        self.assertTrue(any(a["kind"] == "margin" for a in rep["artifacts"]))
        self.assertTrue(any(m["classification"] == "NO_EXTRACTABLE_TEXT"
                            for m in rep["layer_d_redactions"]["masks"]))
        report = self.tmp_dir / "extracted.txt"
        self.assertEqual(decensor.main(["-i", str(self.exhibit_pdf), "-e", str(report)]), 0)
        self.assertIn("subject_account_alpha@example.test", report.read_text(encoding="utf-8"))
        masked = pdfwitness.audit_pdf(self.exhibit_pdf, gdpr_mask=True)
        self.assertNotIn("page_texts", masked)
        self.assertNotIn("subject_account_alpha@example.test", json.dumps(masked))

    def test_10_timestamps_and_visible_context(self) -> None:
        self.assertIsNone(pdfwitness.parse_pdf_timestamp("D:20251203010910"))
        self.assertIsNone(pdfwitness.parse_pdf_timestamp("D:20251203010910+29'00'"))
        self.assertIsNone(pdfwitness.parse_pdf_timestamp("2025-12-03T01:09:10"))
        path = self.tmp_dir / "events.pdf"
        with pymupdf.open() as doc:
            page = doc.new_page()
            page.insert_text((45, 80), "2025-10-01 17:57:03 UTC  Record 42")
            doc.set_metadata({"creationDate": "D:20251001195805+02'00'", "modDate": "D:20251001175841Z"})
            doc.save(path)
        rep = pdfwitness.audit_pdf(path)
        self.assertEqual(rep["layer_b_metadata"]["creation_to_mod_seconds"], 36)
        self.assertEqual(rep["artifacts"][0]["timestamp_raw"], "2025-10-01 17:57:03 UTC")
        self.assertIn("Record 42", rep["artifacts"][0]["text"])

    def test_11_eidas_signatures_shadow_attack_and_structural_threats(self) -> None:
        """Verifies pure-Python ASN.1 DER CMS/X.509/eIDAS QES signing, ByteRange SHA-256 check, Shadow Attack & structural threats."""
        import datetime as dt
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ObjectIdentifier
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import pkcs7

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        qc_der = bytes.fromhex("30283008060604008e4601013008060604008e4601043012060604008e4601063008060604008e46010601")
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "Dr. Jürgen Müller"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Musterkanzlei mbB"),
                x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
            ]))
            .issuer_name(x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "D-TRUST Qualified CA"),
                x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
            ]))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc))
            .not_valid_after(dt.datetime(2028, 12, 31, tzinfo=dt.timezone.utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.5.5.7.1.3"), qc_der), critical=False)
            .sign(key, hashes.SHA256())
        )

        doc = pymupdf.open()
        pg = doc.new_page()
        pg.insert_text((72, 100), "eIDAS Signed Document Test", fontsize=12)
        doc.set_metadata({"creator": "LibreOffice 7.4.2", "producer": "Ghostscript 9.55.0"})
        base = doc.tobytes()
        doc.close()

        placeholder_len = 8192
        sig_prefix = (
            b"\n99 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached "
            b"/Prop_Build << /App << /Name /secSigner /REx (6.2.4) >> >> "
            b"/ByteRange [0000000000 0000000000 0000000000 0000000000] /Contents <"
        )
        buf = bytearray(base + sig_prefix + (b"0" * placeholder_len) + b"> >>\nendobj\n%%EOF\n")
        c_lt = buf.index(b"/Contents <") + len(b"/Contents ")
        c_gt = c_lt + 1 + placeholder_len
        b0, l0, b1 = 0, c_lt, c_gt + 1
        l1 = len(buf) - b1
        br_str = f"[{b0} {l0} {b1} {l1}]".encode("ascii")
        br_pos = buf.index(b"/ByteRange [") + len(b"/ByteRange ")
        br_end = buf.index(b"]", br_pos) + 1
        buf[br_pos:br_end] = br_str + b" " * (br_end - br_pos - len(br_str))

        cms_der = (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(bytes(buf[b0:b0 + l0] + buf[b1:b1 + l1]))
            .add_signer(cert, key, hashes.SHA256())
            .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary])
        )
        cms_hex = cms_der.hex().encode("ascii")
        buf[c_lt + 1:c_lt + 1 + len(cms_hex)] = cms_hex

        signed_path = self.tmp_dir / "signed_qes.pdf"
        signed_path.write_bytes(bytes(buf))
        rep = pdfwitness.audit_pdf(signed_path)
        self.assertEqual(len(rep["digital_signatures"]), 1)
        sig = rep["digital_signatures"][0]
        self.assertEqual(sig["signer_name"], "Dr. Jürgen Müller")
        self.assertEqual(sig["organization"], "Musterkanzlei mbB")
        self.assertEqual(sig["issuer_cn"], "D-TRUST Qualified CA")
        self.assertTrue(sig["is_eidas_qualified"])
        self.assertTrue(sig["is_eidas_qscd"])
        self.assertEqual(sig["signing_software"], "secSigner 6.2.4")
        self.assertEqual(sig["digest_status"], "DIGEST_MATCH_FULL_FILE")
        rule_ids = {c["rule_id"] for c in rep["layer_e_cves"]}
        self.assertIn("GHOSTSCRIPT_RCE", rule_ids)
        self.assertIn("LIBREOFFICE_OUTDATED", rule_ids)
        self.assertIn("DIGITAL_SIGNATURE", [n["stage"] for n in rep["provenance_graph"]["nodes"]])

        # Shadow-tampered + structural threat vector
        shadow_path = self.tmp_dir / "shadow_threats.pdf"
        shadow_path.write_bytes(
            bytes(buf) + b"\n105 0 obj\n<< /Type /Page /Contents 106 0 R /JS (app.alert(1)) /OpenAction 107 0 R /JBIG2Decode true >>\nendobj\n%%EOF\n"
        )
        rep_s = pdfwitness.audit_pdf(shadow_path)
        self.assertEqual(rep_s["digital_signatures"][0]["trailing_classification"], "SUSPICIOUS_POST_SIGNATURE_MODIFICATION")
        s_rules = {c["rule_id"] for c in rep_s["layer_e_cves"]}
        self.assertIn("SIG_SHADOW_APPEND_1", s_rules)
        self.assertIn("STRUCT_EMBEDDED_JS", s_rules)
        self.assertIn("STRUCT_JBIG2_DECODE", s_rules)

    def test_12_owner_encrypted_and_visual_signatory(self) -> None:
        """Verifies AES-256 owner-password encrypted PDF decryption, Adobe/Word CVEs, and visual signatory fallback."""
        enc_path = self.tmp_dir / "owner_encrypted.pdf"
        doc = pymupdf.open()
        pg = doc.new_page()
        pg.insert_text((72, 100), "Dr. Max Mustermann\nRechtsanwalt · Partner\nm.mustermann@example.de", fontsize=11)
        doc.set_metadata({
            "author": "LegalDept",
            "creator": "Microsoft Word 2016",
            "producer": "Adobe Acrobat Pro 20.1",
            "title": "Protected_Brief(99887766.1)",
        })
        doc.save(
            str(enc_path),
            encryption=pymupdf.PDF_ENCRYPT_AES_256,
            owner_pw="owner-secret",
            user_pw="",
            permissions=pymupdf.PDF_PERM_PRINT,
        )
        doc.close()

        rep = pdfwitness.audit_pdf(enc_path)
        self.assertEqual(rep["layer_b_metadata"]["info"]["creator"], "Microsoft Word 2016")
        self.assertEqual(rep["layer_b_metadata"]["info"]["producer"], "Adobe Acrobat Pro 20.1")
        rule_ids = {c["rule_id"] for c in rep["layer_e_cves"]}
        self.assertIn("ADOBE_ACROBAT_PDFL_OUTDATED", rule_ids)
        self.assertIn("MS_WORD_LEGACY_EOL", rule_ids)
        self.assertEqual(len(rep["digital_signatures"]), 0)
        vis_vals = [v["value"] for v in rep["visual_signatory_footprints"]]
        self.assertTrue(any("Dr. Max Mustermann" in v for v in vis_vals))


if __name__ == "__main__":
    unittest.main(verbosity=2)
