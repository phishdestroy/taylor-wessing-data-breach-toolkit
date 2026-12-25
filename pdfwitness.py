#!/usr/bin/env python3
"""
PDFWitness - Universal PDF Artifact, Metadata & Redaction Forensics Suite (CLI & Library).

Seven-layer offline PDF inspection and remediation engine built on PyMuPDF:
  Layer A: Binary container, %%EOF revision time-travel, /Linearized, /ID hex+ASCII decode
  Layer B: Dual metadata reconciliation (/Info vs raw XMP packet) & pipeline overwrite detection
  Layer C: Font resource naming (/FAAAAI+, BCD..., /C2_0 + /UID) & TrueType name-table fingerprinting
  Layer D: All 7 fake-redaction & hidden-text failure modes (including Form XObjects /FRM*,
           Two-Hand mixed pages, Box-over-Box collisions, and <1.0pt manual cursor slips)
  Layer E: Verified offline CVE & EOL SDK ruleset (Direct Native CVEs vs EOL / Transitive SCA)
  Layer F: Corporate DMS (iManage / NetDocuments / Worldox .1 revision) & workstation OPSEC leaks
  Layer G: Multi-file case bundle cross-correlation (16-bit UUID prefix p=1/65536, shared x:xmptk)
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import pymupdf
except ImportError:  # pragma: no cover
    import fitz as pymupdf  # type: ignore


import pdfwitness_crypto

VERSION = "2.0.0"

# Exit codes for CI / automated gating
EXIT_OK = 0
EXIT_POLICY_FAILURE = 2
EXIT_RUNTIME_ERROR = 1


def mask_gdpr_preview(text: str, enabled: bool = False) -> str:
    """Show the original text unless the caller requests shortened previews."""
    if not enabled or not text:
        return text or ""
    return f"[REDACTED · {count_words(text)}w · {count_non_space_chars(text)}c]"


def count_non_space_chars(text: str) -> int:
    return len(re.sub(r"\s+", "", text or ""))


def count_words(text: str) -> int:
    cleaned = re.sub(r"\s+", " ", (text or "")).strip()
    return len(cleaned.split(" ")) if cleaned else 0


def parse_pdf_timestamp(raw: Optional[str]) -> Optional[Dict[str, Any]]:
    """Parse PDF D:YYYYMMDDHHMMSS+HH'MM' or ISO-8601 date string into UTC epoch & display."""
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None

    if s.startswith("D:"):
        body = s[2:]
        m = re.match(
            r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:Z|([+-])(\d{2})'?(\d{2})?'?)$",
            body,
        )
        if not m:
            return None
        year = int(m.group(1))
        month = int(m.group(2) or "01")
        day = int(m.group(3) or "01")
        hour = int(m.group(4) or "00")
        minute = int(m.group(5) or "00")
        second = int(m.group(6) or "00")
        tz_sign = m.group(7) or "Z"
        tz_h = int(m.group(8) or "0")
        tz_m = int(m.group(9) or "0")
        if tz_h > 23 or tz_m > 59:
            return None
        offset_min = 0
        if tz_sign in ("+", "-"):
            offset_min = (1 if tz_sign == "+" else -1) * (tz_h * 60 + tz_m)
        tz = dt.timezone(dt.timedelta(minutes=offset_min))
        try:
            parsed = dt.datetime(year, month, day, hour, minute, second, tzinfo=tz)
        except ValueError:
            return None
        utc_dt = parsed.astimezone(dt.timezone.utc)
        return {
            "raw": s,
            "iso_utc": utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "iso_local": parsed.isoformat(),
            "epoch_seconds": int(utc_dt.timestamp()),
            "tz_offset_minutes": offset_min,
        }

    # Try ISO-8601 (XMP timestamps)
    iso_candidate = s.replace("Z", "+00:00")
    try:
        parsed = dt.datetime.fromisoformat(iso_candidate)
        if parsed.tzinfo is None:
            return None
        utc_dt = parsed.astimezone(dt.timezone.utc)
        offset_sec = parsed.utcoffset().total_seconds() if parsed.utcoffset() else 0
        return {
            "raw": s,
            "iso_utc": utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "iso_local": parsed.isoformat(),
            "epoch_seconds": int(utc_dt.timestamp()),
            "tz_offset_minutes": int(offset_sec // 60),
        }
    except ValueError:
        return None


def decode_hex_id_ascii(hex_str: str) -> Optional[str]:
    """Attempt printable ASCII decoding of trailer /ID hex strings to surface device/session tokens."""
    clean = re.sub(r"[^0-9A-Fa-f]", "", hex_str or "")
    if len(clean) < 8 or len(clean) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(clean)
    except ValueError:
        return None
    printable_chars = [chr(b) if 32 <= b <= 126 else "." for b in raw]
    printable_ratio = sum(1 for b in raw if 32 <= b <= 126) / max(len(raw), 1)
    joined = "".join(printable_chars)
    runs = re.findall(r"[A-Za-z0-9_./:\\-]{5,}", joined)
    if printable_ratio >= 0.65 or runs:
        return joined
    return None


# ---------------------------------------------------------------------------
# Layer A: Binary Container, %%EOF Revision Time-Travel & Linearization
# ---------------------------------------------------------------------------

def analyze_layer_a_binary(raw_bytes: bytes) -> Dict[str, Any]:
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    head = raw_bytes[:4096].decode("latin1", errors="ignore")
    ver_m = re.search(r"%PDF-(\d+\.\d+)", head[:1024])
    pdf_version = ver_m.group(1) if ver_m else "unknown"
    is_linearized = bool(re.search(r"/Linearized\b", head))

    latin1 = raw_bytes.decode("latin1", errors="ignore")
    uses_objstm = bool(re.search(r"/Type\s*/ObjStm\b", latin1))
    uses_xref_stream = bool(re.search(r"/Type\s*/XRef\b", latin1))

    eof_matches = list(re.finditer(r"%%EOF(?:\r\n|\r|\n|$)", latin1))
    revisions: List[Dict[str, Any]] = []
    obj_history: Dict[int, List[int]] = {}
    prev_end = 0

    for idx, m in enumerate(eof_matches):
        end_off = m.end()
        chunk = latin1[prev_end:end_off]
        objs_in_slice: List[int] = []
        for om in re.finditer(r"(?:^|\r|\n)\s*(\d+)\s+(\d+)\s+obj\b", chunk):
            obj_num = int(om.group(1))
            objs_in_slice.append(obj_num)
            obj_history.setdefault(obj_num, []).append(idx + 1)

        id_m = re.search(r"/ID\s*\[\s*<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>\s*\]", chunk)
        trailer_id = None
        if id_m:
            h1 = re.sub(r"\s+", "", id_m.group(1)).upper()
            h2 = re.sub(r"\s+", "", id_m.group(2)).upper()
            trailer_id = {
                "birth_id": h1,
                "update_id": h2,
                "mutated": h1 != h2,
                "birth_ascii": decode_hex_id_ascii(h1),
                "update_ascii": decode_hex_id_ascii(h2),
            }

        is_lin_front = is_linearized and idx == 0 and len(eof_matches) >= 2
        is_lin_main = is_linearized and idx == 1
        is_incremental = not is_lin_front and not is_lin_main and idx > 0
        can_carve = (end_off < len(raw_bytes)) and (not is_lin_front)

        role = "initial_save"
        if is_lin_front:
            role = "linearized_front_header"
        elif is_lin_main:
            role = "linearized_main_body"
        elif is_incremental:
            role = f"incremental_revision_{idx if is_linearized else idx + 1}"

        revisions.append(
            {
                "revision_index": idx + 1,
                "start_offset": prev_end,
                "end_offset": end_off,
                "delta_bytes": end_off - prev_end,
                "cumulative_bytes": end_off,
                "role": role,
                "is_incremental": is_incremental,
                "can_carve": can_carve,
                "object_count": len(objs_in_slice),
                "sample_objects": objs_in_slice[:25],
                "trailer_id": trailer_id,
            }
        )
        prev_end = end_off

    latest_id = None
    for rev in reversed(revisions):
        if rev["trailer_id"]:
            latest_id = rev["trailer_id"]
            break
    if latest_id is None:
        id_m = re.search(r"/ID\s*\[\s*<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>\s*\]", latin1)
        if id_m:
            h1 = re.sub(r"\s+", "", id_m.group(1)).upper()
            h2 = re.sub(r"\s+", "", id_m.group(2)).upper()
            latest_id = {
                "birth_id": h1,
                "update_id": h2,
                "mutated": h1 != h2,
                "birth_ascii": decode_hex_id_ascii(h1),
                "update_ascii": decode_hex_id_ascii(h2),
            }

    overridden_objects = {
        str(k): v for k, v in sorted(obj_history.items()) if len(v) > 1
    }
    incremental_revisions = [r for r in revisions if r["is_incremental"]]
    carvable_revisions = [r for r in revisions if r["can_carve"]]

    return {
        "sha256": sha256_hex,
        "file_size_bytes": len(raw_bytes),
        "pdf_version": pdf_version,
        "is_linearized": is_linearized,
        "uses_object_streams": uses_objstm,
        "uses_xref_streams": uses_xref_stream,
        "eof_count": len(eof_matches),
        "incremental_save_count": len(incremental_revisions),
        "carvable_revision_count": len(carvable_revisions),
        "latest_trailer_id": latest_id,
        "overridden_objects": overridden_objects,
        "revisions": revisions,
    }


def carve_eof_revisions(raw_bytes: bytes, output_dir: Path, stem: str) -> List[Path]:
    """Carve and write prior non-linearized %%EOF byte slices for time-travel inspection."""
    layer_a = analyze_layer_a_binary(raw_bytes)
    output_dir.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    for rev in layer_a["revisions"]:
        if rev["can_carve"]:
            out_path = output_dir / f"{stem}.rev{rev['revision_index']}_{rev['end_offset']}b.pdf"
            out_path.write_bytes(raw_bytes[: rev["end_offset"]])
            written.append(out_path)
    return written


# ---------------------------------------------------------------------------
# Layer B: Dual Metadata Reconciliation (/Info vs Raw XMP Stream)
# ---------------------------------------------------------------------------

def _extract_raw_xmp_packets(doc: pymupdf.Document, raw_bytes: bytes) -> List[str]:
    packets: List[str] = []
    seen: set[str] = set()

    def add_xml(candidate: str) -> None:
        text = candidate.strip()
        if not text:
            return
        sig = f"{len(text)}:{text[:160]}"
        if sig not in seen:
            seen.add(sig)
            packets.append(text)

    # 1. PyMuPDF catalog metadata XML
    try:
        cat_xmp = doc.get_xml_metadata()
        if cat_xmp and ("xmpmeta" in cat_xmp or "rdf:RDF" in cat_xmp):
            add_xml(cat_xmp)
    except Exception:
        pass

    # 2. Scan raw bytes for uncompressed <?xpacket ... </x:xmpmeta> or <rdf:RDF ... </rdf:RDF>
    latin1 = raw_bytes.decode("latin1", errors="ignore")
    for m in re.finditer(r"<\?xpacket\b[\s\S]*?</x:xmpmeta>\s*(?:<\?xpacket[^>]*\?>)?", latin1, re.I):
        add_xml(m.group(0))
    for m in re.finditer(r"<x:xmpmeta\b[\s\S]*?</x:xmpmeta>", latin1, re.I):
        add_xml(m.group(0))

    # 3. Scan indirect streams in case an orphaned or compressed /Metadata stream exists
    try:
        xref_len = doc.xref_length()
        for xref in range(1, min(xref_len, 8000)):
            try:
                obj_def = doc.xref_object(xref, compressed=False)
            except Exception:
                continue
            if "/Metadata" in obj_def or "/XML" in obj_def:
                try:
                    stream_bytes = doc.xref_stream(xref)
                    if stream_bytes:
                        decoded = stream_bytes.decode("utf-8", errors="replace")
                        if "rdf:RDF" in decoded or "xmpmeta" in decoded:
                            add_xml(decoded)
                except Exception:
                    pass
    except Exception:
        pass

    return packets


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    if ":" in tag:
        return tag.split(":", 1)[1]
    return tag


def parse_xmp_xml(raw_xml: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "xmptk": None,
        "creator_tool": None,
        "producer": None,
        "create_date": None,
        "modify_date": None,
        "metadata_date": None,
        "document_id": None,
        "instance_id": None,
        "original_document_id": None,
        "dc_creators": [],
        "dc_title": None,
        "pdfaid_part": None,
        "pdfaid_conformance": None,
        "derived_from": {},
        "history": [],
    }
    if not raw_xml:
        return result

    # Direct regex fallback for x:xmptk attribute so namespace quirks never miss it
    xmptk_m = re.search(r'\bx:xmptk\s*=\s*["\']([^"\']+)["\']', raw_xml)
    if xmptk_m:
        result["xmptk"] = xmptk_m.group(1).strip()

    # Strip <?xpacket ... ?> wrappers before XML parse
    xml_body = re.sub(r"<\?xpacket[^>]*\?>", "", raw_xml).strip()
    m_meta = re.search(r"(<x:xmpmeta[\s\S]*?</x:xmpmeta>|<rdf:RDF[\s\S]*?</rdf:RDF>)", xml_body, re.I)
    if m_meta:
        xml_body = m_meta.group(1)

    try:
        root = ET.fromstring(xml_body)
    except ET.ParseError:
        # Regex fallback if malformed XMP
        for key, pat in (
            ("creator_tool", r"<xmp:CreatorTool>([^<]+)</xmp:CreatorTool>"),
            ("producer", r"<pdf:Producer>([^<]+)</pdf:Producer>"),
            ("create_date", r"<xmp:CreateDate>([^<]+)</xmp:CreateDate>"),
            ("modify_date", r"<xmp:ModifyDate>([^<]+)</xmp:ModifyDate>"),
            ("document_id", r"<xmpMM:DocumentID>([^<]+)</xmpMM:DocumentID>"),
            ("instance_id", r"<xmpMM:InstanceID>([^<]+)</xmpMM:InstanceID>"),
        ):
            mm = re.search(pat, raw_xml)
            if mm:
                result[key] = mm.group(1).strip()
        return result

    for elem in root.iter():
        lname = _local_name(elem.tag)
        # Check attributes on any element (RDF shorthand attributes)
        for attr_k, attr_v in elem.attrib.items():
            alname = _local_name(attr_k)
            val = attr_v.strip()
            if not val:
                continue
            if alname == "xmptk" and not result["xmptk"]:
                result["xmptk"] = val
            elif alname == "CreatorTool" and not result["creator_tool"]:
                result["creator_tool"] = val
            elif alname == "Producer" and not result["producer"]:
                result["producer"] = val
            elif alname == "CreateDate" and not result["create_date"]:
                result["create_date"] = val
            elif alname == "ModifyDate" and not result["modify_date"]:
                result["modify_date"] = val
            elif alname == "MetadataDate" and not result["metadata_date"]:
                result["metadata_date"] = val
            elif alname == "DocumentID" and not result["document_id"]:
                result["document_id"] = val
            elif alname == "InstanceID" and not result["instance_id"]:
                result["instance_id"] = val
            elif alname == "OriginalDocumentID" and not result["original_document_id"]:
                result["original_document_id"] = val
            elif alname == "part" and "pdfaid" in attr_k.lower():
                result["pdfaid_part"] = val
            elif alname == "conformance" and "pdfaid" in attr_k.lower():
                result["pdfaid_conformance"] = val

        text_val = (elem.text or "").strip()
        if len(list(elem)) == 0 and text_val:
            if lname == "CreatorTool" and not result["creator_tool"]:
                result["creator_tool"] = text_val
            elif lname == "Producer" and not result["producer"]:
                result["producer"] = text_val
            elif lname == "CreateDate" and not result["create_date"]:
                result["create_date"] = text_val
            elif lname == "ModifyDate" and not result["modify_date"]:
                result["modify_date"] = text_val
            elif lname == "MetadataDate" and not result["metadata_date"]:
                result["metadata_date"] = text_val
            elif lname == "DocumentID" and not result["document_id"]:
                result["document_id"] = text_val
            elif lname == "InstanceID" and not result["instance_id"]:
                result["instance_id"] = text_val
            elif lname == "OriginalDocumentID" and not result["original_document_id"]:
                result["original_document_id"] = text_val
            elif lname == "part" and not result["pdfaid_part"]:
                result["pdfaid_part"] = text_val
            elif lname == "conformance" and not result["pdfaid_conformance"]:
                result["pdfaid_conformance"] = text_val

        if lname == "creator":
            items = [
                (sub.text or "").strip()
                for sub in elem.iter()
                if _local_name(sub.tag) == "li" and (sub.text or "").strip()
            ]
            if items:
                for it in items:
                    if it not in result["dc_creators"]:
                        result["dc_creators"].append(it)
            elif text_val and text_val not in result["dc_creators"]:
                result["dc_creators"].append(text_val)

        elif lname == "title":
            items = [
                (sub.text or "").strip()
                for sub in elem.iter()
                if _local_name(sub.tag) == "li" and (sub.text or "").strip()
            ]
            if items and not result["dc_title"]:
                result["dc_title"] = items[0]
            elif text_val and not result["dc_title"]:
                result["dc_title"] = text_val

        elif lname == "DerivedFrom":
            df: Dict[str, str] = {}
            for sub in elem.iter():
                if sub is elem:
                    continue
                sl = _local_name(sub.tag)
                sv = (sub.text or "").strip()
                if sv:
                    df[sl] = sv
            for ak, av in elem.attrib.items():
                al = _local_name(ak)
                if al != "parseType" and av.strip():
                    df[al] = av.strip()
            if df:
                result["derived_from"] = df

        elif lname == "History":
            for li in elem.iter():
                if _local_name(li.tag) != "li":
                    continue
                evt: Dict[str, str] = {}
                for ak, av in li.attrib.items():
                    al = _local_name(ak)
                    if al != "parseType" and av.strip():
                        evt[al] = av.strip()
                for prop in li:
                    pl = _local_name(prop.tag)
                    pv = (prop.text or "").strip()
                    if pv:
                        evt[pl] = pv
                if evt:
                    result["history"].append(evt)

    return result


def analyze_layer_b_metadata(doc: pymupdf.Document, raw_bytes: bytes) -> Dict[str, Any]:
    raw_meta = doc.metadata or {}
    info = {
        "title": (raw_meta.get("title") or "").strip() or None,
        "author": (raw_meta.get("author") or "").strip() or None,
        "subject": (raw_meta.get("subject") or "").strip() or None,
        "keywords": (raw_meta.get("keywords") or "").strip() or None,
        "creator": (raw_meta.get("creator") or "").strip() or None,
        "producer": (raw_meta.get("producer") or "").strip() or None,
        "creation_date_raw": (raw_meta.get("creationDate") or "").strip() or None,
        "mod_date_raw": (raw_meta.get("modDate") or "").strip() or None,
    }
    info["creation_date"] = parse_pdf_timestamp(info["creation_date_raw"])
    info["mod_date"] = parse_pdf_timestamp(info["mod_date_raw"])

    packets = _extract_raw_xmp_packets(doc, raw_bytes)
    primary_xmp_raw = packets[0] if packets else None
    xmp = parse_xmp_xml(primary_xmp_raw or "")
    xmp["packet_count"] = len(packets)
    xmp["raw_xml"] = primary_xmp_raw
    xmp["create_date_parsed"] = parse_pdf_timestamp(xmp.get("create_date"))
    xmp["modify_date_parsed"] = parse_pdf_timestamp(xmp.get("modify_date"))

    discrepancies: List[Dict[str, Any]] = []

    # 1. Pipeline Overwrite Detection (downstream SDK overwrote /Producer while x:xmptk keeps upstream Adobe XMP Core)
    xmptk = xmp.get("xmptk") or ""
    prod_combined = " ".join(filter(None, [info.get("producer"), info.get("creator"), xmp.get("producer"), xmp.get("creator_tool")]))
    if "adobe xmp core" in xmptk.lower():
        non_adobe_m = re.search(
            r"\b(Aspose\.[A-Za-z]+|DocsCorp[^\s,;]*|pdfDocs|iText[^\s,;]*|Ghostscript|wkhtmltopdf|PyPDF\d*|pypdf|PDFsharp|ReportLab| Skia|Chromium|LibreOffice)\b",
            prod_combined,
            re.I,
        )
        if non_adobe_m:
            discrepancies.append(
                {
                    "code": "PIPELINE_XMP_TOOLKIT_OVERWRITE",
                    "severity": "HIGH",
                    "summary": (
                        f"Downstream library '{non_adobe_m.group(1)}' overwrote /Producer or CreatorTool, "
                        f"while raw XMP header x:xmptk still preserves upstream toolkit '{xmptk}'."
                    ),
                    "info_value": info.get("producer") or info.get("creator"),
                    "xmp_value": xmptk,
                }
            )

    # 2. /Info vs XMP Author / Creator mismatch or incomplete scrub
    xmp_authors = ", ".join(xmp.get("dc_creators") or []) or None
    if xmp_authors and not info["author"]:
        discrepancies.append(
            {
                "code": "RESIDUAL_XMP_CREATOR_AFTER_INFO_SCRUB",
                "severity": "HIGH",
                "summary": f"Trailer /Info /Author is blank, but raw XMP <dc:creator> still exposes '{xmp_authors}'.",
                "info_value": None,
                "xmp_value": xmp_authors,
            }
        )
    elif info["author"] and xmp_authors and info["author"].lower() != xmp_authors.lower():
        discrepancies.append(
            {
                "code": "AUTHOR_MISMATCH_INFO_VS_XMP",
                "severity": "MEDIUM",
                "summary": f"Trailer /Info /Author ('{info['author']}') differs from XMP <dc:creator> ('{xmp_authors}').",
                "info_value": info["author"],
                "xmp_value": xmp_authors,
            }
        )

    # 3. /Info vs XMP Title mismatch or residual XMP title
    if xmp.get("dc_title") and not info["title"]:
        discrepancies.append(
            {
                "code": "RESIDUAL_XMP_TITLE_AFTER_INFO_SCRUB",
                "severity": "HIGH",
                "summary": f"Trailer /Info /Title is blank, but raw XMP <dc:title> still exposes '{xmp['dc_title']}'.",
                "info_value": None,
                "xmp_value": xmp["dc_title"],
            }
        )

    # 4. Timestamp desynchronization
    c_ts = info["creation_date"] or xmp["create_date_parsed"]
    m_ts = info["mod_date"] or xmp["modify_date_parsed"]
    delta_seconds: Optional[int] = None
    if c_ts and m_ts:
        delta_seconds = m_ts["epoch_seconds"] - c_ts["epoch_seconds"]

    if info["mod_date"] and xmp["modify_date_parsed"]:
        skew = abs(info["mod_date"]["epoch_seconds"] - xmp["modify_date_parsed"]["epoch_seconds"])
        if skew > 2:
            discrepancies.append(
                {
                    "code": "TIMESTAMP_DESYNC_INFO_VS_XMP",
                    "severity": "MEDIUM",
                    "summary": f"/Info /ModDate and XMP xmp:ModifyDate diverge by {skew} seconds.",
                    "info_value": info["mod_date"]["raw"],
                    "xmp_value": xmp["modify_date_parsed"]["raw"],
                }
            )

    return {
        "info": info,
        "xmp": xmp,
        "creation_to_mod_seconds": delta_seconds,
        "discrepancies": discrepancies,
    }


# ---------------------------------------------------------------------------
# Layer C: Font Table & Pipeline Fingerprinting
# ---------------------------------------------------------------------------

def _parse_truetype_name_table(font_bytes: bytes) -> Dict[str, str]:
    """Extract TrueType/OpenType `name` table records (nameID 0, 1, 3, 5) from embedded /FontFile2."""
    out: Dict[str, str] = {}
    if len(font_bytes) < 16:
        return out
    sfnt_ver = font_bytes[:4]
    if sfnt_ver not in (b"\x00\x01\x00\x00", b"OTTO", b"true"):
        return out
    try:
        num_tables = struct.unpack(">H", font_bytes[4:6])[0]
        name_offset = 0
        name_length = 0
        for i in range(min(num_tables, 64)):
            rec_off = 12 + i * 16
            if rec_off + 16 > len(font_bytes):
                break
            tag = font_bytes[rec_off : rec_off + 4]
            offset, length = struct.unpack(">II", font_bytes[rec_off + 8 : rec_off + 16])
            if tag == b"name":
                name_offset = offset
                name_length = length
                break
        if not name_offset or name_offset + 6 > len(font_bytes):
            return out
        nt = font_bytes[name_offset : min(len(font_bytes), name_offset + name_length)]
        _, count, str_offset = struct.unpack(">HHH", nt[:6])
        target_ids = {0: "copyright", 1: "family", 3: "unique_id", 5: "version"}
        for i in range(min(count, 200)):
            r_off = 6 + i * 12
            if r_off + 12 > len(nt):
                break
            platform_id, encoding_id, _, name_id, length, offset = struct.unpack(">HHHHHH", nt[r_off : r_off + 12])
            if name_id not in target_ids:
                continue
            s_start = str_offset + offset
            s_end = s_start + length
            if s_end > len(nt):
                continue
            raw_s = nt[s_start:s_end]
            decoded = ""
            if platform_id in (0, 3):
                decoded = raw_s.decode("utf-16-be", errors="ignore").strip()
            elif platform_id == 1:
                decoded = raw_s.decode("mac_roman", errors="ignore").strip()
            if decoded and target_ids[name_id] not in out:
                out[target_ids[name_id]] = decoded[:160]
    except Exception:
        pass
    return out


def analyze_layer_c_fonts_and_fingerprints(doc: pymupdf.Document) -> Dict[str, Any]:
    seen_xrefs: set[int] = set()
    fonts: List[Dict[str, Any]] = []
    html_qt_subsets: List[str] = []
    word365_subsets: List[str] = []
    c2_rebuild_pages: List[int] = []
    uid_pages: List[Dict[str, Any]] = []
    aspose_form_pages: List[int] = []

    for p_idx in range(len(doc)):
        page = doc[p_idx]
        p_num = p_idx + 1
        p_xref = page.xref
        try:
            p_obj_str = doc.xref_object(p_xref, compressed=False)
        except Exception:
            p_obj_str = ""

        # Check /UID (uuid) in /Page dictionary (DocsCorp pdfDocs / Adobe PDF Library destructive page rebuild tag)
        uid_m = re.search(r"/UID\s*(?:\(([^)]*)\)|<([0-9A-Fa-f]+)>)", p_obj_str)
        if uid_m:
            uid_val = uid_m.group(1) if uid_m.group(1) is not None else uid_m.group(2)
            uid_pages.append({"page": p_num, "uid": uid_val})

        p_fonts = page.get_fonts(full=True)
        has_c2 = False
        for f_tuple in p_fonts:
            f_xref = f_tuple[0]
            ext = f_tuple[1]
            ftype = f_tuple[2]
            basefont = f_tuple[3] or ""
            res_name = f_tuple[4] or ""

            if re.match(r"^C2_\d+$", res_name) or re.match(r"^TT\d+$", res_name) and uid_m:
                has_c2 = True

            if f_xref not in seen_xrefs:
                seen_xrefs.add(f_xref)
                subset_m = re.match(r"^([A-Z]{6})\+(.+)$", basefont)
                subset_tag = subset_m.group(1) if subset_m else None
                if subset_tag:
                    if subset_tag.startswith("FAA"):
                        html_qt_subsets.append(basefont)
                    elif subset_tag.startswith("BCD"):
                        word365_subsets.append(basefont)

                tt_names: Dict[str, str] = {}
                if f_xref > 0:
                    try:
                        _, _, _, f_buf = doc.extract_font(f_xref)
                        if f_buf:
                            tt_names = _parse_truetype_name_table(f_buf)
                    except Exception:
                        pass

                fonts.append(
                    {
                        "xref": f_xref,
                        "resource_name": res_name,
                        "basefont": basefont,
                        "type": ftype,
                        "ext": ext,
                        "subset_prefix": subset_tag,
                        "truetype_names": tt_names,
                    }
                )

        if has_c2:
            c2_rebuild_pages.append(p_num)

        # Inspect page Form XObjects for /FRM* and private vendor tags like /__aspose
        try:
            xobjs = page.get_xobjects()
        except Exception:
            xobjs = []
        for xo in xobjs:
            xo_xref = xo[0]
            try:
                xo_dict = doc.xref_object(xo_xref, compressed=False)
            except Exception:
                xo_dict = ""
            if "/__aspose" in xo_dict.lower():
                if p_num not in aspose_form_pages:
                    aspose_form_pages.append(p_num)

    inferred_pipelines: List[Dict[str, Any]] = []
    if html_qt_subsets:
        inferred_pipelines.append(
            {
                "code": "HTML_QT_CHROMIUM_SUBSET_PIPELINE",
                "confidence": "HIGH",
                "detail": f"Detected {len(html_qt_subsets)} sequential /FAA*+ 6-letter font subsets characteristic of HTML/Qt/Skia report generators.",
                "samples": html_qt_subsets[:5],
            }
        )
    if word365_subsets:
        inferred_pipelines.append(
            {
                "code": "MS_WORD_365_EXPORT_SUBSETS",
                "confidence": "HIGH",
                "detail": f"Detected {len(word365_subsets)} /BCD*+ font subsets characteristic of Microsoft Word / Office 365 native PDF export.",
                "samples": word365_subsets[:5],
            }
        )
    if uid_pages or c2_rebuild_pages:
        inferred_pipelines.append(
            {
                "code": "DESTRUCTIVE_REDACTION_PAGE_REBUILD",
                "confidence": "HIGH",
                "detail": (
                    f"Detected /UID page rebuild dictionaries on {len(uid_pages)} page(s) and /C2_* renamed font resources "
                    f"on {len(c2_rebuild_pages)} page(s), characteristic of Adobe PDF Library / DocsCorp pdfDocs destructive redaction passes."
                ),
                "uid_pages": [u["page"] for u in uid_pages[:20]],
                "c2_pages": c2_rebuild_pages[:20],
            }
        )
    if aspose_form_pages:
        inferred_pipelines.append(
            {
                "code": "VENDOR_FORM_XOBJECT_OVERLAY",
                "confidence": "HIGH",
                "detail": f"Detected nested Form XObjects (/FRM*) with private '/__aspose' tags on {len(aspose_form_pages)} page(s).",
                "pages": aspose_form_pages[:20],
            }
        )

    return {
        "total_unique_fonts": len(fonts),
        "fonts": fonts,
        "uid_pages": uid_pages,
        "c2_rebuild_pages": c2_rebuild_pages,
        "vendor_form_overlay_pages": aspose_form_pages,
        "inferred_pipelines": inferred_pipelines,
    }


# ---------------------------------------------------------------------------
# Layer E: Verified Offline CVE & EOL SDK Ruleset
# ---------------------------------------------------------------------------

def _parse_ver_tuple(ver_str: str) -> Tuple[int, ...]:
    parts = [int(p) for p in re.findall(r"\d+", ver_str or "")[:4]]
    return tuple(parts) if parts else (0,)


def analyze_layer_e_cve_and_sdk(layer_b: Dict[str, Any]) -> List[Dict[str, Any]]:
    info = layer_b["info"]
    xmp = layer_b["xmp"]
    findings: List[Dict[str, Any]] = []
    seen_rules: set[str] = set()

    doc_ref_epoch = (
        (info.get("creation_date") or {}).get("epoch_seconds")
        or (xmp.get("create_date_parsed") or {}).get("epoch_seconds")
        or (info.get("mod_date") or {}).get("epoch_seconds")
        or (xmp.get("modify_date_parsed") or {}).get("epoch_seconds")
    )

    def _elapsed_days(y: int, mo: int, d: int) -> Optional[Tuple[int, str]]:
        if doc_ref_epoch is None:
            return None
        start_sec = int(dt.datetime(y, mo, d, tzinfo=dt.timezone.utc).timestamp())
        days = int((doc_ref_epoch - start_sec) // 86400)
        if days < 1:
            return None
        return days, f"{days / 365.25:.1f}"

    xmptk = xmp.get("xmptk") or ""
    all_agent_strings = [
        ("x:xmptk", xmptk),
        ("/Info /Producer", info.get("producer") or ""),
        ("/Info /Creator", info.get("creator") or ""),
        ("XMP pdf:Producer", xmp.get("producer") or ""),
        ("XMP xmp:CreatorTool", xmp.get("creator_tool") or ""),
    ]
    for h_idx, h_evt in enumerate(xmp.get("history") or []):
        if h_evt.get("softwareAgent"):
            all_agent_strings.append((f"xmpMM:History[{h_idx + 1}]", h_evt["softwareAgent"]))

    # 1. Adobe XMP Toolkit SDK <= 2020.1 (APSB21-65)
    for src_label, val in all_agent_strings:
        if "adobe xmp core" not in val.lower():
            continue
        core_ver_m = re.search(r"Adobe XMP Core\s+(\d+)\.(\d+)", val, re.I)
        date_m = re.search(r"(20\d{2})/(\d{2})/(\d{2})", val)
        is_vuln = False
        matched_build = val
        if date_m:
            y, mo, d = int(date_m.group(1)), int(date_m.group(2)), int(date_m.group(3))
            if (y, mo, d) <= (2020, 12, 31):
                is_vuln = True
        elif core_ver_m:
            maj, min_v = int(core_ver_m.group(1)), int(core_ver_m.group(2))
            if (maj, min_v) < (6, 0):
                is_vuln = True

        if is_vuln and "ADOBE_XMP_APSB21_65" not in seen_rules:
            seen_rules.add("ADOBE_XMP_APSB21_65")
            sdk_age = _elapsed_days(int(date_m.group(1)), int(date_m.group(2)), int(date_m.group(3))) if date_m else None
            unpatched = _elapsed_days(2021, 8, 17)
            metric_parts = []
            if sdk_age and date_m:
                metric_parts.append(f"SDK age at compile: {sdk_age[0]:,}d ({sdk_age[1]} yrs since {date_m.group(1)}-{date_m.group(2)}-{date_m.group(3)})")
            if unpatched:
                metric_parts.append(f"Unpatched: {unpatched[0]:,}d ({unpatched[1]} yrs past APSB21-65 on 2021-08-17)")
            findings.append(
                {
                    "rule_id": "ADOBE_XMP_APSB21_65",
                    "classification": "DIRECT_NATIVE_CVE",
                    "component": "Adobe XMP Toolkit SDK (<= 2020.1)",
                    "detected_version": matched_build,
                    "evidence_source": src_label,
                    "severity": "CRITICAL",
                    "cvss": 7.8,
                    "advisory": "Adobe Security Bulletin APSB21-65 (2021-08-17)",
                    "sdk_build_date": f"{date_m.group(1)}-{date_m.group(2)}-{date_m.group(3)}" if date_m else None,
                    "advisory_date": "2021-08-17",
                    "sdk_age_at_compile_days": sdk_age[0] if sdk_age else None,
                    "unpatched_exposure_days": unpatched[0] if unpatched else None,
                    "exposure_metric": " · ".join(metric_parts) or None,
                    "cves": [
                        "CVE-2021-36050",
                        "CVE-2021-36051",
                        "CVE-2021-36052",
                        "CVE-2021-36055",
                        "CVE-2021-36045",
                    ],
                    "summary": (
                        "Unpatched Adobe XMP Toolkit SDK (<= 2020.1) vulnerable to Arbitrary Code Execution "
                        "(buffer overflow, memory corruption, use-after-free) and Out-of-bounds Read when parsing crafted metadata."
                    ),
                    "operational_note": (
                        "High enterprise back-office exposure when legacy PDF desktop utilities run on legal assistant, "
                        "paralegal, or trainee workstations ingesting external PDF submissions."
                    ),
                }
            )

    # 2. Ghostscript < 10.03.1
    for src_label, val in all_agent_strings:
        gs_m = re.search(r"Ghostscript\s+(\d+\.\d+(?:\.\d+)?)", val, re.I)
        if gs_m:
            vt = _parse_ver_tuple(gs_m.group(1))
            vt_padded = (vt + (0, 0, 0))[:3]
            if vt_padded < (10, 3, 1) and "GHOSTSCRIPT_RCE" not in seen_rules:
                seen_rules.add("GHOSTSCRIPT_RCE")
                findings.append(
                    {
                        "rule_id": "GHOSTSCRIPT_RCE",
                        "classification": "DIRECT_NATIVE_CVE",
                        "component": "Artifex Ghostscript (< 10.03.1)",
                        "detected_version": gs_m.group(0),
                        "evidence_source": src_label,
                        "severity": "CRITICAL",
                        "cvss": 9.8,
                        "advisory": "Ghostscript Interpreter Sandbox Bypass Advisories",
                        "cves": ["CVE-2023-36664", "CVE-2024-29510"],
                        "summary": "Remote Code Execution via PostScript/PDF format string and %pipe% / dSAFER sandbox bypass.",
                        "operational_note": "Directly exploitable on server-side and desktop PDF conversion pipelines.",
                    }
                )

    # 3. ExifTool < 12.24
    for src_label, val in all_agent_strings:
        et_m = re.search(r"ExifTool\s+(\d+\.\d+)", val, re.I)
        if et_m:
            vt = _parse_ver_tuple(et_m.group(1))
            if (vt + (0,))[:2] < (12, 24) and "EXIFTOOL_RCE" not in seen_rules:
                seen_rules.add("EXIFTOOL_RCE")
                findings.append(
                    {
                        "rule_id": "EXIFTOOL_RCE",
                        "classification": "DIRECT_NATIVE_CVE",
                        "component": "ExifTool (< 12.24)",
                        "detected_version": et_m.group(0),
                        "evidence_source": src_label,
                        "severity": "CRITICAL",
                        "cvss": 7.8,
                        "advisory": "CVE-2021-22204 ExifTool Eval Injection",
                        "cves": ["CVE-2021-22204"],
                        "summary": "Arbitrary Code Execution via improper neutralization of user data in DjVu annotation token parsing.",
                        "operational_note": "Exploitable whenever automated ingestion pipelines inspect uploaded document metadata.",
                    }
                )

    # 4. wkhtmltopdf <= 0.12.6
    for src_label, val in all_agent_strings:
        wk_m = re.search(r"wkhtmltopdf\s+(\d+\.\d+(?:\.\d+)?)", val, re.I)
        if wk_m:
            vt = (_parse_ver_tuple(wk_m.group(1)) + (0, 0, 0))[:3]
            if vt <= (0, 12, 6) and "WKHTMLTOPDF_SSRF" not in seen_rules:
                seen_rules.add("WKHTMLTOPDF_SSRF")
                findings.append(
                    {
                        "rule_id": "WKHTMLTOPDF_SSRF",
                        "classification": "DIRECT_NATIVE_CVE",
                        "component": "wkhtmltopdf (<= 0.12.6, Archived EOL)",
                        "detected_version": wk_m.group(0),
                        "evidence_source": src_label,
                        "severity": "HIGH",
                        "cvss": 9.8,
                        "advisory": "Unmaintained QtWebKit SSRF / Local File Read",
                        "cves": ["CVE-2022-35583"],
                        "summary": "Server-Side Request Forgery (SSRF) and arbitrary local file disclosure via unmaintained QtWebKit engine.",
                        "operational_note": "Upstream project permanently archived; HTML-to-PDF rendering exposes internal network metadata endpoints.",
                    }
                )

    # 5. iText < 7.1.18 / iText <= 5.5.13.2
    for src_label, val in all_agent_strings:
        it_m = re.search(r"iText(?:Sharp)?(?:®|\(R\))?\s*(\d+\.\d+(?:\.\d+){0,2})", val, re.I)
        if it_m:
            vt = (_parse_ver_tuple(it_m.group(1)) + (0, 0, 0, 0))[:4]
            is_vuln = vt[0] < 5 or (vt[0] == 5 and vt <= (5, 5, 13, 2)) or (vt[0] == 7 and vt[:3] < (7, 1, 18))
            if is_vuln and "ITEXT_PARSER_DOS" not in seen_rules:
                seen_rules.add("ITEXT_PARSER_DOS")
                findings.append(
                    {
                        "rule_id": "ITEXT_PARSER_DOS",
                        "classification": "DIRECT_NATIVE_CVE",
                        "component": "iText / iTextSharp PDF Library",
                        "detected_version": it_m.group(0),
                        "evidence_source": src_label,
                        "severity": "HIGH",
                        "cvss": 7.5,
                        "advisory": "iText Byte-Parser & ColorSpace Advisories",
                        "cves": ["CVE-2022-24196", "CVE-2022-24197"],
                        "summary": "Parser stack/infinite-loop Denial of Service and malformed dictionary handling flaws.",
                        "operational_note": "Versions prior to 7.1.18 (and all 2.x/5.x branches) are end-of-life or unpatched.",
                    }
                )

    # 6. Aspose.PDF (strictly split <= 19.2 Direct Native Talos RCE vs 19.3-21.1 EOL / Transitive SCA)
    for src_label, val in all_agent_strings:
        asp_m = re.search(r"Aspose\.PDF(?:\s+for\s+(?:\.NET|Java|C\+\+))?\s+(\d+\.\d+(?:\.\d+)?)", val, re.I)
        if not asp_m:
            continue
        vt = (_parse_ver_tuple(asp_m.group(1)) + (0, 0))[:2]
        if vt <= (19, 2) and "ASPOSE_NATIVE_TALOS_RCE" not in seen_rules:
            seen_rules.add("ASPOSE_NATIVE_TALOS_RCE")
            findings.append(
                {
                    "rule_id": "ASPOSE_NATIVE_TALOS_RCE",
                    "classification": "DIRECT_NATIVE_CVE",
                    "component": "Aspose.PDF (<= 19.2)",
                    "detected_version": asp_m.group(0),
                    "evidence_source": src_label,
                    "severity": "CRITICAL",
                    "cvss": 8.8,
                    "advisory": "Cisco Talos TALOS-2019-0809 / TALOS-2019-0855 / TALOS-2019-0856",
                    "cves": ["CVE-2019-5042", "CVE-2019-5066", "CVE-2019-5067"],
                    "summary": "Native memory corruption and heap buffer overflow RCE in FunctionType 0 and LZW stream parsers.",
                    "operational_note": "Directly exploitable via crafted PDF object streams.",
                }
            )
        elif (19, 3) <= vt <= (21, 1) and "ASPOSE_EOL_TRANSITIVE_SCA" not in seen_rules:
            seen_rules.add("ASPOSE_EOL_TRANSITIVE_SCA")
            rel_y, rel_m = 2000 + vt[0], max(1, min(12, vt[1] or 1))
            rel_d = 12 if vt == (20, 8) else 15
            asp_age = _elapsed_days(rel_y, rel_m, rel_d)
            rel_iso = f"{rel_y:04d}-{rel_m:02d}-{rel_d:02d}"
            findings.append(
                {
                    "rule_id": "ASPOSE_EOL_TRANSITIVE_SCA",
                    "classification": "EOL_TRANSITIVE_SCA",
                    "component": "Aspose.PDF (19.3 - 21.1 Unpatched EOL Build)",
                    "detected_version": asp_m.group(0),
                    "evidence_source": src_label,
                    "severity": "HIGH",
                    "cvss": None,
                    "advisory": "Unpatched EOL SDK / Transitive System.Drawing.Common SCA Alert",
                    "sdk_build_date": rel_iso,
                    "sdk_age_at_compile_days": asp_age[0] if asp_age else None,
                    "exposure_metric": (
                        f"SDK age at compile: {asp_age[0]:,}d ({asp_age[1]} yrs since {rel_iso} release)"
                        if asp_age else None
                    ),
                    "cves": ["CVE-2021-24112"],
                    "summary": (
                        "5+ years unpatched EOL SDK build. Triggers enterprise Software Composition Analysis (SCA) alerts "
                        "for transitive System.Drawing.Common dependency CVE-2021-24112."
                    ),
                    "operational_note": (
                        "Forensic precision note: CVE-2021-24112 is exploitable on Linux/macOS containers via libgdiplus "
                        "and non-exploitable on Windows hosts, while confirming a multi-year patch-management deficit "
                        "under ISO/IEC 27001 and NIS-2 supply-chain baselines."
                    ),
                }
            )

    # 7. DocsCorp PDF / pdfDocs (retired pre-2021 brand + metadata cleanse policy failure check)
    for src_label, val in all_agent_strings:
        dc_m = re.search(r"\b(DocsCorp\s*PDF[^\s,;]*|pdfDocs[^\s,;]*)\b", val, re.I)
        if dc_m and "DOCSCORP_EOL_POLICY" not in seen_rules:
            seen_rules.add("DOCSCORP_EOL_POLICY")
            leaked_meta = bool(info.get("author") or info.get("title") or xmp.get("dc_creators") or xmp.get("xmptk"))
            eol_age = _elapsed_days(2021, 3, 31)
            findings.append(
                {
                    "rule_id": "DOCSCORP_EOL_POLICY",
                    "classification": "EOL_TRANSITIVE_SCA",
                    "component": "DocsCorp PDF / pdfDocs (Pre-2021 Retired Brand)",
                    "detected_version": dc_m.group(1),
                    "evidence_source": src_label,
                    "severity": "MEDIUM" if not leaked_meta else "HIGH",
                    "cvss": None,
                    "advisory": "Retired Pre-Litera Legacy Desktop Suite (2021-03-31) & Metadata Policy Check",
                    "advisory_date": "2021-03-31",
                    "unpatched_exposure_days": eol_age[0] if eol_age else None,
                    "exposure_metric": (
                        f"Retired brand: {eol_age[0]:,}d ({eol_age[1]} yrs past Litera acquisition on 2021-03-31)"
                        if eol_age else None
                    ),
                    "cves": [],
                    "summary": (
                        "Pre-2021 EOL DocsCorp brand (retired following Litera acquisition). "
                        + (
                            "Built-in metadata sanitization policy failed or was disabled: author, DMS title, or upstream XMP tags remain exposed."
                            if leaked_meta
                            else "No residual /Info author or title fields detected."
                        )
                    ),
                    "operational_note": "Indicates an unmodernized desktop legal publishing image.",
                }
            )

    _primary_sources = {
        "ADOBE_XMP_APSB21_65": ("https://helpx.adobe.com/security/products/xmp/apsb21-65.html", "Adobe Security Bulletin APSB21-65"),
        "ADOBE_XMP_PRE2023": ("https://github.com/adobe/XMP-Toolkit-SDK/security/advisories", "Adobe XMP SDK Security Advisories"),
        "GHOSTSCRIPT_RCE": ("https://nvd.nist.gov/vuln/detail/CVE-2024-29510", "NVD CVE-2024-29510 (Ghostscript RCE)"),
        "CHROMIUM_SKIA_CRITICAL": ("https://nvd.nist.gov/vuln/detail/CVE-2023-4863", "NVD CVE-2023-4863 (Chromium Skia/WebP)"),
        "ADOBE_ACROBAT_PDFL_OUTDATED": ("https://helpx.adobe.com/security/products/acrobat/apsb24-07.html", "Adobe Acrobat Bulletin APSB24-07"),
        "ASPOSE_NATIVE_TALOS_RCE": ("https://talosintelligence.com/vulnerability_reports/TALOS-2019-0809", "Cisco Talos TALOS-2019-0809"),
        "ASPOSE_EOL_TRANSITIVE_SCA": ("https://releases.aspose.com/pdf/net/release-notes/2020/aspose-pdf-for-net-20-8-release-notes/", "Aspose.PDF Release Notes & Lifecycle"),
        "DOCSCORP_EOL_POLICY": ("https://www.litera.com/news-and-insights/press-releases/litera-acquires-docscorp", "Litera Acquisition of DocsCorp (2021-03-31)"),
        "EXIFTOOL_RCE": ("https://nvd.nist.gov/vuln/detail/CVE-2021-22204", "NVD CVE-2021-22204"),
        "WKHTMLTOPDF_SSRF": ("https://nvd.nist.gov/vuln/detail/CVE-2022-35583", "NVD CVE-2022-35583"),
        "ITEXT_VULN": ("https://nvd.nist.gov/vuln/detail/CVE-2022-24196", "iText Security Advisories"),
        "PDFBOX_DOS": ("https://pdfbox.apache.org/security.html", "Apache PDFBox Security Reports"),
        "REPORTLAB_RCE": ("https://nvd.nist.gov/vuln/detail/CVE-2023-33733", "NVD CVE-2023-33733"),
        "DOMPDF_RCE": ("https://github.com/dompdf/dompdf/security/advisories/GHSA-ch33-vf7f-66q9", "Dompdf GHSA-ch33-vf7f-66q9"),
        "LIBREOFFICE_OUTDATED": ("https://www.libreoffice.org/about-us/security/advisories/", "LibreOffice Security Advisories"),
        "MS_WORD_LEGACY_EOL": ("https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21716", "Microsoft MSRC CVE-2023-21716"),
        "FOXIT_VULN": ("https://www.foxit.com/support/security-bulletins.html", "Foxit Security Bulletins"),
        "STRUCT_JBIG2_DECODE": ("https://googleprojectzero.blogspot.com/2021/12/a-deep-dive-into-nso-zero-click.html", "Google Project Zero FORCEDENTRY"),
        "STRUCT_LAUNCH_ACTION": ("https://nvd.nist.gov/vuln/detail/CVE-2010-1240", "NVD CVE-2010-1240"),
        "STRUCT_EMBEDDED_JS": ("https://helpx.adobe.com/security/products/acrobat/apsb24-07.html", "Adobe PDF JavaScript Bulletin"),
        "STRUCT_NTLM_EXFIL": ("https://helpx.adobe.com/security/products/acrobat/apsb18-09.html", "Adobe APSB18-09 (CVE-2018-4993)"),
    }
    for f in findings:
        rid = str(f.get("rule_id") or "")
        cves_list = f.get("cves") or []
        if rid in _primary_sources:
            f["advisory_url"], f["advisory_label"] = _primary_sources[rid]
        elif rid.startswith(("SIG_TAMPERED_", "SIG_SHADOW_APPEND_")):
            f["advisory_url"] = "https://pdf-insecurity.org/signature-shadow/shadow-attacks.html"
            f["advisory_label"] = "PDF Insecurity: Shadow Attacks (CVE-2021-44707)"
        elif cves_list:
            f["advisory_url"] = f"https://nvd.nist.gov/vuln/detail/{cves_list[0]}"
            f["advisory_label"] = f"NIST NVD {cves_list[0]}"
        f["cve_links"] = [
            {
                "id": cid,
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cid}",
                "cve_org_url": f"https://www.cve.org/CVERecord?id={cid}",
            }
            for cid in cves_list
        ]

    return findings


# ---------------------------------------------------------------------------
# Layer F: Corporate DMS & Workstation OPSEC Leak Detector
# ---------------------------------------------------------------------------

DMS_PATTERNS = [
    # Microsoft Word - Draft_final(42603633.1) or Title(12345678.1).docx
    re.compile(r"(?P<prefix>.*?)\((?P<doc_id>\d{5,12})\.(?P<rev>\d{1,3})\)(?:\.[A-Za-z0-9]{2,5})?$", re.I),
    # NetDocuments: 4812-9931-4402 v.1 or 4812-9931-4402.1
    re.compile(r"(?P<prefix>.*?)\b(?P<doc_id>\d{4}-\d{4}-\d{4})\s*(?:v\.?|\.)(?P<rev>\d{1,3})\b", re.I),
    # iManage / Worldox: DOCS-#42603633-v1 or #42603633v1
    re.compile(r"(?P<prefix>.*?)(?:DOCS-)?#(?P<doc_id>\d{5,12})[-_ ]?v\.?(?P<rev>\d{1,3})\b", re.I),
]


def analyze_layer_f_opsec(layer_b: Dict[str, Any], raw_bytes: bytes) -> List[Dict[str, Any]]:
    info = layer_b["info"]
    xmp = layer_b["xmp"]
    leaks: List[Dict[str, Any]] = []
    seen: set[str] = set()

    def record(kind: str, severity: str, source: str, value: str, detail: str, extra: Optional[Dict[str, Any]] = None) -> None:
        key = f"{kind}:{value}"
        if key in seen:
            return
        seen.add(key)
        entry: Dict[str, Any] = {
            "kind": kind,
            "severity": severity,
            "source": source,
            "value": value,
            "detail": detail,
        }
        if extra:
            entry.update(extra)
        leaks.append(entry)

    # 1. Check /Author & XMP dc:creator for staff / Windows / AD accounts
    author_candidates: List[Tuple[str, str]] = []
    if info.get("author"):
        author_candidates.append(("/Info /Author", info["author"]))
    for dc_c in xmp.get("dc_creators") or []:
        author_candidates.append(("XMP <dc:creator>", dc_c))

    for src, auth in author_candidates:
        auth_clean = auth.strip()
        if not auth_clean:
            continue
        is_ad_or_handle = bool(
            re.match(r"^[A-Za-z0-9_.-]+\\[A-Za-z0-9_.-]+$", auth_clean)
            or re.match(r"^[A-Z]\.[A-Za-z-]{2,}$", auth_clean)
            or re.match(r"^[a-z]{1,3}\.[a-z0-9_-]{2,}$", auth_clean)
            or re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", auth_clean)
        )
        record(
            "STAFF_AUTHOR_ACCOUNT" if is_ad_or_handle else "UNSCRUBBED_AUTHOR_IDENTITY",
            "HIGH" if is_ad_or_handle else "MEDIUM",
            src,
            auth_clean,
            (
                "Internal Windows/Active Directory or staff account identifier retained in document metadata."
                if is_ad_or_handle
                else "Author identity retained in published PDF metadata."
            ),
        )

    # 2. Check /Title & XMP dc:title for Legal DMS document IDs & .1 revision counters
    title_candidates: List[Tuple[str, str]] = []
    if info.get("title"):
        title_candidates.append(("/Info /Title", info["title"]))
    if xmp.get("dc_title"):
        title_candidates.append(("XMP <dc:title>", xmp["dc_title"]))

    for src, title_val in title_candidates:
        t_clean = title_val.strip()
        if not t_clean:
            continue
        matched_dms = False
        for pat in DMS_PATTERNS:
            m = pat.search(t_clean)
            if m:
                matched_dms = True
                doc_id = m.group("doc_id")
                rev_num = int(m.group("rev"))
                zero_cycle_note = (
                    " Revision '.1' indicates an initial DMS version exported with zero subsequent partner revision cycles logged in DMS."
                    if rev_num == 1
                    else f" DMS revision counter '.{rev_num}' exposed."
                )
                record(
                    "DMS_DOCUMENT_REVISION_LEAK",
                    "HIGH",
                    src,
                    t_clean,
                    f"Internal Legal DMS title exposes Document ID '{doc_id}' at version '.{rev_num}'.{zero_cycle_note}",
                    {"dms_document_id": doc_id, "dms_revision": rev_num, "is_initial_revision_one": rev_num == 1},
                )
                break
        if not matched_dms and t_clean.lower().startswith("microsoft word -"):
            record(
                "SPOOL_FILENAME_TITLE_LEAK",
                "MEDIUM",
                src,
                t_clean,
                "Unscrubbed Microsoft Word print/export spool filename retained in PDF /Title.",
            )

    # 3. Scan metadata, XMP, and raw uncompressed strings for local drive & UNC paths
    meta_blob = "\n".join(
        filter(
            None,
            [
                info.get("title"),
                info.get("keywords"),
                info.get("subject"),
                xmp.get("raw_xml"),
                str(xmp.get("derived_from") or ""),
            ],
        )
    )
    latin1_head_tail = (
        raw_bytes[:262144].decode("latin1", errors="ignore")
        + "\n"
        + raw_bytes[-262144:].decode("latin1", errors="ignore")
    )
    combined_scan = meta_blob + "\n" + latin1_head_tail

    for wm in re.finditer(r"\b([A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\x00-\x1f]{1,64}\\)+[^\\/:*?\"<>|\r\n\x00-\x1f)]{2,96})", combined_scan):
        val = wm.group(1).rstrip("',;\"]>")
        record("LOCAL_WORKSTATION_PATH", "HIGH", "Metadata / Object Strings", val, "Local Windows drive path leaked inside PDF container.")

    for um in re.finditer(r"(\\\\[A-Za-z0-9._-]{2,48}\\[A-Za-z0-9$._-]{2,48}(?:\\[^\\/:*?\"<>|\r\n\x00-\x1f\s)]{1,80})+)", combined_scan):
        val = um.group(1).rstrip("',;\"]>")
        record("UNC_NETWORK_SHARE_PATH", "HIGH", "Metadata / Object Strings", val, "Internal corporate SMB/UNC share topology leaked.")

    return leaks


# ---------------------------------------------------------------------------
# Layer D: All 7 Fake-Redaction & Hidden-Text Failure Modes
# ---------------------------------------------------------------------------

def _rect_area(r: Tuple[float, float, float, float]) -> float:
    return max(0.0, r[2] - r[0]) * max(0.0, r[3] - r[1])


def _rect_overlap(a: Tuple[float, float, float, float], b: Tuple[float, float, float, float]) -> float:
    ix0 = max(a[0], b[0])
    iy0 = max(a[1], b[1])
    ix1 = min(a[2], b[2])
    iy1 = min(a[3], b[3])
    if ix1 <= ix0 or iy1 <= iy0:
        return 0.0
    return (ix1 - ix0) * (iy1 - iy0)


def _is_dark_color(color: Optional[Sequence[float]], threshold: float = 0.22) -> bool:
    if not color:
        return False
    if len(color) == 1:
        return float(color[0]) <= threshold
    if len(color) == 3:
        return max(float(color[0]), float(color[1]), float(color[2])) <= threshold
    if len(color) == 4:
        c, m, y, k = [float(v) for v in color]
        r = (1.0 - c) * (1.0 - k)
        g = (1.0 - m) * (1.0 - k)
        b = (1.0 - y) * (1.0 - k)
        return max(r, g, b) <= threshold
    return False


def _srgb_int_to_rgb01(srgb_int: int) -> Tuple[float, float, float]:
    r = ((srgb_int >> 16) & 0xFF) / 255.0
    g = ((srgb_int >> 8) & 0xFF) / 255.0
    b = (srgb_int & 0xFF) / 255.0
    return (r, g, b)


def _scan_page_raw_streams(doc: pymupdf.Document, page: pymupdf.Page) -> Dict[str, Any]:
    """Inspect page /Contents and nested /Subtype /Form XObjects (/FRM*, /__aspose) for raw operators."""
    has_tr3 = False
    tr3_literals: List[str] = []

    def record_invisible_literals(stream: str) -> None:
        # Fallback for malformed text objects without a usable font. Keep
        # simple ASCII operands distinct from decoded Unicode glyphs.
        for block in re.findall(r"\bBT\b(.*?)\bET\b", stream, re.S):
            parts = re.split(r"\b([0-7])\s+Tr\b", block)
            for mode, content in zip(parts[1::2], parts[2::2]):
                if mode == "3":
                    tr3_literals.extend(re.findall(r"\(([\x20-\x27\x2a-\x5b\x5d-\x7e]+)\)\s*Tj\b", content))

    has_zero_alpha_gs = False
    has_clipping_cutouts = False
    total_stream_bytes = 0
    form_overlay_tags: List[str] = []

    # Check page ExtGState dictionaries for /ca 0
    try:
        p_obj = doc.xref_object(page.xref, compressed=False)
        if re.search(r"/ca\s+0(?:\.0+)?\b", p_obj):
            has_zero_alpha_gs = True
    except Exception:
        pass

    contents_xrefs = list(page.get_contents() or [])
    for cx in contents_xrefs:
        try:
            sb = doc.xref_stream(cx) or b""
            total_stream_bytes += len(sb)
            st = sb.decode("latin1", errors="ignore")
            if re.search(r"\b3\s+Tr\b", st):
                has_tr3 = True
                record_invisible_literals(st)
            if re.search(r"\bW\*?\s+n\b", st):
                has_clipping_cutouts = True
        except Exception:
            pass

    try:
        xobjs = page.get_xobjects()
    except Exception:
        xobjs = []

    for xo in xobjs:
        xo_xref = xo[0]
        xo_name = xo[1] or ""
        try:
            xo_dict = doc.xref_object(xo_xref, compressed=False)
            if re.search(r"/ca\s+0(?:\.0+)?\b", xo_dict):
                has_zero_alpha_gs = True
            is_aspose = "/__aspose" in xo_dict.lower()
            if is_aspose or xo_name.upper().startswith("FRM"):
                tag = f"/{xo_name}" + (" (/__aspose)" if is_aspose else "")
                if tag not in form_overlay_tags:
                    form_overlay_tags.append(tag)
            sb = doc.xref_stream(xo_xref) or b""
            total_stream_bytes += len(sb)
            st = sb.decode("latin1", errors="ignore")
            if re.search(r"\b3\s+Tr\b", st):
                has_tr3 = True
                record_invisible_literals(st)
        except Exception:
            pass

    # Also check indirect ExtGState objects referenced by page if any
    if not has_zero_alpha_gs:
        try:
            res_m = re.findall(r"(\d+)\s+0\s+R", doc.xref_object(page.xref, compressed=False))
            for r_str in res_m[:30]:
                rx = int(r_str)
                ro = doc.xref_object(rx, compressed=False)
                if "/ExtGState" in ro or "/ca" in ro:
                    if re.search(r"/ca\s+0(?:\.0+)?\b", ro):
                        has_zero_alpha_gs = True
                        break
        except Exception:
            pass

    return {
        "has_tr3": has_tr3,
        "tr3_literals": tr3_literals,
        "has_zero_alpha_gs": has_zero_alpha_gs,
        "has_clipping_cutouts": has_clipping_cutouts,
        "total_stream_bytes": total_stream_bytes,
        "form_overlay_tags": form_overlay_tags,
    }


CURSOR_SLIP_FRAGMENT_RE = re.compile(
    r"^(?:\d{4}-\d{1,2}-\d?|\d{2}-\d{1,2}-?|\d{4}-\d{1,2}-|[0-3]?\d\.[01]?\d\.(?:\d{1,3})?|[A-Za-z0-9._%+-]{1,24}@)$"
)


def analyze_layer_d_pages(
    doc: pymupdf.Document,
    layer_b: Dict[str, Any],
    layer_c: Dict[str, Any],
    gdpr_mask: bool = False,
) -> Dict[str, Any]:
    uid_page_set = {u["page"] for u in layer_c["uid_pages"]}
    c2_page_set = set(layer_c["c2_rebuild_pages"])

    pages_summary: List[Dict[str, Any]] = []
    all_masks: List[Dict[str, Any]] = []
    box_over_box_collisions: List[Dict[str, Any]] = []
    cursor_slips: List[Dict[str, Any]] = []
    hidden_text_findings: List[Dict[str, Any]] = []
    cropped_margin_findings: List[Dict[str, Any]] = []
    annotation_findings: List[Dict[str, Any]] = []
    page_texts: List[str] = []

    inf_rect = pymupdf.Rect(-20000, -20000, 20000, 20000)

    total_leaked_chars = 0
    total_leaked_words = 0
    fake_mask_count = 0
    destructive_mask_count = 0

    for p_idx in range(len(doc)):
        page = doc[p_idx]
        p_num = p_idx + 1
        orig_crop_rect = pymupdf.Rect(page.cropbox)
        media_rect = pymupdf.Rect(page.mediabox)
        crop_tuple = (float(orig_crop_rect.x0), float(orig_crop_rect.y0), float(orig_crop_rect.x1), float(orig_crop_rect.y1))
        media_tuple = (float(media_rect.x0), float(media_rect.y0), float(media_rect.x1), float(media_rect.y1))
        page_area = max(1.0, _rect_area(crop_tuple))

        is_cropped_box = (
            abs(crop_tuple[0] - media_tuple[0]) > 2.0
            or abs(crop_tuple[1] - media_tuple[1]) > 2.0
            or abs(crop_tuple[2] - media_tuple[2]) > 2.0
            or abs(crop_tuple[3] - media_tuple[3]) > 2.0
        )
        # Temporarily expand in-memory CropBox to MediaBox so MuPDF TextPage does not clip off-CropBox margin glyphs
        if is_cropped_box:
            try:
                page.set_cropbox(media_rect)
            except Exception:
                pass

        # Visible CropBox expressed in MediaBox top-left coordinates (where MediaBox top-left is (0, 0))
        vis_crop = (
            crop_tuple[0] - media_tuple[0],
            crop_tuple[1] - media_tuple[1],
            crop_tuple[2] - media_tuple[0],
            crop_tuple[3] - media_tuple[1],
        )

        stream_info = _scan_page_raw_streams(doc, page)

        if not gdpr_mask:
            page_texts.append(page.get_text("text", clip=inf_rect, flags=0).strip())

        # Extract all words across full MediaBox coordinate space
        raw_words = page.get_text("words", clip=inf_rect, flags=0)
        words: List[Dict[str, Any]] = []
        off_crop_words: List[str] = []

        for w in raw_words:
            wx0, wy0, wx1, wy1, wtext = float(w[0]), float(w[1]), float(w[2]), float(w[3]), str(w[4]).strip()
            if not wtext:
                continue
            wrect = (wx0, wy0, wx1, wy1)
            is_outside_crop = is_cropped_box and (
                wx1 < vis_crop[0] + 1.0
                or wx0 > vis_crop[2] - 1.0
                or wy1 < vis_crop[1] + 1.0
                or wy0 > vis_crop[3] - 1.0
            )
            if is_outside_crop:
                off_crop_words.append(wtext)
            words.append({"rect": wrect, "text": wtext, "outside_crop": is_outside_crop})
        if off_crop_words:
            joined_crop = " ".join(off_crop_words)
            cropped_margin_findings.append(
                {
                    "page": p_num,
                    "cropbox": [round(v, 2) for v in crop_tuple],
                    "mediabox": [round(v, 2) for v in media_tuple],
                    "word_count": len(off_crop_words),
                    "char_count": count_non_space_chars(joined_crop),
                    "preview": mask_gdpr_preview(joined_crop, gdpr_mask),
                }
            )

        # Extract span-level colors and seqno for white-on-white detection & dark-banner disambiguation
        raw_dict = page.get_text("dict", clip=inf_rect, flags=0)
        white_spans: List[Tuple[Tuple[float, float, float, float], str]] = []
        span_records: List[Dict[str, Any]] = []
        for blk in raw_dict.get("blocks", []):
            if blk.get("type") != 0:
                continue
            for line in blk.get("lines", []):
                for sp in line.get("spans", []):
                    stext = (sp.get("text") or "").strip()
                    if not stext:
                        continue
                    sbbox = tuple(float(v) for v in sp.get("bbox", (0, 0, 0, 0)))
                    rgb01 = _srgb_int_to_rgb01(int(sp.get("color", 0)))
                    span_records.append({"rect": sbbox, "text": stext, "rgb": rgb01})
                    if rgb01[0] >= 0.98 and rgb01[1] >= 0.98 and rgb01[2] >= 0.98:
                        white_spans.append((sbbox, stext))

        # Collect vector drawings (dark fills, 4-vertex filled polygons, thick dark strokes >= 8pt) and colored backgrounds
        candidate_masks: List[Dict[str, Any]] = []
        non_white_backgrounds: List[Tuple[float, float, float, float]] = []
        try:
            drawings = page.get_drawings()
        except Exception:
            drawings = []

        for d in drawings:
            d_rect_obj = d.get("rect")
            if not d_rect_obj:
                continue
            r = (float(d_rect_obj.x0), float(d_rect_obj.y0), float(d_rect_obj.x1), float(d_rect_obj.y1))
            w = r[2] - r[0]
            h = r[3] - r[1]
            area = w * h
            if area <= 0:
                continue

            fill_col = d.get("fill")
            stroke_col = d.get("color")
            fill_opacity = float(d.get("fill_opacity") if d.get("fill_opacity") is not None else 1.0)
            stroke_opacity = float(d.get("stroke_opacity") if d.get("stroke_opacity") is not None else 1.0)
            stroke_width = float(d.get("width") or 0.0)
            seqno = int(d.get("seqno") or 0)

            is_dark_fill = fill_col is not None and fill_opacity >= 0.75 and _is_dark_color(fill_col)
            is_thick_marker = (
                stroke_col is not None
                and stroke_opacity >= 0.75
                and stroke_width >= 8.0
                and _is_dark_color(stroke_col)
            )

            if fill_col is not None and not (
                len(fill_col) >= 3 and min(fill_col[:3]) >= 0.96
            ):
                non_white_backgrounds.append(r)

            eff_h = max(h, stroke_width) if is_thick_marker else h
            eff_w = max(w, stroke_width) if is_thick_marker else w
            if is_thick_marker and h < stroke_width:
                ymid = (r[1] + r[3]) * 0.5
                r = (r[0], ymid - stroke_width * 0.5, r[2], ymid + stroke_width * 0.5)

            if (is_dark_fill or is_thick_marker) and eff_w >= 6.0 and eff_h >= 3.5 and area < page_area * 0.80:
                # Filter thin rules/borders (< 2.6pt) unless thick marker
                if not is_thick_marker and (w < 6.0 or h < 3.2):
                    continue
                vector_subtype = "thick_stroke_marker" if (is_thick_marker and not is_dark_fill) else "vector_fill_box"
                if stream_info["form_overlay_tags"]:
                    vector_subtype = f"vector_or_form_overlay ({', '.join(stream_info['form_overlay_tags'][:2])})"
                candidate_masks.append(
                    {
                        "source": vector_subtype,
                        "rect": r,
                        "seqno": seqno,
                    }
                )

        # Check raster image XObjects placed on page for image-patch redactions covering text
        try:
            page_images = page.get_images(full=True)
        except Exception:
            page_images = []
        for img_tuple in page_images:
            img_xref = img_tuple[0]
            try:
                img_rects = page.get_image_rects(img_xref)
            except Exception:
                img_rects = []
            for ir in img_rects:
                r = (float(ir.x0), float(ir.y0), float(ir.x1), float(ir.y1))
                w, h = r[2] - r[0], r[3] - r[1]
                if w >= 8.0 and h >= 4.0 and (w * h) < page_area * 0.65:
                    # Only record raster image as a mask when it actually covers selectable words
                    has_hit = any(_rect_overlap(r, wd["rect"]) / max(_rect_area(wd["rect"]), 1.0) >= 0.35 for wd in words)
                    if has_hit:
                        candidate_masks.append({"source": "raster_image_patch", "rect": r, "seqno": 999999})

        # Check annotations (comments, links/URIs, unapplied /Redact or dark /Square overlays)
        try:
            annots = list(page.annots() or [])
        except Exception:
            annots = []
        for annot in annots:
            atype_str = annot.type[1] if annot.type and len(annot.type) > 1 else "Annot"
            info_a = annot.info or {}
            a_content = (info_a.get("content") or "").strip()
            a_author = (info_a.get("title") or "").strip()
            ar = annot.rect
            a_rect = (float(ar.x0), float(ar.y0), float(ar.x1), float(ar.y1))
            if a_content:
                annotation_findings.append(
                    {
                        "page": p_num,
                        "kind": f"annotation_comment (/{atype_str})",
                        "author": mask_gdpr_preview(a_author, gdpr_mask) or None,
                        "created_at": info_a.get("creationDate") or None,
                        "modified_at": info_a.get("modDate") or None,
                        "rect": [round(v, 2) for v in a_rect],
                        "preview": mask_gdpr_preview(a_content, gdpr_mask),
                    }
                )
            cols = annot.colors or {}
            a_fill = cols.get("fill") or cols.get("stroke")
            if atype_str == "Redact" or (
                atype_str in ("Square", "Highlight", "Ink", "Polygon", "FreeText") and _is_dark_color(a_fill)
            ):
                candidate_masks.append(
                    {
                        "source": f"unflattened_annot_/{atype_str}",
                        "rect": a_rect,
                        "seqno": 1000000,
                    }
                )

        # Links / Action URIs (mailto:, file://, https://)
        try:
            links = page.get_links()
        except Exception:
            links = []
        for lnk in links:
            uri = (lnk.get("uri") or "").strip()
            if uri:
                lr = lnk.get("from")
                l_rect = [round(float(lr.x0), 2), round(float(lr.y0), 2), round(float(lr.x1), 2), round(float(lr.y1), 2)] if lr else None
                annotation_findings.append(
                    {
                        "page": p_num,
                        "kind": "action_uri",
                        "author": None,
                        "rect": l_rect,
                        "preview": mask_gdpr_preview(uri, gdpr_mask),
                    }
                )

        # White-on-white check (filter out white spans intentionally drawn over dark/colored banners!)
        camouflaged_white_texts: List[str] = []
        for s_rect, s_txt in white_spans:
            s_area = max(_rect_area(s_rect), 1.0)
            on_colored_banner = any(
                _rect_overlap(s_rect, bg) / s_area >= 0.45 for bg in non_white_backgrounds
            )
            if not on_colored_banner:
                camouflaged_white_texts.append(s_txt)

        if camouflaged_white_texts:
            joined_w = " ".join(camouflaged_white_texts)
            hidden_text_findings.append(
                {
                    "page": p_num,
                    "kind": "WHITE_ON_WHITE_TEXT",
                    "char_count": count_non_space_chars(joined_w),
                    "word_count": count_words(joined_w),
                    "preview": mask_gdpr_preview(joined_w, gdpr_mask),
                }
            )
        if stream_info["has_tr3"]:
            runs = []
            for span in page.get_texttrace():
                if span.get("type") == 3:
                    text = "".join(chr(ch[0]) for ch in span["chars"] if 0 <= ch[0] <= 0x10ffff)
                    if text.strip():
                        runs.append(text.strip())
            invisible_text = " ".join(runs or stream_info["tr3_literals"])
            hidden_text_findings.append(
                {
                    "page": p_num,
                    "kind": "INVISIBLE_RENDER_MODE_TR3",
                    "source": "3 Tr glyphs" if runs else "3 Tr stream",
                    "char_count": count_non_space_chars(invisible_text) if invisible_text else None,
                    "word_count": count_words(invisible_text) if invisible_text else None,
                    "preview": mask_gdpr_preview(invisible_text, gdpr_mask) or "3 Tr detected, text unavailable.",
                }
            )
        if stream_info["has_zero_alpha_gs"]:
            hidden_text_findings.append(
                {
                    "page": p_num,
                    "kind": "ZERO_OPACITY_EXTGSTATE_CA0",
                    "char_count": None,
                    "word_count": None,
                    "preview": "ExtGState zero fill opacity (/ca 0) present on page resources.",
                }
            )

        # Deduplicate geometrically identical candidate masks (e.g. fill+stroke pair on exact same rect)
        deduped_masks: List[Dict[str, Any]] = []
        for cm in candidate_masks:
            r = cm["rect"]
            is_dup = False
            for ex in deduped_masks:
                er = ex["rect"]
                if (
                    abs(r[0] - er[0]) < 0.8
                    and abs(r[1] - er[1]) < 0.8
                    and abs(r[2] - er[2]) < 0.8
                    and abs(r[3] - er[3]) < 0.8
                ):
                    is_dup = True
                    break
            if not is_dup:
                deduped_masks.append(cm)

        # Classify every visual mask on this page: FAKE_LEAKING_OVERLAY vs NO_EXTRACTABLE_TEXT
        page_masks: List[Dict[str, Any]] = []
        page_fake_count = 0
        page_destructive_count = 0
        page_leaked_chars = 0

        for m_idx, cm in enumerate(deduped_masks):
            mr = cm["rect"]
            hit_words: List[str] = []
            for wd in words:
                wr = wd["rect"]
                ov = _rect_overlap(mr, wr)
                if ov <= 0:
                    continue
                w_area = max(_rect_area(wr), 1.0)
                cx = (wr[0] + wr[2]) * 0.5
                cy = (wr[1] + wr[3]) * 0.5
                center_in = mr[0] <= cx <= mr[2] and mr[1] <= cy <= mr[3]
                if (ov / w_area) >= 0.30 or center_in:
                    hit_words.append(wd["text"])

            # Check if ALL intersecting spans are bright white text intentionally rendered ON TOP of a dark UI banner
            if hit_words:
                overlapping_spans = [
                    sp for sp in span_records if _rect_overlap(mr, sp["rect"]) / max(_rect_area(sp["rect"]), 1.0) >= 0.30
                ]
                if overlapping_spans and all(min(sp["rgb"]) >= 0.82 for sp in overlapping_spans):
                    # Dark styled header box with visible white label text -> NOT a redaction bar!
                    continue

            joined_hit = " ".join(hit_words).strip()
            c_count = count_non_space_chars(joined_hit)
            w_count = count_words(joined_hit)

            if c_count > 0:
                classification = "FAKE_LEAKING_OVERLAY"
                page_fake_count += 1
                fake_mask_count += 1
                page_leaked_chars += c_count
                total_leaked_chars += c_count
                total_leaked_words += w_count
            else:
                classification = "NO_EXTRACTABLE_TEXT"
                page_destructive_count += 1
                destructive_mask_count += 1

            mask_record = {
                "mask_id": f"P{p_num}-M{len(page_masks) + 1}",
                "page": p_num,
                "classification": classification,
                "source": cm["source"],
                "rect": [round(v, 2) for v in mr],
                "char_count": c_count,
                "word_count": w_count,
                "preview": mask_gdpr_preview(joined_hit, gdpr_mask) if c_count > 0 else "No text found",
            }
            page_masks.append(mask_record)
            all_masks.append(mask_record)

        # Box-over-Box Stacked Collision Detection (large fake/second-pass sheet covering smaller cutout/mask)
        page_box_collisions = 0
        for i, m_outer in enumerate(page_masks):
            ro = tuple(m_outer["rect"])
            ao = _rect_area(ro)
            for j, m_inner in enumerate(page_masks):
                if i == j:
                    continue
                ri = tuple(m_inner["rect"])
                ai = _rect_area(ri)
                if ao <= ai * 1.15 or ai <= 0:
                    continue
                ov = _rect_overlap(ro, ri)
                if (ov / ai) >= 0.55:
                    if m_outer["classification"] != m_inner["classification"]:
                        page_box_collisions += 1
                        box_over_box_collisions.append(
                            {
                                "page": p_num,
                                "outer_mask_id": m_outer["mask_id"],
                                "outer_classification": m_outer["classification"],
                                "outer_rect": m_outer["rect"],
                                "inner_mask_id": m_inner["mask_id"],
                                "inner_classification": m_inner["classification"],
                                "inner_rect": m_inner["rect"],
                                "inner_overlap_ratio": round(ov / ai, 3),
                            }
                        )

        # Manual Text-Cursor Slip Detector (< 1.0 pt / tight baseline-aligned surviving date/token fragment next to NO_EXTRACTABLE_TEXT)
        page_cursor_slips = 0
        for dm in page_masks:
            if dm["classification"] != "NO_EXTRACTABLE_TEXT":
                continue
            mr = tuple(dm["rect"])
            mh = max(1.0, mr[3] - mr[1])
            for wd in words:
                wr = wd["rect"]
                # Must not be inside the mask itself
                if _rect_overlap(mr, wr) / max(_rect_area(wr), 1.0) > 0.25:
                    continue
                v_ov = min(mr[3], wr[3]) - max(mr[1], wr[1])
                if v_ov < mh * 0.40:
                    continue
                left_gap = mr[0] - wr[2]   # word immediately to the left of destructive box
                right_gap = wr[0] - mr[2]  # word immediately to the right of destructive box
                gap: Optional[float] = None
                side = ""
                if -1.5 <= left_gap <= 3.5:
                    gap = left_gap
                    side = "left_prefix"
                elif -1.5 <= right_gap <= 3.5:
                    gap = right_gap
                    side = "right_suffix"
                if gap is None:
                    continue
                tok = wd["text"]
                is_pattern_frag = bool(CURSOR_SLIP_FRAGMENT_RE.match(tok))
                is_subpoint_clip = abs(gap) < 1.0 and bool(re.search(r"[A-Za-z0-9-]$", tok))
                if is_pattern_frag or is_subpoint_clip:
                    page_cursor_slips += 1
                    cursor_slips.append(
                        {
                            "page": p_num,
                            "mask_id": dm["mask_id"],
                            "mask_rect": dm["rect"],
                            "adjacent_side": side,
                            "gap_pt": round(max(0.0, gap), 3),
                            "raw_gap_pt": round(gap, 3),
                            "fragment_preview": mask_gdpr_preview(tok, gdpr_mask),
                            "word_rect": [round(v, 2) for v in wr],
                        }
                    )

        has_uid = p_num in uid_page_set
        has_c2 = p_num in c2_page_set
        is_two_hand_page = (
            (page_fake_count > 0 and page_destructive_count > 0)
            or (page_fake_count > 0 and (has_uid or has_c2 or stream_info["has_clipping_cutouts"]))
            or (page_box_collisions > 0)
        )

        if is_two_hand_page:
            spectrum_state = "TWO_HAND_MIXED"
        elif page_fake_count > 0:
            spectrum_state = "LEAKING_FAKE_REDACTION"
        elif page_cursor_slips > 0 or off_crop_words or camouflaged_white_texts or stream_info["has_tr3"] or stream_info["has_zero_alpha_gs"]:
            spectrum_state = "HIDDEN_OR_SLIP_ANOMALY"
        elif page_destructive_count > 0 or has_uid:
            spectrum_state = "NO_EXTRACTABLE_TEXT"
        else:
            spectrum_state = "UNMASKED"

        pages_summary.append(
            {
                "page": p_num,
                "spectrum_state": spectrum_state,
                "fake_mask_count": page_fake_count,
                "destructive_mask_count": page_destructive_count,
                "leaked_char_count": page_leaked_chars,
                "box_over_box_count": page_box_collisions,
                "cursor_slip_count": page_cursor_slips,
                "has_uid_rebuild_tag": has_uid,
                "has_c2_font_tag": has_c2,
                "has_clipping_cutouts": stream_info["has_clipping_cutouts"],
                "stream_bytes": stream_info["total_stream_bytes"],
                "stream_fragmentation_bloat": stream_info["total_stream_bytes"] > 500_000,
                "is_cropped": is_cropped_box,
                "off_crop_word_count": len(off_crop_words),
            }
        )

    # Batch Timing vs. Manual Review Anomaly (D7)
    timing_anomalies: List[Dict[str, Any]] = []
    delta_sec = layer_b.get("creation_to_mod_seconds")
    total_pages = len(doc)
    total_masks = fake_mask_count + destructive_mask_count
    title_str = (layer_b["info"].get("title") or layer_b["xmp"].get("dc_title") or "")
    has_rev_one = bool(re.search(r"\(\d{5,12}\.1\)", title_str))

    if delta_sec is not None:
        if delta_sec < 0:
            timing_anomalies.append(
                {
                    "code": "NEGATIVE_TIMESTAMP_CAUSALITY",
                    "severity": "HIGH",
                    "delta_seconds": delta_sec,
                    "detail": f"ModifyDate precedes CreateDate by {abs(delta_sec)} seconds.",
                }
            )
        elif (total_pages >= 50 or total_masks >= 20) and delta_sec <= 120:
            timing_anomalies.append(
                {
                    "code": "AUTOMATED_BULK_ASSEMBLY_WINDOW",
                    "severity": "HIGH",
                    "delta_seconds": delta_sec,
                    "detail": (
                        f"{total_pages} page(s) containing {total_masks} visual mask(s) were created and modified "
                        f"within {delta_sec} second(s) according to the timestamps."
                    ),
                }
            )
        elif has_rev_one and delta_sec <= 5:
            timing_anomalies.append(
                {
                    "code": "INSTANT_REVISION_ONE_EXPORT",
                    "severity": "MEDIUM",
                    "delta_seconds": delta_sec,
                    "detail": (
                        f"DMS revision '.1' document exported in {delta_sec} second(s) between CreateDate and ModifyDate "
                        f"according to the metadata."
                    ),
                }
            )

    two_hand_pages = [p["page"] for p in pages_summary if p["spectrum_state"] == "TWO_HAND_MIXED"]
    is_two_hand_document = bool(
        two_hand_pages
        or (fake_mask_count > 0 and (destructive_mask_count > 0 or bool(uid_page_set)))
    )

    return {
        "page_count": total_pages,
        "total_visual_masks": total_masks,
        "fake_leaking_mask_count": fake_mask_count,
        "true_destructive_mask_count": destructive_mask_count,
        "total_leaked_chars": total_leaked_chars,
        "total_leaked_words": total_leaked_words,
        "is_two_hand_mixed_document": is_two_hand_document,
        "two_hand_mixed_pages": two_hand_pages,
        "box_over_box_collisions": box_over_box_collisions,
        "manual_cursor_slips": cursor_slips,
        "cropped_margin_leaks": cropped_margin_findings,
        "hidden_text_findings": hidden_text_findings,
        "annotation_and_uri_findings": annotation_findings,
        "timing_anomalies": timing_anomalies,
        "page_texts": page_texts,
        "pages": pages_summary,
        "masks": all_masks,
    }


# ---------------------------------------------------------------------------
# Layer G: Multi-File Case Bundle Cross-Correlation
# ---------------------------------------------------------------------------

def _extract_uuid_hex(raw_id: Optional[str]) -> Optional[str]:
    if not raw_id:
        return None
    s = re.sub(r"^(?:urn:)?uuid:", "", raw_id.strip(), flags=re.I)
    hex_only = re.sub(r"[^0-9a-fA-F]", "", s).lower()
    return hex_only if len(hex_only) >= 16 else None


def correlate_case_bundle(reports: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    if not reports:
        return {"file_count": len(reports), "alerts": [], "timeline": []}

    alerts: List[Dict[str, Any]] = []

    # 1. UUID 16-bit Session Prefix Correlation (1 / 65,536 ~= 0.001526%)
    uuid_entries: List[Tuple[str, str, str]] = []
    for rep in reports:
        fname = rep["file_name"]
        doc_id = rep["layer_b_metadata"]["xmp"].get("document_id")
        u_hex = _extract_uuid_hex(doc_id)
        if u_hex and doc_id:
            uuid_entries.append((fname, doc_id, u_hex))

    for i in range(len(uuid_entries)):
        for j in range(i + 1, len(uuid_entries)):
            f1, raw1, h1 = uuid_entries[i]
            f2, raw2, h2 = uuid_entries[j]
            if h1[:4] == h2[:4]:
                # Count exact matching hex nibbles
                match_nibbles = 0
                for c1, c2 in zip(h1, h2):
                    if c1 == c2:
                        match_nibbles += 1
                    else:
                        break
                bits = max(16, (match_nibbles // 4) * 4)
                denom = 2 ** 16
                prob_pct = round((1.0 / denom) * 100.0, 4)
                alerts.append(
                    {
                        "code": "UUID_SESSION_PREFIX_CORRELATION",
                        "severity": "HIGH",
                        "files": [f1, f2],
                        "shared_prefix": f"uuid:{h1[:4]}...",
                        "matched_hex_chars": match_nibbles,
                        "matched_bits_floor": bits,
                        "random_coincidence_probability": "1 / 65,536 (0.0015%)",
                        "probability_percent": prob_pct,
                        "detail": (
                            f"'{f1}' ({raw1}) and '{f2}' ({raw2}) share the leading 16-bit XMP DocumentID block "
                            f"'uuid:{h1[:4]}...' (uniform-random coincidence probability 1 / 65,536 = 0.0015%)."
                        ),
                    }
                )

    # 2. Shared Vulnerable x:xmptk Binary Footprint across differing /Producer tools
    xmptk_groups: Dict[str, List[Tuple[str, Optional[str]]]] = {}
    for rep in reports:
        xmptk = rep["layer_b_metadata"]["xmp"].get("xmptk")
        if xmptk:
            prod = rep["layer_b_metadata"]["info"].get("producer") or rep["layer_b_metadata"]["xmp"].get("producer")
            xmptk_groups.setdefault(xmptk, []).append((rep["file_name"], prod))

    for xmptk_val, members in xmptk_groups.items():
        if len(members) >= 2:
            distinct_producers = sorted({m[1] or "unspecified" for m in members})
            alerts.append(
                {
                    "code": "SHARED_XMP_BINARY_FOOTPRINT",
                    "severity": "HIGH" if len(distinct_producers) > 1 else "MEDIUM",
                    "files": [m[0] for m in members],
                    "xmptk": xmptk_val,
                    "producers": distinct_producers,
                    "detail": (
                        f"{len(members)} files share identical raw XMP toolkit build '{xmptk_val}' "
                        + (
                            f"despite differing /Producer headers ({', '.join(distinct_producers)})."
                            if len(distinct_producers) > 1
                            else "confirming a shared XMP runtime environment."
                        )
                    ),
                }
            )

    # 3. Unified Chronological Build Timeline & Tight Assembly Sequence
    timeline: List[Dict[str, Any]] = []
    for rep in reports:
        b = rep["layer_b_metadata"]
        c_ts = b["info"].get("creation_date") or b["xmp"].get("create_date_parsed")
        m_ts = b["info"].get("mod_date") or b["xmp"].get("modify_date_parsed")
        prod = b["info"].get("producer") or b["xmp"].get("producer") or "unknown"
        if c_ts:
            timeline.append(
                {
                    "file": rep["file_name"],
                    "event": "CreateDate",
                    "iso_utc": c_ts["iso_utc"],
                    "epoch_seconds": c_ts["epoch_seconds"],
                    "producer": prod,
                }
            )
        if m_ts:
            timeline.append(
                {
                    "file": rep["file_name"],
                    "event": "ModifyDate",
                    "iso_utc": m_ts["iso_utc"],
                    "epoch_seconds": m_ts["epoch_seconds"],
                    "producer": prod,
                }
            )

    timeline.sort(key=lambda x: (x["epoch_seconds"], x["event"]))

    for idx in range(1, len(timeline)):
        prev_ev = timeline[idx - 1]
        curr_ev = timeline[idx]
        if prev_ev["file"] != curr_ev["file"]:
            gap = curr_ev["epoch_seconds"] - prev_ev["epoch_seconds"]
            if 0 <= gap <= 1800:
                alerts.append(
                    {
                        "code": "TIGHT_CROSS_FILE_ASSEMBLY_SEQUENCE",
                        "severity": "MEDIUM",
                        "files": [prev_ev["file"], curr_ev["file"]],
                        "gap_seconds": gap,
                        "detail": (
                            f"'{curr_ev['file']}' ({curr_ev['event']}) occurred {gap} second(s) after "
                            f"'{prev_ev['file']}' ({prev_ev['event']})."
                        ),
                    }
                )

    return {
        "file_count": len(reports),
        "alerts": alerts,
        "timeline": timeline,
    }


# ---------------------------------------------------------------------------
# Master Single-File Audit Entrypoint
# ---------------------------------------------------------------------------

def collect_artifacts(layer: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for group, default_kind in (("masks", "overlay"), ("cropped_margin_leaks", "margin"),
                                ("hidden_text_findings", ""), ("annotation_and_uri_findings", ""),
                                ("manual_cursor_slips", "adjacent")):
        for item in layer[group]:
            if group == "masks" and not item["char_count"]:
                continue
            kind = default_kind or item["kind"]
            if group == "annotation_and_uri_findings":
                kind = "comment" if "comment" in item["kind"] else "uri"
            row = {"page": item["page"], "kind": kind,
                   "text": item.get("preview", item.get("fragment_preview", "")),
                   "rect": item.get("rect", item.get("word_rect")),
                   "source": item.get("source", item.get("kind", default_kind))}
            for key in ("mask_id", "gap_pt", "author", "created_at", "modified_at"):
                if key in item:
                    row[key] = item[key]
            rows.append(row)
    for n, text in enumerate(layer.get("page_texts", []), 1):
        for line in text.splitlines():
            for match in re.finditer(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?: ?(?:UTC|Z|[+-]\d{2}:?\d{2}))?(?!\d)", line):
                rows.append({"page": n, "kind": "timestamp", "text": line,
                             "timestamp_raw": match.group(), "source": "Page text", "rect": None})
    return sorted(rows, key=lambda row: row["page"])


def audit_pdf(path: Path | str, gdpr_mask: bool = False) -> Dict[str, Any]:
    pdf_path = Path(path)
    raw_bytes = pdf_path.read_bytes()
    layer_a = analyze_layer_a_binary(raw_bytes)

    doc = pymupdf.open(stream=raw_bytes, filetype="pdf")
    try:
        layer_b = analyze_layer_b_metadata(doc, raw_bytes)
        layer_c = analyze_layer_c_fonts_and_fingerprints(doc)
        layer_d = analyze_layer_d_pages(doc, layer_b, layer_c, gdpr_mask=gdpr_mask)
        signatures = pdfwitness_crypto.extract_digital_signatures(doc, raw_bytes)
        visual_signatories = pdfwitness_crypto.extract_visual_signatory_footprints(
            layer_d.get("page_texts") or [], raw_bytes
        )
        threats = pdfwitness_crypto.analyze_structural_threats(doc, raw_bytes)
        layer_b["software_inventory"] = pdfwitness_crypto.build_software_inventory(layer_b, signatures)
        layer_e = analyze_layer_e_cve_and_sdk(layer_b)
        layer_e.extend(
            pdfwitness_crypto.evaluate_extended_cves_and_threats(
                layer_b, signatures, threats, {c["rule_id"] for c in layer_e}
            )
        )
        layer_f = analyze_layer_f_opsec(layer_b, raw_bytes)
        provenance_graph = pdfwitness_crypto.build_provenance_graph(
            pdf_path.name, layer_a, layer_b, layer_d, layer_e, signatures
        )
    finally:
        doc.close()

    verdict = "CLEAN"
    if layer_d["total_leaked_chars"] > 0 or layer_d["cropped_margin_leaks"] or layer_d["hidden_text_findings"]:
        verdict = "CRITICAL_REDACTION_FAILURE"
    elif any(c["severity"] == "CRITICAL" for c in layer_e) or layer_d["manual_cursor_slips"] or layer_f:
        verdict = "HIGH_RISK_METADATA_OR_OPSEC_EXPOSURE"
    elif layer_e or layer_b["discrepancies"]:
        verdict = "ADVISORY_FINDINGS"

    return {
        "tool": "PDFWitness",
        "version": VERSION,
        "gdpr_privacy_masking": gdpr_mask,
        "file_name": pdf_path.name,
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "artifacts": collect_artifacts(layer_d),
        **({"page_texts": layer_d.pop("page_texts")} if not gdpr_mask else {}),
        "verdict": verdict,
        "summary": {
            "sha256": layer_a["sha256"],
            "page_count": layer_d["page_count"],
            "fake_leaking_masks": layer_d["fake_leaking_mask_count"],
            "true_destructive_masks": layer_d["true_destructive_mask_count"],
            "leaked_chars": layer_d["total_leaked_chars"],
            "leaked_words": layer_d["total_leaked_words"],
            "is_two_hand_mixed": layer_d["is_two_hand_mixed_document"],
            "box_over_box_collisions": len(layer_d["box_over_box_collisions"]),
            "manual_cursor_slips": len(layer_d["manual_cursor_slips"]),
            "cropped_margin_leaks": len(layer_d["cropped_margin_leaks"]),
            "hidden_text_vectors": len(layer_d["hidden_text_findings"]),
            "signature_count": len(signatures),
            "primary_signer": signatures[0]["signer_name"] if signatures else None,
            "software_count": len(layer_b.get("software_inventory") or []),
            "cve_and_eol_count": len(layer_e),
            "opsec_leak_count": len(layer_f),
            "eof_count": layer_a["eof_count"],
        },
        "layer_a_binary": layer_a,
        "layer_b_metadata": layer_b,
        "layer_c_fonts": layer_c,
        "layer_d_redactions": layer_d,
        "layer_e_cves": layer_e,
        "layer_f_opsec": layer_f,
        "digital_signatures": signatures,
        "visual_signatory_footprints": visual_signatories,
        "structural_threats": threats,
        "provenance_graph": provenance_graph,
    }


# ---------------------------------------------------------------------------
# Dual Remediation Pipelines:
#   Action A: export_unmasked_inspection_copy() - Forensic Inspection Only
#   Action B: true_destructive_redact_and_scrub() - Safe Distribution Copy
# ---------------------------------------------------------------------------

def _neutralize_stream_dark_fills(stream_text: str) -> Tuple[str, int]:
    """Neutralize opaque dark vector rectangle/path fill operators (f/F/b/B -> n/S) and reveal 3 Tr / white text."""
    replaced = 0

    # Reveal 3 Tr invisible text
    def _flip_tr(m: re.Match[str]) -> str:
        nonlocal replaced
        replaced += 1
        return "0 Tr 0.78 0.08 0.23 rg"

    out = re.sub(r"\b3\s+Tr\b", _flip_tr, stream_text)

    # Reveal near-white text fills inside BT..ET
    def _fix_bt(m: re.Match[str]) -> str:
        nonlocal replaced
        blk = m.group(0)
        blk2, n1 = re.subn(r"\b(?:0\.9[89]\d*|1(?:\.0+)?)\s+(?:0\.9[89]\d*|1(?:\.0+)?)\s+(?:0\.9[89]\d*|1(?:\.0+)?)\s+rg\b", "0.78 0.08 0.23 rg", blk)
        blk3, n2 = re.subn(r"\b(?:0\.9[89]\d*|1(?:\.0+)?)\s+g\b", "0.78 0.08 0.23 rg", blk2)
        replaced += n1 + n2
        return blk3

    out = re.sub(r"\bBT\b[\s\S]*?\bET\b", _fix_bt, out)

    token_re = re.compile(
        r"(?:\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>|/[^\s()<>[\]{}/%]+|%[^\r\n]*|\[|\]|[+-]?(?:\d+\.?\d*|\.\d+)|[A-Za-z*'\"]+|\s+)"
    )
    tokens = token_re.findall(out)
    if not tokens:
        return out, replaced

    stack: List[float] = []
    fill_lum = 0.0
    in_text = False
    has_path = False
    nums: List[float] = []

    for idx, tok in enumerate(tokens):
        if tok.isspace() or tok.startswith("%"):
            continue
        if re.match(r"^[+-]?(?:\d+\.?\d*|\.\d+)$", tok):
            nums.append(float(tok))
            if len(nums) > 8:
                nums.pop(0)
            continue
        if tok.startswith(("/", "(", "<")) or tok in ("[", "]"):
            nums.clear()
            continue

        if tok == "q":
            stack.append(fill_lum)
        elif tok == "Q":
            if stack:
                fill_lum = stack.pop()
            has_path = False
        elif tok == "BT":
            in_text = True
        elif tok == "ET":
            in_text = False
        elif tok == "g" and len(nums) >= 1:
            fill_lum = nums[-1]
        elif tok in ("rg", "sc", "scn") and len(nums) >= 3:
            fill_lum = max(nums[-3], nums[-2], nums[-1])
        elif tok == "k" and len(nums) >= 4:
            c, m, y, k = nums[-4], nums[-3], nums[-2], nums[-1]
            fill_lum = max((1.0 - c) * (1.0 - k), (1.0 - m) * (1.0 - k), (1.0 - y) * (1.0 - k))
        elif tok in ("re", "m", "l", "c", "v", "y", "h"):
            if not in_text:
                has_path = True
        elif tok in ("f", "F", "f*", "b", "B", "b*", "B*"):
            if not in_text and has_path and fill_lum <= 0.22:
                tokens[idx] = "S" if tok.lower().startswith("b") else "n"
                replaced += 1
            has_path = False
        elif tok in ("S", "s", "n"):
            has_path = False
        nums.clear()

    return "".join(tokens), replaced


def export_unmasked_inspection_copy(src_path: Path | str, out_path: Path | str) -> Dict[str, Any]:
    """Action A (Forensic Inspection Only): Neutralize opaque vector overlay masks & uncrop margins."""
    doc = pymupdf.open(str(src_path))
    streams_modified = 0
    ops_neutralized = 0
    annots_removed = 0

    try:
        visited_streams: set[int] = set()
        for p_idx in range(len(doc)):
            page = doc[p_idx]
            # Expand CropBox to full MediaBox so cropped margin text becomes visible
            mb = page.mediabox
            page.set_cropbox(mb)

            # Remove dark overlay / unapplied Redact annotations
            for annot in list(page.annots() or []):
                atype = annot.type[1] if annot.type and len(annot.type) > 1 else ""
                cols = annot.colors or {}
                afill = cols.get("fill") or cols.get("stroke")
                if atype == "Redact" or (atype in ("Square", "Highlight", "Ink", "Polygon") and _is_dark_color(afill)):
                    page.delete_annot(annot)
                    annots_removed += 1

            stream_xrefs = list(page.get_contents() or [])
            for xo in page.get_xobjects() or []:
                stream_xrefs.append(xo[0])

            for sx in stream_xrefs:
                if sx in visited_streams or sx <= 0:
                    continue
                visited_streams.add(sx)
                try:
                    raw_s = doc.xref_stream(sx)
                    if not raw_s:
                        continue
                    txt = raw_s.decode("latin1")
                    new_txt, count = _neutralize_stream_dark_fills(txt)
                    if count > 0:
                        doc.update_stream(sx, new_txt.encode("latin1"))
                        streams_modified += 1
                        ops_neutralized += count
                except Exception:
                    continue

        doc.save(str(out_path), garbage=2, deflate=True)
    finally:
        doc.close()

    return {
        "action": "UNMASKED_INSPECTION_COPY",
        "warning": "FORENSIC_INSPECTION_ONLY_CONTAINS_EXPOSED_UNDERLYING_TEXT",
        "output_path": str(out_path),
        "streams_modified": streams_modified,
        "operators_neutralized": ops_neutralized,
        "overlay_annotations_removed": annots_removed,
    }


def true_destructive_redact_and_scrub(src_path: Path | str, out_path: Path | str) -> Dict[str, Any]:
    """
    Action B (Safe Distribution Copy - Permanent Removal):
      1. Audits source PDF for every visual mask, off-CropBox margin region, and hidden white/invisible text.
      2. Converts all masks & off-CropBox regions into genuine PyMuPDF redactions and executes
         apply_redactions(images=PDF_REDACT_IMAGE_PIXELS).
      3. Purges /Info, XMP XML stream, /PieceInfo, /Thumb, and collapses %%EOF revisions (garbage=4, clean=True).
      4. Automatically re-runs audit_pdf() on the output file to certify 0 leaked characters and 0 OPSEC tags.
    """
    pre_audit = audit_pdf(src_path, gdpr_mask=True)
    masks_by_page: Dict[int, List[List[float]]] = {}
    for m in pre_audit["layer_d_redactions"]["masks"]:
        masks_by_page.setdefault(m["page"], []).append(m["rect"])

    doc = pymupdf.open(str(src_path))
    redactions_applied = 0
    try:
        for p_idx in range(len(doc)):
            page = doc[p_idx]
            p_num = p_idx + 1
            orig_crop = pymupdf.Rect(page.cropbox)
            media = pymupdf.Rect(page.mediabox)
            is_cropped = (
                abs(orig_crop.x0 - media.x0) > 1.0
                or abs(orig_crop.y0 - media.y0) > 1.0
                or abs(orig_crop.x1 - media.x1) > 1.0
                or abs(orig_crop.y1 - media.y1) > 1.0
            )
            if is_cropped:
                page.set_cropbox(media)

            vis_crop = pymupdf.Rect(
                orig_crop.x0 - media.x0,
                orig_crop.y0 - media.y0,
                orig_crop.x1 - media.x0,
                orig_crop.y1 - media.y0,
            )
            full_box = pymupdf.Rect(0, 0, media.width, media.height)
            page_redactions = 0

            # Burn every detected visual mask destructively (coordinates from audit_pdf are in MediaBox space)
            for rect_coords in masks_by_page.get(p_num, []):
                r = pymupdf.Rect(rect_coords)
                page.add_redact_annot(r, fill=(0, 0, 0))
                redactions_applied += 1
                page_redactions += 1

            # Burn any off-CropBox strips inside MediaBox so hidden margin text is physically destroyed
            if is_cropped:
                if vis_crop.y0 > full_box.y0 + 0.5:
                    page.add_redact_annot(pymupdf.Rect(full_box.x0, full_box.y0, full_box.x1, vis_crop.y0), fill=(1, 1, 1))
                    redactions_applied += 1
                    page_redactions += 1
                if vis_crop.y1 < full_box.y1 - 0.5:
                    page.add_redact_annot(pymupdf.Rect(full_box.x0, vis_crop.y1, full_box.x1, full_box.y1), fill=(1, 1, 1))
                    redactions_applied += 1
                    page_redactions += 1
                if vis_crop.x0 > full_box.x0 + 0.5:
                    page.add_redact_annot(pymupdf.Rect(full_box.x0, full_box.y0, vis_crop.x0, full_box.y1), fill=(1, 1, 1))
                    redactions_applied += 1
                    page_redactions += 1
                if vis_crop.x1 < full_box.x1 - 0.5:
                    page.add_redact_annot(pymupdf.Rect(vis_crop.x1, full_box.y0, full_box.x1, full_box.y1), fill=(1, 1, 1))
                    redactions_applied += 1
                    page_redactions += 1

            # Burn any camouflaged white-on-white or invisible spans on unshaded white paper
            inf_rect = pymupdf.Rect(-20000, -20000, 20000, 20000)
            raw_dict = page.get_text("dict", clip=inf_rect, flags=0)
            non_white_bgs: List[Tuple[float, float, float, float]] = []
            for d in page.get_drawings() or []:
                fc = d.get("fill")
                dr = d.get("rect")
                if fc is not None and dr is not None and not (len(fc) >= 3 and min(fc[:3]) >= 0.96):
                    non_white_bgs.append((float(dr.x0), float(dr.y0), float(dr.x1), float(dr.y1)))

            for blk in raw_dict.get("blocks", []):
                if blk.get("type") != 0:
                    continue
                for line in blk.get("lines", []):
                    for sp in line.get("spans", []):
                        stext = (sp.get("text") or "").strip()
                        if not stext:
                            continue
                        rgb01 = _srgb_int_to_rgb01(int(sp.get("color", 0)))
                        if rgb01[0] >= 0.98 and rgb01[1] >= 0.98 and rgb01[2] >= 0.98:
                            sb = tuple(float(v) for v in sp.get("bbox", (0, 0, 0, 0)))
                            sa = max(_rect_area(sb), 1.0)
                            if not any(_rect_overlap(sb, bg) / sa >= 0.45 for bg in non_white_bgs):
                                page.add_redact_annot(pymupdf.Rect(sb), fill=(1, 1, 1))
                                redactions_applied += 1
                                page_redactions += 1

            # Delete comment/overlay annotations other than our queued Redact annotations
            for annot in list(page.annots() or []):
                atype = annot.type[1] if annot.type and len(annot.type) > 1 else ""
                if atype != "Redact":
                    page.delete_annot(annot)

            if page_redactions > 0:
                img_mode = getattr(pymupdf, "PDF_REDACT_IMAGE_PIXELS", 2)
                page.apply_redactions(images=img_mode)

            # Purge any raw `3 Tr` invisible text blocks or `/ca 0` zero-opacity operators from streams
            stream_xrefs = list(page.get_contents() or []) + [xo[0] for xo in (page.get_xobjects() or [])]
            for sx in stream_xrefs:
                if sx <= 0:
                    continue
                try:
                    sb = doc.xref_stream(sx)
                    if not sb:
                        continue
                    st = sb.decode("latin1")
                    st_new, n_tr = re.subn(r"\bBT\b(?:(?!\bET\b)[\s\S])*?\b3\s+Tr\b[\s\S]*?\bET\b", "", st)
                    if n_tr > 0:
                        doc.update_stream(sx, st_new.encode("latin1"))
                        redactions_applied += n_tr
                except Exception:
                    pass

            if is_cropped:
                page.set_cropbox(orig_crop)

            # Remove page-level /PieceInfo, /Thumb, /UID
            for key in ("PieceInfo", "Thumb", "UID"):
                try:
                    doc.xref_set_key(page.xref, key, "null")
                except Exception:
                    pass

        # Strip /Info and raw XMP catalog metadata completely
        doc.set_metadata({})
        try:
            doc.del_xml_metadata()
        except Exception:
            pass
        try:
            cat_xref = doc.pdf_catalog()
            for key in ("Metadata", "PieceInfo"):
                doc.xref_set_key(cat_xref, key, "null")
        except Exception:
            pass

        doc.save(str(out_path), garbage=4, clean=True, deflate=True)
    finally:
        doc.close()

    # Post-remediation self-verification audit
    verification = audit_pdf(out_path, gdpr_mask=True)
    verified_zero_leaks = (
        verification["summary"]["leaked_chars"] == 0
        and verification["summary"]["cropped_margin_leaks"] == 0
        and verification["summary"]["hidden_text_vectors"] == 0
        and verification["summary"]["opsec_leak_count"] == 0
    )
    if not verified_zero_leaks:
        raise RuntimeError(
            f"Post-redaction verification failed on '{out_path}': "
            f"leaked_chars={verification['summary']['leaked_chars']}, "
            f"opsec_leaks={verification['summary']['opsec_leak_count']}"
        )

    return {
        "action": "TRUE_DESTRUCTIVE_REDACT_AND_SCRUB",
        "output_path": str(out_path),
        "output_sha256": verification["summary"]["sha256"],
        "redaction_regions_burned": redactions_applied,
        "verified_zero_leaked_chars": verification["summary"]["leaked_chars"] == 0,
        "verified_zero_opsec_tags": verification["summary"]["opsec_leak_count"] == 0,
        "post_audit_summary": verification["summary"],
    }


# ---------------------------------------------------------------------------
# CLI Interface
# ---------------------------------------------------------------------------

def _collect_pdf_targets(inputs: Sequence[str]) -> List[Path]:
    targets: List[Path] = []
    for raw in inputs:
        p = Path(raw)
        if p.is_dir():
            targets.extend(sorted(p.rglob("*.pdf")))
        elif p.is_file():
            targets.append(p)
        else:
            raise FileNotFoundError(f"Input path not found: {raw}")
    return targets


def _evaluate_policy_failure(reports: Sequence[Dict[str, Any]], policy: str) -> bool:
    if policy == "none":
        return False
    for rep in reports:
        s = rep["summary"]
        has_leak = (
            s["leaked_chars"] > 0
            or s["cropped_margin_leaks"] > 0
            or s["hidden_text_vectors"] > 0
        )
        has_cve = s["cve_and_eol_count"] > 0
        has_opsec = s["opsec_leak_count"] > 0
        has_slip = s["manual_cursor_slips"] > 0
        if policy == "leaks" and has_leak:
            return True
        if policy == "cve" and (has_leak or has_cve):
            return True
        if policy == "opsec" and (has_leak or has_opsec):
            return True
        if policy == "any" and (has_leak or has_cve or has_opsec or has_slip):
            return True
    return False


def render_text_report(reports: Sequence[Dict[str, Any]]) -> str:
    lines = []
    for rep in reports:
        meta = rep["layer_b_metadata"]
        info, xmp = meta["info"], meta["xmp"]
        lines.extend([rep["file_name"], "SHA-256  " + rep["summary"]["sha256"],
                      "Created  " + (info["creation_date_raw"] or xmp.get("create_date") or "—"),
                      "Modified  " + (info["mod_date_raw"] or xmp.get("modify_date") or "—"),
                      "Audited  " + rep["audited_at_utc"], ""])
        for item in rep["artifacts"]:
            parts = [f"Page {item['page']}", item["kind"], item["source"]]
            parts.extend(str(item[k]) for k in ("mask_id", "author", "created_at", "modified_at", "rect") if item.get(k))
            lines.extend([" · ".join(parts), item["text"], ""])
        for n, text in enumerate(rep.get("page_texts", []), 1):
            lines.extend([f"—— Page {n} ——", text, ""])
    return "\n".join(lines)


def _print_human_summary(bundle_payload: Dict[str, Any]) -> None:
    print(f"PDFWitness v{VERSION} · Offline Forensic Audit (GDPR Masking: {'ON' if bundle_payload['gdpr_privacy_masking'] else 'OFF'})")
    print("=" * 86)
    for rep in bundle_payload["files"]:
        s = rep["summary"]
        print(f"File       : {rep['file_name']}  [{rep['verdict']}]")
        print(f"SHA-256    : {s['sha256']}")
        print(
            f"Pages/EOF  : {s['page_count']} page(s) · %%EOF={s['eof_count']} · "
            f"Two-Hand Mixed={'YES' if s['is_two_hand_mixed'] else 'NO'}"
        )
        print(
            f"Masks      : Fake Leaking={s['fake_leaking_masks']} ({s['leaked_chars']} chars / {s['leaked_words']} words) · "
            f"No extractable text={s['true_destructive_masks']} · Box-over-Box={s['box_over_box_collisions']} · "
            f"Cursor Slips={s['manual_cursor_slips']}"
        )
        meta = rep["layer_b_metadata"]
        delta = meta["creation_to_mod_seconds"]
        delta_label = f"{delta}s" if delta is not None else "—"
        print(f"Dates      : {meta['info']['creation_date_raw'] or meta['xmp'].get('create_date') or '—'} → "
              f"{meta['info']['mod_date_raw'] or meta['xmp'].get('modify_date') or '—'} · "
              f"delta={delta_label} · audited={rep['audited_at_utc']}")
        sw_inv = meta.get("software_inventory") or []
        if sw_inv:
            print("Software   : " + " | ".join(f"{x['role']}={x['name']}" for x in sw_inv[:6]))
        for sg in rep.get("digital_signatures") or []:
            qes_tag = " [eIDAS QES]" if sg.get("is_eidas_qualified") else ""
            print(
                f"Signature  : #{sg['index']} {sg['signer_name']}{qes_tag} · CA={sg.get('issuer_cn') or '—'} · "
                f"App={sg.get('signing_software') or sg.get('filter') or '—'} · {sg['digest_status']}"
            )
        pg = rep.get("provenance_graph") or {}
        if pg.get("nodes"):
            print("Provenance : " + " -> ".join(f"[{n['stage']}: {n['title']}]" for n in pg["nodes"]))
        for item in rep["artifacts"]:
            print(f"Page {item['page']} · {item['kind']} · {item['text']!r}")
        if rep["layer_e_cves"]:
            for c in rep["layer_e_cves"]:
                cves = ", ".join(c["cves"]) if c["cves"] else "Policy/EOL"
                print(f"CVE/SDK    : [{c['severity']} · {c['classification']}] {c['component']} ({cves})")
        if rep["layer_f_opsec"]:
            for op in rep["layer_f_opsec"]:
                print(f"OPSEC/DMS  : [{op['severity']}] {op['kind']} -> {op['value']}")
        print("-" * 86)

    corr = bundle_payload.get("bundle_correlation")
    if corr and corr.get("alerts"):
        print("Multi-File Bundle Cross-Correlation Alerts:")
        for al in corr["alerts"]:
            print(f"  * [{al['severity']}] {al['code']}: {al['detail']}")
        print("-" * 86)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pdfwitness",
        description="PDFWitness - Offline Universal PDF Artifact, Metadata & Redaction Forensics Suite",
    )
    parser.add_argument("inputs", nargs="+", help="One or more PDF files or directories to audit")
    parser.add_argument("--json", dest="json_out", help="Write deterministic JSON forensic report to path")
    parser.add_argument("--stdout-json", action="store_true", help="Emit deterministic JSON report directly to stdout")
    parser.add_argument(
        "--unmask",
        dest="unmask_out",
        help="Action A (Forensic Inspection Only): export unmasked copy exposing underlying glyphs",
    )
    parser.add_argument(
        "--true-redact",
        dest="true_redact_out",
        help="Action B (Safe Distribution Copy): destructively burn all masks, scrub XMP/Info, and self-verify 0 leaks",
    )
    parser.add_argument("--carve-revisions", dest="carve_dir", help="Carve prior %%EOF revisions into directory")
    parser.add_argument("-e", "--extract-txt", metavar="PATH", help="Export page text and findings")
    parser.add_argument("--mask-previews", action=argparse.BooleanOptionalAction, default=False,
                        help="Shorten previews and omit page text in reports")
    parser.add_argument(
        "--fail-on",
        choices=("leaks", "any", "cve", "opsec", "none"),
        default="leaks",
        help="CI exit-code policy gate (returns exit code 2 when triggered; default: leaks)",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    gdpr_mask = args.mask_previews

    try:
        targets = _collect_pdf_targets(args.inputs)
        if not targets:
            print("No PDF files found in input path(s).", file=sys.stderr)
            return EXIT_RUNTIME_ERROR

        reports = [audit_pdf(t, gdpr_mask=gdpr_mask) for t in targets]
        correlation = correlate_case_bundle(reports)

        remediation_results: List[Dict[str, Any]] = []
        if args.unmask_out:
            if len(targets) != 1:
                raise ValueError("--unmask requires a single input PDF.")
            remediation_results.append(export_unmasked_inspection_copy(targets[0], args.unmask_out))

        if args.true_redact_out:
            if len(targets) != 1:
                raise ValueError("--true-redact requires a single input PDF.")
            remediation_results.append(true_destructive_redact_and_scrub(targets[0], args.true_redact_out))

        if args.carve_dir:
            out_d = Path(args.carve_dir)
            for t in targets:
                carved = carve_eof_revisions(t.read_bytes(), out_d, t.stem)
                remediation_results.append({"action": "CARVE_REVISIONS", "source": t.name, "carved": [str(c) for c in carved]})

        payload: Dict[str, Any] = {
            "tool": "PDFWitness",
            "version": VERSION,
            "gdpr_privacy_masking": gdpr_mask,
            "file_count": len(reports),
            "files": reports,
            "bundle_correlation": correlation,
        }
        if remediation_results:
            payload["remediation"] = remediation_results

        for output in (args.extract_txt, args.json_out):
            if output and Path(output).resolve() in {t.resolve() for t in targets}:
                raise ValueError("Report output must differ from the source PDF")
        if args.extract_txt:
            dest = Path(args.extract_txt)
            dest.write_text(render_text_report(reports), encoding="utf-8")

        if args.json_out:
            Path(args.json_out).write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

        if args.stdout_json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            _print_human_summary(payload)
            for rem in remediation_results:
                print(f"Remediation: {rem['action']} -> {rem.get('output_path', rem.get('carved'))}")

        if _evaluate_policy_failure(reports, args.fail_on):
            return EXIT_POLICY_FAILURE
        return EXIT_OK

    except Exception as exc:
        print(f"PDFWitness error: {exc}", file=sys.stderr)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    sys.exit(main())
