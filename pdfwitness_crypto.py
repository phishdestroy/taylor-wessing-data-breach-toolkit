#!/usr/bin/env python3
"""
PDFWitness v2.0 Pure-Python ASN.1 DER/BER PKCS#7/CMS/X.509/eIDAS Signature,
Structural Threat Surface, Extended 25+ Engine CVE & Provenance Graph Module.
Zero third-party dependencies beyond Python stdlib & PyMuPDF.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

OID_NAMES: Dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.4": "SN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "2.5.4.42": "GN",
    "2.5.4.65": "pseudonym",
    "2.5.4.97": "organizationIdentifier",
    "1.2.840.113549.1.9.1": "email",
    "1.2.840.113549.1.7.2": "signedData",
    "1.2.840.113549.1.9.4": "messageDigest",
    "1.2.840.113549.1.9.5": "signingTime",
    "1.2.840.113549.1.9.16.1.4": "id-ct-TSTInfo",
    "1.2.840.113549.1.9.16.2.14": "id-aa-signatureTimeStampToken",
    "1.3.14.3.2.26": "SHA-1",
    "1.2.840.113549.2.5": "MD5",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.4": "MD5-RSA",
    "1.2.840.113549.1.1.5": "SHA1-RSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "SHA256-RSA",
    "1.2.840.113549.1.1.12": "SHA384-RSA",
    "1.2.840.113549.1.1.13": "SHA512-RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10045.4.3.2": "SHA256-ECDSA",
    "1.2.840.10045.4.3.3": "SHA384-ECDSA",
    "1.2.840.10045.4.3.4": "SHA512-ECDSA",
    "0.4.0.1862.1.1": "eIDAS-QcCompliance",
    "0.4.0.1862.1.4": "eIDAS-QcSSCD",
    "0.4.0.1862.1.6.1": "eIDAS-QES-esign",
    "0.4.0.1862.1.6.2": "eIDAS-QSeal-eseal",
}


def decode_pdf_string_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace").replace("\x00", "").strip()
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace").replace("\x00", "").strip()
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace").replace("\x00", "").strip()
    try:
        return raw.decode("utf-8").replace("\x00", "").strip()
    except UnicodeDecodeError:
        return raw.decode("latin1", errors="replace").replace("\x00", "").strip()


def decode_pdf_literal(lit: str) -> str:
    out = bytearray()
    i = 0
    n = len(lit)
    while i < n:
        ch = lit[i]
        if ch == "\\" and i + 1 < n:
            i += 1
            nxt = lit[i]
            if "0" <= nxt <= "7":
                oct_s = nxt
                for _ in range(2):
                    if i + 1 < n and "0" <= lit[i + 1] <= "7":
                        i += 1
                        oct_s += lit[i]
                    else:
                        break
                out.append(int(oct_s, 8) & 0xFF)
            elif nxt == "n":
                out.append(10)
            elif nxt == "r":
                out.append(13)
            elif nxt == "t":
                out.append(9)
            elif nxt in ("\r", "\n"):
                if nxt == "\r" and i + 1 < n and lit[i + 1] == "\n":
                    i += 1
            else:
                out.append(ord(nxt) & 0xFF)
        else:
            out.append(ord(ch) & 0xFF)
        i += 1
    return decode_pdf_string_bytes(bytes(out))


def parse_asn1(data: bytes, offset: int = 0, limit: Optional[int] = None, depth: int = 0) -> Optional[Dict[str, Any]]:
    if limit is None:
        limit = len(data)
    if depth > 48 or offset < 0 or offset >= limit:
        return None
    start = offset
    tag_byte = data[offset]
    offset += 1
    tag_class = (tag_byte >> 6) & 0x03
    constructed = bool(tag_byte & 0x20)
    tag_num = tag_byte & 0x1F
    if tag_num == 0x1F:
        tag_num = 0
        for _ in range(6):
            if offset >= limit:
                return None
            b = data[offset]
            offset += 1
            tag_num = (tag_num << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                break
    if offset >= limit:
        return None
    len_byte = data[offset]
    offset += 1
    indefinite = len_byte == 0x80
    length = 0
    if not indefinite:
        if (len_byte & 0x80) == 0:
            length = len_byte
        else:
            num_b = len_byte & 0x7F
            if num_b > 4 or offset + num_b > limit:
                return None
            for _ in range(num_b):
                length = (length << 8) | data[offset]
                offset += 1

    c_start = offset
    c_end = limit if indefinite else min(limit, c_start + length)
    t_end = c_end
    children: List[Dict[str, Any]] = []
    if constructed:
        cur = c_start
        while cur < c_end:
            if indefinite and cur + 1 < limit and data[cur] == 0 and data[cur + 1] == 0:
                c_end = cur
                t_end = cur + 2
                break
            ch = parse_asn1(data, cur, c_end, depth + 1)
            if not ch or ch["end"] <= cur:
                break
            children.append(ch)
            cur = ch["end"]
        if indefinite and t_end == limit:
            t_end = cur

    return {
        "tag_class": tag_class,
        "constructed": constructed,
        "tag_num": tag_num,
        "start": start,
        "end": t_end,
        "bytes": data[c_start:c_end],
        "raw": data[start:t_end],
        "children": children,
    }


def decode_oid(b: bytes) -> str:
    if not b:
        return ""
    parts = [b[0] // 40, b[0] % 40]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if (byte & 0x80) == 0:
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def decode_asn1_string(node: Dict[str, Any]) -> str:
    b = node["bytes"]
    if node["tag_class"] == 0:
        tn = node["tag_num"]
        if tn == 0x0C:
            return b.decode("utf-8", errors="replace").strip()
        if tn == 0x1E:
            return b.decode("utf-16-be", errors="replace").strip()
        if tn == 0x1C:
            return b.decode("utf-32-be", errors="replace").strip()
    try:
        return b.decode("utf-8").strip()
    except UnicodeDecodeError:
        return b.decode("latin1", errors="replace").strip()


def decode_asn1_time(node: Dict[str, Any]) -> Optional[str]:
    s = node["bytes"].decode("ascii", errors="ignore").strip()
    if node["tag_num"] == 0x17:
        m = re.match(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z?$", s)
        if m:
            yy = int(m.group(1))
            yr = 1900 + yy if yy >= 50 else 2000 + yy
            return f"{yr}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6) or '00'}Z"
    elif node["tag_num"] == 0x18:
        m = re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z?$", s)
        if m:
            return f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6) or '00'}Z"
    return s or None


def get_octet_bytes(node: Dict[str, Any]) -> bytes:
    if not node["constructed"]:
        return node["bytes"]
    out = bytearray()
    def walk(n: Dict[str, Any]) -> None:
        if not n["constructed"] and n["tag_class"] == 0 and n["tag_num"] == 4:
            out.extend(n["bytes"])
        else:
            for c in n["children"]:
                walk(c)
    walk(node)
    return bytes(out)


def parse_dn(seq_node: Dict[str, Any]) -> Tuple[Dict[str, str], str]:
    attrs: Dict[str, str] = {}
    parts: List[str] = []
    for rdn in seq_node.get("children", []):
        for atv in rdn.get("children", []):
            ch = atv.get("children", [])
            if len(ch) < 2:
                continue
            oid = decode_oid(ch[0]["bytes"])
            k = OID_NAMES.get(oid, oid)
            v = decode_asn1_string(ch[1])
            if v:
                attrs.setdefault(k, v)
                parts.append(f"{k}={v}")
    return attrs, ", ".join(parts)


def parse_x509_cert(node: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if node["tag_class"] != 0 or node["tag_num"] != 0x10 or len(node["children"]) < 2:
        return None
    tbs = node["children"][0]
    kids = tbs.get("children", [])
    if len(kids) < 6:
        return None
    idx = 1 if (kids[0]["tag_class"] == 2 and kids[0]["tag_num"] == 0) else 0
    serial_hex = kids[idx]["bytes"].hex().upper()
    sig_alg_oid = decode_oid(kids[idx + 1]["children"][0]["bytes"]) if kids[idx + 1]["children"] else ""
    issuer_attrs, issuer_dn = parse_dn(kids[idx + 2])
    val_kids = kids[idx + 3].get("children", [])
    not_before = decode_asn1_time(val_kids[0]) if len(val_kids) >= 1 else None
    not_after = decode_asn1_time(val_kids[1]) if len(val_kids) >= 2 else None
    subj_attrs, subj_dn = parse_dn(kids[idx + 4])

    is_ca = False
    is_tsa = False
    qc_flags: List[str] = []
    roles: List[str] = []

    for ext_wrap in kids[idx + 6:]:
        if ext_wrap["tag_class"] == 2 and ext_wrap["tag_num"] == 3 and ext_wrap["children"]:
            for ext in ext_wrap["children"][0].get("children", []):
                ek = ext.get("children", [])
                if len(ek) < 2:
                    continue
                eoid = decode_oid(ek[0]["bytes"])
                eb = get_octet_bytes(ek[-1])
                if eoid == "2.5.29.19":
                    bc = parse_asn1(eb)
                    if bc and bc["children"] and bc["children"][0]["tag_num"] == 1 and bc["children"][0]["bytes"] != b"\x00":
                        is_ca = True
                elif eoid == "2.5.29.37":
                    eku = parse_asn1(eb)
                    if eku:
                        for u in eku["children"]:
                            if decode_oid(u["bytes"]) == "1.3.6.1.5.5.7.3.8":
                                is_tsa = True
                elif eoid == "1.3.6.1.5.5.7.1.3":
                    qcs = parse_asn1(eb)
                    def walk_qc(n: Optional[Dict[str, Any]]) -> None:
                        if not n:
                            return
                        if n["tag_class"] == 0 and n["tag_num"] == 6:
                            lbl = OID_NAMES.get(decode_oid(n["bytes"]))
                            if lbl and lbl not in qc_flags:
                                qc_flags.append(lbl)
                        for c in n["children"]:
                            walk_qc(c)
                    walk_qc(qcs)
                elif eoid == "1.3.36.8.3.3":
                    adm = parse_asn1(eb)
                    def walk_adm(n: Optional[Dict[str, Any]]) -> None:
                        if not n:
                            return
                        if n["tag_class"] == 0 and n["tag_num"] in (0x0C, 0x13, 0x16, 0x1E):
                            txt = decode_asn1_string(n)
                            if len(txt) >= 3 and txt not in roles:
                                roles.append(txt)
                        for c in n["children"]:
                            walk_adm(c)
                    walk_adm(adm)

    full_name = (
        subj_attrs.get("CN")
        or " ".join(filter(None, [subj_attrs.get("title"), subj_attrs.get("GN"), subj_attrs.get("SN")]))
        or subj_attrs.get("pseudonym")
        or subj_attrs.get("O")
        or subj_dn
    )
    return {
        "full_name": full_name,
        "organization": subj_attrs.get("O"),
        "country": subj_attrs.get("C"),
        "subject_dn": subj_dn,
        "issuer_cn": issuer_attrs.get("CN") or issuer_attrs.get("O"),
        "issuer_org": issuer_attrs.get("O"),
        "issuer_dn": issuer_dn,
        "cert_serial_hex": serial_hex,
        "cert_fingerprint_sha256": hashlib.sha256(node["raw"]).hexdigest(),
        "not_before": not_before,
        "not_after": not_after,
        "signature_algorithm": OID_NAMES.get(sig_alg_oid, sig_alg_oid),
        "is_ca": is_ca,
        "is_tsa": is_tsa,
        "is_eidas_qualified": any(f in qc_flags for f in ("eIDAS-QcCompliance", "eIDAS-QES-esign", "eIDAS-QSeal-eseal")),
        "is_eidas_qscd": "eIDAS-QcSSCD" in qc_flags,
        "qc_flags": qc_flags,
        "professional_roles": roles,
    }


def parse_cms_signed_data(der: bytes) -> Optional[Dict[str, Any]]:
    root = parse_asn1(der)
    if not root or len(root["children"]) < 2:
        return None
    sd = root
    if root["children"][0]["tag_num"] == 6 and decode_oid(root["children"][0]["bytes"]) == "1.2.840.113549.1.7.2":
        if root["children"][1]["children"]:
            sd = root["children"][1]["children"][0]
    kids = sd.get("children", [])
    if len(kids) < 3:
        return None

    certs: List[Dict[str, Any]] = []
    digest_algs: List[str] = []
    signer_serial: Optional[str] = None
    signer_digest_alg: Optional[str] = None
    msg_digest_hex: Optional[str] = None
    signing_time: Optional[str] = None
    tsa_time: Optional[str] = None

    for alg in kids[1].get("children", []):
        if alg["children"]:
            oid = decode_oid(alg["children"][0]["bytes"])
            digest_algs.append(OID_NAMES.get(oid, oid))

    for ch in kids[3:]:
        if ch["tag_class"] == 2 and ch["tag_num"] == 0:
            for cn in ch["children"]:
                pc = parse_x509_cert(cn)
                if pc:
                    certs.append(pc)
        elif ch["tag_class"] == 0 and ch["tag_num"] == 0x11 and ch["children"]:
            si = ch["children"][0]
            sk = si.get("children", [])
            if len(sk) >= 4:
                sid = sk[1]
                if sid["tag_class"] == 0 and sid["tag_num"] == 0x10 and len(sid["children"]) >= 2:
                    signer_serial = sid["children"][1]["bytes"].hex().upper()
                if sk[2]["children"]:
                    oid = decode_oid(sk[2]["children"][0]["bytes"])
                    signer_digest_alg = OID_NAMES.get(oid, oid)
                for ag in sk[3:]:
                    if ag["tag_class"] == 2 and ag["tag_num"] == 0:
                        for attr in ag["children"]:
                            ak = attr.get("children", [])
                            if len(ak) >= 2 and ak[1]["children"]:
                                aoid = decode_oid(ak[0]["bytes"])
                                fv = ak[1]["children"][0]
                                if aoid == "1.2.840.113549.1.9.4":
                                    msg_digest_hex = get_octet_bytes(fv).hex().lower()
                                elif aoid == "1.2.840.113549.1.9.5":
                                    signing_time = decode_asn1_time(fv)
                    elif ag["tag_class"] == 2 and ag["tag_num"] == 1:
                        for attr in ag["children"]:
                            ak = attr.get("children", [])
                            if len(ak) >= 2 and decode_oid(ak[0]["bytes"]) == "1.2.840.113549.1.9.16.2.14":
                                # Extract GeneralizedTime from embedded TSTInfo
                                m_gt = re.search(rb"(20\d{12}(?:\.\d+)?Z)", ak[1]["raw"])
                                if m_gt:
                                    gt = m_gt.group(1).decode("ascii")
                                    tsa_time = f"{gt[:4]}-{gt[4:6]}-{gt[6:8]}T{gt[8:10]}:{gt[10:12]}:{gt[12:14]}Z"

    signer_cert = next((c for c in certs if signer_serial and c["cert_serial_hex"] == signer_serial), None)
    if not signer_cert:
        signer_cert = next((c for c in certs if not c["is_ca"] and not c["is_tsa"]), None) or (certs[0] if certs else None)

    return {
        "certificates": certs,
        "signer_cert": signer_cert,
        "digest_algorithm": signer_digest_alg or (digest_algs[0] if digest_algs else "SHA-256"),
        "message_digest_hex": msg_digest_hex,
        "signing_time_cms": signing_time,
        "tsa_time": tsa_time,
    }


def _extract_dict_field(chunk: str, key: str) -> str:
    lm = re.search(rf"/{key}\s*\(((?:\\.|[^\\()])*)\)", chunk)
    if lm:
        return decode_pdf_literal(lm.group(1))
    hm = re.search(rf"/{key}\s*<([0-9A-Fa-f\s]{{2,2000}})>", chunk)
    if hm:
        try:
            return decode_pdf_string_bytes(bytes.fromhex(re.sub(r"\s+", "", hm.group(1))))
        except ValueError:
            return ""
    return ""


def extract_digital_signatures(doc: Any, raw_bytes: bytes) -> List[Dict[str, Any]]:
    latin1 = raw_bytes.decode("latin1", errors="ignore")
    results: List[Dict[str, Any]] = []
    seen_br: set[Tuple[int, int, int, int]] = set()

    candidates: List[Tuple[str, Optional[Tuple[int, int, int, int]]]] = []
    for m in re.finditer(r"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", latin1):
        br = (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))
        if br not in seen_br:
            seen_br.add(br)
            win = latin1[max(0, m.start() - 2048):min(len(latin1), m.end() + 2048)]
            candidates.append((win, br))

    # Also check PyMuPDF xrefs (catches signatures compressed inside /ObjStm)
    try:
        for xref in range(1, min(doc.xref_length(), 10000)):
            obj_s = doc.xref_object(xref, compressed=False)
            if "/ByteRange" not in obj_s:
                continue
            bm = re.search(r"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", obj_s)
            if bm:
                br = (int(bm.group(1)), int(bm.group(2)), int(bm.group(3)), int(bm.group(4)))
                if br not in seen_br:
                    seen_br.add(br)
                    candidates.append((obj_s, br))
    except Exception:
        pass

    for idx, (win, br) in enumerate(candidates, 1):
        if not br:
            continue
        b0, l0, b1, l1 = br
        contents_hex = ""
        gs, ge = b0 + l0, b1
        if 0 < gs < ge <= len(raw_bytes) and (ge - gs) <= 1048576:
            hm = re.search(r"<([0-9A-Fa-f\s]+)>", latin1[gs:ge])
            if hm:
                contents_hex = re.sub(r"\s+", "", hm.group(1))

        cms = None
        if len(contents_hex) >= 32:
            if len(contents_hex) % 2 == 1:
                contents_hex = contents_hex[:-1]
            try:
                der = bytes.fromhex(contents_hex).rstrip(b"\x00")
                cms = parse_cms_signed_data(der)
            except Exception:
                cms = None

        sc = cms["signer_cert"] if cms else None
        digest_alg = (cms["digest_algorithm"] if cms else "SHA-256") or "SHA-256"
        covers_all = False
        unsigned_tail = 0
        digest_status = "UNVERIFIED"
        trailing_cls = None
        computed_hex = None

        if b0 >= 0 and l0 > 0 and b1 >= b0 + l0 and l1 > 0 and (b1 + l1) <= len(raw_bytes):
            unsigned_tail = max(0, len(raw_bytes) - (b1 + l1))
            covers_all = unsigned_tail == 0 and b0 == 0
            if cms and cms.get("message_digest_hex"):
                alg_map = {"SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384, "SHA-512": hashlib.sha512, "SHA-1": hashlib.sha1}
                hfn = alg_map.get(digest_alg)
                if hfn:
                    computed_hex = hfn(raw_bytes[b0:b0 + l0] + raw_bytes[b1:b1 + l1]).hexdigest().lower()
                    if computed_hex == cms["message_digest_hex"]:
                        digest_status = "DIGEST_MATCH_FULL_FILE" if covers_all else "DIGEST_MATCH_WITH_TRAILING_BYTES"
                    else:
                        digest_status = "DIGEST_MISMATCH_TAMPERED"
            else:
                digest_status = "BYTERANGE_FULL_NO_DIGEST_ATTR" if covers_all else "BYTERANGE_PARTIAL_TRAILING_BYTES"
            if unsigned_tail > 0:
                tail_s = latin1[b1 + l1:]
                has_page = bool(re.search(r"/Type\s*/Page\b|/Contents\b|/Annot\b", tail_s))
                if re.search(r"/Type\s*/(?:Sig|DocTimeStamp)\b|/ByteRange\b", tail_s) and not has_page:
                    trailing_cls = "SUBSEQUENT_SIGNATURE_OR_TIMESTAMP"
                elif re.search(r"/DSS\b|/VRI\b|/OCSPs\b|/CRLs\b", tail_s) and not has_page:
                    trailing_cls = "LTV_DSS_VALIDATION_UPDATE"
                else:
                    trailing_cls = "SUSPICIOUS_POST_SIGNATURE_MODIFICATION"
        else:
            digest_status = "INVALID_BYTERANGE_BOUNDS"

        sub_m = re.search(r"/SubFilter\s*/([^\s/<>()[\]]+)", win)
        fil_m = re.search(r"/Filter\s*/([^\s/<>()[\]]+)", win)
        app_m = re.search(r"/Prop_Build[\s\S]{0,600}/App\s*<<([\s\S]{0,300})>>", win)
        signing_sw = None
        if app_m:
            an = re.search(r"/Name\s*/([^\s/<>()[\]]+)", app_m.group(1))
            ar = re.search(r"/REx\s*\(([^)]{1,80})\)", app_m.group(1))
            signing_sw = " ".join(filter(None, [an.group(1) if an else None, decode_pdf_literal(ar.group(1)) if ar else None])) or None

        dict_name = _extract_dict_field(win, "Name")
        signer_name = (sc["full_name"] if sc else None) or dict_name or "Unknown Signer"

        results.append({
            "index": idx,
            "signer_name": signer_name,
            "dict_name": dict_name or None,
            "organization": sc["organization"] if sc else None,
            "country": sc["country"] if sc else None,
            "subject_dn": sc["subject_dn"] if sc else None,
            "issuer_cn": sc["issuer_cn"] if sc else None,
            "issuer_org": sc["issuer_org"] if sc else None,
            "cert_serial_hex": sc["cert_serial_hex"] if sc else None,
            "cert_fingerprint_sha256": sc["cert_fingerprint_sha256"] if sc else None,
            "cert_not_before": sc["not_before"] if sc else None,
            "cert_not_after": sc["not_after"] if sc else None,
            "signature_algorithm": sc["signature_algorithm"] if sc else None,
            "digest_algorithm": digest_alg,
            "is_eidas_qualified": bool(sc and sc["is_eidas_qualified"]),
            "is_eidas_qscd": bool(sc and sc["is_eidas_qscd"]),
            "qc_flags": sc["qc_flags"] if sc else [],
            "professional_roles": sc["professional_roles"] if sc else [],
            "filter": fil_m.group(1) if fil_m else None,
            "subfilter": sub_m.group(1) if sub_m else None,
            "reason": _extract_dict_field(win, "Reason") or None,
            "location": _extract_dict_field(win, "Location") or None,
            "signing_time_dict": _extract_dict_field(win, "M") or None,
            "signing_time_cms": cms["signing_time_cms"] if cms else None,
            "tsa_time": cms["tsa_time"] if cms else None,
            "signing_software": signing_sw,
            "byte_range": list(br),
            "covers_entire_file": covers_all,
            "unsigned_trailing_bytes": unsigned_tail,
            "trailing_classification": trailing_cls,
            "digest_status": digest_status,
            "expected_digest_hex": cms["message_digest_hex"] if cms else None,
            "computed_digest_hex": computed_hex,
        })

    return results


def analyze_structural_threats(doc: Any, raw_bytes: bytes) -> Dict[str, Any]:
    latin1 = raw_bytes.decode("latin1", errors="ignore")
    cnt = lambda pat: len(re.findall(pat, latin1))
    active = {
        "javascript": cnt(r"/(?:JS|JavaScript)\b"),
        "open_action": cnt(r"/OpenAction\b"),
        "additional_actions": cnt(r"/AA\b"),
        "launch_action": cnt(r"/Launch\b"),
        "submit_form": cnt(r"/SubmitForm\b"),
        "goto_remote": cnt(r"/GoTo(?:R|E)\b"),
        "uri_actions": cnt(r"/URI\b"),
        "acroform": cnt(r"/AcroForm\b"),
        "xfa_forms": cnt(r"/XFA\b"),
        "embedded_files_count": cnt(r"/EmbeddedFiles\b") + cnt(r"/EF\s*<<"),
        "rich_media_3d": cnt(r"/(?:RichMedia|U3D|PRC)\b"),
        "jbig2_streams": cnt(r"/JBIG2Decode\b"),
        "jpx_streams": cnt(r"/JPXDecode\b"),
        "dct_jpeg_streams": cnt(r"/DCTDecode\b"),
        "ccitt_fax_streams": cnt(r"/CCITTFaxDecode\b"),
        "encrypted": cnt(r"/Encrypt\b"),
    }
    urls = sorted({
        u.rstrip(")>.,;'\"\\]")
        for u in re.findall(r"https?://[^\s<>()\"'\\]{5,180}", latin1)
        if not re.search(r"ns\.adobe\.com|www\.w3\.org|purl\.org|www\.aiim\.org|ns\.useplus\.org|iptc\.org", u, re.I)
    })[:40]
    uncs = sorted({
        u.rstrip(")>.,;'\"\\]")
        for u in re.findall(r"\\\\[A-Za-z0-9._-]{2,48}\\[A-Za-z0-9$._-]{2,48}(?:\\[^\s<>()\"'\x00-\x1f]{1,100})?", latin1)
    })[:20]
    js_snippets = [decode_pdf_literal(m)[:300] for m in re.findall(r"/JS\s*\(((?:\\.|[^\\()]){2,400})\)", latin1)[:6]]
    emb_files = []
    try:
        for fn in doc.embfile_names():
            info = doc.embfile_info(fn)
            emb_files.append({"name": fn, "size_bytes": info.get("size")})
    except Exception:
        pass
    return {
        "active_primitives": active,
        "external_urls": urls,
        "unc_paths": uncs,
        "embedded_files": emb_files,
        "js_snippets": js_snippets,
    }


def evaluate_extended_cves_and_threats(
    layer_b: Dict[str, Any],
    signatures: List[Dict[str, Any]],
    threats: Dict[str, Any],
    existing_rule_ids: set[str],
) -> List[Dict[str, Any]]:
    extra: List[Dict[str, Any]] = []
    seen = set(existing_rule_ids)

    def add(rule: Dict[str, Any]) -> None:
        if rule["rule_id"] not in seen:
            seen.add(rule["rule_id"])
            extra.append(rule)

    info = layer_b["info"]
    xmp = layer_b["xmp"]
    sources: List[Tuple[str, str]] = [
        ("Root XMP x:xmptk", xmp.get("xmptk") or ""),
        ("/Info /Producer", info.get("producer") or ""),
        ("/Info /Creator", info.get("creator") or ""),
        ("XMP pdf:Producer", xmp.get("producer") or ""),
        ("XMP xmp:CreatorTool", xmp.get("creator_tool") or ""),
    ]
    for sg in signatures:
        if sg.get("signing_software"):
            sources.append((f"Signature #{sg['index']} /Prop_Build", sg["signing_software"]))

    def v_tup(s: str, n: int = 3) -> Tuple[int, ...]:
        nums = [int(x) for x in re.findall(r"\d+", s or "")[:n]]
        while len(nums) < n:
            nums.append(0)
        return tuple(nums)

    for src, val in sources:
        if not val:
            continue
        m = re.search(r"Skia/PDF\s+m(\d+)", val, re.I)
        if m and int(m.group(1)) < 117:
            add({
                "rule_id": "CHROMIUM_SKIA_CRITICAL", "classification": "DIRECT_NATIVE_CVE",
                "component": f"Chromium Skia/PDF m{m.group(1)} (< m117)", "detected_version": m.group(0),
                "evidence_source": src, "severity": "CRITICAL", "cvss": 8.8,
                "advisory": "Chromium Skia & libwebp Heap Buffer Overflow",
                "cves": ["CVE-2023-4863", "CVE-2023-2136", "CVE-2023-6345"],
                "summary": "Outdated Chromium/Electron Skia PDF exporter affected by exploited-in-the-wild heap overflows.",
                "operational_note": "Upgrade headless Chrome/Puppeteer/Electron runtime.",
            })
        m = re.search(r"PDFBox\s+(\d+\.\d+(?:\.\d+)?)", val, re.I)
        if m and v_tup(m.group(1), 3) < (2, 0, 24):
            add({
                "rule_id": "PDFBOX_DOS", "classification": "DIRECT_NATIVE_CVE",
                "component": "Apache PDFBox (< 2.0.24)", "detected_version": m.group(0),
                "evidence_source": src, "severity": "HIGH", "cvss": 7.5,
                "advisory": "Apache PDFBox Infinite Loop & OOM Advisories",
                "cves": ["CVE-2021-27807", "CVE-2021-31811", "CVE-2021-31812"],
                "summary": "Crafted PDFs cause infinite loops or heap exhaustion in Apache PDFBox < 2.0.24.",
                "operational_note": "Upgrade Java PDFBox library.",
            })
        m = re.search(r"ReportLab[^\d]{0,20}(\d+\.\d+(?:\.\d+)?)", val, re.I)
        if m and v_tup(m.group(1), 3) < (3, 6, 13):
            add({
                "rule_id": "REPORTLAB_RCE", "classification": "DIRECT_NATIVE_CVE",
                "component": "ReportLab (< 3.6.13)", "detected_version": m.group(0),
                "evidence_source": src, "severity": "CRITICAL", "cvss": 9.8,
                "advisory": "ReportLab rl_safe_eval Sandbox Escape RCE",
                "cves": ["CVE-2023-33733"],
                "summary": "Remote Code Execution via crafted HTML/XML attributes in ReportLab < 3.6.13.",
                "operational_note": "Upgrade Python ReportLab immediately.",
            })
        m = re.search(r"LibreOffice\s+(\d+\.\d+(?:\.\d+)?)", val, re.I)
        if m and v_tup(m.group(1), 3) < (7, 6, 5):
            add({
                "rule_id": "LIBREOFFICE_OUTDATED", "classification": "DIRECT_NATIVE_CVE",
                "component": "LibreOffice (< 7.6.5)", "detected_version": m.group(0),
                "evidence_source": src, "severity": "HIGH", "cvss": 7.8,
                "advisory": "LibreOffice Script/Link Execution Advisories",
                "cves": ["CVE-2024-3044", "CVE-2023-2255"],
                "summary": "Outdated LibreOffice export suite affected by script/floating-frame execution vulnerabilities.",
                "operational_note": "Upgrade office suite.",
            })
        m = re.search(r"Apache\s+FOP[^\d]{0,12}(\d+\.\d+(?:\.\d+)?)", val, re.I)
        if m and v_tup(m.group(1), 2) < (2, 9):
            add({
                "rule_id": "APACHE_FOP_XXE", "classification": "DIRECT_NATIVE_CVE",
                "component": "Apache FOP (< 2.9)", "detected_version": m.group(0),
                "evidence_source": src, "severity": "HIGH", "cvss": 7.5,
                "advisory": "Apache FOP XXE & External Entity Injection",
                "cves": ["CVE-2024-28168", "CVE-2017-5661"],
                "summary": "Outdated Apache FOP XSL-FO renderer susceptible to XXE/SSRF.",
                "operational_note": "Upgrade Apache FOP to >= 2.9.",
            })
        m = re.search(r"MuPDF\s+(\d+\.\d+(?:\.\d+)?)", val, re.I)
        if m and v_tup(m.group(1), 2) < (1, 19):
            add({
                "rule_id": "MUPDF_OUTDATED", "classification": "DIRECT_NATIVE_CVE",
                "component": "MuPDF (<= 1.18)", "detected_version": m.group(0),
                "evidence_source": src, "severity": "HIGH", "cvss": 7.8,
                "advisory": "MuPDF Double Free During Linearization",
                "cves": ["CVE-2021-3407"],
                "summary": "MuPDF <= 1.18 affected by a double free during linearization that may corrupt memory.",
                "operational_note": "Update PyMuPDF/MuPDF to >= 1.24.",
            })
        m = re.search(r"PDF-XChange[^\d]{0,18}(\d+\.\d+)", val, re.I)
        if m and v_tup(m.group(1), 2) < (9, 6):
            add({
                "rule_id": "PDFXCHANGE_VULN", "classification": "DIRECT_NATIVE_CVE",
                "component": "PDF-XChange (<= 9.5)", "detected_version": m.group(0),
                "evidence_source": src, "severity": "MEDIUM", "cvss": 5.5,
                "advisory": "PDF-XChange Editor EMF Parsing Use-After-Free",
                "cves": ["CVE-2023-42050"],
                "summary": "Unpatched desktop PDF-XChange Editor build.",
                "operational_note": "Update PDF-XChange Editor to v10+.",
            })
        m = re.search(r"Nitro\s+(?:Pro|PDF)[^\d]{0,16}(\d+\.\d+)", val, re.I)
        if m and v_tup(m.group(1), 2) < (13, 34):
            add({
                "rule_id": "NITRO_PDF_VULN", "classification": "DIRECT_NATIVE_CVE",
                "component": "Nitro PDF Pro (<= 13.33)", "detected_version": m.group(0),
                "evidence_source": src, "severity": "HIGH", "cvss": 7.8,
                "advisory": "Nitro PDF Pro JavaScript Engine Memory Corruption RCE (Cisco Talos)",
                "cves": ["CVE-2021-21796", "CVE-2021-21797", "CVE-2021-21798"],
                "summary": "Unpatched Nitro PDF desktop suite.",
                "operational_note": "Update Nitro PDF Pro.",
            })
        m = re.search(r"(?:Adobe PDF Library|Acrobat Distiller|Adobe Acrobat(?:\s+Pro|\s+DC)?)\s+(\d+\.\d+(?:\.\d+)?)", val, re.I)
        if m:
            avt = v_tup(m.group(1), 2)
            if avt[0] <= 22:
                add({
                    "rule_id": "ADOBE_ACROBAT_PDFL_OUTDATED", "classification": "DIRECT_NATIVE_CVE",
                    "component": f"{m.group(0)} (Outdated Adobe Engine)", "detected_version": m.group(0),
                    "evidence_source": src, "severity": "CRITICAL" if avt[0] <= 15 else "HIGH", "cvss": 7.8,
                    "advisory": "Adobe Acrobat / PDF Library Security Advisories (APSB23-34 / APSB24-07)",
                    "cves": ["CVE-2023-26369", "CVE-2023-21608", "CVE-2024-20731"],
                    "summary": "Outdated Adobe Acrobat / Distiller / PDFL engine affected by memory corruption flaws.",
                    "operational_note": "Verify workstation/server patch level.",
                })
        m = re.search(r"Microsoft(?:®|\(R\))?\s+(?:Office\s+)?Word\s+(2007|2010|2013|2016)\b", val, re.I)
        if m:
            add({
                "rule_id": "MS_WORD_LEGACY_EOL", "classification": "EOL_TRANSITIVE_SCA",
                "component": f"Microsoft Word {m.group(1)} (Legacy / EOL Office)", "detected_version": m.group(0),
                "evidence_source": src, "severity": "HIGH" if int(m.group(1)) <= 2013 else "MEDIUM", "cvss": None,
                "advisory": "End-of-Life Microsoft Office Desktop Generation Host",
                "cves": ["CVE-2023-21716", "CVE-2021-40444"],
                "summary": f"PDF authored on legacy Microsoft Word {m.group(1)} release.",
                "operational_note": "Indicates unmodernized endpoint office software.",
            })

    ap = threats.get("active_primitives") or {}
    if ap.get("jbig2_streams", 0) > 0:
        add({
            "rule_id": "STRUCT_JBIG2_DECODE", "classification": "STRUCTURAL_PDF_THREAT",
            "component": f"/JBIG2Decode Streams ({ap['jbig2_streams']})", "detected_version": "/JBIG2Decode",
            "evidence_source": "PDF Stream Dictionary", "severity": "HIGH", "cvss": 9.8,
            "advisory": "JBIG2 Zero-Click Decoder Attack Surface (FORCEDENTRY Class)",
            "cves": ["CVE-2021-30860", "CVE-2023-26369"],
            "summary": "PDF embeds JBIG2 streams historically targeted for zero-click memory corruption.",
            "operational_note": "Inspect inside isolated viewer.",
        })
    if ap.get("launch_action", 0) > 0:
        add({
            "rule_id": "STRUCT_LAUNCH_ACTION", "classification": "STRUCTURAL_PDF_THREAT",
            "component": f"/Launch Action ({ap['launch_action']})", "detected_version": "/Launch",
            "evidence_source": "PDF Action Dictionary", "severity": "CRITICAL", "cvss": 8.8,
            "advisory": "Embedded OS Command Launch Trigger", "cves": ["CVE-2010-1240"],
            "summary": "PDF embeds /Launch action capable of executing OS commands.",
            "operational_note": "High-risk active PDF payload.",
        })
    if ap.get("javascript", 0) > 0:
        auto = (ap.get("open_action", 0) + ap.get("additional_actions", 0)) > 0
        add({
            "rule_id": "STRUCT_EMBEDDED_JS", "classification": "STRUCTURAL_PDF_THREAT",
            "component": f"Embedded PDF JavaScript ({ap['javascript']})",
            "detected_version": "/JS + /OpenAction" if auto else "/JS",
            "evidence_source": "PDF Action / Names Tree",
            "severity": "CRITICAL" if auto else "HIGH", "cvss": 8.8 if auto else 6.5,
            "advisory": "Auto-Executing PDF JavaScript" if auto else "Embedded PDF JavaScript",
            "cves": ["CVE-2023-21608", "CVE-2024-20731"],
            "summary": "PDF contains active JavaScript actions.",
            "operational_note": "Disable PDF JavaScript in viewers.",
        })
    if threats.get("unc_paths") or ap.get("goto_remote", 0) > 0 or ap.get("submit_form", 0) > 0:
        add({
            "rule_id": "STRUCT_NTLM_EXFIL", "classification": "STRUCTURAL_PDF_THREAT",
            "component": "SMB UNC / Remote Action Exfiltration Surface",
            "detected_version": (threats.get("unc_paths") or ["/GoToR or /SubmitForm"])[0],
            "evidence_source": "PDF Actions / Streams", "severity": "HIGH", "cvss": 7.5,
            "advisory": "Windows SMB / NTLM Hash Leak Surface", "cves": ["CVE-2018-4993"],
            "summary": "Document references SMB UNC paths or remote submission triggers.",
            "operational_note": "Audit external network references.",
        })

    for sg in signatures:
        if sg["digest_status"] == "DIGEST_MISMATCH_TAMPERED":
            add({
                "rule_id": f"SIG_TAMPERED_{sg['index']}", "classification": "CRYPTO_SIGNATURE_RISK",
                "component": f"Signature #{sg['index']} ({sg['signer_name']}) — DIGEST MISMATCH",
                "detected_version": f"{sg['digest_algorithm']} mismatch", "evidence_source": "/ByteRange vs CMS messageDigest",
                "severity": "CRITICAL", "cvss": 9.1,
                "advisory": "Cryptographic Tampering: Signed Bytes Altered Post-Signature",
                "cves": [],
                "summary": "Computed digest over /ByteRange does not match CMS SignerInfo messageDigest.",
                "operational_note": "Signed PDF content was modified or corrupted.",
            })
        elif sg.get("trailing_classification") == "SUSPICIOUS_POST_SIGNATURE_MODIFICATION":
            add({
                "rule_id": f"SIG_SHADOW_APPEND_{sg['index']}", "classification": "CRYPTO_SIGNATURE_RISK",
                "component": f"Signature #{sg['index']} ({sg['signer_name']}) — Unsigned Trailing Modification",
                "detected_version": f"+{sg['unsigned_trailing_bytes']} trailing bytes", "evidence_source": "/ByteRange Coverage Check",
                "severity": "HIGH", "cvss": 7.5,
                "advisory": "PDF Signature Shadow Attack / Post-Signature Edit",
                "cves": ["CVE-2020-9592", "CVE-2020-9596"],
                "summary": f"{sg['unsigned_trailing_bytes']} unsigned bytes containing page/content objects appended after signing.",
                "operational_note": "Carve signed revision via %%EOF time-travel.",
            })

    return extra


def build_software_inventory(layer_b: Dict[str, Any], signatures: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    inv: List[Dict[str, str]] = []
    seen: set[str] = set()
    def add(role: str, name: Optional[str], source: str) -> None:
        val = (name or "").strip()
        if not val:
            return
        k = f"{role}::{val.lower()}"
        if k not in seen:
            seen.add(k)
            inv.append({"role": role, "name": val, "source": source})

    info = layer_b["info"]
    xmp = layer_b["xmp"]
    add("Authoring App", info.get("creator"), "/Info /Creator")
    add("PDF Producer", info.get("producer"), "/Info /Producer")
    add("Authoring App", xmp.get("creator_tool"), "Root XMP xmp:CreatorTool")
    add("PDF Producer", xmp.get("producer"), "Root XMP pdf:Producer")
    add("XMP Toolkit SDK", xmp.get("xmptk"), "Root XMP x:xmptk")
    if xmp.get("pdfaid_part"):
        add("Archival Standard", f"PDF/A-{xmp['pdfaid_part']}{xmp.get('pdfaid_conformance') or ''}", "Root XMP pdfaid")
    for sg in signatures:
        if sg.get("signing_software"):
            add("Digital Signing App", sg["signing_software"], f"Signature #{sg['index']} /Prop_Build")
        if sg.get("filter") or sg.get("subfilter"):
            add("Signature Handler", " · ".join(filter(None, [sg.get("filter"), sg.get("subfilter")])), f"Signature #{sg['index']}")
    return inv


def build_provenance_graph(
    file_name: str,
    layer_a: Dict[str, Any],
    layer_b: Dict[str, Any],
    layer_d: Dict[str, Any],
    layer_e: List[Dict[str, Any]],
    signatures: List[Dict[str, Any]],
) -> Dict[str, Any]:
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, str]] = []
    def push(node: Dict[str, Any], edge_lbl: Optional[str] = None) -> None:
        if nodes and edge_lbl:
            edges.append({"from": nodes[-1]["id"], "to": node["id"], "label": edge_lbl})
        nodes.append(node)

    info = layer_b["info"]
    xmp = layer_b["xmp"]
    push({
        "id": "origin", "stage": "AUTHORING",
        "title": info.get("creator") or xmp.get("creator_tool") or "Unknown Authoring App",
        "subtitle": info.get("author") or (xmp.get("dc_creators") or ["Unattributed Host"])[0],
        "timestamp": info.get("creation_date_raw") or xmp.get("create_date") or "",
    })
    push({
        "id": "compiler", "stage": "PDF_ENGINE",
        "title": info.get("producer") or xmp.get("producer") or "Unknown PDF Producer",
        "subtitle": xmp.get("xmptk") or f"PDF-{layer_a['pdf_version']}",
        "timestamp": info.get("creation_date_raw") or "",
    }, "compiled via")
    if layer_d["true_destructive_mask_count"] > 0:
        push({
            "id": "pass_true", "stage": "DESTRUCTIVE_PASS",
            "title": f"{layer_d['true_destructive_mask_count']} Destructive Cutout(s)",
            "subtitle": f"Cursor slips: {len(layer_d['manual_cursor_slips'])}",
            "timestamp": "",
        }, "pass 1 burn")
    if layer_d["fake_leaking_mask_count"] > 0:
        push({
            "id": "pass_fake", "stage": "FAKE_REDACTION_LEAK",
            "title": f"{layer_d['fake_leaking_mask_count']} Leaking Overlay(s)",
            "subtitle": f"{layer_d['total_leaked_chars']} chars exposed",
            "timestamp": info.get("mod_date_raw") or "",
        }, "overlay pass")
    if layer_a["eof_count"] > 1:
        push({
            "id": "eof_revs", "stage": "EOF_REVISIONS",
            "title": f"{layer_a['eof_count']} %%EOF Revisions",
            "subtitle": f"{layer_a['incremental_save_count']} incremental",
            "timestamp": info.get("mod_date_raw") or "",
        }, "appended save")
    for sg in signatures:
        push({
            "id": f"sig_{sg['index']}", "stage": "DIGITAL_SIGNATURE",
            "title": sg["signer_name"],
            "subtitle": f"{sg['digest_status']} · {sg.get('issuer_cn') or sg.get('subfilter') or 'PKCS#7'}",
            "timestamp": sg.get("tsa_time") or sg.get("signing_time_cms") or sg.get("signing_time_dict") or "",
        }, "signed by")
    return {"nodes": nodes, "edges": edges}


def extract_visual_signatory_footprints(page_texts: List[str], raw_bytes: bytes) -> List[Dict[str, Any]]:
    latin1 = raw_bytes.decode("latin1", errors="ignore")
    hints: List[Dict[str, Any]] = []
    seen: set[str] = set()

    def push(kind: str, val: str, page: int) -> None:
        v = re.sub(r"\s+", " ", (val or "")).strip()
        if len(v) < 3:
            return
        k = f"{kind}::{v.lower()}"
        if k not in seen:
            seen.add(k)
            hints.append({"kind": kind, "value": v, "page": page})

    if re.search(r"/FT\s*/Sig\b", latin1) and not re.search(r"/ByteRange\s*\[", latin1):
        push("UNSIGNED_SIG_FIELD", "Empty /FT /Sig signature form field present without signed /ByteRange", 1)

    patterns = [
        ("ELECTRONIC_SIGN_STAMP", re.compile(r"(?:Qualifiziert\s+elektronisch\s+signiert|Digital\s+unterschrieben\s+von|Digitally\s+signed\s+by|Signiert\s+von|DocuSign\s+Envelope\s+ID)[:\s]*([^\n]{2,110})", re.I)),
        ("LEGAL_SIGNATORY_LINE", re.compile(r"\b((?:Prof\.\s*)?Dr\.\s+[A-ZÄÖÜ][a-zäöüß-]{1,28}(?:\s+[A-ZÄÖÜ][a-zäöüß-]{1,28}){1,3})\b")),
        ("SIGNATORY_ROLE_BLOCK", re.compile(r"\b((?:Rechtsanwalt|Rechtsanwältin|Fachanwalt|Notar|Partner|Salary\s+Partner|Senior\s+Associate|Managing\s+Partner|General\s+Counsel|Geschäftsführer)[^\n]{0,60})", re.I)),
        ("SIGNED_LETTERHEAD_EMAIL", re.compile(r"\b([a-z]\.[a-zäöüß-]{3,28}@[a-z0-9.-]+\.[a-z]{2,8})\b", re.I)),
    ]
    n = len(page_texts)
    for idx, txt in enumerate(page_texts):
        if not txt or (n > 15 and 2 <= idx < n - 2):
            continue
        for kind, rx in patterns:
            for m in list(rx.finditer(txt))[:6]:
                push(kind, m.group(1) if m.lastindex else m.group(0), idx + 1)
    return hints[:14]

