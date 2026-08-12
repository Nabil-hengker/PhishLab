import base64
import csv
import hashlib
import io
import ipaddress
import json
import logging
import os
import platform
import re
from pathlib import Path
import socket
import time
import urllib.parse
import unicodedata
from datetime import datetime, timezone

import Levenshtein
import requests
import tldextract
import whois
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

import homograph_engine
import idna_engine

# ============================================================
# KONFIGURASI
# ============================================================
load_dotenv()

APP_VERSION = "2.1.0-homograph-core"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

VT_API_KEY = os.getenv("VT_API_KEY")
RATE_LIMIT_STORAGE_URI = os.getenv("RATE_LIMIT_STORAGE_URI", "memory://")
EXPERIMENT_ID = os.getenv("EXPERIMENT_ID", "phishlab-homograph-exp-001")

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri=RATE_LIMIT_STORAGE_URI,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)

# Referensi domain/brand untuk eksperimen impersonation/homograph.
# Sumber disimpan di CSV agar versi dataset dapat dibekukan dan diaudit.
BASE_DIR = Path(__file__).resolve().parent
PROTECTED_BRANDS_PATH = BASE_DIR / "data" / "protected_brands.csv"

def load_protected_brands(path=PROTECTED_BRANDS_PATH):
    records = []
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            domain = (row.get("official_domain") or "").strip().lower()
            if not domain:
                continue
            records.append({
                "brand": (row.get("brand") or domain).strip(),
                "official_domain": domain,
                "category": (row.get("category") or "unknown").strip(),
            })
    if not records:
        raise RuntimeError("data/protected_brands.csv tidak berisi domain referensi.")
    return records

PROTECTED_BRANDS = load_protected_brands()
PROTECTED_DOMAINS = {item["official_domain"] for item in PROTECTED_BRANDS}

# Domain penyingkat yang umum. Daftar ini tidak menentukan bahwa domain
# berbahaya; hanya memaksa resolusi redirect secara lebih ketat sebelum
# domain tujuan dinilai.
SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "buff.ly",
    "shorturl.at",
    "tiny.cc",
    "rb.gy",
}

# Unicode confusable mapping dibaca dari data resmi UTS #39 melalui homograph_engine.py.

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}
MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 8
MAX_BATCH_FILE_BYTES = 1 * 1024 * 1024
MAX_BATCH_URLS = int(os.getenv("MAX_BATCH_URLS", "2000"))
BATCH_URL_HEADER_NAMES = {"url", "link", "target_url", "target", "website", "uri"}
BATCH_METADATA_COLUMNS = {
    "ground_truth", "label", "brand", "category", "source", "attack_type", "dataset_split",
    "family_id", "synthetic", "reserved_tld", "representation"
}
BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain"}
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}

# Semua threshold/bobot eksperimen dikumpulkan di satu tempat agar dapat
# dibekukan, didokumentasikan, dan direplikasi. Mengubah nilai di sini berarti
# membuat konfigurasi eksperimen baru dan otomatis menghasilkan fingerprint baru.
EXPERIMENT_CONFIG = {
    "scoring": {
        "critical_display_floor": 90,
        "risk_label_medium": 30,
        "risk_label_high": 55,
        "risk_label_critical": 80,
    },
    "domain_structure": {
        "invalid_root_impact": 60,
    },
    "visual": {
        "levenshtein_weight": 0.45,
        "jaro_winkler_weight": 0.55,
        "critical_score": 96,
        "critical_levenshtein_max": 1,
        "critical_with_lev_score": 90,
        "suspicious_score": 90,
        "suspicious_levenshtein_max": 2,
        "suspicious_with_lev_score": 84,
        "critical_impact_plain": 85,
        "critical_impact_punycode": 90,
        "suspicious_impact": 60,
        "punycode_low_similarity_impact": 10,
    },
    "subdomain_impersonation": {
        "exact_domain_impact": 85,
        "brand_token_impact": 55,
    },
    "homograph": {
        "unicode_skeleton_exact_impact": 90,
        "whole_script_exact_impact": 90,
        "mixed_script_review_impact": 15,
        "punycode_review_impact": 10,
        "exact_brand_tld_mismatch_impact": 35,
        "tld_mismatch_minimum_status": "PERINGATAN",
    },
    "domain_age": {
        "young_domain_days": 30,
        "young_domain_impact": 50,
    },
    "virustotal": {
        "critical_malicious_min": 3,
        "critical_combined_min": 5,
        "malicious_warning_impact": 60,
        "suspicious_min_for_elevated": 3,
        "suspicious_elevated_impact": 45,
        "single_suspicious_impact": 15,
        "critical_impact": 100,
    },
    "redirect": {
        "max_redirects": MAX_REDIRECTS,
        "shortener_unresolved_impact": 20,
    },
    "batch": {
        "max_urls": MAX_BATCH_URLS,
        "max_file_bytes": MAX_BATCH_FILE_BYTES,
    },
}

UNICODE_METADATA = homograph_engine.metadata()
IDNA_METADATA = idna_engine.metadata()

def _research_fingerprint_payload():
    brand_bytes = PROTECTED_BRANDS_PATH.read_bytes()
    return {
        "engine_version": APP_VERSION,
        "experiment_config": EXPERIMENT_CONFIG,
        "protected_brands_sha256": hashlib.sha256(brand_bytes).hexdigest(),
        "protected_domains": sorted(PROTECTED_DOMAINS),
        "shortener_domains": sorted(SHORTENER_DOMAINS),
        "unicode": UNICODE_METADATA,
        "idna": IDNA_METADATA,
    }

CONFIG_FINGERPRINT = hashlib.sha256(
    json.dumps(_research_fingerprint_payload(), sort_keys=True, separators=(",", ":")).encode("utf-8")
).hexdigest()[:16]

TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

HTTP_SESSION = requests.Session()
HTTP_SESSION.trust_env = False
HTTP_SESSION.headers.update({"User-Agent": f"PhishLab-Scanner/{APP_VERSION}"})


# ============================================================
# HELPER EXPLAINABILITY
# ============================================================
def make_signal(
    code,
    title,
    level,
    score_impact,
    evidence,
    explanation,
    source="local",
    details=None,
):
    """Membentuk satu bukti yang mudah dijelaskan dan dapat diaudit."""
    signal = {
        "code": code,
        "title": title,
        "level": level,
        "score_impact": score_impact,
        "evidence": evidence,
        "explanation": explanation,
        "source": source,
    }
    if details is not None:
        signal["details"] = details
    return signal


def add_signal(signals, *args, **kwargs):
    signal = make_signal(*args, **kwargs)
    signals.append(signal)
    return signal


def clamp_score(value):
    return max(0, min(100, int(value)))


def risk_label(score):
    scoring_cfg = EXPERIMENT_CONFIG["scoring"]
    if score >= scoring_cfg["risk_label_critical"]:
        return "KRITIS"
    if score >= scoring_cfg["risk_label_high"]:
        return "TINGGI"
    if score >= scoring_cfg["risk_label_medium"]:
        return "SEDANG"
    return "RENDAH"


def build_recommendations(status):
    recommendations = {
        "AMAN": [
            "Tetap pastikan URL berasal dari sumber yang Anda percaya.",
            "Periksa kembali halaman sebelum memasukkan data sensitif atau kredensial.",
        ],
        "PERINGATAN": [
            "Verifikasi alamat domain melalui kanal resmi organisasi terkait.",
            "Jangan memasukkan password, OTP, PIN, atau data kartu sebelum yakin situs tersebut sah.",
            "Jika tautan dikirim melalui pesan, konfirmasi kepada pengirim melalui kanal lain.",
        ],
        "MENCURIGAKAN": [
            "Hindari login atau memasukkan data sensitif pada situs ini.",
            "Buka layanan melalui aplikasi resmi atau ketik alamat resmi secara manual.",
            "Lakukan pemeriksaan tambahan sebelum melanjutkan akses.",
        ],
        "BAHAYA": [
            "Jangan melanjutkan akses dan jangan memasukkan data apa pun.",
            "Tutup halaman jika sudah terbuka dan jangan mengunduh file dari situs tersebut.",
            "Jika kredensial sudah dimasukkan, segera ubah password melalui situs resmi dan aktifkan MFA.",
            "Laporkan tautan kepada administrator keamanan atau pihak layanan terkait.",
        ],
    }
    return recommendations.get(status, recommendations["PERINGATAN"])


def status_message(status):
    messages = {
        "AMAN": (
            "✅ Tidak ditemukan indikator risiko aktif pada pemeriksaan yang tersedia. "
            "Status ini bukan jaminan absolut bahwa situs pasti aman."
        ),
        "PERINGATAN": (
            "⚠️ Ditemukan indikator ringan yang memerlukan perhatian, tetapi belum cukup kuat "
            "untuk mengklasifikasikan URL sebagai mencurigakan atau berbahaya."
        ),
        "MENCURIGAKAN": "⚠️ Ditemukan indikator yang meningkatkan risiko. Lakukan verifikasi tambahan sebelum berinteraksi dengan situs.",
        "BAHAYA": "🚨 Ditemukan indikator berisiko tinggi yang konsisten dengan pola phishing atau reputasi berbahaya.",
    }
    return messages[status]


def build_result(
    status,
    score,
    normalized_url,
    final_url,
    hostname,
    root_domain,
    redirect_chain,
    signals,
    decision_path,
    homograph_summary=None,
):
    """
    Menjaga kompatibilitas API lama (status + message), sambil menambahkan
    payload explainability baru.

    risk_score adalah skor heuristik, BUKAN probabilitas statistik.
    """
    # Signal critical adalah hard rule. Agar tampilan skor tidak bertentangan
    # dengan status BAHAYA, skor minimum untuk hasil critical adalah 90.
    if any(signal.get("level") == "critical" for signal in signals):
        score = max(score, EXPERIMENT_CONFIG["scoring"]["critical_display_floor"])

    score = clamp_score(score)
    domain_parts = extract_domain_parts(hostname) if hostname else {
        "unicode_hostname": "", "subdomain": "", "domain": "", "suffix": ""
    }

    signal_by_code = {signal.get("code"): signal for signal in signals}
    redirect_signal = signal_by_code.get("REDIRECT_CHECK") or signal_by_code.get("REDIRECT_CHAIN")
    vt_signal = signal_by_code.get("VIRUSTOTAL_REPUTATION")
    whois_signal = signal_by_code.get("DOMAIN_AGE")
    evidence_coverage = {
        "unicode_local": True,
        "domain_structure": bool(root_domain),
        "redirect": bool(redirect_signal and redirect_signal.get("level") != "unknown"),
        "virustotal": bool(
            vt_signal
            and vt_signal.get("level") != "unknown"
            and (vt_signal.get("details") or {}).get("state") == "REPORT_FOUND"
        ),
        "whois": bool(whois_signal and whois_signal.get("level") != "unknown"),
    }
    external_complete = sum(
        int(evidence_coverage[key]) for key in ("redirect", "virustotal", "whois")
    )
    if external_complete == 3:
        analysis_state = "COMPLETE"
    elif external_complete >= 1:
        analysis_state = "PARTIAL"
    else:
        analysis_state = "DEGRADED"

    homograph_summary = homograph_summary or {
        "detected": False,
        "homograph_score": 0,
        "homograph_type": None,
        "matched_brand": None,
    }

    return {
        "status": status,
        "message": status_message(status),
        "engine_version": APP_VERSION,
        "experiment_id": EXPERIMENT_ID,
        "config_fingerprint": CONFIG_FINGERPRINT,
        "risk_score": score,
        "risk_label": risk_label(score),
        "analysis_state": analysis_state,
        "evidence_coverage": evidence_coverage,
        "homograph": homograph_summary,
        "metadata": {
            "normalized_url": normalized_url,
            "final_url": final_url,
            "hostname": hostname,
            "unicode_hostname": domain_parts.get("unicode_hostname", ""),
            "idna": idna_engine.process_hostname(hostname) if hostname else None,
            "subdomain": domain_parts.get("subdomain", ""),
            "domain": domain_parts.get("domain", ""),
            "suffix": domain_parts.get("suffix", ""),
            "root_domain": root_domain,
            "redirect_count": len(redirect_chain),
        },
        "explainability": {
            "method": "rule-based explanation trace",
            "experiment_config_fingerprint": CONFIG_FINGERPRINT,
            "unicode_security": UNICODE_METADATA,
            "score_note": (
                "Risk score adalah skor heuristik untuk membantu interpretasi "
                "aturan, bukan probabilitas bahwa URL pasti phishing."
            ),
            "signals": signals,
            "decision_path": decision_path,
            "redirect_chain": redirect_chain,
            "recommendations": build_recommendations(status),
        },
    }


# ============================================================
# BATCH CSV HELPERS
# ============================================================
def parse_batch_csv_bytes(raw_bytes):
    """
    Membaca CSV batch secara aman dan mengembalikan daftar URL.

    Format yang didukung:
    - Header bernama url/link/target_url/target/website/uri; atau
    - Tanpa header, URL diambil dari kolom pertama.
    - Delimiter koma, titik koma, tab, atau pipe dideteksi otomatis.
    - Metadata penelitian seperti ground_truth/category/source dipertahankan.
    """
    if not raw_bytes:
        raise ValueError("File CSV kosong.")

    if len(raw_bytes) > MAX_BATCH_FILE_BYTES:
        raise ValueError(
            f"Ukuran CSV melebihi batas {MAX_BATCH_FILE_BYTES // 1024} KB."
        )

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ValueError("CSV harus menggunakan encoding UTF-8.") from error

    if "\x00" in text:
        raise ValueError("CSV mengandung karakter yang tidak valid.")

    sample = text[:8192]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel

    reader = csv.reader(io.StringIO(text), dialect)
    rows = []
    for row in reader:
        if not row:
            continue
        cleaned = [cell.strip() for cell in row]
        if not any(cleaned):
            continue
        rows.append(cleaned)

    if not rows:
        raise ValueError("CSV tidak memiliki baris URL yang dapat diproses.")

    first_row_lower = [cell.lower().strip() for cell in rows[0]]
    url_column = 0
    start_index = 0
    header = None

    for index, cell in enumerate(first_row_lower):
        if cell in BATCH_URL_HEADER_NAMES:
            url_column = index
            start_index = 1
            header = first_row_lower
            break

    urls = []
    for row_number, row in enumerate(rows[start_index:], start=start_index + 1):
        if url_column >= len(row):
            continue
        value = row[url_column].strip()
        if not value or value.startswith("#"):
            continue

        metadata = {}
        if header:
            for column_index, column_name in enumerate(header):
                if column_index == url_column or not column_name:
                    continue
                if column_index >= len(row):
                    continue
                cell_value = row[column_index].strip()
                if not cell_value:
                    continue
                safe_name = re.sub(r"[^a-z0-9_]+", "_", column_name.lower()).strip("_")
                if safe_name:
                    metadata[safe_name] = cell_value[:1000]

        urls.append({"row": row_number, "url": value, "metadata": metadata})
        if len(urls) > MAX_BATCH_URLS:
            raise ValueError(
                f"Jumlah URL melebihi batas batch {MAX_BATCH_URLS}. "
                "Bagi file menjadi beberapa batch."
            )

    if not urls:
        raise ValueError(
            "Tidak ada URL yang ditemukan. Gunakan kolom 'url' atau letakkan URL pada kolom pertama."
        )

    return urls


def extract_virustotal_signal(result):
    """Mengambil ringkasan VirusTotal dari explainability result."""
    for signal in result.get("explainability", {}).get("signals", []):
        if signal.get("code") != "VIRUSTOTAL_REPUTATION":
            continue

        details = signal.get("details") or {}
        stats = details.get("stats") or {}
        if stats:
            return {
                "state": details.get("state"),
                "last_analysis_date_utc": details.get("last_analysis_date_utc"),
                "malicious": stats.get("malicious"),
                "suspicious": stats.get("suspicious"),
                "harmless": stats.get("harmless"),
                "undetected": stats.get("undetected"),
            }

        evidence = signal.get("evidence", "")
        parsed = {
            "state": details.get("state"),
            "last_analysis_date_utc": details.get("last_analysis_date_utc"),
            "malicious": None,
            "suspicious": None,
            "harmless": None,
            "undetected": None,
        }
        for part in evidence.split(","):
            key, sep, value = part.strip().partition("=")
            if sep and key in parsed:
                try:
                    parsed[key] = int(value)
                except ValueError:
                    pass
        return parsed

    return {
        "state": None,
        "last_analysis_date_utc": None,
        "malicious": None,
        "suspicious": None,
        "harmless": None,
        "undetected": None,
    }


def compact_batch_result(input_url, result):
    """Ringkasan yang nyaman dipakai tabel/export CSV pada frontend."""
    signals = result.get("explainability", {}).get("signals", [])
    risky_signals = [
        signal.get("title") or signal.get("code")
        for signal in signals
        if signal.get("level") in {"critical", "warning"}
    ]
    vt = extract_virustotal_signal(result)
    metadata = result.get("metadata", {})
    return {
        "input_url": input_url,
        "status": result.get("status"),
        "risk_score": result.get("risk_score"),
        "risk_label": result.get("risk_label"),
        "analysis_state": result.get("analysis_state"),
        "evidence_coverage": result.get("evidence_coverage", {}),
        "homograph_detected": (result.get("homograph") or {}).get("detected", False),
        "homograph_score": (result.get("homograph") or {}).get("homograph_score", 0),
        "homograph_type": (result.get("homograph") or {}).get("homograph_type"),
        "matched_brand": (result.get("homograph") or {}).get("matched_brand"),
        "normalized_url": metadata.get("normalized_url"),
        "final_url": metadata.get("final_url"),
        "root_domain": metadata.get("root_domain"),
        "redirect_count": metadata.get("redirect_count", 0),
        "primary_reasons": risky_signals[:4],
        "virustotal": vt,
        "processing_time_ms": result.get("processing_time_ms"),
        "scan_timestamp_utc": result.get("scan_timestamp_utc"),
        "experiment_id": result.get("experiment_id", EXPERIMENT_ID),
        "config_fingerprint": result.get("config_fingerprint", CONFIG_FINGERPRINT),
        "engine_version": result.get("engine_version", APP_VERSION),
    }


# ============================================================
# FUNGSI SECURITY / URL VALIDATION
# ============================================================
def is_public_ip(ip_text):
    try:
        ip_address = ipaddress.ip_address(ip_text)
        return ip_address.is_global
    except ValueError:
        return False


def is_homograph_hostname(hostname):
    """Mengembalikan True bila ada label IDNA/Punycode (xn--)."""
    if not hostname:
        return False
    hostname = hostname.rstrip(".").lower()
    return any(label.startswith("xn--") for label in hostname.split("."))


def decode_idna_hostname(hostname):
    """Decode hostname through the IDNA2008/UTS #46 research engine."""
    if not hostname:
        return ""
    return idna_engine.to_unicode(hostname).casefold()


def visual_skeleton(value):
    """Representasi pembanding berbasis UTS #39 internalSkeleton Unicode 17.0.0.

    Untuk kompatibilitas metrik lama, combining marks dihapus setelah skeleton
    dan karakter label umum dipertahankan. Detail UTS #39 mentah tersedia lewat
    homograph_engine.uts39_internal_skeleton().
    """
    if not value:
        return ""
    normalized = homograph_engine.uts39_internal_skeleton(value)
    normalized = "".join(ch for ch in normalized if not unicodedata.combining(ch))
    return normalized.casefold()


def extract_domain_parts(hostname):
    """Pisahkan subdomain, domain registrable, dan public suffix via tldextract."""
    ascii_hostname = (hostname or "").rstrip(".").lower()
    extracted = TLD_EXTRACTOR(ascii_hostname)
    root_domain = None
    if extracted.domain and extracted.suffix:
        root_domain = f"{extracted.domain}.{extracted.suffix}".lower()
    return {
        "hostname": ascii_hostname,
        "unicode_hostname": decode_idna_hostname(ascii_hostname),
        "subdomain": (extracted.subdomain or "").lower(),
        "domain": (extracted.domain or "").lower(),
        "suffix": (extracted.suffix or "").lower(),
        "root_domain": root_domain,
    }


def is_url_shortener(hostname):
    parts = extract_domain_parts(hostname)
    return parts["root_domain"] in SHORTENER_DOMAINS


def jaro_winkler_similarity(left, right, prefix_scale=0.1):
    """Implementasi pure-Python Jaro-Winkler (0.0..1.0)."""
    if left == right:
        return 1.0
    if not left or not right:
        return 0.0

    match_distance = max(len(left), len(right)) // 2 - 1
    match_distance = max(0, match_distance)
    left_matches = [False] * len(left)
    right_matches = [False] * len(right)
    matches = 0

    for i, char in enumerate(left):
        start = max(0, i - match_distance)
        end = min(i + match_distance + 1, len(right))
        for j in range(start, end):
            if right_matches[j] or right[j] != char:
                continue
            left_matches[i] = True
            right_matches[j] = True
            matches += 1
            break

    if matches == 0:
        return 0.0

    left_ordered = [left[i] for i in range(len(left)) if left_matches[i]]
    right_ordered = [right[j] for j in range(len(right)) if right_matches[j]]
    transpositions = sum(a != b for a, b in zip(left_ordered, right_ordered)) / 2.0

    jaro = (
        matches / len(left)
        + matches / len(right)
        + (matches - transpositions) / matches
    ) / 3.0

    prefix = 0
    for a, b in zip(left, right):
        if a != b or prefix == 4:
            break
        prefix += 1

    if jaro > 0.7:
        return jaro + prefix * prefix_scale * (1.0 - jaro)
    return jaro


def visual_distance(candidate, reference):
    """
    Gabungkan normalized Levenshtein similarity dan Jaro-Winkler similarity.
    Nilai akhir 0..100; semakin tinggi semakin mirip secara visual/string.
    """
    candidate_skeleton = visual_skeleton(candidate)
    reference_skeleton = visual_skeleton(reference)
    if not candidate_skeleton or not reference_skeleton:
        return {
            "score": 0.0,
            "levenshtein_distance": None,
            "levenshtein_similarity": 0.0,
            "jaro_winkler": 0.0,
            "candidate_skeleton": candidate_skeleton,
            "reference_skeleton": reference_skeleton,
        }

    distance = Levenshtein.distance(candidate_skeleton, reference_skeleton)
    max_len = max(len(candidate_skeleton), len(reference_skeleton), 1)
    lev_similarity = max(0.0, 1.0 - (distance / max_len))
    jw_similarity = jaro_winkler_similarity(candidate_skeleton, reference_skeleton)
    visual_cfg = EXPERIMENT_CONFIG["visual"]
    combined = (
        visual_cfg["levenshtein_weight"] * lev_similarity
        + visual_cfg["jaro_winkler_weight"] * jw_similarity
    )
    return {
        "score": round(combined * 100, 2),
        "levenshtein_distance": distance,
        "levenshtein_similarity": round(lev_similarity * 100, 2),
        "jaro_winkler": round(jw_similarity * 100, 2),
        "candidate_skeleton": candidate_skeleton,
        "reference_skeleton": reference_skeleton,
    }


def closest_visual_domain(candidate_domain):
    if not candidate_domain:
        return None
    matches = []
    for protected_domain in PROTECTED_DOMAINS:
        metrics = visual_distance(candidate_domain, protected_domain)
        matches.append((protected_domain, metrics))
    return max(matches, key=lambda item: item[1]["score"]) if matches else None


def analyze_subdomain_impersonation(hostname):
    """
    Deteksi domain resmi/merek yang diletakkan di subdomain domain lain,
    misalnya paypal.com.evil.example atau accountfacebook.blogspot.com.
    """
    parts = extract_domain_parts(hostname)
    root_domain = parts["root_domain"]
    subdomain = parts["subdomain"]
    if not root_domain or not subdomain:
        return None

    subdomain_lower = decode_idna_hostname(subdomain)
    subdomain_compact = re.sub(r"[^a-z0-9]", "", visual_skeleton(subdomain_lower))

    for protected in PROTECTED_DOMAINS:
        if protected == root_domain:
            continue
        protected_parts = extract_domain_parts(protected)
        brand = protected_parts["domain"]
        full_domain_pattern = visual_skeleton(protected)
        subdomain_pattern = visual_skeleton(subdomain_lower)

        # Contoh kuat: paypal.com.evil.com
        if full_domain_pattern and full_domain_pattern in subdomain_pattern:
            return {
                "protected_domain": protected,
                "brand": brand,
                "severity": "critical",
                "score_impact": EXPERIMENT_CONFIG["subdomain_impersonation"]["exact_domain_impact"],
                "evidence": (
                    f"Subdomain '{subdomain}' memuat domain terlindungi '{protected}', "
                    f"tetapi root domain sebenarnya adalah '{root_domain}'."
                ),
            }

        # Contoh: paypal-login.evil.com / accountfacebook.blogspot.com
        brand_skeleton = re.sub(r"[^a-z0-9]", "", visual_skeleton(brand))
        if len(brand_skeleton) >= 4 and brand_skeleton in subdomain_compact:
            return {
                "protected_domain": protected,
                "brand": brand,
                "severity": "warning",
                "score_impact": EXPERIMENT_CONFIG["subdomain_impersonation"]["brand_token_impact"],
                "evidence": (
                    f"Subdomain '{subdomain}' mengandung merek '{brand}', "
                    f"sementara root domain sebenarnya adalah '{root_domain}'."
                ),
            }
    return None


def ensure_public_host(hostname):
    normalized = hostname.rstrip(".").lower()

    if normalized in BLOCKED_HOSTNAMES or normalized.endswith(".local"):
        raise ValueError("Alamat lokal tidak diizinkan.")

    try:
        direct_ip = ipaddress.ip_address(normalized)
    except ValueError:
        direct_ip = None

    if direct_ip is not None:
        if not direct_ip.is_global:
            raise ValueError("Alamat IP internal atau nonpublik tidak diizinkan.")
        return

    try:
        address_info = socket.getaddrinfo(
            normalized,
            None,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as error:
        raise ValueError("Hostname tidak dapat ditemukan.") from error

    resolved_ips = {item[4][0] for item in address_info}

    if not resolved_ips:
        raise ValueError("Hostname tidak memiliki alamat IP valid.")

    for ip_text in resolved_ips:
        if not is_public_ip(ip_text):
            raise ValueError("Hostname mengarah ke jaringan internal atau nonpublik.")


def normalize_url(raw_url):
    if not isinstance(raw_url, str):
        raise ValueError("URL harus berupa teks.")

    url = raw_url.strip()
    if not url:
        raise ValueError("URL diperlukan.")

    if len(url) > MAX_URL_LENGTH:
        raise ValueError("URL terlalu panjang.")

    if any(ord(character) < 32 for character in url):
        raise ValueError("URL mengandung karakter tidak valid.")

    if "://" not in url:
        url = f"https://{url}"

    parsed = urllib.parse.urlsplit(url)

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError("Hanya URL HTTP dan HTTPS yang diizinkan.")

    if not parsed.hostname:
        raise ValueError("Hostname URL tidak valid.")

    if parsed.username or parsed.password:
        raise ValueError("URL dengan username atau password tidak diizinkan.")

    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("Port URL tidak valid.") from error

    if port is not None and port not in ALLOWED_PORTS:
        raise ValueError("Hanya port 80 dan 443 yang diizinkan.")

    original_hostname = parsed.hostname.rstrip(".")

    try:
        ipaddress.ip_address(original_hostname)
        ascii_hostname = original_hostname
    except ValueError:
        idna_result = idna_engine.process_hostname(original_hostname)
        if not idna_result["valid"]:
            detail = idna_result["errors"][0]["error"] if idna_result["errors"] else "IDNA invalid"
            raise ValueError(f"Nama domain tidak valid menurut IDNA2008/UTS #46: {detail}")
        ascii_hostname = idna_result["ascii_hostname"]

    # Penting: hostname punycode dikembalikan ke analyzer TANPA melakukan
    # request jaringan. Analyzer kemudian dapat menjelaskan alasan blokir.
    if not is_homograph_hostname(ascii_hostname):
        ensure_public_host(ascii_hostname)

    if ":" in ascii_hostname:
        hostname_for_netloc = f"[{ascii_hostname}]"
    else:
        hostname_for_netloc = ascii_hostname

    netloc = hostname_for_netloc
    if port is not None:
        netloc = f"{netloc}:{port}"

    return urllib.parse.urlunsplit(
        (
            parsed.scheme.lower(),
            netloc,
            parsed.path or "/",
            parsed.query,
            "",  # fragment tidak dikirim ke server
        )
    )


def resolve_safe_url_with_trace(url):
    """
    Ikuti redirect secara manual dengan HEAD sebagai probe utama.

    Untuk URL shortener, bila HEAD tidak mengembalikan redirect yang berguna,
    backend melakukan GET stream tanpa mengikuti redirect otomatis. Setiap hop
    dinormalisasi dan divalidasi ulang untuk mencegah SSRF/DNS ke jaringan lokal.
    """
    current_url = normalize_url(url)
    redirect_chain = []
    visited = {current_url}

    for hop in range(MAX_REDIRECTS + 1):
        parsed_current_url = urllib.parse.urlsplit(current_url)
        current_hostname = (parsed_current_url.hostname or "").lower()

        # Jangan melakukan request ke hostname Punycode sebelum analyzer lokal
        # menilai tujuan tersebut. Ini juga melindungi redirect ke IDN berisiko.
        if is_homograph_hostname(current_hostname):
            return current_url, redirect_chain

        ensure_public_host(current_hostname)
        shortener = is_url_shortener(current_hostname)
        response = None
        method_used = "HEAD"

        try:
            response = HTTP_SESSION.head(
                current_url,
                allow_redirects=False,
                timeout=(3, 5),
            )

            needs_get_probe = (
                response.status_code in {400, 403, 405, 501}
                or (shortener and response.status_code not in REDIRECT_STATUS_CODES)
                or (shortener and not response.headers.get("Location"))
            )

            if needs_get_probe:
                response.close()
                method_used = "GET"
                response = HTTP_SESSION.get(
                    current_url,
                    allow_redirects=False,
                    timeout=(3, 5),
                    stream=True,
                )

            if response.status_code not in REDIRECT_STATUS_CODES:
                return current_url, redirect_chain

            redirect_target = response.headers.get("Location")
            if not redirect_target:
                return current_url, redirect_chain

            next_url = urllib.parse.urljoin(current_url, redirect_target)
            normalized_next_url = normalize_url(next_url)

            if normalized_next_url in visited:
                raise ValueError("Terdeteksi redirect loop.")

            redirect_chain.append(
                {
                    "hop": hop + 1,
                    "status_code": response.status_code,
                    "method": method_used,
                    "shortener_source": shortener,
                    "from": current_url,
                    "to": normalized_next_url,
                }
            )
            visited.add(normalized_next_url)
            current_url = normalized_next_url

        finally:
            if response is not None:
                response.close()

    raise ValueError(f"URL memiliki terlalu banyak redirect (>{MAX_REDIRECTS}).")


# Backward-compatible wrapper jika fungsi lama dipakai dari tempat lain.
def resolve_safe_url(url):
    final_url, _ = resolve_safe_url_with_trace(url)
    return final_url


# ============================================================
# REPUTATION / DOMAIN INTELLIGENCE
# ============================================================
def check_virustotal(url):
    """Mengambil laporan URL yang sudah tersedia di VirusTotal."""
    if not VT_API_KEY:
        return {
            "available": False,
            "malicious": False,
            "state": "API_KEY_NOT_SET",
            "stats": {},
        }

    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": VT_API_KEY}
        response = requests.get(api_url, headers=headers, timeout=10)

        if response.status_code == 200:
            attributes = (
                response.json()
                .get("data", {})
                .get("attributes", {})
            )
            stats = attributes.get("last_analysis_stats", {})
            malicious_count = int(stats.get("malicious", 0) or 0)
            suspicious_count = int(stats.get("suspicious", 0) or 0)
            last_analysis_date = attributes.get("last_analysis_date")
            last_analysis_date_utc = None
            if isinstance(last_analysis_date, (int, float)):
                last_analysis_date_utc = datetime.fromtimestamp(
                    last_analysis_date, tz=timezone.utc
                ).isoformat().replace("+00:00", "Z")
            return {
                "available": True,
                "malicious": malicious_count > 0,
                "suspicious": suspicious_count > 0,
                "state": "REPORT_FOUND",
                "last_analysis_date_utc": last_analysis_date_utc,
                "stats": {
                    "malicious": malicious_count,
                    "suspicious": suspicious_count,
                    "harmless": int(stats.get("harmless", 0) or 0),
                    "undetected": int(stats.get("undetected", 0) or 0),
                },
            }

        if response.status_code == 404:
            return {
                "available": True,
                "malicious": False,
                "state": "NO_REPORT",
                "stats": {},
            }

        logging.warning("VirusTotal response status=%s", response.status_code)
        return {
            "available": False,
            "malicious": False,
            "state": f"HTTP_{response.status_code}",
            "stats": {},
        }

    except requests.RequestException as error:
        logging.error("VirusTotal connection error: %s", error)
        return {
            "available": False,
            "malicious": False,
            "state": "ERROR",
            "stats": {},
        }
    except (KeyError, TypeError, ValueError) as error:
        logging.error("VirusTotal response parse error: %s", error)
        return {
            "available": False,
            "malicious": False,
            "state": "ERROR",
            "stats": {},
        }




def evaluate_virustotal_stats(stats):
    """
    Mengubah statistik VirusTotal menjadi sinyal risiko yang proporsional.

    Penting:
    - Ini adalah heuristik internal PhishLab, bukan skor resmi VirusTotal.
    - Satu vendor "suspicious" tidak cukup untuk memaksa status BAHAYA.
    - Ambang dibuat bertingkat untuk mengurangi false positive.
    """
    malicious = max(0, int(stats.get("malicious", 0) or 0))
    suspicious = max(0, int(stats.get("suspicious", 0) or 0))
    detections = malicious + suspicious

    vt_cfg = EXPERIMENT_CONFIG["virustotal"]

    # Critical: beberapa vendor malicious, atau kombinasi deteksi yang kuat.
    if malicious >= vt_cfg["critical_malicious_min"] or (
        malicious >= 1 and detections >= vt_cfg["critical_combined_min"]
    ):
        return {
            "tier": "critical",
            "level": "critical",
            "score_impact": vt_cfg["critical_impact"],
            "minimum_status": "BAHAYA",
            "explanation": (
                "Terdapat dukungan deteksi yang kuat dari beberapa engine VirusTotal. "
                "PhishLab memperlakukan kondisi ini sebagai indikator kritis."
            ),
        }

    # Elevated: ada malicious, tetapi belum cukup kuat untuk critical.
    if malicious >= 1:
        return {
            "tier": "elevated",
            "level": "warning",
            "score_impact": vt_cfg["malicious_warning_impact"],
            "minimum_status": "MENCURIGAKAN",
            "explanation": (
                "Ada 1–2 engine yang memberi label malicious. Ini merupakan sinyal penting, "
                "namun PhishLab tidak langsung menganggapnya sebagai bukti kritis tanpa "
                "dukungan deteksi tambahan."
            ),
        }

    # Elevated suspicious-only: beberapa vendor suspicious, tanpa malicious.
    if suspicious >= vt_cfg["suspicious_min_for_elevated"]:
        return {
            "tier": "elevated",
            "level": "warning",
            "score_impact": vt_cfg["suspicious_elevated_impact"],
            "minimum_status": "MENCURIGAKAN",
            "explanation": (
                "Beberapa engine memberi label suspicious meskipun belum ada label malicious. "
                "PhishLab menaikkan risiko ke tingkat mencurigakan, tetapi tidak memaksanya menjadi BAHAYA."
            ),
        }

    # Caution: satu atau dua suspicious adalah sinyal lemah dan rawan false positive.
    if suspicious >= 1:
        return {
            "tier": "caution",
            "level": "warning",
            "score_impact": vt_cfg["single_suspicious_impact"],
            "minimum_status": "PERINGATAN",
            "explanation": (
                "Hanya 1–2 engine memberi label suspicious dan tidak ada engine yang memberi "
                "label malicious. Sinyal ini diperlakukan sebagai peringatan ringan karena "
                "satu vendor dapat menghasilkan false positive."
            ),
        }

    return {
        "tier": "clear",
        "level": "pass",
        "score_impact": 0,
        "minimum_status": None,
        "explanation": (
            "Laporan yang tersedia tidak menunjukkan label malicious atau suspicious "
            "pada statistik analisis terakhir."
        ),
    }


def get_domain_age(domain):
    """Mengembalikan umur domain dalam hari jika WHOIS menyediakan tanggal."""
    try:
        result = whois.whois(domain)
        creation_date = result.creation_date

        if isinstance(creation_date, list):
            valid_dates = [item for item in creation_date if isinstance(item, datetime)]
            creation_date = min(valid_dates) if valid_dates else None

        if not isinstance(creation_date, datetime):
            return None

        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)
        else:
            creation_date = creation_date.astimezone(timezone.utc)

        now = datetime.now(timezone.utc)
        return max(0, (now - creation_date).days)
    except Exception as error:
        logging.info("WHOIS unavailable for %s: %s", domain, error)
        return None


def get_root_domain(hostname):
    extracted = TLD_EXTRACTOR(hostname)
    if not extracted.domain or not extracted.suffix:
        return None
    return f"{extracted.domain}.{extracted.suffix}".lower()


def closest_protected_domain(root_domain):
    if not root_domain:
        return None, None

    distances = [
        (protected_domain, Levenshtein.distance(root_domain, protected_domain))
        for protected_domain in PROTECTED_DOMAINS
    ]
    return min(distances, key=lambda item: item[1])


def closest_visual_brand(hostname):
    """Cari domain/merek terlindungi yang paling mirip dengan registrable label."""
    parts = extract_domain_parts(hostname)
    if not parts["domain"]:
        return None

    candidate_label = decode_idna_hostname(parts["domain"])
    matches = []
    for protected_domain in PROTECTED_DOMAINS:
        protected_parts = extract_domain_parts(protected_domain)
        if not protected_parts["domain"]:
            continue
        reference_label = decode_idna_hostname(protected_parts["domain"])
        metrics = visual_distance(candidate_label, reference_label)
        metrics["suffix_match"] = bool(parts["suffix"] and parts["suffix"] == protected_parts["suffix"])
        matches.append(
            {
                "protected_domain": protected_domain,
                "candidate_label": candidate_label,
                "reference_label": reference_label,
                "metrics": metrics,
            }
        )
    return max(matches, key=lambda item: item["metrics"]["score"]) if matches else None


def closest_homograph_brand(hostname):
    """Cari reference brand terbaik dengan UTS #39 skeleton + legacy visual metric."""
    parts = extract_domain_parts(hostname)
    if not parts["domain"]:
        return None

    candidate_label = decode_idna_hostname(parts["domain"])
    punycode = is_homograph_hostname(hostname)
    matches = []
    for record in PROTECTED_BRANDS:
        protected_domain = record["official_domain"]
        protected_parts = extract_domain_parts(protected_domain)
        reference_label = decode_idna_hostname(protected_parts["domain"])
        unicode_analysis = homograph_engine.classify_confusable(
            candidate_label, reference_label, punycode=punycode
        )
        visual_metrics = visual_distance(candidate_label, reference_label)
        suffix_match = bool(parts["suffix"] and parts["suffix"] == protected_parts["suffix"])
        exact_label = candidate_label.casefold() == reference_label.casefold()
        rank = (
            2 if unicode_analysis["skeleton_match"] and candidate_label.casefold() != reference_label.casefold() else 0,
            1 if exact_label else 0,
            visual_metrics["score"],
        )
        matches.append({
            "rank": rank,
            "brand": record["brand"],
            "category": record["category"],
            "protected_domain": protected_domain,
            "candidate_label": candidate_label,
            "reference_label": reference_label,
            "suffix_match": suffix_match,
            "exact_label": exact_label,
            "punycode": punycode,
            "unicode": unicode_analysis,
            "visual": visual_metrics,
        })
    return max(matches, key=lambda item: item["rank"]) if matches else None


def make_homograph_summary(match):
    if not match:
        return {
            "detected": False,
            "homograph_score": 0,
            "homograph_type": None,
            "matched_brand": None,
        }
    unicode_analysis = match["unicode"]
    confusable = unicode_analysis.get("confusable_class")
    attack_type = unicode_analysis.get("attack_type")
    detected = bool(confusable)
    if detected and unicode_analysis.get("skeleton_match"):
        homograph_score = 100
    elif match.get("punycode") and unicode_analysis["candidate_profile"].get("mixed_script"):
        homograph_score = min(75, int(round(match["visual"]["score"])))
    elif match.get("punycode"):
        homograph_score = min(50, int(round(match["visual"]["score"])))
    else:
        homograph_score = 0
    return {
        "detected": detected,
        "homograph_score": homograph_score,
        "homograph_type": attack_type if detected else None,
        "confusable_class": confusable,
        "matched_brand": match["brand"],
        "matched_domain": match["protected_domain"],
        "candidate_label": match["candidate_label"],
        "reference_label": match["reference_label"],
        "candidate_skeleton": unicode_analysis["candidate_skeleton"],
        "reference_skeleton": unicode_analysis["reference_skeleton"],
        "scripts": unicode_analysis["candidate_profile"]["scripts"],
        "resolved_script_set": unicode_analysis["candidate_profile"].get("resolved_script_set", []),
        "mixed_script": unicode_analysis["candidate_profile"]["mixed_script"],
        "contains_non_ascii": unicode_analysis["candidate_profile"]["contains_non_ascii"],
        "suffix_match": match["suffix_match"],
        "visual_score": match["visual"]["score"],
        "character_evidence": unicode_analysis["character_evidence"] if detected else [],
    }


SPECIAL_RESEARCH_SUFFIXES = {"test", "example", "invalid", "localhost"}


def _offline_domain_parts(ascii_hostname):
    """Domain split for network-free research targets, including reserved .test."""
    parts = extract_domain_parts(ascii_hostname)
    labels = [label for label in (ascii_hostname or "").rstrip(".").split(".") if label]
    if (not parts.get("suffix")) and len(labels) >= 2 and labels[-1] in SPECIAL_RESEARCH_SUFFIXES:
        domain = labels[-2]
        suffix = labels[-1]
        subdomain = ".".join(labels[:-2])
        return {
            "hostname": ascii_hostname,
            "unicode_hostname": decode_idna_hostname(ascii_hostname),
            "subdomain": subdomain,
            "domain": domain,
            "suffix": suffix,
            "root_domain": f"{domain}.{suffix}",
        }
    return parts


def _core_target_hostname(raw_target):
    if not isinstance(raw_target, str):
        raise ValueError("Target harus berupa teks URL atau hostname.")
    value = raw_target.strip()
    if not value:
        raise ValueError("Target diperlukan.")
    if len(value) > MAX_URL_LENGTH:
        raise ValueError("Target terlalu panjang.")
    if any(ord(ch) < 32 for ch in value):
        raise ValueError("Target mengandung karakter kontrol.")
    parsed_value = value if "://" in value else f"https://{value}"
    parsed = urllib.parse.urlsplit(parsed_value)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError("Homograph-Core hanya menerima HTTP/HTTPS atau hostname.")
    if not parsed.hostname:
        raise ValueError("Hostname tidak valid.")
    if parsed.username or parsed.password:
        raise ValueError("Username/password pada URL tidak diizinkan.")
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("Port URL tidak valid.") from error
    if port is not None and port not in ALLOWED_PORTS:
        raise ValueError("Hanya port 80/443 yang diterima.")
    return parsed.hostname.rstrip(".")


def analyze_homograph_core(raw_target):
    """Network-free homograph analysis.

    This mode NEVER performs DNS resolution, HTTP requests, redirect fetching,
    WHOIS, or VirusTotal calls. It is intended for controlled experiments and
    safely accepts reserved/non-resolving names such as ``*.test``.
    """
    hostname_input = _core_target_hostname(raw_target)
    idna_result = idna_engine.process_hostname(hostname_input)
    if not idna_result["valid"]:
        return {
            "analysis_mode": "homograph_core",
            "network_used": False,
            "external_intelligence_used": False,
            "classification": "INVALID_IDNA",
            "phishing_verdict": None,
            "homograph_detected": False,
            "homograph_score": 0,
            "input": raw_target,
            "idna": idna_result,
            "unicode_security": UNICODE_METADATA,
            "engine_version": APP_VERSION,
            "experiment_id": EXPERIMENT_ID,
            "config_fingerprint": CONFIG_FINGERPRINT,
        }

    ascii_hostname = idna_result["ascii_hostname"]
    parts = _offline_domain_parts(ascii_hostname)
    candidate_ascii = parts.get("domain") or ascii_hostname.split(".")[0]
    candidate_label = decode_idna_hostname(candidate_ascii)
    candidate_suffix = parts.get("suffix") or ""
    punycode = bool(idna_result.get("punycode"))

    matches = []
    for record in PROTECTED_BRANDS:
        protected_domain = record["official_domain"]
        protected_parts = extract_domain_parts(protected_domain)
        reference_label = decode_idna_hostname(protected_parts["domain"])
        unicode_analysis = homograph_engine.classify_confusable(
            candidate_label, reference_label, punycode=punycode
        )
        visual_metrics = visual_distance(candidate_label, reference_label)
        suffix_match = bool(candidate_suffix and candidate_suffix == protected_parts["suffix"])
        exact_label = candidate_label.casefold() == reference_label.casefold()
        rank = (
            2 if unicode_analysis["skeleton_match"] and not exact_label else 0,
            1 if exact_label else 0,
            visual_metrics["score"],
        )
        matches.append({
            "rank": rank,
            "brand": record["brand"],
            "category": record["category"],
            "protected_domain": protected_domain,
            "candidate_label": candidate_label,
            "reference_label": reference_label,
            "suffix_match": suffix_match,
            "exact_label": exact_label,
            "punycode": punycode,
            "unicode": unicode_analysis,
            "visual": visual_metrics,
        })

    best = max(matches, key=lambda item: item["rank"]) if matches else None
    summary = make_homograph_summary(best)
    profile = homograph_engine.unicode_profile(candidate_label)

    if summary.get("detected"):
        classification = "HOMOGRAPH_CONFUSABLE"
    elif profile.get("mixed_script") or punycode:
        classification = "REVIEW"
    else:
        classification = "NO_HOMOGRAPH"

    return {
        "analysis_mode": "homograph_core",
        "network_used": False,
        "external_intelligence_used": False,
        "classification": classification,
        # Deliberately null: string confusability is not itself proof of phishing.
        "phishing_verdict": None,
        "homograph_detected": bool(summary.get("detected")),
        "homograph_score": summary.get("homograph_score", 0),
        "input": raw_target,
        "hostname": ascii_hostname,
        "unicode_hostname": idna_result["unicode_hostname"],
        "domain_parts": parts,
        "candidate_label": candidate_label,
        "idna": idna_result,
        "unicode_profile": profile,
        "homograph": summary,
        "unicode_security": UNICODE_METADATA,
        "idna_metadata": IDNA_METADATA,
        "engine_version": APP_VERSION,
        "experiment_id": EXPERIMENT_ID,
        "config_fingerprint": CONFIG_FINGERPRINT,
        "research_note": (
            "Homograph-Core mengukur confusability/impersonation secara lokal. "
            "Hasil ini bukan probabilitas atau bukti tunggal bahwa situs adalah phishing."
        ),
    }


# ============================================================
# ANALISIS + EXPLAINABILITY
# ============================================================
def analyze_url(url):
    """
    Pipeline PhishLab v2.0 homograph research:
    1. Normalize + SSRF validation.
    2. Resolve redirect terlebih dahulu (HEAD; GET fallback untuk shortener).
    3. Pisahkan subdomain/domain/suffix dengan tldextract.
    4. Analisis subdomain impersonation.
    5. Decode Punycode + Unicode script + UTS #39 internalSkeleton.
    6. Visual Distance baseline (Levenshtein + Jaro-Winkler).
    7. Reputasi VirusTotal, protected-domain reference, dan umur domain.

    Risk score tetap heuristik dan bukan probabilitas statistik.
    """
    signals = []
    decision_path = []
    score = 0
    local_minimum_status = None

    normalized_url = normalize_url(url)
    initial_hostname = (urllib.parse.urlsplit(normalized_url).hostname or "").lower()
    initial_parts = extract_domain_parts(initial_hostname)
    initial_is_shortener = is_url_shortener(initial_hostname)

    decision_path.append("URL berhasil dinormalisasi dan lolos validasi input dasar.")
    decision_path.append(
        "Domain awal dipisahkan menjadi "
        f"subdomain='{initial_parts['subdomain']}', domain='{initial_parts['domain']}', "
        f"suffix='{initial_parts['suffix']}'."
    )

    if initial_is_shortener:
        add_signal(
            signals,
            "URL_SHORTENER",
            "URL shortener terdeteksi",
            "info",
            0,
            f"Root domain awal '{initial_parts['root_domain']}' dikenal sebagai layanan penyingkat URL.",
            (
                "PhishLab tidak menilai shortener sebagai phishing. Namun URL shortener wajib "
                "di-resolve terlebih dahulu dengan HTTP HEAD (dan GET fallback bila perlu), "
                "kemudian analisis dilakukan pada tujuan akhirnya."
            ),
        )
        decision_path.append("URL shortener terdeteksi; resolusi tujuan akhir diwajibkan sebelum klasifikasi.")

    # --------------------------------------------------------
    # 1) Redirect resolution. HEAD digunakan untuk semua URL.
    # Shortener mendapatkan GET fallback bila HEAD tidak memberi redirect.
    # --------------------------------------------------------
    redirect_chain = []
    try:
        final_url, redirect_chain = resolve_safe_url_with_trace(normalized_url)
        if redirect_chain:
            final_host_for_evidence = (urllib.parse.urlsplit(final_url).hostname or "").lower()
            add_signal(
                signals,
                "REDIRECT_CHAIN",
                "Jejak redirect",
                "info",
                0,
                (
                    f"Ditemukan {len(redirect_chain)} redirect tervalidasi. "
                    f"Tujuan akhir: {final_host_for_evidence}"
                ),
                (
                    "Setiap hop diperiksa ulang, hanya HTTP/HTTPS dan port 80/443 yang diizinkan, "
                    "dan tujuan internal/nonpublik diblokir untuk mencegah SSRF."
                ),
            )
            decision_path.append(
                f"Resolusi redirect selesai setelah {len(redirect_chain)} hop; analisis beralih ke URL final."
            )
        else:
            add_signal(
                signals,
                "REDIRECT_CHAIN",
                "Jejak redirect",
                "pass",
                0,
                "Tidak ditemukan redirect HTTP yang mengubah tujuan URL.",
                "Hostname yang dianalisis tetap sama dengan hostname awal.",
            )
            decision_path.append("Resolusi redirect: tidak ada perubahan tujuan URL.")
    except requests.RequestException as error:
        logging.warning("Resolusi URL gagal: %s", error)
        final_url = normalized_url
        add_signal(
            signals,
            "REDIRECT_CHECK",
            "Pemeriksaan redirect",
            "unknown",
            0,
            "Server tujuan tidak dapat diperiksa secara penuh.",
            "Kegagalan koneksi tidak dianggap sebagai bukti phishing; analisis lokal tetap dilanjutkan.",
        )
        decision_path.append("Resolusi redirect tidak tersedia; analisis lokal menggunakan URL awal.")

    parsed_final_url = urllib.parse.urlsplit(final_url)
    hostname = (parsed_final_url.hostname or "").lower()
    parts = extract_domain_parts(hostname)
    root_domain = parts["root_domain"]
    is_punycode = is_homograph_hostname(hostname)

    # Bukti khusus shortener: pastikan yang dianalisis memang target final.
    if initial_is_shortener:
        if redirect_chain:
            add_signal(
                signals,
                "SHORTENER_RESOLVED",
                "Resolusi shortener",
                "pass",
                0,
                f"{initial_hostname} berhasil di-resolve ke {hostname}.",
                "Semua rule domain berikutnya diterapkan pada hostname tujuan akhir, bukan domain shortener.",
            )
            decision_path.append(f"Shortener resolved: {initial_hostname} -> {hostname}.")
        else:
            score += EXPERIMENT_CONFIG["redirect"]["shortener_unresolved_impact"]
            local_minimum_status = "PERINGATAN"
            add_signal(
                signals,
                "SHORTENER_UNRESOLVED",
                "Shortener tidak menghasilkan tujuan akhir",
                "warning",
                EXPERIMENT_CONFIG["redirect"]["shortener_unresolved_impact"],
                f"Layanan shortener '{initial_hostname}' tidak menghasilkan redirect yang dapat diverifikasi.",
                "URL shortener yang tidak dapat di-resolve tidak dianggap aman; verifikasi manual diperlukan.",
            )
            decision_path.append("Shortener tidak dapat di-resolve; minimum status = PERINGATAN.")

    # --------------------------------------------------------
    # 2) Struktur hostname eksplisit: subdomain/domain/suffix.
    # --------------------------------------------------------
    if root_domain:
        add_signal(
            signals,
            "DOMAIN_STRUCTURE",
            "Struktur domain",
            "pass",
            0,
            (
                f"subdomain='{parts['subdomain'] or '(none)'}', domain='{parts['domain']}', "
                f"suffix='{parts['suffix']}', root='{root_domain}'."
            ),
            "tldextract digunakan agar teks merek di subdomain tidak disalahartikan sebagai root domain.",
        )
        decision_path.append(f"Root domain final ditentukan secara akurat: {root_domain}.")
    else:
        structure_impact = EXPERIMENT_CONFIG["domain_structure"]["invalid_root_impact"]
        score += structure_impact
        local_minimum_status = "MENCURIGAKAN"
        add_signal(
            signals,
            "DOMAIN_STRUCTURE",
            "Struktur domain",
            "warning",
            structure_impact,
            f"Root domain tidak dapat ditentukan dari hostname '{hostname}'.",
            "Public suffix/domain registrable tidak dapat diverifikasi secara normal.",
        )
        decision_path.append("Root domain final tidak dapat ditentukan; minimum status = MENCURIGAKAN.")

    # --------------------------------------------------------
    # 3) Merek/domain resmi yang disisipkan ke subdomain.
    # --------------------------------------------------------
    subdomain_impersonation = analyze_subdomain_impersonation(hostname)
    if subdomain_impersonation:
        impact = subdomain_impersonation["score_impact"]
        score += impact
        severity = subdomain_impersonation["severity"]
        if severity == "critical":
            local_minimum_status = "BAHAYA"
        elif local_minimum_status != "BAHAYA":
            local_minimum_status = "MENCURIGAKAN"
        add_signal(
            signals,
            "SUBDOMAIN_IMPERSONATION",
            "Merek pada subdomain bukan root domain",
            severity,
            impact,
            subdomain_impersonation["evidence"],
            (
                "PhishLab membandingkan subdomain dengan daftar domain terlindungi. "
                "Kemunculan merek di sebelah kiri tidak menjadikan root domain tersebut resmi."
            ),
        )
        decision_path.append(
            f"Subdomain impersonation terdeteksi terhadap {subdomain_impersonation['protected_domain']}."
        )
    else:
        add_signal(
            signals,
            "SUBDOMAIN_IMPERSONATION",
            "Merek pada subdomain bukan root domain",
            "pass",
            0,
            "Tidak ditemukan domain/merek terlindungi yang menyamar di subdomain domain lain.",
            "Subdomain diperiksa terpisah dari root domain.",
        )
        decision_path.append("Subdomain impersonation: tidak ditemukan indikator kuat.")

    # --------------------------------------------------------
    # 4) Unicode/IDN Homograph Engine (UTS #39 internalSkeleton).
    # --------------------------------------------------------
    homograph_match = closest_homograph_brand(hostname)
    homograph_summary = make_homograph_summary(homograph_match)
    homograph_cfg = EXPERIMENT_CONFIG["homograph"]

    if homograph_match:
        unicode_analysis = homograph_match["unicode"]
        candidate_profile = unicode_analysis["candidate_profile"]
        add_signal(
            signals,
            "UNICODE_SCRIPT_PROFILE",
            "Profil script Unicode",
            "info",
            0,
            (
                f"label='{homograph_match['candidate_label']}', scripts={candidate_profile['scripts'] or ['Common']}, "
                f"mixed_script={candidate_profile['mixed_script']}, non_ascii={candidate_profile['contains_non_ascii']}."
            ),
            (
                "Script Unicode dianalisis terpisah dari reputasi domain. Mixed-script adalah indikator konteks, "
                "bukan bukti phishing secara otomatis."
            ),
            source="Unicode-17.0.0",
            details=candidate_profile,
        )

        confusable_class = unicode_analysis.get("confusable_class")
        if confusable_class:
            impact = (
                homograph_cfg["whole_script_exact_impact"]
                if confusable_class == "WHOLE_SCRIPT_CONFUSABLE"
                else homograph_cfg["unicode_skeleton_exact_impact"]
            )
            score += impact
            local_minimum_status = "BAHAYA"
            add_signal(
                signals,
                "HOMOGRAPH_CONFUSABLE",
                "Unicode homograph/confusable terdeteksi",
                "critical",
                impact,
                (
                    f"candidate='{homograph_match['candidate_label']}', brand='{homograph_match['reference_label']}', "
                    f"class={confusable_class}, skeleton_match=true, scripts={candidate_profile['scripts']}."
                ),
                (
                    "Label kandidat dan merek referensi menghasilkan skeleton UTS #39 yang sama setelah case-folding. "
                    "Perbedaan karakter dijelaskan pada character_evidence sehingga keputusan dapat diaudit."
                ),
                source="Unicode-UTS39",
                details={
                    "matched_brand": homograph_match["brand"],
                    "matched_domain": homograph_match["protected_domain"],
                    "attack_type": unicode_analysis.get("attack_type"),
                    "confusable_class": confusable_class,
                    "candidate_skeleton": unicode_analysis["candidate_skeleton"],
                    "reference_skeleton": unicode_analysis["reference_skeleton"],
                    "suffix_match": homograph_match["suffix_match"],
                    "character_evidence": unicode_analysis["character_evidence"],
                    "unicode_security": UNICODE_METADATA,
                },
            )
            decision_path.append(
                f"UTS #39: {confusable_class} terhadap {homograph_match['protected_domain']}; minimum status = BAHAYA."
            )
        elif homograph_match["exact_label"] and not homograph_match["suffix_match"]:
            impact = homograph_cfg["exact_brand_tld_mismatch_impact"]
            score += impact
            if local_minimum_status not in {"BAHAYA", "MENCURIGAKAN"}:
                local_minimum_status = homograph_cfg["tld_mismatch_minimum_status"]
            add_signal(
                signals,
                "BRAND_TLD_MISMATCH",
                "Label merek sama pada TLD berbeda",
                "warning",
                impact,
                (
                    f"label='{homograph_match['candidate_label']}' sama dengan brand '{homograph_match['reference_label']}', "
                    f"tetapi suffix '{parts['suffix']}' berbeda dari domain resmi '{homograph_match['protected_domain']}'."
                ),
                (
                    "Kecocokan label pada TLD berbeda tidak otomatis diklasifikasikan sebagai phishing. "
                    "Signal ini membutuhkan konteks tambahan seperti Unicode confusable, reputasi, umur domain, atau redirect."
                ),
                details={
                    "matched_brand": homograph_match["brand"],
                    "matched_domain": homograph_match["protected_domain"],
                    "suffix_match": False,
                },
            )
            decision_path.append("Exact brand label dengan TLD berbeda: minimum status = PERINGATAN, bukan BAHAYA otomatis.")
        elif candidate_profile["mixed_script"] and homograph_match["visual"]["score"] >= 70:
            impact = homograph_cfg["mixed_script_review_impact"]
            score += impact
            if local_minimum_status is None:
                local_minimum_status = "PERINGATAN"
            add_signal(
                signals,
                "MIXED_SCRIPT_REVIEW",
                "Mixed-script memerlukan verifikasi",
                "warning",
                impact,
                (
                    f"scripts={candidate_profile['scripts']}, closest_brand={homograph_match['protected_domain']}, "
                    f"visual_score={homograph_match['visual']['score']}/100."
                ),
                (
                    "Mixed-script saja tidak cukup untuk menetapkan phishing, tetapi kombinasi dengan kemiripan brand "
                    "menjadi indikator yang layak ditinjau."
                ),
                source="Unicode-17.0.0",
            )
            decision_path.append("Mixed-script dengan kemiripan brand terdeteksi; minimum status = PERINGATAN.")

    # --------------------------------------------------------
    # 4) Punycode + Visual Distance Score.
    #    Bandingkan registrable label dengan protected brands.
    # --------------------------------------------------------
    visual_cfg = EXPERIMENT_CONFIG["visual"]
    visual_match = closest_visual_brand(hostname)
    if visual_match:
        metrics = visual_match["metrics"]
        closest_domain = visual_match["protected_domain"]
        exact_protected = root_domain == closest_domain
        visual_score = metrics["score"]
        lev_distance = metrics["levenshtein_distance"]
        jw_score = metrics["jaro_winkler"]
        candidate_label = visual_match["candidate_label"]
        suffix_match = metrics["suffix_match"]

        evidence = (
            f"candidate='{candidate_label}', closest='{closest_domain}', "
            f"visual_score={visual_score}/100, Levenshtein={lev_distance}, "
            f"Jaro-Winkler={jw_score}/100, suffix_match={suffix_match}."
        )

        if exact_protected:
            add_signal(
                signals,
                "VISUAL_DISTANCE_SCORE",
                "Visual Distance Score",
                "pass",
                0,
                evidence,
                "Root domain cocok persis dengan domain terlindungi; kemiripan tinggi adalah kecocokan sah.",
            )
            decision_path.append("Visual Distance: exact match dengan domain terlindungi.")
        else:
            homograph_confusable = bool(homograph_summary.get("detected"))
            exact_brand_tld_mismatch = bool(
                homograph_match
                and homograph_match.get("exact_label")
                and not homograph_match.get("suffix_match")
            )

            # Unicode confusable exact dan exact-label/TLD-mismatch sudah ditangani
            # oleh rule khusus agar Visual Distance tidak melakukan double counting.
            if homograph_confusable:
                add_signal(
                    signals,
                    "VISUAL_DISTANCE_SCORE",
                    "Visual Distance Score",
                    "info",
                    0,
                    evidence,
                    "Kemiripan visual dicatat sebagai bukti pendukung; keputusan homograph utama berasal dari UTS #39 skeleton.",
                )
                decision_path.append("Visual Distance dicatat tanpa impact karena UTS #39 confusable sudah aktif.")
            elif exact_brand_tld_mismatch:
                add_signal(
                    signals,
                    "VISUAL_DISTANCE_SCORE",
                    "Visual Distance Score",
                    "info",
                    0,
                    evidence,
                    "Label identik tetapi TLD berbeda ditangani oleh BRAND_TLD_MISMATCH; tidak dinaikkan menjadi critical hanya oleh similarity.",
                )
                decision_path.append("Visual Distance exact-label/TLD-mismatch tidak mengaktifkan rule critical.")
            else:
                critical_visual = (
                    visual_score >= visual_cfg["critical_score"]
                    or (
                        lev_distance is not None
                        and lev_distance <= visual_cfg["critical_levenshtein_max"]
                        and visual_score >= visual_cfg["critical_with_lev_score"]
                    )
                )
                suspicious_visual = (
                    visual_score >= visual_cfg["suspicious_score"]
                    or (
                        lev_distance is not None
                        and lev_distance <= visual_cfg["suspicious_levenshtein_max"]
                        and visual_score >= visual_cfg["suspicious_with_lev_score"]
                    )
                )

                if critical_visual:
                    impact = (
                        visual_cfg["critical_impact_punycode"]
                        if is_punycode
                        else visual_cfg["critical_impact_plain"]
                    )
                    score += impact
                    local_minimum_status = "BAHAYA"
                    add_signal(
                        signals,
                        "VISUAL_DISTANCE_SCORE",
                        "Visual Distance Score",
                        "critical",
                        impact,
                        evidence,
                        (
                            "Domain sangat mirip dengan merek/domain terlindungi menurut "
                            "Levenshtein dan Jaro-Winkler. Rule ini terutama menjadi baseline ASCII/typosquatting; "
                            "Unicode confusable exact ditangani UTS #39."
                        ),
                    )
                    decision_path.append(
                        f"Visual Distance sangat tinggi terhadap {closest_domain}; minimum status = BAHAYA."
                    )
                elif suspicious_visual:
                    score += visual_cfg["suspicious_impact"]
                    if local_minimum_status != "BAHAYA":
                        local_minimum_status = "MENCURIGAKAN"
                    add_signal(
                        signals,
                        "VISUAL_DISTANCE_SCORE",
                        "Visual Distance Score",
                        "warning",
                        visual_cfg["suspicious_impact"],
                        evidence,
                        (
                            "Domain cukup mirip dengan domain terlindungi sehingga ditandai untuk verifikasi tambahan, "
                            "meskipun belum mencapai ambang kritis."
                        ),
                    )
                    decision_path.append(
                        f"Visual Distance tinggi terhadap {closest_domain}; minimum status = MENCURIGAKAN."
                    )
                else:
                    add_signal(
                        signals,
                        "VISUAL_DISTANCE_SCORE",
                        "Visual Distance Score",
                        "info" if is_punycode else "pass",
                        visual_cfg["punycode_low_similarity_impact"] if is_punycode else 0,
                        evidence,
                        (
                            "Punycode ada tetapi tidak cukup mirip dengan domain terlindungi."
                            if is_punycode
                            else "Tidak ditemukan kemiripan visual yang melewati ambang risiko."
                        ),
                    )
                    if is_punycode:
                        score += visual_cfg["punycode_low_similarity_impact"]
                    decision_path.append("Visual Distance berada di bawah ambang phishing.")

    if is_punycode:
        decoded = decode_idna_hostname(hostname)
        add_signal(
            signals,
            "PUNYCODE_DECODE",
            "Dekode Punycode",
            "info",
            0,
            f"ASCII='{hostname}' -> Unicode='{decoded}'.",
            "Hostname IDNA didekode sebelum pengukuran kemiripan visual agar karakter homograph dapat dibandingkan.",
        )
        decision_path.append(f"Punycode didekode menjadi '{decoded}' untuk analisis visual.")

    # Jika local rule sudah critical, tidak perlu menghubungi target lagi.
    # VirusTotal tetap boleh dicek karena request dilakukan ke API VT, bukan ke target.

    # --------------------------------------------------------
    # 5) VirusTotal pada URL final, bukan shortener awal.
    # --------------------------------------------------------
    vt_minimum_status = None
    vt_result = check_virustotal(final_url)
    if vt_result["available"] and vt_result["state"] == "REPORT_FOUND":
        stats = vt_result["stats"]
        evidence = (
            f"malicious={stats.get('malicious', 0)}, "
            f"suspicious={stats.get('suspicious', 0)}, "
            f"harmless={stats.get('harmless', 0)}, "
            f"undetected={stats.get('undetected', 0)}"
        )
        vt_assessment = evaluate_virustotal_stats(stats)
        vt_minimum_status = vt_assessment["minimum_status"]
        score += vt_assessment["score_impact"]
        add_signal(
            signals,
            "VIRUSTOTAL_REPUTATION",
            "Reputasi VirusTotal",
            vt_assessment["level"],
            vt_assessment["score_impact"],
            evidence,
            vt_assessment["explanation"],
            source="VirusTotal",
            details={
                "state": vt_result.get("state"),
                "stats": stats,
                "last_analysis_date_utc": vt_result.get("last_analysis_date_utc"),
                "tier": vt_assessment.get("tier"),
            },
        )
        decision_path.append(
            f"VirusTotal menilai URL final dengan tier '{vt_assessment['tier']}'."
        )
    elif vt_result["state"] == "NO_REPORT":
        add_signal(
            signals,
            "VIRUSTOTAL_REPUTATION",
            "Reputasi VirusTotal",
            "unknown",
            0,
            "Belum ada laporan URL final yang dapat digunakan.",
            "Ketiadaan laporan bukan bukti bahwa URL aman atau berbahaya.",
            source="VirusTotal",
            details={"state": vt_result.get("state"), "stats": {}},
        )
        decision_path.append("VirusTotal: laporan URL final belum tersedia.")
    else:
        add_signal(
            signals,
            "VIRUSTOTAL_REPUTATION",
            "Reputasi VirusTotal",
            "unknown",
            0,
            f"Pemeriksaan tidak tersedia ({vt_result['state']}).",
            "PhishLab tidak menambah skor hanya karena layanan reputasi tidak tersedia.",
            source="VirusTotal",
            details={"state": vt_result.get("state"), "stats": {}},
        )
        decision_path.append("VirusTotal tidak tersedia; keputusan tidak didasarkan pada kegagalan API.")

    # --------------------------------------------------------
    # 6) Protected-domain reference.
    #    PENTING: daftar ini BUKAN whitelist classifier.
    #    Domain yang tidak ada di daftar tidak mendapat penalti apa pun.
    #    Daftar hanya menjadi referensi untuk deteksi impersonation,
    #    typosquatting, homograph, dan Visual Distance.
    # --------------------------------------------------------
    is_protected_reference = bool(root_domain and root_domain in PROTECTED_DOMAINS)
    if is_protected_reference:
        add_signal(
            signals,
            "PROTECTED_DOMAIN_REFERENCE",
            "Referensi domain terlindungi",
            "pass",
            0,
            f"Root domain final '{root_domain}' terdapat pada PROTECTED_DOMAINS.",
            (
                "Domain ini dikenal sebagai referensi brand/domain terlindungi. "
                "Kecocokan ini tidak mengurangi skor dan tidak membypass pemeriksaan lain."
            ),
        )
        decision_path.append(
            "Root domain final terdapat pada PROTECTED_DOMAINS; tidak ada bonus atau bypass keamanan."
        )
    else:
        add_signal(
            signals,
            "PROTECTED_DOMAIN_REFERENCE",
            "Referensi domain terlindungi",
            "info",
            0,
            f"Root domain final '{root_domain or hostname}' tidak terdapat pada PROTECTED_DOMAINS.",
            (
                "Ketiadaan domain dari daftar referensi adalah kondisi netral. "
                "PhishLab tidak menambah risk score hanya karena sebuah domain belum tercantum di daftar."
            ),
        )
        decision_path.append(
            "Root domain final tidak terdapat pada PROTECTED_DOMAINS; kondisi ini netral (impact 0)."
        )

    # --------------------------------------------------------
    # 7) WHOIS umur root domain (jika tersedia).
    # --------------------------------------------------------
    age = get_domain_age(root_domain) if root_domain else None
    age_cfg = EXPERIMENT_CONFIG["domain_age"]
    young_domain = age is not None and age <= age_cfg["young_domain_days"]
    if young_domain:
        score += age_cfg["young_domain_impact"]
        if local_minimum_status not in {"BAHAYA", "MENCURIGAKAN"}:
            local_minimum_status = "MENCURIGAKAN"
        add_signal(
            signals,
            "DOMAIN_AGE",
            "Umur domain",
            "warning",
            age_cfg["young_domain_impact"],
            f"WHOIS memperkirakan umur root domain sekitar {age} hari.",
            (
                f"Domain berumur {age_cfg['young_domain_days']} hari atau kurang "
                "menjadi indikator risiko tambahan."
            ),
            source="WHOIS",
        )
        decision_path.append(
            f"WHOIS: domain berumur {age} hari (<= {age_cfg['young_domain_days']})."
        )
    elif age is not None:
        add_signal(
            signals,
            "DOMAIN_AGE",
            "Umur domain",
            "pass",
            0,
            f"WHOIS memperkirakan umur root domain sekitar {age} hari.",
            "Umur domain berada di atas ambang domain baru PhishLab.",
            source="WHOIS",
        )
    else:
        add_signal(
            signals,
            "DOMAIN_AGE",
            "Umur domain",
            "unknown",
            0,
            "Tanggal pembuatan root domain tidak tersedia dari WHOIS.",
            "Ketiadaan data WHOIS tidak dianggap sebagai bukti bahaya.",
            source="WHOIS",
        )

    # --------------------------------------------------------
    # 8) Final decision. Hard/critical local signals selalu menang.
    # --------------------------------------------------------
    has_critical = any(signal.get("level") == "critical" for signal in signals)
    if has_critical or local_minimum_status == "BAHAYA" or vt_minimum_status == "BAHAYA":
        status = "BAHAYA"
        decision_path.append("Final: indikator critical aktif, status = BAHAYA.")
    elif local_minimum_status == "MENCURIGAKAN" or vt_minimum_status == "MENCURIGAKAN":
        status = "MENCURIGAKAN"
        decision_path.append("Final: minimal satu indikator kuat menetapkan status = MENCURIGAKAN.")
    elif local_minimum_status == "PERINGATAN" or vt_minimum_status == "PERINGATAN":
        status = "PERINGATAN"
        decision_path.append("Final: terdapat indikator ringan, status = PERINGATAN.")
    else:
        status = "AMAN"
        decision_path.append(
            "Final: tidak ada indikator risiko aktif yang melewati ambang; status = AMAN. "
            "Keanggotaan PROTECTED_DOMAINS tidak digunakan sebagai syarat status AMAN."
        )

    return build_result(
        status,
        score,
        normalized_url,
        final_url,
        hostname,
        root_domain,
        redirect_chain,
        signals,
        decision_path,
        homograph_summary=homograph_summary,
    )


# ============================================================
# ROUTES
# ============================================================
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["X-PhishLab-Version"] = APP_VERSION
    return response


@app.route("/")
def home():
    return render_template("index.html")


@app.get("/health")
@limiter.exempt
def health_check():
    return jsonify({
        "status": "healthy",
        "service": "phishlab",
        "version": APP_VERSION,
        "experiment_id": EXPERIMENT_ID,
        "config_fingerprint": CONFIG_FINGERPRINT,
    }), 200


@app.get("/api/config")
@limiter.exempt
def experiment_config():
    """Konfigurasi publik yang harus disimpan bersama hasil eksperimen."""
    return jsonify({
        "engine_version": APP_VERSION,
        "experiment_id": EXPERIMENT_ID,
        "config_fingerprint": CONFIG_FINGERPRINT,
        "experiment_config": EXPERIMENT_CONFIG,
        "protected_domains": sorted(PROTECTED_DOMAINS),
        "protected_brands": PROTECTED_BRANDS,
        "shortener_domains": sorted(SHORTENER_DOMAINS),
        "unicode_security": UNICODE_METADATA,
        "idna": IDNA_METADATA,
        "analysis_modes": ["full", "homograph_core"],
        "runtime": {
            "python": platform.python_version(),
        },
    }), 200


def classify_scan_error(error):
    """Klasifikasi error untuk analisis success-rate penelitian."""
    message = str(error).lower()
    if "hostname tidak dapat ditemukan" in message or "tidak memiliki alamat ip" in message:
        return "DNS_UNRESOLVED"
    if "internal atau nonpublik" in message or "alamat lokal" in message:
        return "SSRF_BLOCKED"
    if "redirect loop" in message or "terlalu banyak redirect" in message:
        return "REDIRECT_ERROR"
    if "url" in message or "hostname" in message or "port" in message or "scheme" in message:
        return "INVALID_URL"
    return "SCAN_ERROR"


def run_url_scan(raw_url):
    """Shared scan path untuk single scan dan batch scan + metadata eksperimen."""
    started = time.perf_counter()
    scan_timestamp_utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    normalized_url = normalize_url(raw_url)
    result = analyze_url(normalized_url)

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    result["processing_time_ms"] = elapsed_ms
    result["scan_timestamp_utc"] = scan_timestamp_utc
    result["experiment_id"] = EXPERIMENT_ID
    result["config_fingerprint"] = CONFIG_FINGERPRINT

    hostname = urllib.parse.urlsplit(normalized_url).hostname or "unknown"
    logging.info(
        "Audit experiment=%s config=%s domain=%s status=%s risk_score=%s processing_ms=%s",
        EXPERIMENT_ID,
        CONFIG_FINGERPRINT,
        hostname,
        result["status"],
        result["risk_score"],
        elapsed_ms,
    )
    return result



@app.post("/api/homograph")
@limiter.limit("60 per minute")
def homograph_core_api():
    """Dedicated zero-network endpoint for controlled homograph experiments."""
    data = request.get_json(silent=True) or {}
    target = data.get("target", data.get("url", ""))
    try:
        result = analyze_homograph_core(target)
    except ValueError as error:
        return jsonify({"error": str(error), "error_type": "INVALID_RESEARCH_TARGET"}), 400
    return jsonify(result), 200

@app.post("/api/check")
@limiter.limit("10 per minute")
def check_link():
    data = request.get_json(silent=True) or {}

    try:
        result = run_url_scan(data.get("url", ""))
    except ValueError as error:
        return jsonify({
            "error": str(error),
            "error_type": classify_scan_error(error),
        }), 400
    except Exception:
        logging.exception("Kesalahan saat memeriksa URL")
        return jsonify({
            "error": "Terjadi kesalahan internal pada server.",
            "error_type": "INTERNAL_ERROR",
        }), 500

    return jsonify(result), 200


@app.post("/api/batch/parse")
@limiter.limit("12 per minute")
def batch_parse_csv():
    """Validasi dan ekstrak URL dari file CSV tanpa melakukan scan jaringan."""
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "Pilih file CSV terlebih dahulu."}), 400

    if not uploaded.filename.lower().endswith(".csv"):
        return jsonify({"error": "File harus berekstensi .csv."}), 400

    try:
        raw_bytes = uploaded.stream.read(MAX_BATCH_FILE_BYTES + 1)
        urls = parse_batch_csv_bytes(raw_bytes)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except Exception:
        logging.exception("Kesalahan saat membaca CSV batch")
        return jsonify({"error": "CSV tidak dapat diproses."}), 500

    return jsonify({
        "count": len(urls),
        "max_urls": MAX_BATCH_URLS,
        "items": urls,
        "engine_version": APP_VERSION,
        "experiment_id": EXPERIMENT_ID,
        "config_fingerprint": CONFIG_FINGERPRINT,
    }), 200


@app.post("/api/batch/check")
@limiter.limit("120 per minute")
def batch_check_url():
    """
    Scan satu URL dari antrean batch. Satu URL per request mencegah request
    200+ URL berjalan terlalu lama dan terkena timeout worker Gunicorn.
    """
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url", "")

    try:
        result = run_url_scan(raw_url)
    except ValueError as error:
        return jsonify({
            "error": str(error),
            "error_type": classify_scan_error(error),
            "input_url": raw_url,
            "engine_version": APP_VERSION,
            "experiment_id": EXPERIMENT_ID,
            "config_fingerprint": CONFIG_FINGERPRINT,
        }), 400
    except Exception:
        logging.exception("Kesalahan saat batch scan URL")
        return jsonify({
            "error": "Terjadi kesalahan internal pada server.",
            "error_type": "INTERNAL_ERROR",
            "input_url": raw_url,
            "engine_version": APP_VERSION,
            "experiment_id": EXPERIMENT_ID,
            "config_fingerprint": CONFIG_FINGERPRINT,
        }), 500

    return jsonify({
        "summary": compact_batch_result(raw_url, result),
        "detail": result,
    }), 200


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error": "Ukuran request terlalu besar."}), 413


@app.errorhandler(429)
def rate_limit_exceeded(_error):
    return jsonify({"error": "Terlalu banyak permintaan. Coba lagi beberapa saat."}), 429


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8000")),
        debug=False,
    )