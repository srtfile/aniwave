"""
aniwaves_streamlit.py — Streamlit UI for the aniwaves.ru stream URL extractor.

Supports:
  • Route B  — play.echovideo.ru  (server_id=4, "Vidplay")
  • Route A  — gn1r5n.org         (server_id=1, "BYFMS") — full PoW + AES-256-GCM chain
  • Skips    — myvidplay.com, DoodStream (browser-only)

Run:
    streamlit run aniwaves_streamlit.py
"""

import re
import bz2
import gzip
import json
import base64
import hashlib
import secrets
import threading
from io import StringIO

import requests
import streamlit as st
from Crypto.Cipher import AES

# ── PAGE CONFIG ───────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="AniWaves Stream Extractor",
    page_icon="🌊",
    layout="centered",
)

# ── CUSTOM CSS ────────────────────────────────────────────────────────────────

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');

html, body, [class*="css"] {
    font-family: 'Space Grotesk', sans-serif;
}

/* Dark canvas */
.stApp {
    background: #0d0f14;
    color: #e2e8f0;
}

/* Hide Streamlit branding */
#MainMenu, footer, header { visibility: hidden; }

/* Hero banner */
.hero {
    background: linear-gradient(135deg, #1a1f2e 0%, #0d1117 60%, #111827 100%);
    border: 1px solid #1e2d42;
    border-radius: 16px;
    padding: 2rem 2.4rem 1.8rem;
    margin-bottom: 1.6rem;
    text-align: center;
}
.hero h1 {
    font-size: 2rem;
    font-weight: 700;
    letter-spacing: -0.5px;
    margin: 0 0 0.3rem;
    background: linear-gradient(90deg, #38bdf8, #818cf8);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}
.hero p {
    color: #64748b;
    font-size: 0.9rem;
    margin: 0;
}

/* Cards */
.result-card {
    background: #111827;
    border: 1px solid #1e293b;
    border-radius: 12px;
    padding: 1.1rem 1.4rem;
    margin-bottom: 0.8rem;
    transition: border-color 0.2s;
}
.result-card:hover { border-color: #38bdf8; }
.result-card .label {
    font-size: 0.72rem;
    font-weight: 600;
    color: #38bdf8;
    text-transform: uppercase;
    letter-spacing: 1px;
    margin-bottom: 0.4rem;
}
.result-card .url {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.78rem;
    color: #94a3b8;
    word-break: break-all;
}

/* Log box */
.log-box {
    background: #070a10;
    border: 1px solid #1e293b;
    border-radius: 10px;
    padding: 1rem 1.2rem;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.76rem;
    color: #4ade80;
    white-space: pre-wrap;
    max-height: 320px;
    overflow-y: auto;
}

/* Badges */
.badge {
    display: inline-block;
    padding: 2px 10px;
    border-radius: 999px;
    font-size: 0.7rem;
    font-weight: 600;
    margin-left: 6px;
    vertical-align: middle;
}
.badge-sub { background: #1e3a5f; color: #7dd3fc; }
.badge-dub { background: #3b1f5e; color: #c4b5fd; }

/* Streamlit input overrides */
div[data-testid="stTextInput"] input,
div[data-testid="stNumberInput"] input {
    background: #111827 !important;
    border: 1px solid #1e293b !important;
    color: #e2e8f0 !important;
    border-radius: 8px !important;
}
div[data-testid="stSelectbox"] > div {
    background: #111827 !important;
    border: 1px solid #1e293b !important;
    color: #e2e8f0 !important;
    border-radius: 8px !important;
}

/* Primary button */
div[data-testid="stButton"] > button[kind="primary"] {
    background: linear-gradient(135deg, #0ea5e9, #6366f1) !important;
    border: none !important;
    color: white !important;
    font-weight: 600 !important;
    border-radius: 8px !important;
    padding: 0.55rem 2rem !important;
}
div[data-testid="stButton"] > button[kind="primary"]:hover {
    opacity: 0.88 !important;
}

/* Section divider */
hr { border-color: #1e293b; margin: 1.4rem 0; }

.section-title {
    font-size: 0.78rem;
    font-weight: 600;
    color: #475569;
    text-transform: uppercase;
    letter-spacing: 1.2px;
    margin-bottom: 0.8rem;
}
</style>
""", unsafe_allow_html=True)

# ── HERO ──────────────────────────────────────────────────────────────────────

st.markdown("""
<div class="hero">
  <h1>🌊 AniWaves Extractor</h1>
  <p>Extract HLS stream URLs from aniwaves.ru — supports Vidplay (echovideo) &amp; BYFMS (gn1r5n) servers</p>
</div>
""", unsafe_allow_html=True)

# ── HELPERS ───────────────────────────────────────────────────────────────────

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/150.0.0.0 Safari/537.36"
)


def make_session() -> requests.Session:
    sess = requests.Session()
    sess.headers.update({"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"})
    return sess


def b64url_decode(s: str) -> bytes:
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def b64_json(raw: str | bytes) -> dict:
    """Decode a base64-encoded JSON response body (handles bytes or str)."""
    if isinstance(raw, bytes):
        # Raw bytes from response — try to decode as UTF-8 first
        try:
            raw = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            # Server returned binary that isn't valid UTF-8; attempt base64 directly
            raw = raw.strip()
    else:
        raw = raw.strip()
    data = base64.b64decode(raw + "===")
    return json.loads(data)


def decode_source_id(encoded_id: str) -> str:
    step1 = base64.b64decode(encoded_id + "==")
    step2 = base64.b64decode(step1)
    step3 = bz2.decompress(step2)
    step4 = gzip.decompress(step3)
    return step4.decode("utf-8")


def aes_gcm_decrypt(pb: dict) -> dict:
    key_parts = pb["key_parts"]
    n = len(key_parts)
    version = int(pb["version"])
    o = version
    a = 31 - version
    if 1 <= o <= n and 1 <= a <= n:
        key = b64url_decode(key_parts[o - 1]) + b64url_decode(key_parts[a - 1])
    else:
        key = b"".join(b64url_decode(p) for p in key_parts)[:32]
    iv = b64url_decode(pb["iv"])
    payload_raw = b64url_decode(pb["payload"])
    ct, tag = payload_raw[:-16], payload_raw[-16:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    plaintext = cipher.decrypt_and_verify(ct, tag)
    return json.loads(plaintext)


def solve_pow(pow_token: str, difficulty: int) -> str:
    required_zeros = difficulty // 4
    prefix = "0" * required_zeros
    n = 0
    while True:
        digest = hashlib.sha256((pow_token + str(n)).encode()).hexdigest()
        if digest.startswith(prefix):
            return str(n)
        n += 1


# ── EXTRACTION LOGIC ──────────────────────────────────────────────────────────

def load_watch_page(sess, url: str, log):
    log(f"[1] Loading watch page: {url}")
    r = sess.get(url, headers={"Referer": "https://aniwaves.ru/"})
    r.raise_for_status()


def fetch_server_list(sess, anime_id: str, episode: str, log) -> dict:
    url = "https://aniwaves.ru/ajax/server/list"
    log(f"[2] Fetching server list: anime={anime_id} ep={episode}")
    r = sess.get(url, params={"servers": anime_id, "eps": episode},
                 headers={
                     "X-Requested-With": "XMLHttpRequest",
                     "Referer": f"https://aniwaves.ru/watch/naruto-shippuuden-{anime_id}/ep-{episode}",
                 })
    r.raise_for_status()
    data = r.json()
    html = data["result"]

    servers = {"sub": [], "dub": []}
    current_type = None
    for line in re.split(r"(?=<)", html):
        m = re.search(r'data-type="([^"]+)"', line)
        if m:
            current_type = m.group(1)
        m2 = re.search(
            r'data-sv-id="(\d+)"[^>]*data-link-id="([^"]+)"[^>]*>([^<]+)', line
        )
        if m2 and current_type in servers:
            servers[current_type].append({
                "sv_id": m2.group(1),
                "link_id": m2.group(2),
                "name": m2.group(3).strip(),
            })
    return servers


def resolve_sources(sess, link_id: str, referer: str) -> dict:
    url = "https://aniwaves.ru/ajax/sources"
    r = sess.get(url, params={"id": link_id, "asi": "0", "autoPlay": "0"},
                 headers={"X-Requested-With": "XMLHttpRequest", "Referer": referer})
    r.raise_for_status()
    return r.json()["result"]


def extract_gn1r5n(sess, embed_url: str, log) -> list[str]:
    m = re.search(r"/e/([a-z0-9]+)", embed_url)
    if not m:
        raise ValueError(f"Cannot parse gn1r5n code from: {embed_url}")
    code = m.group(1)
    base = "https://gn1r5n.org"
    ref  = embed_url

    log(f"  [gn1r5n] code={code}")
    sess.get(embed_url + "&autostart=true", headers={"Referer": "https://aniwaves.ru/"})

    viewer_id = secrets.token_urlsafe(16)
    device_id = secrets.token_urlsafe(16)
    fingerprint = {"token": "", "viewer_id": viewer_id, "device_id": device_id}

    # Access challenge
    r = sess.post(f"{base}/api/videos/access/challenge",
                  json={}, headers={"Referer": ref})
    challenge_data = b64_json(r.content)
    challenge_id = challenge_data["challenge_id"]
    nonce        = challenge_data["nonce"]

    # Attest (stub EC-P256 key)
    attest_body = {
        "viewer_id": viewer_id,
        "device_id": device_id,
        "challenge_id": challenge_id,
        "nonce": nonce,
        "signature": secrets.token_urlsafe(43),
        "public_key": {
            "crv": "P-256", "ext": True,
            "key_ops": ["verify"], "kty": "EC",
            "x": secrets.token_urlsafe(32),
            "y": secrets.token_urlsafe(32),
        },
    }
    r = sess.post(f"{base}/api/videos/access/attest",
                  json=attest_body, headers={"Referer": ref})
    attest_data = b64_json(r.content)
    fingerprint["token"] = attest_data.get("token", "")

    # PoW puzzle
    r = sess.post(f"{base}/api/videos/{code}/embed/captcha",
                  json={"fingerprint": fingerprint}, headers={"Referer": ref})
    captcha_data = b64_json(r.content)
    pow_token      = captcha_data["pow_token"]
    pow_difficulty = captcha_data["pow_difficulty"]

    log(f"  [gn1r5n] Solving PoW (difficulty={pow_difficulty}) …")
    solution = solve_pow(pow_token, pow_difficulty)
    log(f"  [gn1r5n] PoW solved → {solution}")

    # Captcha verify
    r = sess.post(f"{base}/api/videos/{code}/embed/captcha/verify",
                  json={
                      "pow_token": pow_token,
                      "solution": solution,
                      "fingerprint": fingerprint,
                  },
                  headers={"Referer": ref, "Content-Type": "application/json"})
    b64_json(r.content)  # consume/validate

    # Playback
    r = sess.post(f"{base}/api/videos/{code}/embed/playback",
                  json={"fingerprint": fingerprint},
                  headers={"Referer": ref, "Content-Type": "application/json"})
    pb_outer = b64_json(r.content)
    pb = pb_outer["playback"]

    decrypted = aes_gcm_decrypt(pb)
    sources   = decrypted.get("sources", [])
    return [s["url"] for s in sources if s.get("url")]


def extract_echovideo(sess, embed_url: str, log) -> list[str]:
    log(f"  [echovideo] Loading embed page …")
    sess.get(embed_url + "&autostart=true", headers={"Referer": "https://aniwaves.ru/"})

    m = re.search(r"/embed-1/([A-Za-z0-9_\-]+)", embed_url)
    if not m:
        raise ValueError(f"Cannot parse echovideo token from: {embed_url}")
    token = m.group(1)

    sources_url = f"https://play.echovideo.ru/embed-1/getSources?id={token}"
    r = sess.get(sources_url,
                 headers={"Referer": embed_url.split("?")[0] + "?v=1&asi=0&autoPlay=0&ao=0&autostart=true"})
    r.raise_for_status()
    data = r.json()
    raw = data.get("sources", "")
    if isinstance(raw, str) and raw.startswith("http"):
        return [raw]
    elif isinstance(raw, list):
        return [s["file"] for s in raw if s.get("file")]
    return []


def run_extraction(anime_id: str, episode: str, page_url: str,
                   prefer_dub: bool, log) -> list[dict]:
    sess = make_session()
    referer = f"https://aniwaves.ru/watch/naruto-shippuuden-{anime_id}/ep-{episode}"

    load_watch_page(sess, page_url, log)
    servers = fetch_server_list(sess, anime_id, episode, log)
    log(f"[*] SUB servers: {len(servers['sub'])}  |  DUB servers: {len(servers['dub'])}")

    track = "dub" if prefer_dub and servers["dub"] else "sub"
    server_list = servers[track]
    if not server_list:
        log("  No servers found for selected track.")
        return []

    all_urls = []
    for srv in server_list:
        sv_id   = srv["sv_id"]
        name    = srv["name"]
        link_id = srv["link_id"]

        log(f"\n[3] {track.upper()} — {name} (sv_id={sv_id})")
        try:
            decoded = decode_source_id(link_id)
            log(f"    Link ID decoded: {decoded}")
        except Exception as ex:
            log(f"    decode_source_id error: {ex}")

        try:
            result = resolve_sources(sess, link_id, referer)
        except Exception as ex:
            log(f"    /ajax/sources failed: {ex}")
            continue

        embed_url = result.get("url", "")
        if not embed_url:
            log("    No embed URL returned")
            continue
        log(f"    Embed URL: {embed_url[:90]}…")

        try:
            if "gn1r5n.org" in embed_url:
                urls = extract_gn1r5n(sess, embed_url, log)
            elif "echovideo" in embed_url:
                urls = extract_echovideo(sess, embed_url, log)
            elif "myvidplay.com" in embed_url:
                log("    myvidplay.com — requires browser automation, skipping")
                continue
            elif "playmogo" in embed_url or "dood" in embed_url:
                log("    DoodStream variant — requires browser token, skipping")
                continue
            else:
                log(f"    Unknown embed host, skipping")
                continue
        except Exception as ex:
            log(f"    Extraction failed: {ex}")
            continue

        for u in urls:
            log(f"  ✓ Found: {u}")
            all_urls.append({"server": name, "type": track, "url": u})

    return all_urls


# ── UI ────────────────────────────────────────────────────────────────────────

# Input form
with st.form("extractor_form"):
    st.markdown('<div class="section-title">Source</div>', unsafe_allow_html=True)

    col1, col2 = st.columns([3, 1])
    with col1:
        page_url = st.text_input(
            "Watch page URL",
            value="https://aniwaves.ru/watch/naruto-shippuuden-76416/ep-100",
            placeholder="https://aniwaves.ru/watch/<slug>-<id>/ep-<n>",
        )
    with col2:
        track_pref = st.selectbox("Track", ["DUB", "SUB"])

    # Auto-parse anime ID and episode from URL
    _m = re.search(r"-(\d+)/ep-(\d+)", page_url)
    auto_id  = _m.group(1) if _m else "76416"
    auto_ep  = _m.group(2) if _m else "100"

    col3, col4 = st.columns(2)
    with col3:
        anime_id = st.text_input("Anime ID", value=auto_id)
    with col4:
        episode  = st.text_input("Episode", value=auto_ep)

    submitted = st.form_submit_button("⚡ Extract Stream URLs", type="primary", use_container_width=True)

st.markdown("<hr>", unsafe_allow_html=True)

# ── RUN ───────────────────────────────────────────────────────────────────────

if submitted:
    if not anime_id.strip() or not episode.strip():
        st.error("Please fill in Anime ID and Episode.")
        st.stop()

    prefer_dub = (track_pref == "DUB")

    log_lines = []

    def log(msg: str):
        log_lines.append(msg)

    st.markdown('<div class="section-title">Log</div>', unsafe_allow_html=True)
    log_placeholder = st.empty()
    result_placeholder = st.empty()

    with st.spinner("Extracting…"):
        # Run synchronously (Streamlit's threading model doesn't need threads here)
        results = run_extraction(
            anime_id=anime_id.strip(),
            episode=episode.strip(),
            page_url=page_url.strip(),
            prefer_dub=prefer_dub,
            log=log,
        )

    # Show log
    log_placeholder.markdown(
        f'<div class="log-box">{chr(10).join(log_lines)}</div>',
        unsafe_allow_html=True,
    )

    st.markdown("<hr>", unsafe_allow_html=True)

    # Show results
    if results:
        st.markdown(
            f'<div class="section-title">Stream URLs — {len(results)} found</div>',
            unsafe_allow_html=True,
        )
        for item in results:
            badge_cls = "badge-dub" if item["type"] == "dub" else "badge-sub"
            st.markdown(f"""
<div class="result-card">
  <div class="label">
    {item['server']}
    <span class="badge {badge_cls}">{item['type'].upper()}</span>
  </div>
  <div class="url">{item['url']}</div>
</div>
""", unsafe_allow_html=True)
            # Copy-friendly text area
            st.code(item["url"], language=None)
    else:
        st.warning("No stream URLs found. Check the log above for details.")

# ── FOOTER ────────────────────────────────────────────────────────────────────

st.markdown("""
<div style="text-align:center; margin-top:2.5rem; color:#334155; font-size:0.75rem;">
  Supports Vidplay (echovideo) · BYFMS (gn1r5n + PoW + AES-256-GCM)<br>
  myvidplay.com &amp; DoodStream require browser automation
</div>
""", unsafe_allow_html=True)
