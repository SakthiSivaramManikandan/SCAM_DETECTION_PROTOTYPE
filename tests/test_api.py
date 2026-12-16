"""Automated tests of the prototype against the functional requirements. Run: python -m pytest -q"""
import io
import os
import sys
import tempfile
import time

os.environ["SCAMHELP_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["LLM_ENABLED"] = "0"
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from fastapi.testclient import TestClient

from app import main, security

client = TestClient(main.app)
SCAM_LT = "Omniva: siunta sulaikyta dėl nesumokėto saugojimo mokesčio. Apmokėkite per 24 val.: https://omniva-mokestis.info"
SAFE_LT = "Omniva: Jūsų siunta įdėta į paštomatą Vilnius Panorama. PIN kodas 908112. Galioja iki 22.11."


def login(name):
    u = main.con.execute("SELECT totp_secret FROM staff_user WHERE username=?", (name,)).fetchone()
    r = client.post("/api/auth/login", json={"username": name, "password": "change-me-" + name, "code": security.totp(u["totp_secret"])})
    assert r.status_code == 200
    return {"Authorization": "Bearer " + r.json()["token"]}


# FR1 input limits
@pytest.mark.parametrize("text,code", [("", 422), ("   ", 422), ("x" * 2001, 422), ("x" * 2000, 200)])
def test_fr1_length(text, code):
    assert client.post("/api/check", json={"text": text}).status_code == code


# FR3 language, FR4 verdict, FR5 type, FR6 warning signs with quotes, FR8 look-alike link
def test_scam_message_lithuanian():
    r = client.post("/api/check", json={"text": SCAM_LT, "channel": "sms"}).json()
    assert r["language"] == "lt"
    assert r["verdict"] == "scam"
    assert r["scam_type"] == "parcel"
    codes = [s["code"] for s in r["warning_signs"]]
    assert "lookalike_link" in codes
    assert all(s["quote"] for s in r["warning_signs"])
    assert r["next_steps"]


def test_genuine_message():
    r = client.post("/api/check", json={"text": SAFE_LT}).json()
    assert r["verdict"] == "likely_safe"
    assert r["reminder"]  # NFR13 reminder on every likely-safe result


@pytest.mark.parametrize("text,lang", [("Привет, переведи мне 200 евро сегодня, срочно", "ru"),
                                       ("Your parcel is waiting, pay the fee here", "en"),
                                       ("Labas, gal gali padeti? Atsiusiu koda i tavo telefona", "lt"),
                                       ("Hola, tu paquete está retenido", "other")])
def test_fr3_language(text, lang):
    assert client.post("/api/check", json={"text": text}).json()["language"] == lang


def test_fr3_other_language_note():
    r = client.post("/api/check", json={"text": "Hola, tu paquete está retenido, paga aquí"}).json()
    assert r["language_note"]


# FR9 screenshot text extraction
def test_fr9_screenshot():
    pytest.importorskip("pytesseract")
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (900, 120), "white")
    try:
        font = ImageFont.truetype("DejaVuSans.ttf", 28)
    except OSError:
        font = ImageFont.load_default()
    ImageDraw.Draw(img).text((10, 40), "Your parcel is held. Pay 1.99 EUR now", fill="black", font=font)
    buf = io.BytesIO(); img.save(buf, "PNG")
    r = client.post("/api/extract-text", files={"file": ("s.png", buf.getvalue(), "image/png")})
    if r.status_code == 503:
        pytest.skip("Tesseract not installed")
    assert "parcel" in r.json()["text"].lower()


def test_fr9_wrong_file():
    r = client.post("/api/extract-text", files={"file": ("a.txt", b"hello", "text/plain")})
    assert r.status_code == 422


# FR10 phone call
def test_fr10_call():
    r = client.post("/api/check-call", json={"who": "migration", "wanted": ["money"], "urgent": True}).json()
    assert r["verdict"] == "scam" and r["scam_type"] == "fake_officials"


# FR11, FR12 help
def test_fr11_fr12_help():
    r = client.get("/api/help", params={"situation": "paid", "scam_type": "rental"}).json()
    assert any("bank" in s.lower() for s in r["steps"])
    assert any(c["reach"] == "112" for c in r["contacts"])
    assert client.get("/api/help", params={"situation": "xyz"}).status_code == 422


# FR14 report needs consent and is masked (NFR10); FR15 alerts; FR17, FR18 staff
def test_reports_and_alerts():
    text = "Pay 280 EUR to LT12 3456 7890 1234 5678 or call +370 612 34567, code 482913"
    assert client.post("/api/reports", json={"text": text, "verdict": "scam", "consent": False}).status_code == 422
    assert client.post("/api/reports", json={"text": text, "verdict": "scam", "scam_type": "rental", "consent": True}).status_code == 200
    stored = main.con.execute("SELECT masked_text FROM report ORDER BY id DESC").fetchone()[0]
    assert "<IBAN>" in stored and "<PHONE>" in stored and "<NUMBER>" in stored and "482913" not in stored
    assert client.get("/api/staff/reports").status_code == 401
    h = login("staff")
    groups = client.get("/api/staff/reports", headers=h).json()
    assert groups and groups[0]["count"] >= 1
    client.post("/api/staff/alerts", headers=h, json={"title": "Fake rental adverts", "body": "Do not pay deposits before viewing."})
    assert any(a["title"] == "Fake rental adverts" for a in client.get("/api/alerts").json())


# NFR9 no message text stored by a normal check
def test_nfr9_no_text_stored():
    client.post("/api/check", json={"text": "unique-marker-text-12345 pay now"})
    cols = [r[1] for r in main.con.execute("PRAGMA table_info(check_log)")]
    assert "text" not in cols


# NFR11 two-factor login
def test_nfr11_wrong_code():
    r = client.post("/api/auth/login", json={"username": "staff", "password": "change-me-staff", "code": "000000"})
    assert r.status_code == 401


# FR19 administrator changes the knowledge base; staff cannot
def test_fr19_admin_sender():
    assert client.post("/api/admin/senders", headers=login("staff"), json={}).status_code == 403
    h = login("admin")
    assert client.post("/api/admin/senders", headers=h, json={"organisation": "X", "domain": "not a domain", "keywords": "x"}).status_code == 422
    msg = "Kaunas Parking: unpaid fine, pay here https://kaunasparking-pay.com"
    before = client.post("/api/check", json={"text": msg}).json()
    client.post("/api/admin/senders", headers=h, json={"organisation": "Kaunas Parking", "domain": "kaunasparking.lt", "keywords": "kaunas parking"})
    after = client.post("/api/check", json={"text": msg}).json()
    assert "lookalike_link" in [s["code"] for s in after["warning_signs"]]
    assert after["score"] >= before["score"]


def test_fr19_bad_rule():
    assert client.post("/api/admin/rules", headers=login("admin"), json={"code": "x", "description": "x", "pattern": "([", "weight": 0.2}).status_code == 422


# NFR3 speed of the classification (server side)
def test_nfr3_speed():
    times = []
    for _ in range(50):
        t = time.perf_counter(); client.post("/api/check", json={"text": SCAM_LT}); times.append(time.perf_counter() - t)
    times.sort()
    assert times[int(0.95 * len(times)) - 1] < 5.0


# NFR8 guide available for offline caching
def test_guide():
    g = client.get("/api/guide").json()
    assert sum(len(c["types"]) for c in g["categories"]) >= 19 and g["emergency_steps"]["paid"]


# FR7 and NFR7: language model explanation through Ollama's API (a small stub server stands in for Ollama)
def test_fr7_llm_stub():
    import json, threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from app import llm

    class Stub(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            body = json.dumps({"message": {"content": json.dumps({"explanation": "This is a fake courier message.", "translation": "Omniva: parcel held."})}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass

    srv = HTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    old = (llm.LLM_ENABLED, llm.OLLAMA_URL)
    llm.LLM_ENABLED, llm.OLLAMA_URL = True, f"http://127.0.0.1:{srv.server_port}"
    try:
        r = client.post("/api/explain", json={"text": SCAM_LT, "verdict": "scam", "scam_type": "parcel", "language": "lt"}).json()
        assert r["source"] == "language_model" and r["translation"]
        llm.OLLAMA_URL = "http://127.0.0.1:9"  # nothing listening: fallback (NFR7)
        r = client.post("/api/explain", json={"text": SCAM_LT, "verdict": "scam", "language": "lt"}).json()
        assert r["source"] == "unavailable"
    finally:
        llm.LLM_ENABLED, llm.OLLAMA_URL = old
        srv.shutdown()


def test_language_english_with_lithuanian_street():
    t = "Hi! The flat on Savanorių pr. is still available. Please pay the deposit via Wise today."
    assert client.post("/api/check", json={"text": t}).json()["language"] == "en"
