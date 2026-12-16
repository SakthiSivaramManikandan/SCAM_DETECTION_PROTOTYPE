"""ScamHelp prototype: FastAPI server with the student API, the staff and administrator API, and the
web front end (served from /static). Run with:  python -m uvicorn app.main:app --port 8000"""
import io
import os
import re
import time
from typing import List, Optional

from fastapi import Depends, FastAPI, File, Header, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import db, llm, security
from .detector import Detector, strip_accents

ROOT = os.path.dirname(os.path.dirname(__file__))
STATIC = os.path.join(ROOT, "static")
CHANNELS = {"sms", "whatsapp", "telegram", "messenger", "email", "other", "call"}
SITUATIONS = {"not_paid", "paid", "shared_code", "shared_data"}

app = FastAPI(title="ScamHelp prototype")
con = db.connect()
db.init(con)
detector = Detector()
MODEL_STATUS = detector.load_or_train()
detector.load_knowledge(con)


def first_run_users():
    """Create one staff and one admin account on the first start and print their 2FA secrets."""
    if con.execute("SELECT COUNT(*) FROM staff_user").fetchone()[0]:
        return
    for name, role in (("staff", "staff"), ("admin", "admin")):
        pw = os.environ.get(f"SCAMHELP_{name.upper()}_PASSWORD", "change-me-" + name)
        sec = security.new_totp_secret()
        con.execute("INSERT INTO staff_user(username,password_hash,totp_secret,role) VALUES (?,?,?,?)",
                    (name, security.hash_password(pw), sec, role))
        print(f"[ScamHelp] created {role} account '{name}' password '{pw}'. Add this key to an authenticator app: {sec}")
    con.commit()


first_run_users()


# ================================================================ helpers
def type_info(code):
    if not code:
        return None
    r = con.execute("""SELECT t.code, t.name, t.description, t.example, t.advice, c.name AS category
                       FROM scam_type t JOIN scam_category c ON c.id=t.category_id WHERE t.code=?""", (code,)).fetchone()
    return dict(r) if r else {"code": code, "name": code, "description": "", "example": "", "advice": "", "category": ""}


def steps_for(scam_type, situation):
    rows = db.rows(con, """SELECT text, step_order, scam_type FROM next_step
                           WHERE situation=? AND (scam_type='*' OR scam_type=?) ORDER BY step_order, scam_type DESC""",
                   (situation, scam_type or "*"))
    # a type-specific step replaces the general step with the same number
    by_order = {}
    for r in rows:
        if r["step_order"] not in by_order or r["scam_type"] != "*":
            by_order[r["step_order"]] = r["text"]
    return [by_order[k] for k in sorted(by_order)]


def contacts_for(situation):
    return [r for r in db.rows(con, "SELECT name, reach, purpose, situations FROM contact")
            if r["situations"] == "*" or situation in r["situations"].split(",")]


def template_explanation(verdict, tinfo, signs):
    if verdict == "likely_safe":
        return ("No clear scam signs were found. This does not prove the message is safe: if it asks for money, "
                "codes or personal data, check with the organisation through its official website or app.")
    first = "This message is very likely a scam" if verdict == "scam" else "This message has signs of a scam"
    t = f": {tinfo['name'].lower()}. {tinfo['description']}" if tinfo else "."
    return f"{first}{t} {tinfo['advice'] if tinfo else ''}".strip()


def build_result(text, channel, kind, analysis=None):
    t0 = time.perf_counter()
    r = analysis or detector.analyse(text)
    tinfo = type_info(r["scam_type"])
    result = {
        **r, "channel": channel, "type": tinfo,
        "explanation": template_explanation(r["verdict"], tinfo, r["warning_signs"]),
        "next_steps": steps_for(r["scam_type"], "not_paid") if r["verdict"] != "likely_safe" else [],
        "reminder": "No check is 100% reliable. Never share passwords, card details or codes." if r["verdict"] == "likely_safe" else None,
        "language_note": None if r["language"] in ("en", "lt", "ru") else
        "This message is not in English, Lithuanian or Russian, so the result may be less reliable.",
        "llm_available": llm.LLM_ENABLED,
    }
    # FR: no message text is stored (NFR9), only the outcome
    con.execute("INSERT INTO check_log(created_at,verdict,scam_type,language,channel,input_kind,duration_ms) VALUES (?,?,?,?,?,?,?)",
                (db.now(), r["verdict"], r["scam_type"], r["language"], channel, kind, round((time.perf_counter() - t0) * 1000 + r["duration_ms"], 1)))
    con.commit()
    return result


# ================================================================ student API
class CheckIn(BaseModel):
    text: str = Field(..., description="Message text (FR1)")
    channel: Optional[str] = "other"


@app.post("/api/check")
def check(body: CheckIn):
    text = body.text.strip()
    if not 1 <= len(text) <= 2000:
        raise HTTPException(422, "The message must be between 1 and 2,000 characters.")
    channel = body.channel if body.channel in CHANNELS else "other"
    return build_result(text, channel, "text")


@app.post("/api/extract-text")
async def extract_text(file: UploadFile = File(...)):
    """FR9: read the text of a screenshot. The student checks and corrects it before the check."""
    data = await file.read()
    if file.content_type not in ("image/png", "image/jpeg") or len(data) > 10 * 1024 * 1024:
        raise HTTPException(422, "Please upload a PNG or JPEG image of up to 10 MB.")
    try:
        import pytesseract
        from PIL import Image
        img = Image.open(io.BytesIO(data))
        langs = [l for l in ("eng", "lit", "rus") if l in pytesseract.get_languages(config="")]
        text = pytesseract.image_to_string(img, lang="+".join(langs) or "eng")
    except Exception:
        raise HTTPException(503, "Text extraction is not available on this server. Please type the message instead.")
    text = re.sub(r"[ \t]+", " ", text).strip()
    if not text:
        raise HTTPException(422, "No text was found in the image. Please type the message instead.")
    return {"text": text[:2000]}


class CallIn(BaseModel):
    who: str                      # police, migration, bank, courier, embassy, employer, relative, tech, other
    wanted: List[str] = []        # money, code, personal_data, remote_access, move_money, other
    urgent: bool = False
    details: str = ""


WHO_TEXT = {"police": "the police", "migration": "the Migration Department", "bank": "my bank", "courier": "a courier company",
            "embassy": "my embassy", "employer": "an employer", "relative": "a relative", "tech": "technical support", "other": "someone"}
WANT_TEXT = {"money": "asked me to pay money", "code": "asked me to tell a code or confirm Smart-ID", "personal_data": "asked for my personal data",
             "remote_access": "asked me to install an app or give remote access", "move_money": "asked me to move money to another account",
             "other": "asked for something else"}


@app.post("/api/check-call")
def check_call(body: CallIn):
    """FR10: describe a phone call with short answers."""
    parts = [f"A caller said they were from {WHO_TEXT.get(body.who, 'someone')}."]
    parts += [f"They {WANT_TEXT[w]}." for w in body.wanted if w in WANT_TEXT]
    if body.urgent:
        parts.append("They said it was urgent and had to be done today.")
    if body.details.strip():
        parts.append(body.details.strip()[:1500])
    text = " ".join(parts)
    r = detector.analyse(text)
    for s in r["warning_signs"]:
        s["quote"] = ""  # the text was put together by the app, so quoting it would not help
    official = body.who in ("police", "migration", "bank", "embassy", "courier", "tech")
    risky = set(body.wanted) & {"money", "code", "remote_access", "move_money", "personal_data"}
    if official and risky:
        sign = {"code": "call_request", "quote": "", "text": f"Someone claiming to be {WHO_TEXT[body.who]} asked you on the phone to "
                + ", ".join(WANT_TEXT[w].replace('asked me to ', '').replace('asked for my ', 'give your ') for w in sorted(risky))
                + ". Real organisations do not do this by phone."}
        r["warning_signs"].insert(0, sign)
        r["verdict"] = "scam"
        r["score"] = max(r["score"], 0.9)
        r["scam_type"] = {"bank": "fake_bank", "embassy": "virtual_kidnapping", "tech": "tech_support", "courier": "parcel"}.get(body.who, "fake_officials")
    elif risky and body.urgent and r["verdict"] == "likely_safe":
        r["verdict"] = "suspicious"
        r["scam_type"] = r["scam_type"] or detector._type(text, [])
        r["warning_signs"].insert(0, {"code": "call_pressure", "quote": "", "text": "The caller asked for money, codes or data under time pressure"})
    return build_result(text, "call", "call", analysis=r)


class ExplainIn(BaseModel):
    text: str
    verdict: str
    scam_type: Optional[str] = None
    warning_signs: List[str] = []
    language: str = "en"


@app.post("/api/explain")
def explain(body: ExplainIn):
    """FR7 and a richer explanation from the language model, requested after the result is shown (NFR3, NFR7)."""
    tinfo = type_info(body.scam_type)
    t0 = time.perf_counter()
    out = llm.explain(body.text[:2000], body.verdict, tinfo["name"] if tinfo else None, body.warning_signs, body.language)
    if out and out["explanation"]:
        return {**out, "source": "language_model", "seconds": round(time.perf_counter() - t0, 1)}
    return {"explanation": None, "translation": "", "source": "unavailable", "seconds": round(time.perf_counter() - t0, 1)}


@app.get("/api/help")
def help_steps(situation: str = "paid", scam_type: Optional[str] = None):
    """FR11, FR12: next steps and contacts for a situation."""
    if situation not in SITUATIONS:
        raise HTTPException(422, "Unknown situation.")
    return {"situation": situation, "steps": steps_for(scam_type, situation), "contacts": contacts_for(situation)}


class ReportIn(BaseModel):
    text: str
    verdict: str
    scam_type: Optional[str] = None
    channel: Optional[str] = "other"
    language: Optional[str] = None
    consent: bool = False


@app.post("/api/reports/preview")
def report_preview(body: ReportIn):
    """UC5 step 2: show exactly what would be sent."""
    return {"masked_text": security.mask(body.text[:2000]), "scam_type": body.scam_type, "channel": body.channel}


@app.post("/api/reports")
def create_report(body: ReportIn):
    """FR14: store an anonymised report, only with explicit consent (NFR9, NFR10)."""
    if not body.consent:
        raise HTTPException(422, "Consent is required.")
    if body.verdict not in ("scam", "suspicious"):
        raise HTTPException(422, "Only scam or suspicious results can be reported.")
    con.execute("INSERT INTO report(created_at,scam_type,verdict,channel,language,masked_text) VALUES (?,?,?,?,?,?)",
                (db.now(), body.scam_type, body.verdict, body.channel, body.language, security.mask(body.text[:2000])))
    con.commit()
    return {"ok": True}


@app.get("/api/alerts")
def alerts():
    """FR15: active warnings for the start screen."""
    return db.rows(con, "SELECT id, created_at, title, body, scam_type FROM alert WHERE active=1 ORDER BY created_at DESC")


@app.get("/api/guide")
def guide():
    """FR16: the scam guide (cached by the service worker for offline use, NFR8)."""
    types = db.rows(con, """SELECT t.code, t.name, t.description, t.example, t.advice, c.name AS category
                            FROM scam_type t JOIN scam_category c ON c.id=t.category_id WHERE t.active=1 ORDER BY c.id, t.id""")
    cats = {}
    for t in types:
        cats.setdefault(t["category"], []).append(t)
    return {"categories": [{"name": k, "types": v} for k, v in cats.items()], "contacts": contacts_for("paid"),
            "emergency_steps": {s: steps_for(None, s) for s in ("paid", "shared_code", "shared_data")}}


@app.get("/api/status")
def status():
    return {"model": MODEL_STATUS, "llm_enabled": llm.LLM_ENABLED, "llm_model": llm.OLLAMA_MODEL,
            "rules": len(detector.rules), "official_domains": len(detector.senders)}


# ================================================================ staff and administrator API
class LoginIn(BaseModel):
    username: str
    password: str
    code: str


@app.post("/api/auth/login")
def login(body: LoginIn):
    u = con.execute("SELECT * FROM staff_user WHERE username=?", (body.username,)).fetchone()
    if not u or not security.check_password(body.password, u["password_hash"]) or not security.check_totp(u["totp_secret"], body.code):
        raise HTTPException(401, "Wrong username, password or code.")
    return {"token": security.make_token(u["id"], u["role"]), "role": u["role"]}


def user(authorization: str = Header("")):
    data = security.read_token(authorization.replace("Bearer ", ""))
    if not data:
        raise HTTPException(401, "Please sign in.")
    return data


def admin(u=Depends(user)):
    if u["role"] != "admin":
        raise HTTPException(403, "Administrator only.")
    return u


@app.get("/api/staff/reports")
def staff_reports(u=Depends(user)):
    """FR17: anonymised reports grouped by scam type and week."""
    rows = db.rows(con, "SELECT * FROM report ORDER BY created_at DESC")
    groups = {}
    for r in rows:
        week = time.strftime("%G-W%V", time.gmtime(r["created_at"]))
        groups.setdefault((r["scam_type"] or "unknown", week), []).append(r)
    return [{"scam_type": k[0], "type_name": (type_info(k[0]) or {}).get("name", k[0]), "week": k[1], "count": len(v), "reports": v}
            for k, v in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0][1]))]


class AlertIn(BaseModel):
    title: str = Field(..., min_length=3, max_length=120)
    body: str = Field(..., min_length=3, max_length=1000)
    scam_type: Optional[str] = None
    active: bool = True


@app.post("/api/staff/alerts")
def add_alert(body: AlertIn, u=Depends(user)):
    """FR18: publish a warning."""
    cur = con.execute("INSERT INTO alert(created_at,title,body,scam_type,active,created_by) VALUES (?,?,?,?,?,?)",
                      (db.now(), body.title, body.body, body.scam_type, int(body.active), u["uid"]))
    con.commit()
    return {"id": cur.lastrowid}


@app.get("/api/staff/alerts")
def list_alerts(u=Depends(user)):
    return db.rows(con, "SELECT * FROM alert ORDER BY created_at DESC")


@app.put("/api/staff/alerts/{aid}")
def edit_alert(aid: int, body: AlertIn, u=Depends(user)):
    con.execute("UPDATE alert SET title=?, body=?, scam_type=?, active=? WHERE id=?", (body.title, body.body, body.scam_type, int(body.active), aid))
    con.commit()
    return {"ok": True}


@app.delete("/api/staff/alerts/{aid}")
def delete_alert(aid: int, u=Depends(user)):
    con.execute("DELETE FROM alert WHERE id=?", (aid,))
    con.commit()
    return {"ok": True}


# FR19: generic administration of the knowledge base, with validation
ADMIN_TABLES = {
    "senders": ("official_sender", ["organisation", "domain", "keywords"]),
    "contacts": ("contact", ["name", "reach", "purpose", "situations"]),
    "rules": ("warning_rule", ["code", "description", "pattern", "weight", "type_hint", "active"]),
    "steps": ("next_step", ["scam_type", "situation", "step_order", "text"]),
    "types": ("scam_type", ["code", "name", "category_id", "description", "example", "advice", "active"]),
}
DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$")


def validate(kind, item):
    if kind == "senders" and not DOMAIN_RE.match(str(item.get("domain", "")).lower()):
        raise HTTPException(422, "Invalid domain, e.g. omniva.lt")
    if kind == "rules":
        try:
            re.compile(item.get("pattern", ""))
        except re.error as e:
            raise HTTPException(422, f"Invalid pattern: {e}")
        if not 0 < float(item.get("weight", 0)) < 1:
            raise HTTPException(422, "Weight must be between 0 and 1.")
    if kind == "steps" and item.get("situation") not in SITUATIONS:
        raise HTTPException(422, "Unknown situation.")


@app.get("/api/admin/{kind}")
def admin_list(kind: str, u=Depends(admin)):
    if kind not in ADMIN_TABLES:
        raise HTTPException(404)
    return db.rows(con, f"SELECT * FROM {ADMIN_TABLES[kind][0]} ORDER BY id")


@app.post("/api/admin/{kind}")
def admin_add(kind: str, item: dict, u=Depends(admin)):
    if kind not in ADMIN_TABLES:
        raise HTTPException(404)
    table, cols = ADMIN_TABLES[kind]
    validate(kind, item)
    use = [c for c in cols if c in item]
    try:
        cur = con.execute(f"INSERT INTO {table}({','.join(use)}) VALUES ({','.join('?' * len(use))})", [item[c] for c in use])
    except Exception as e:
        raise HTTPException(422, str(e))
    con.commit()
    detector.load_knowledge(con)
    return {"id": cur.lastrowid}


@app.put("/api/admin/{kind}/{iid}")
def admin_edit(kind: str, iid: int, item: dict, u=Depends(admin)):
    if kind not in ADMIN_TABLES:
        raise HTTPException(404)
    table, cols = ADMIN_TABLES[kind]
    validate(kind, item)
    use = [c for c in cols if c in item]
    con.execute(f"UPDATE {table} SET {','.join(c + '=?' for c in use)} WHERE id=?", [item[c] for c in use] + [iid])
    con.commit()
    detector.load_knowledge(con)
    return {"ok": True}


@app.delete("/api/admin/{kind}/{iid}")
def admin_delete(kind: str, iid: int, u=Depends(admin)):
    if kind not in ADMIN_TABLES:
        raise HTTPException(404)
    con.execute(f"DELETE FROM {ADMIN_TABLES[kind][0]} WHERE id=?", (iid,))
    con.commit()
    detector.load_knowledge(con)
    return {"ok": True}


# ================================================================ web front end
@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


@app.get("/staff")
def staff_page():
    return FileResponse(os.path.join(STATIC, "staff.html"))


@app.get("/sw.js")
def service_worker():
    return FileResponse(os.path.join(STATIC, "sw.js"), media_type="application/javascript")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
