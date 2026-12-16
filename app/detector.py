"""Detection module: language detection, link checks, warning-sign rules, a calibrated linear SVM
for the verdict and a second linear SVM for the scam type. The rules and the official sender
domains are read from the database, so the administrator can change them (FR19, NFR12)."""
import os
import re
import time
import unicodedata
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import make_pipeline, make_union
from sklearn.svm import LinearSVC

from .seed import SHORTENERS, SUSPICIOUS_TLDS

ROOT = os.path.dirname(os.path.dirname(__file__))
DATA = os.path.join(ROOT, "data")
MODEL_PATH = os.path.join(ROOT, "model.joblib")

# thresholds on the combined score, chosen on the validation set (see evaluate.py)
SCAM_T = 0.70
SUSPICIOUS_T = 0.40

# dataset scam types -> application scam type codes
TYPE_MAP = {
    "authority_impersonation": "fake_officials", "delivery_phishing": "parcel", "rental_fraud": "rental",
    "job_task_scam": "fake_job", "money_mule": "money_mule", "investment_scam": "investment",
    "account_phishing": "account_phishing", "other_spam": "other",
}

URL_RE = re.compile(r"(https?://[^\s<>\"')]+|www\.[^\s<>\"')]+|\b[a-z0-9][a-z0-9-]{1,62}\.(?:[a-z]{2,10})(?:/[^\s<>\"')]*)?)", re.I)
CYR = re.compile(r"[Ѐ-ӿ]")
LT_CHARS = re.compile(r"[ąčęėįšųūžĄČĘĖĮŠŲŪŽ]")
LT_WORDS = re.compile(r"\b(jūsų|jusu|siunta|siuntos|sąskait\w*|saskait\w*|sumokė\w*|sumoke\w*|nuorod\w*|labas|sveiki|"
                      r"kad|yra|per|val|šiandien|siandien|mokest\w*|užsakym\w*|uzsakym\w*|prašome|prasome|kodas|kodą|"
                      r"pinig\w*|darbas|butą|buta|gali|galite|jums|jus|nr)\b", re.I)


EN_WORDS = set("""the a an to of and or in on at for from your you is are was be been your yours we our us it this that
with by as if not no can will please now here click link pay paid account bank parcel package delivery code send call
has have had my me i he she they them their there what when where how why hi hello dear sorry today tomorrow""".split())


def strip_accents(s):
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


MIXED = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[\u0400-\u04FF])\w{3,}\b")


def detect_language(text):
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return "other"
    if len(MIXED.findall(text)) >= 2:
        return "en"  # Latin text disguised with Cyrillic look-alike letters
    if len(CYR.findall(text)) / len(letters) > 0.3:
        return "ru"
    words = re.findall(r"[a-zA-Z']+", text.lower())
    en_share = sum(w in EN_WORDS for w in words) / max(len(words), 1)
    if en_share >= 0.25 and len(words) >= 5:
        return "en"
    if len(LT_CHARS.findall(text)) >= 2 or len(LT_WORDS.findall(text)) >= 2:
        return "lt"
    if sum(c.isascii() for c in letters) / len(letters) > 0.9:
        en = sum(w in EN_WORDS for w in words)
        if en >= 1 and en / max(len(words), 1) >= 0.12 or len(words) < 3:
            return "en"
    return "other"


def registered_domain(host):
    host = host.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    parts = host.split(".")
    # keep three labels for known second-level public suffixes such as lrv.lt
    if len(parts) >= 3 and ".".join(parts[-2:]) in ("lrv.lt",):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def find_links(text):
    out = []
    for m in URL_RE.finditer(text):
        raw = m.group(0).rstrip(".,;:!?")
        if "@" in text[max(0, m.start() - 1):m.start()]:
            continue  # part of an e-mail address
        url = raw if raw.lower().startswith("http") else "http://" + raw
        host = urlparse(url).hostname or ""
        if "." not in host or host.replace(".", "").isdigit() and False:
            continue
        tld = host.rsplit(".", 1)[-1].lower()
        if tld.isdigit() or len(tld) < 2:
            continue
        out.append({"raw": raw, "host": host.lower(), "domain": registered_domain(host), "tld": tld})
    return out


def _span(text, m, pad=25):
    a, b = max(0, m.start() - pad), min(len(text), m.end() + pad)
    s = text[a:b].strip()
    return ("…" if a > 0 else "") + s + ("…" if b < len(text) else "")


class Detector:
    def __init__(self):
        self.verdict_model = None
        self.type_model = None
        self.rules = []
        self.senders = []

    # ------------------------------------------------------------------ models
    @staticmethod
    def _features():
        return make_union(
            TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True),
            TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True),
        )

    def train(self, train_csv=None):
        train = pd.read_csv(train_csv or os.path.join(DATA, "train.csv"))
        train = train[train["label"].isin(["scam", "legitimate"])]
        self.verdict_model = make_pipeline(
            self._features(),
            CalibratedClassifierCV(LinearSVC(class_weight="balanced"), method="sigmoid", cv=5))
        self.verdict_model.fit(train["text"], (train["label"] == "scam").astype(int))
        scams = train[train["label"] == "scam"]
        self.type_model = make_pipeline(self._features(), LinearSVC(class_weight="balanced"))
        self.type_model.fit(scams["text"], scams["scam_type"].map(TYPE_MAP).fillna("other"))
        joblib.dump({"verdict": self.verdict_model, "type": self.type_model}, MODEL_PATH)

    def load_or_train(self):
        if os.path.exists(MODEL_PATH):
            try:
                m = joblib.load(MODEL_PATH)
                self.verdict_model, self.type_model = m["verdict"], m["type"]
                return "loaded"
            except Exception:
                pass
        self.train()
        return "trained"

    def load_knowledge(self, con):
        self.rules = []
        for r in con.execute("SELECT code, description, pattern, weight, type_hint FROM warning_rule WHERE active=1"):
            try:
                self.rules.append((r["code"], r["description"], re.compile(r["pattern"], re.I | re.S), r["weight"], r["type_hint"]))
            except re.error:
                continue
        self.senders = [dict(r) for r in con.execute("SELECT organisation, domain, keywords FROM official_sender")]

    # ------------------------------------------------------------------ link checks (FR8)
    def check_links(self, text):
        signs, official = [], []
        low = strip_accents(text.lower())
        links = find_links(text)
        mentioned = {}
        for s in self.senders:
            for kw in [k.strip() for k in s["keywords"].split(",") if k.strip()]:
                if re.search(r"(?<![a-z])" + re.escape(kw), low):
                    mentioned.setdefault(s["organisation"], set()).add(s["domain"])
        all_official = {s["domain"] for s in self.senders}
        delivery = re.search(r"(package|parcel|delivery|deliver|courier|shipment|siunt\w*|pristat\w*|kurjer\w*|paštomat|pastomat|посылк\w*|доставк\w*)", low)
        for ln in links:
            d = ln["domain"]
            if d in all_official:
                official.append(ln)
                continue
            brand_in_domain = next((org for org, doms in mentioned.items()
                                    if any(dd.split(".")[0] in ln["host"] for dd in doms)), None)
            brand_like = next((s["organisation"] for s in self.senders
                               if len(s["domain"].split(".")[0]) >= 4 and s["domain"].split(".")[0] in ln["host"]), None)
            if brand_in_domain or brand_like:
                org = brand_in_domain or brand_like
                signs.append(("lookalike_link", f"The link goes to {ln['host']}, which is not an official {org} website",
                              ln["raw"], 0.5, None))
            elif delivery and not mentioned:
                signs.append(("unofficial_link", f"The message is about a delivery, but the link goes to {ln['host']}, which is not a known courier website",
                              ln["raw"], 0.3, "parcel"))
            elif mentioned:
                org = next(iter(mentioned))
                signs.append(("unofficial_link", f"The message mentions {org}, but the link goes to {ln['host']}, not to {org}’s official website",
                              ln["raw"], 0.4, None))
            if ln["tld"] in SUSPICIOUS_TLDS:
                signs.append(("suspicious_tld", f"The link uses a domain ending (.{ln['tld']}) that is common in scams", ln["raw"], 0.25, None))
            if ln["domain"] in SHORTENERS:
                signs.append(("short_link", "The link is shortened, which hides where it really goes", ln["raw"], 0.15, None))
        return signs, official, links

    # ------------------------------------------------------------------ main check (FR3-FR6)
    def analyse(self, text):
        t0 = time.perf_counter()
        language = detect_language(text)
        p = float(self.verdict_model.predict_proba([text])[0, 1])
        signs, official, links = self.check_links(text)
        folded = strip_accents(text)
        mixed = MIXED.findall(text)
        if len(mixed) >= 2:
            signs.append(("mixed_script", "Uses look-alike letters from another alphabet to hide words from filters", " ".join(mixed[:3]), 0.4, None))
        for code, desc, rx, w, hint in self.rules:
            m = rx.search(text) or rx.search(folded)
            if m:
                signs.append((code, desc, _span(text, m) if rx.search(text) else _span(folded, m), w, hint))
        # combine model and rules (noisy-OR)
        rest = 1 - p
        for s in signs:
            rest *= (1 - s[3])
        score = 1 - rest
        strong = any(s[0] in ("lookalike_link", "unofficial_link", "asks_for_code", "safe_account", "money_mule", "secrecy") for s in signs)
        if official and not strong:
            score *= 0.6  # only official links of the organisation it mentions
        verdict = "scam" if score >= SCAM_T else "suspicious" if score >= SUSPICIOUS_T else "likely_safe"
        scam_type = None
        if verdict != "likely_safe":
            scam_type = self._type(text, signs)
        shown = [{"code": s[0], "text": s[1], "quote": s[2]} for s in signs
                 if not (verdict == "likely_safe" and s[3] < 0.3)]
        if verdict != "likely_safe" and not shown:
            words = self.scam_words(text)
            if words:
                shown.append({"code": "scam_wording", "text": "Uses wording that is typical of scam messages",
                              "quote": ", ".join(f"“{w}”" for w in words)})
        return {
            "verdict": verdict, "score": round(score, 3), "model_probability": round(p, 3),
            "language": language, "scam_type": scam_type, "warning_signs": shown,
            "links": [ln["raw"] for ln in links], "official_links": [ln["raw"] for ln in official],
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        }

    def scam_words(self, text, k=3):
        """Words and word pairs in the message that push the verdict model most towards 'scam'."""
        try:
            union = self.verdict_model.steps[0][1]
            word_vec = union.transformer_list[0][1]
            n_word = len(word_vec.vocabulary_)
            cal = self.verdict_model.steps[-1][1]
            coef = np.mean([c.estimator.coef_[0][:n_word] for c in cal.calibrated_classifiers_], axis=0)
            x = word_vec.transform([text]).toarray()[0]
            contrib = x * coef
            idx = [i for i in np.argsort(contrib)[::-1][:k] if contrib[i] > 0]
            inv = {v: kk for kk, v in word_vec.vocabulary_.items()}
            return [inv[i] for i in idx]
        except Exception:
            return []

    def _type(self, text, signs):
        hints = [s[4] for s in signs if s[4]]
        model_type = self.type_model.predict([text])[0]
        strong_hint = next((s[4] for s in signs if s[4] in ("rental", "money_mule", "recovery", "fake_job", "task_scam") ), None)
        if strong_hint:
            return strong_hint
        if model_type == "other" and hints:
            return hints[0]
        if model_type == "fake_officials" and any(s[0] in ("safe_account", "secrecy") for s in signs):
            return "fake_bank"
        if model_type == "fake_officials" and re.search(r"(bauda|baud|fine|parking|parkav|parkin)", strip_accents(text), re.I) and re.search(r"https?://|www\.|\.\w{2,4}/", text):
            return "fake_fine"
        if model_type == "fake_job" and any(s[0] == "blocked_withdrawal" for s in signs):
            return "task_scam"
        return model_type
