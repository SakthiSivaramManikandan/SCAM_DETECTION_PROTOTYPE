"""SQLite database: schema, first-time seeding and small query helpers."""
import os
import sqlite3
import time

from . import seed

DB_PATH = os.environ.get("SCAMHELP_DB", os.path.join(os.path.dirname(os.path.dirname(__file__)), "scamhelp.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS scam_category (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS scam_type (
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  category_id INTEGER NOT NULL REFERENCES scam_category(id),
  description TEXT, example TEXT, advice TEXT, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS warning_rule (
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, description TEXT NOT NULL,
  pattern TEXT NOT NULL, weight REAL NOT NULL, type_hint TEXT REFERENCES scam_type(code),
  active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS official_sender (
  id INTEGER PRIMARY KEY, organisation TEXT NOT NULL, domain TEXT NOT NULL, keywords TEXT NOT NULL,
  UNIQUE(organisation, domain));
CREATE TABLE IF NOT EXISTS contact (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, reach TEXT NOT NULL, purpose TEXT NOT NULL,
  situations TEXT NOT NULL DEFAULT '*');
CREATE TABLE IF NOT EXISTS next_step (
  id INTEGER PRIMARY KEY, scam_type TEXT NOT NULL DEFAULT '*', situation TEXT NOT NULL,
  step_order INTEGER NOT NULL, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS staff_user (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
  totp_secret TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('staff','admin')));
CREATE TABLE IF NOT EXISTS report (
  id INTEGER PRIMARY KEY, created_at INTEGER NOT NULL, scam_type TEXT, verdict TEXT NOT NULL,
  channel TEXT, language TEXT, masked_text TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new');
CREATE TABLE IF NOT EXISTS alert (
  id INTEGER PRIMARY KEY, created_at INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
  scam_type TEXT, active INTEGER NOT NULL DEFAULT 1, created_by INTEGER REFERENCES staff_user(id));
CREATE TABLE IF NOT EXISTS check_log (
  id INTEGER PRIMARY KEY, created_at INTEGER NOT NULL, verdict TEXT NOT NULL, scam_type TEXT,
  language TEXT, channel TEXT, input_kind TEXT, duration_ms REAL);
"""


def connect():
    con = sqlite3.connect(DB_PATH, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init(con):
    con.executescript(SCHEMA)
    if con.execute("SELECT COUNT(*) FROM scam_type").fetchone()[0] == 0:
        for code, name, cat, desc, ex, adv in seed.SCAM_TYPES:
            con.execute("INSERT OR IGNORE INTO scam_category(name) VALUES (?)", (cat,))
            cid = con.execute("SELECT id FROM scam_category WHERE name=?", (cat,)).fetchone()[0]
            con.execute("INSERT INTO scam_type(code,name,category_id,description,example,advice) VALUES (?,?,?,?,?,?)",
                        (code, name, cid, desc, ex, adv))
        con.executemany("INSERT INTO warning_rule(code,description,pattern,weight,type_hint) VALUES (?,?,?,?,?)", seed.RULES)
        con.executemany("INSERT INTO official_sender(organisation,domain,keywords) VALUES (?,?,?)", seed.OFFICIAL_SENDERS)
        con.executemany("INSERT INTO contact(name,reach,purpose,situations) VALUES (?,?,?,?)", seed.CONTACTS)
        con.executemany("INSERT INTO next_step(scam_type,situation,step_order,text) VALUES (?,?,?,?)", seed.NEXT_STEPS)
        con.commit()


def rows(con, sql, args=()):
    return [dict(r) for r in con.execute(sql, args).fetchall()]


def now():
    return int(time.time())
