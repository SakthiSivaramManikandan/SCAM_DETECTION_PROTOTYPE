# ScamHelp prototype

Prototype of the message checker from the term paper *Design and Development of a Scam Detection
Application for International Students* (VDU, 2026). A mobile-first web app where a student pastes a
message, uploads a screenshot or describes a call, and gets a result (scam, suspicious or likely
safe), the scam type, the warning signs, an explanation and next steps for Lithuania.

## Run it (Windows)

1. Install Python 3.10 or newer (tick “Add Python to PATH”).
2. Open a terminal in this folder and run:
   `pip install -r requirements.txt`
3. Double-click `run.bat` (or run `python -m uvicorn app.main:app --port 8000`).
4. Open http://localhost:8000 in a browser. The staff page is http://localhost:8000/staff

On the first start the server trains the detection models (a few seconds) and creates a database
`scamhelp.db` with two accounts. The terminal shows their passwords and a two-factor key: add the key
to Google Authenticator or Microsoft Authenticator (“enter a setup key”) to get the 6-digit codes.

To open it on your phone, connect the phone to the same Wi-Fi and open `http://<your PC's IP>:8000`.
Offline mode (the service worker) only works on `localhost` or over HTTPS.

## Optional parts

* **Screenshots (FR9):** install Tesseract OCR for Windows (UB Mannheim build), tick the Lithuanian
  and Russian languages during setup, and make sure `tesseract` is on PATH. Without it, the app asks the
  student to type the text instead.
* **Language model (FR7):** start Ollama with `ollama run gemma3:4b`. The result is shown at once; the
  model’s explanation and English translation appear when ready. On a laptop without a GPU this takes
  about 30 s, so set `LLM_TIMEOUT=60` in `run.bat`. Without Ollama a template explanation is used.

## Tests and evaluation

* `python -m pytest -q` – 24 automated tests of the functional and non-functional requirements.
* `python evaluate.py` – trains the models and evaluates them on the real test set; writes
  `eval_results.json` and `eval_test_predictions.csv`.

## Folder structure

* `app/main.py` – API (student, staff, administrator) and web server
* `app/detector.py` – detection module (language, link checks, rules, calibrated linear SVM, scam type)
* `app/seed.py` – starting knowledge base: scam types, rules, official sender domains, contacts, steps
* `app/db.py` – SQLite schema; `app/security.py` – masking, passwords, TOTP, tokens; `app/llm.py` – Ollama client
* `static/` – web front end (student app, staff page, service worker)
* `data/` – training, validation and real test data
* `tests/` – automated tests

The official domains and contacts in `app/seed.py` are a starting point and must be checked against
official sources before real use (NFR13). This is a prototype: use HTTPS and change the default
passwords before putting it on a server.
