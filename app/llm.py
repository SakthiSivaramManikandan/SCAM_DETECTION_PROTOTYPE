"""Optional language model (Ollama) that writes a plain-English explanation and, for Lithuanian or
Russian messages, an English translation (FR7). If the model is not running or is too slow, the
caller falls back to a template explanation (NFR7)."""
import json
import os
import urllib.request

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "gemma3:4b")
LLM_TIMEOUT = float(os.environ.get("LLM_TIMEOUT", "15"))
LLM_ENABLED = os.environ.get("LLM_ENABLED", "1") == "1"

SCHEMA = {"type": "object", "properties": {"explanation": {"type": "string"}, "translation": {"type": "string"}},
          "required": ["explanation", "translation"]}


def explain(text, verdict, type_name, signs, language, timeout=None):
    if not LLM_ENABLED:
        return None
    need_tr = language in ("lt", "ru")
    prompt = (
        "You help international students in Lithuania understand suspicious messages. "
        f"A checker classified the message below as: {verdict.replace('_', ' ')}"
        + (f", type: {type_name}" if type_name else "") + ". "
        f"Warning signs found: {'; '.join(signs) if signs else 'none'}.\n"
        "Write 2-3 short sentences in plain English (B1 level) that explain the result to the student. "
        "Do not invent facts that are not in the message. Do not give phone numbers or links. "
        + ("Also translate the message into English in the field 'translation'. " if need_tr else "Leave 'translation' empty. ")
        + "Message:\n<<<\n" + text + "\n>>>"
    )
    body = json.dumps({"model": OLLAMA_MODEL, "stream": False, "format": SCHEMA, "options": {"temperature": 0},
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(OLLAMA_URL + "/api/chat", data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout or LLM_TIMEOUT) as r:
            content = json.loads(r.read())["message"]["content"]
        data = json.loads(content)
        return {"explanation": data.get("explanation", "").strip(), "translation": (data.get("translation") or "").strip() if need_tr else ""}
    except Exception:
        return None
