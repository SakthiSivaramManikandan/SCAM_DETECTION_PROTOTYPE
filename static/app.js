// ScamHelp front end: one page, several screens, no framework.
const $ = (id) => document.getElementById(id);
let last = null;           // last result
let lastText = "";         // last checked text (kept in memory only)
let helpReturn = "home";

const SIT_TITLE = { paid: "I already paid", shared_code: "I shared a code", shared_data: "I shared personal data", not_paid: "What to do now" };
const VERDICT = { scam: "Scam", suspicious: "Suspicious", likely_safe: "Likely safe" };

function show(id) {
  document.querySelectorAll(".screen").forEach(s => s.hidden = s.id !== id);
  window.scrollTo(0, 0);
  if (location.hash !== "#" + id) history.replaceState(null, "", "#" + id);
}
function busy(on, text) { $("busy").hidden = !on; if (text) $("busyText").textContent = text; }
function esc(s) { return String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }

async function api(path, opts = {}) {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail || "Something went wrong. Please try again.");
  return data;
}

// ---------------------------------------------------------------- navigation
document.addEventListener("click", (e) => {
  const go = e.target.closest("[data-go]"); if (go) { e.preventDefault(); show(go.dataset.go); }
  const h = e.target.closest("[data-help]"); if (h) openHelp(h.dataset.help);
});

// ---------------------------------------------------------------- start screen
async function loadAlerts() {
  try {
    const list = await api("/api/alerts");
    $("alerts").innerHTML = list.map(a => `<div class="alert" role="status"><b>⚠ ${esc(a.title)}</b>${esc(a.body)}</div>`).join("");
  } catch { $("alerts").innerHTML = ""; }
}

// ---------------------------------------------------------------- check text (UC1)
$("msg").addEventListener("input", () => $("count").textContent = `${$("msg").value.length} / 2000`);
$("checkBtn").addEventListener("click", () => runCheck($("msg").value, $("channel").value, "checkErr"));

async function runCheck(text, channel, errId) {
  $(errId).hidden = true;
  if (!text.trim()) { $(errId).textContent = "Please paste the message first."; $(errId).hidden = false; return; }
  busy(true, "Checking…");
  try {
    const r = await api("/api/check", { method: "POST", body: JSON.stringify({ text, channel }) });
    lastText = text; renderResult(r);
  } catch (err) { $(errId).textContent = err.message; $(errId).hidden = false; }
  finally { busy(false); }
}

// ---------------------------------------------------------------- screenshot (UC2)
$("file").addEventListener("change", async () => {
  const f = $("file").files[0]; if (!f) return;
  $("shotErr").hidden = true; $("shotText").hidden = true;
  if (!["image/png", "image/jpeg"].includes(f.type) || f.size > 10 * 1024 * 1024) {
    $("shotErr").textContent = "Please choose a PNG or JPEG image of up to 10 MB."; $("shotErr").hidden = false; return;
  }
  const fd = new FormData(); fd.append("file", f);
  busy(true, "Reading the text…");
  try {
    const r = await fetch("/api/extract-text", { method: "POST", body: fd });
    const d = await r.json();
    if (!r.ok) throw new Error(d.detail);
    $("shotMsg").value = d.text; $("shotText").hidden = false;
  } catch (err) { $("shotErr").textContent = err.message || "Could not read the image."; $("shotErr").hidden = false; }
  finally { busy(false); }
});
$("shotBtn").addEventListener("click", () => runCheck($("shotMsg").value, "other", "shotErr"));

// ---------------------------------------------------------------- call (UC3)
$("callBtn").addEventListener("click", async () => {
  const wanted = [...document.querySelectorAll("#call fieldset input:checked")].map(i => i.value);
  const body = { who: $("who").value, wanted, urgent: $("urgent").checked, details: $("details").value };
  busy(true, "Checking…");
  try {
    const r = await api("/api/check-call", { method: "POST", body: JSON.stringify(body) });
    lastText = `Phone call. ${r.warning_signs.map(s => s.text).join(". ")} ${body.details}`; renderResult(r);
  } catch (err) { alert(err.message); } finally { busy(false); }
});

// ---------------------------------------------------------------- result
function renderResult(r) {
  last = r;
  const t = r.type ? `<div class="type">${esc(r.type.name)}</div>` : "";
  $("verdict").className = "verdict " + r.verdict;
  $("verdict").innerHTML = `<div class="label">${VERDICT[r.verdict]}</div>${t}`;
  $("signs").innerHTML = r.warning_signs.map(s => `<li>${esc(s.text)}${s.quote ? `<q>${esc(s.quote)}</q>` : ""}</li>`).join("");
  $("signsCard").hidden = r.warning_signs.length === 0;
  $("explain").textContent = r.explanation;
  $("explainMore").textContent = ""; $("trBox").hidden = true;
  $("steps").innerHTML = r.next_steps.map(s => `<li>${esc(s)}</li>`).join("");
  $("stepsCard").hidden = r.next_steps.length === 0;
  const risky = r.verdict !== "likely_safe";
  $("afterCard").hidden = !risky; $("warnBtn").hidden = !risky;
  $("reminder").hidden = !r.reminder; $("reminder").textContent = r.reminder || "";
  if (r.language_note) $("explainMore").textContent = r.language_note;
  show("result");
  if (r.llm_available) loadExplanation(r);
}

async function loadExplanation(r) {
  $("explainMore").textContent = "Getting a more detailed explanation…";
  try {
    const d = await api("/api/explain", { method: "POST", body: JSON.stringify({
      text: lastText, verdict: r.verdict, scam_type: r.scam_type, language: r.language,
      warning_signs: r.warning_signs.map(s => s.text) }) });
    if (last !== r) return;
    if (d.explanation) { $("explain").textContent = d.explanation; $("explainMore").textContent = ""; }
    else $("explainMore").textContent = r.language_note || "";
    if (d.translation) { $("translation").textContent = d.translation; $("trBox").hidden = false; }
  } catch { $("explainMore").textContent = ""; }
}

$("copyBtn").addEventListener("click", async () => {
  if (!last) return;
  const s = [`Date: ${new Date().toLocaleString()}`, `Channel: ${last.channel}`, `Result: ${VERDICT[last.verdict]}${last.type ? " – " + last.type.name : ""}`,
    `Warning signs: ${last.warning_signs.map(w => w.text).join("; ") || "none"}`, `Message:`, lastText].join("\n");
  try { await navigator.clipboard.writeText(s); $("copyBtn").textContent = "Copied ✓"; }
  catch { prompt("Copy this summary:", s); }
  setTimeout(() => $("copyBtn").textContent = "Copy case summary", 2000);
});

// ---------------------------------------------------------------- help (UC4)
async function openHelp(situation) {
  helpReturn = document.querySelector(".screen:not([hidden])")?.id || "home";
  $("helpTitle").textContent = SIT_TITLE[situation];
  const type = helpReturn === "result" && last ? last.scam_type : "";
  let d;
  try { d = await api(`/api/help?situation=${situation}${type ? "&scam_type=" + type : ""}`); }
  catch {
    // offline: use the copy saved from the guide (NFR8)
    const g = JSON.parse(localStorage.getItem("guide") || "null");
    d = g ? { steps: g.emergency_steps[situation] || g.emergency_steps.paid, contacts: g.contacts } : { steps: ["Call 112 if you are in danger."], contacts: [] };
  }
  $("helpSteps").innerHTML = d.steps.map(s => `<li>${esc(s)}</li>`).join("");
  $("helpContacts").innerHTML = d.contacts.map(c => `<div class="contact"><b>${esc(c.name)}</b><span>${esc(c.reach)}</span><small>${esc(c.purpose)}</small></div>`).join("");
  show("help");
}
$("helpBack").addEventListener("click", () => show(helpReturn));

// ---------------------------------------------------------------- report (UC5)
$("warnBtn").addEventListener("click", async () => {
  if (!last) return;
  const body = { text: lastText, verdict: last.verdict, scam_type: last.scam_type, channel: last.channel, language: last.language };
  const d = await api("/api/reports/preview", { method: "POST", body: JSON.stringify(body) });
  $("masked").textContent = d.masked_text; $("repType").textContent = last.type ? last.type.name : "unknown";
  $("repChannel").textContent = last.channel; $("repDone").hidden = true; $("repYes").disabled = false;
  show("report");
});
$("repYes").addEventListener("click", async () => {
  const body = { text: lastText, verdict: last.verdict, scam_type: last.scam_type, channel: last.channel, language: last.language, consent: true };
  await api("/api/reports", { method: "POST", body: JSON.stringify(body) });
  $("repDone").hidden = false; $("repYes").disabled = true;
});

// ---------------------------------------------------------------- guide (UC6), works offline
async function loadGuide() {
  let g;
  try { g = await api("/api/guide"); localStorage.setItem("guide", JSON.stringify(g)); }
  catch { g = JSON.parse(localStorage.getItem("guide") || "null"); }
  if (!g) { $("guideList").innerHTML = "<p>The guide is not available offline yet. Open it once while online.</p>"; return; }
  $("guideList").innerHTML = g.categories.map(c => `<h3 class="cat">${esc(c.name)}</h3>` + c.types.map(t =>
    `<details class="type"><summary>${esc(t.name)}</summary><p>${esc(t.description)}</p><p class="muted">Example: ${esc(t.example)}</p><p><b>How to avoid it:</b> ${esc(t.advice)}</p></details>`).join("")).join("");
}

// ---------------------------------------------------------------- start
function online() { $("offline").hidden = navigator.onLine; }
window.addEventListener("online", online); window.addEventListener("offline", online);
if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
online(); loadAlerts(); loadGuide();
function fromHash() {
  const id = (location.hash || "#home").slice(1);
  const ok = document.getElementById(id)?.classList.contains("screen");
  show(!ok || (!last && /^(result|report)$/.test(id)) || id === "help" ? (ok && id !== "help" && last ? id : "home") : id);
}
window.addEventListener("hashchange", fromHash);
fromHash();
