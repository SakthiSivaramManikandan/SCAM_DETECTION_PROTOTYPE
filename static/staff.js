// Staff (UC7) and administrator (UC8) pages.
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
let token = sessionStorage.getItem("token"), role = sessionStorage.getItem("role"), tab = "reports";

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "Content-Type": "application/json", Authorization: "Bearer " + token } });
  const d = await r.json().catch(() => ({}));
  if (r.status === 401) { signOut(); throw new Error("Please sign in again."); }
  if (!r.ok) throw new Error(d.detail || "Error");
  return d;
}
function signOut() { sessionStorage.clear(); token = null; $("panel").hidden = true; $("login").hidden = false; $("logout").hidden = true; }
$("logout").onclick = signOut;

$("loginBtn").onclick = async () => {
  $("loginErr").hidden = true;
  const r = await fetch("/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: $("u").value, password: $("p").value, code: $("c").value }) });
  const d = await r.json();
  if (!r.ok) { $("loginErr").textContent = d.detail; $("loginErr").hidden = false; return; }
  token = d.token; role = d.role; sessionStorage.setItem("token", token); sessionStorage.setItem("role", role); start();
};

function start() {
  $("login").hidden = true; $("panel").hidden = false; $("logout").hidden = false;
  document.querySelectorAll("[data-admin]").forEach(b => b.hidden = role !== "admin");
  render();
}
$("tabs").onclick = (e) => { const b = e.target.closest("button"); if (!b) return; tab = b.dataset.tab;
  document.querySelectorAll("#tabs button").forEach(x => x.classList.toggle("on", x === b)); render(); };

async function render() {
  try {
    if (tab === "reports") return reports();
    if (tab === "alerts") return alerts();
    return table(tab);
  } catch (e) { $("view").innerHTML = `<p class="err">${esc(e.message)}</p>`; }
}

async function reports() {
  const groups = await api("/api/staff/reports");
  $("view").innerHTML = `<h2>Anonymised reports</h2>` + (groups.length ? groups.map(g => `<details class="group"><summary>${esc(g.type_name)} · ${esc(g.week)} · ${g.count} report(s)</summary>
    ${g.reports.map(r => `<pre>${esc(r.masked_text)}</pre><p class="muted">${new Date(r.created_at * 1000).toLocaleString()} · ${esc(r.channel)} · ${esc(r.language)} · ${esc(r.verdict)}</p>`).join("")}
    <button class="small" onclick="draftAlert('${esc(g.scam_type)}','${esc(g.type_name)}')">Write a warning about this</button></details>`).join("") : "<p>No reports yet.</p>");
}
window.draftAlert = (type, name) => { tab = "alerts"; document.querySelectorAll("#tabs button").forEach(x => x.classList.toggle("on", x.dataset.tab === "alerts"));
  alerts().then(() => { $("aTitle").value = `Active scam: ${name}`; $("aType").value = type; }); };

async function alerts() {
  const list = await api("/api/staff/alerts");
  $("view").innerHTML = `<h2>Warnings for students</h2>
    <div class="card"><label for="aTitle">Title</label><input id="aTitle" type="text">
    <label for="aBody">Text</label><textarea id="aBody" rows="3"></textarea><input id="aType" type="hidden">
    <button class="primary" id="aSave">Publish warning</button></div>
    <table><tr><th>Title</th><th>Text</th><th>Shown</th><th></th></tr>${list.map(a => `<tr><td>${esc(a.title)}</td><td>${esc(a.body)}</td>
    <td>${a.active ? "Yes" : "No"}</td><td><button class="small" onclick="toggleAlert(${a.id},${a.active ? 0 : 1})">${a.active ? "Hide" : "Show"}</button>
    <button class="small" onclick="delAlert(${a.id})">Delete</button></td></tr>`).join("")}</table>`;
  $("aSave").onclick = async () => { await api("/api/staff/alerts", { method: "POST", body: JSON.stringify({ title: $("aTitle").value, body: $("aBody").value, scam_type: $("aType").value || null }) }); alerts(); };
  window._alerts = list;
}
window.toggleAlert = async (id, active) => { const a = window._alerts.find(x => x.id === id);
  await api(`/api/staff/alerts/${id}`, { method: "PUT", body: JSON.stringify({ title: a.title, body: a.body, scam_type: a.scam_type, active: !!active }) }); alerts(); };
window.delAlert = async (id) => { if (confirm("Delete this warning?")) { await api(`/api/staff/alerts/${id}`, { method: "DELETE" }); alerts(); } };

const FIELDS = { senders: ["organisation", "domain", "keywords"], contacts: ["name", "reach", "purpose", "situations"],
  rules: ["code", "description", "pattern", "weight", "type_hint"], steps: ["scam_type", "situation", "step_order", "text"] };
const TITLES = { senders: "Official sender domains", contacts: "Reporting contacts", rules: "Warning-sign rules", steps: "Next steps" };

async function table(kind) {
  const rows = await api(`/api/admin/${kind}`), f = FIELDS[kind];
  $("view").innerHTML = `<h2>${TITLES[kind]}</h2><div class="card"><div class="grid">${f.map(k => `<div><label for="n_${k}">${k}</label><input id="n_${k}" type="text"></div>`).join("")}</div>
    <p id="adminErr" class="err" hidden></p><button class="primary" id="addBtn">Add</button></div>
    <table><tr>${f.map(k => `<th>${k}</th>`).join("")}<th></th></tr>${rows.map(r => `<tr>${f.map(k => `<td>${esc(r[k])}</td>`).join("")}
    <td><button class="small" onclick="delRow('${kind}',${r.id})">Delete</button></td></tr>`).join("")}</table>`;
  $("addBtn").onclick = async () => {
    const item = {}; f.forEach(k => { const v = $("n_" + k).value.trim(); if (v !== "") item[k] = v; });
    try { await api(`/api/admin/${kind}`, { method: "POST", body: JSON.stringify(item) }); table(kind); }
    catch (e) { $("adminErr").textContent = e.message; $("adminErr").hidden = false; }
  };
}
window.delRow = async (kind, id) => { if (confirm("Delete this entry?")) { await api(`/api/admin/${kind}/${id}`, { method: "DELETE" }); table(kind); } };

if (token) start();
