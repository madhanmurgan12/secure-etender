// Shared helpers for all pages
const $ = (s) => document.querySelector(s);
async function api(path, opts = {}) {
  const r = await fetch(path, Object.assign({ headers: { "Content-Type": "application/json" } }, opts));
  let data = null;
  try { data = await r.json(); } catch (e) { data = {}; }
  if (!r.ok && r.status !== 202) {
    const err = new Error((data && data.detail) || `The cloud answered with error ${r.status}`);
    err.status = r.status; throw err;
  }
  return data;
}
const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body) });
const rupees = (x) => "₹" + Number(x).toLocaleString("en-IN", { maximumFractionDigits: 2 });
const short = (h, n = 12) => (h ? h.slice(0, n) + "…" : "");
const when = (ms) => new Date(ms).toLocaleString("en-IN", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
function esc(s) { return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
function countdown(deadline, offset) {
  let s = Math.floor(deadline - (Date.now() / 1000 + offset));
  if (s <= 0) return "Closed";
  const d = Math.floor(s / 86400); s %= 86400;
  const h = Math.floor(s / 3600); s %= 3600; const m = Math.floor(s / 60); s %= 60;
  const p = (v) => String(v).padStart(2, "0");
  return (d ? d + "d " : "") + `${p(h)}:${p(m)}:${p(s)}`;
}
const STATUS_TEXT = { OPEN: "Open for bids", CLOSED: "Bidding closed", EVALUATED: "Being evaluated", AWARDED: "Awarded" };

/*  SHA-256 seal: the 64 hex digits of a hash drawn as 64 radial ticks.
    Every hash gives a different seal, so a bidder can recognise their own bid at a glance. */
function seal(hex, size = 96, opts = {}) {
  const empty = !hex;
  const h = hex || "0".repeat(64);
  const c = 50, r0 = 27, ticks = [];
  for (let i = 0; i < 64; i++) {
    const v = parseInt(h[i], 16);
    const a = (i / 64) * Math.PI * 2 - Math.PI / 2;
    const len = empty ? 4 : 3 + v * 1.05;
    const x1 = c + Math.cos(a) * r0, y1 = c + Math.sin(a) * r0;
    const x2 = c + Math.cos(a) * (r0 + len), y2 = c + Math.sin(a) * (r0 + len);
    ticks.push(`<line class="tick" x1="${x1.toFixed(2)}" y1="${y1.toFixed(2)}" x2="${x2.toFixed(2)}" y2="${y2.toFixed(2)}" stroke-width="1.6"/>`);
  }
  const label = empty ? "SHA-256" : h.slice(0, 4) + " " + h.slice(4, 8);
  return `<svg class="seal ${empty ? "empty" : ""} ${opts.stamp ? "stamp" : ""}" width="${size}" height="${size}" viewBox="0 0 100 100" role="img" aria-label="${empty ? "Empty seal" : "Seal of hash " + h.slice(0, 16)}">
    <circle class="ring" cx="50" cy="50" r="24" stroke-width="1.2"/><circle class="ring" cx="50" cy="50" r="19" stroke-width=".6"/>
    ${ticks.join("")}<text x="50" y="${empty ? 52.5 : 49}" text-anchor="middle" font-size="${empty ? 6.4 : 6.6}">${empty ? label : h.slice(0, 4)}</text>
    ${empty ? "" : `<text x="50" y="57" text-anchor="middle" font-size="6.6">${h.slice(4, 8)}</text>`}</svg>`;
}

function shell(active) {
  const links = [["/", "Tenders"], ["/verify.html", "Check a receipt"], ["/audit.html", "Audit log"], ["/about.html", "How it works"]];
  const mark = `<svg class="mark" viewBox="0 0 100 100" aria-hidden="true"><circle cx="50" cy="50" r="40" fill="none" stroke="#4A3AA6" stroke-width="7"/>
    <circle cx="50" cy="50" r="26" fill="#4A3AA6"/><path d="M38 51l8 8 16-18" fill="none" stroke="#fff" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  document.body.insertAdjacentHTML("afterbegin", `<header class="mast"><div class="in">${mark}
    <div class="name">Secure E-Tender<span>Sealed bids that stay sealed</span></div>
    <nav aria-label="Main">${links.map(([h, t]) => `<a href="${h}" ${active === h ? 'aria-current="page"' : ""}>${t}</a>`).join("")}</nav></div></header>`);
  document.body.insertAdjacentHTML("beforeend", `<footer>Secure and Privacy-Preserving E-Tender System Using Homomorphic Encryption and Digital Signatures. Department of E&amp;C (ACT), NMAM Institute of Technology, Nitte.</footer>`);
}
