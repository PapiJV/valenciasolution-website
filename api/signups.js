// Private admin view of free-offer sign-ups (from /api/register).
//   GET /api/signups               -> HTML table
//   GET /api/signups?format=csv    -> CSV download
//   GET /api/signups?format=json   -> JSON
//   Add list=trials to any of these for Coach Pro trials (from /api/trial).
// Gated by REVIEWS_ADMIN_KEY (same key as /api/reviews). Fails closed.
// Sign in at /api/admin, or send "Authorization: Bearer <key>" from scripts.

import { APPS, FREE_OFFER_CAP } from "./_lib/apps.js";
import { adminHtml, esc, isAdmin } from "./_lib/security.js";

function creds() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
  if (!url || !token) throw new Error("NOT_CONFIGURED");
  return { url, token };
}

async function redis(command) {
  const { url, token } = creds();
  const res = await fetch(url, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(command),
  });
  if (!res.ok) throw new Error(`REDIS_${res.status}`);
  return (await res.json()).result;
}

// CSV cell: quote, double quotes, and neutralise spreadsheet formulas.
const csvCell = (v) => {
  let s = String(v == null ? "" : v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return `"${s.replace(/"/g, '""')}"`;
};

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    res.status(405).json({ error: "Method not allowed." });
    return;
  }
  const adminKey = process.env.REVIEWS_ADMIN_KEY;
  if (!adminKey) {
    res.status(503).json({ error: "Admin is unavailable." });
    return;
  }
  if (!(await isAdmin(req, adminKey))) {
    const f = String(req.query.format || "");
    if (f === "json" || f === "csv") res.status(401).json({ error: "Unauthorized." });
    else res.redirect(303, "/api/admin?next=/api/signups");
    return;
  }

  const trials = String(req.query.list || "") === "trials";
  let rows;
  try {
    rows = (await redis(["LRANGE", trials ? "site:trials" : "site:signups", "0", "-1"])) || [];
  } catch (e) {
    if (e.message === "NOT_CONFIGURED") {
      res.status(501).json({ error: "Upstash store isn't connected to this project yet." });
      return;
    }
    res.status(502).json({ error: "Storage request failed." });
    return;
  }

  const list = rows
    .map((s) => { try { return JSON.parse(s); } catch { return null; } })
    .filter(Boolean)
    .reverse();

  const format = String(req.query.format || "");
  if (format === "json") {
    res.status(200).json({ count: list.length, signups: list });
    return;
  }

  const cols = trials
    ? ["at", "sport", "name", "email", "role", "marketingOptIn", "expiresAt"]
    : ["at", "spotNumber", "sport", "name", "email", "role", "club", "city", "marketingOptIn", "source", "referrer"];
  if (format === "csv") {
    const csv = [cols.join(",")]
      .concat(list.map((r) => cols.map((c) => csvCell(r[c])).join(",")))
      .join("\r\n");
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${trials ? "coach-pro-trials" : "free-notepad-signups"}.csv"`);
    res.status(200).send("﻿" + csv);
    return;
  }

  const bySport = list.reduce((m, r) => ((m[r.sport] = (m[r.sport] || 0) + 1), m), {});
  const optIns = list.filter((r) => r.marketingOptIn).length;
  const sourceOf = (r) => r.source || (r.referrer ? `via ${r.referrer}` : "direct / unknown");
  const bySource = list.reduce((m, r) => ((m[sourceOf(r)] = (m[sourceOf(r)] || 0) + 1), m), {});
  const trs = list.map((r) => `<tr>
    <td>${esc((r.at || "").slice(0, 16).replace("T", " "))}</td>
    <td>${trials ? esc((r.expiresAt || "").slice(0, 10)) : `#${esc(r.spotNumber)}`}</td>
    <td>${esc(r.sport)}</td>
    <td><b>${esc(r.name)}</b>${r.role ? `<br><span class="muted">${esc(r.role)}</span>` : ""}</td>
    <td>${esc(r.club)}${r.city ? `<br><span class="muted">${esc(r.city)}</span>` : ""}</td>
    <td><a href="mailto:${esc(r.email)}">${esc(r.email)}</a></td>
    <td>${r.marketingOptIn ? "✅ Yes" : "No"}</td>
    <td>${esc(sourceOf(r))}</td>
  </tr>`).join("\n");

  adminHtml(res);
  res.setHeader("Referrer-Policy", "same-origin");
  res.status(200).send(`<!doctype html><meta charset="utf-8"><meta name="robots" content="noindex">
<title>${trials ? "Coach Pro trials" : "Free offer sign-ups"} (${list.length})</title>
<style>
  body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:24px;color:#1a1a2e;background:#f7f7fb}
  h1{font-size:18px;margin:0 0 4px} .muted{color:#777;font-size:12px}
  .stats{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}
  .stat{background:#fff;border:1px solid #e2e2ec;border-radius:10px;padding:10px 14px}
  .stat b{font-size:18px;display:block}
  table{border-collapse:collapse;width:100%;background:#fff}
  th,td{border:1px solid #e2e2ec;padding:8px 10px;text-align:left;vertical-align:top}
  th{background:#f0f0f6;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
  a.btn{display:inline-block;background:#ff6b35;color:#fff;padding:8px 14px;border-radius:8px;text-decoration:none;font-weight:600}
</style>
<h1>${trials ? `Coach Pro trials: ${list.length}` : `Free Notepad sign-ups: ${list.length} / ${FREE_OFFER_CAP.toLocaleString("en-US")}`}</h1>
<p><a href="/api/signups${trials ? "" : "?list=trials"}">${trials ? "See free-offer sign-ups" : "See Coach Pro trials"}</a></p>
<div class="muted">Newest first. Only email people marked "Yes" with marketing (CASL).</div>
<div class="stats">
  ${Object.keys(APPS).map((s) => `<div class="stat"><b>${bySport[s] || 0}</b>${esc(s)}</div>`).join("")}
  <div class="stat"><b>${optIns}</b>email opt-ins</div>
</div>
<div class="muted">Where they came from</div>
<div class="stats">
  ${Object.entries(bySource).sort((a, b) => b[1] - a[1]).map(([s, n]) => `<div class="stat"><b>${n}</b>${esc(s)}</div>`).join("")}
</div>
<p><a class="btn" href="/api/signups?${trials ? "list=trials&amp;" : ""}format=csv">Download CSV</a></p>
<form method="post" action="/api/admin"><input type="hidden" name="logout" value="1"><input type="hidden" name="next" value="/api/signups"><button>Sign out</button></form>
${list.length ? `<table>
  <tr><th>When</th><th>${trials ? "Trial ends" : "Spot"}</th><th>Sport</th><th>Name</th><th>Club</th><th>Email</th><th>Email opt-in</th><th>Source</th></tr>
  ${trs}
</table>` : "<p>No sign-ups yet.</p>"}`);
}
