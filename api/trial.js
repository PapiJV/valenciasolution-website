// Coach Pro free trial, started from inside a Notepad app.
//
//   POST /api/trial { sport, name, email, role, adult, marketingOptIn, device }
//     200 { ok, token, expiresAt }   same device asking again gets the same trial back
//     409 { reason: "used" }         this email or device already had its trial for this sport
//
// Nothing is charged when a trial ends: the app drops back to its free side.
// Only apps in TRIAL_APPS can start one (they know how to read a v2 licence).
//
// Storage (Upstash):
//   site:trial:<sport>:<email>      STRING JSON {device, token, expiresAt}
//   site:trialdev:<sport>:<device>  STRING "1"
//   site:trials                     LIST   JSON entries (read via /api/signups?list=trials)

import { APPS, TRIAL_APPS } from "./_lib/apps.js";
import { TRIAL_MONTHS, addMonths, metaCommand, signLicense } from "./_lib/license.js";
import { TrialSchema, parse } from "./_lib/schemas.js";
import { rateLimit, redisPipeline, safeEqual, tooMany } from "./_lib/security.js";

const ORIGINS = new Set(TRIAL_APPS.map((a) => new URL(APPS[a].url).origin));

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Vary", "Origin");
  const origin = String((req.headers && req.headers.origin) || "");
  const allowed = ORIGINS.has(origin);
  if (allowed) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  }
  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST, OPTIONS");
    res.status(405).json({ error: "Method not allowed." });
    return;
  }
  if (!allowed) {
    res.status(403).json({ error: "Forbidden." });
    return;
  }
  const rl = await rateLimit(req, { bucket: "trial", limit: 5, windowSec: 3600, failOpen: true });
  if (!rl.ok) {
    tooMany(res, rl);
    return;
  }
  const p = parse(TrialSchema, req);
  if (!p.ok) {
    res.status(400).json({ error: "Please enter your name and a valid email, and confirm you're 18 or older.", fields: p.issues });
    return;
  }
  const { sport, name, email, role, marketingOptIn, device } = p.data;
  if (new URL(APPS[sport].url).origin !== origin) {
    res.status(403).json({ error: "Forbidden." });
    return;
  }

  const KEY = `site:trial:${sport}:${email}`;
  const DEV = `site:trialdev:${sport}:${device}`;
  const used = () => res.status(409).json({
    ok: false, reason: "used",
    error: "A free trial was already started with this email or on this device.",
  });
  try {
    const [prior, devUsed] = await redisPipeline([["GET", KEY], ["EXISTS", DEV]]);
    if (prior) {
      const t = JSON.parse(prior);
      // The device id is a random secret, so only the original browser gets the key back.
      if (safeEqual(t.device, device)) res.status(200).json({ ok: true, token: t.token, expiresAt: t.expiresAt });
      else used();
      return;
    }
    if (devUsed) {
      used();
      return;
    }

    const now = new Date();
    const expiresAt = addMonths(now, TRIAL_MONTHS).toISOString();
    const { token, payload } = signLicense({
      app: sport, tier: "trial", ref: "coach-pro-trial", exp: Math.floor(Date.parse(expiresAt) / 1000),
    });
    // NX: a double tap creates one trial, not two.
    const [set] = await redisPipeline([["SET", KEY, JSON.stringify({ device, token, expiresAt }), "NX"]]);
    if (set !== "OK") {
      const [again] = await redisPipeline([["GET", KEY]]);
      const t = JSON.parse(again);
      if (safeEqual(t.device, device)) res.status(200).json({ ok: true, token: t.token, expiresAt: t.expiresAt });
      else used();
      return;
    }
    const at = now.toISOString();
    await redisPipeline([
      ["SET", DEV, "1"],
      metaCommand(payload, email),
      ["RPUSH", "site:licenses", JSON.stringify({ at, source: "trial", app: sport, tier: "trial", lid: payload.lid, email })],
      ["RPUSH", "site:trials", JSON.stringify({
        at, sport, name, email, role, marketingOptIn, expiresAt,
        consentText: marketingOptIn
          ? "Yes, email me Notepad updates, tips and offers from ValenciaSolution. I can unsubscribe any time."
          : "",
        source: "app",
      })],
    ]);
    res.status(200).json({ ok: true, token, expiresAt });
  } catch (e) {
    console.error("trial failed", e && e.message);
    res.status(503).json({ error: "We couldn't start your trial just now. Please try again in a minute." });
  }
}
