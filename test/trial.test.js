import { beforeEach, describe, test } from "node:test";
import assert from "node:assert/strict";
import { ADMIN_KEY, call, freshIp, reset, setEnv, setRedisDown } from "./helpers.js";

setEnv();
const trial = (await import("../api/trial.js")).default;
const activate = (await import("../api/activate.js")).default;
const signups = (await import("../api/signups.js")).default;
const { addMonths, signLicense, verifyLicenseToken } = await import("../api/_lib/license.js");

const APP = "https://basketball-notepad.vercel.app";
const DEV_A = "a".repeat(32);
const DEV_B = "b".repeat(32);
const body = (o = {}) => ({ sport: "basketball", name: "Sam", email: "sam@example.com", role: "player", adult: true, device: DEV_A, ...o });
const start = (o, opts = {}) => call(trial, { method: "POST", origin: APP, ip: freshIp(), body: body(o), ...opts });

beforeEach(() => { reset(); setEnv(); });

describe("Coach Pro trial", () => {
  test("gives a signed v2 licence that ends three months out", async () => {
    const r = await start();
    assert.equal(r.statusCode, 200);
    const p = verifyLicenseToken(r.body.token);
    assert.equal(p.v, 2, "older app gates accept v1 only and would ignore the expiry");
    assert.equal(p.tier, "trial");
    assert.equal(p.app, "basketball");
    assert.ok(Math.abs(p.exp * 1000 - addMonths(new Date(), 3).getTime()) < 5000);
  });

  test("paid and free-offer licences stay v1 with no expiry", () => {
    for (const tier of ["individual", "club", "free", "comp"]) {
      const { payload } = signLicense({ app: "basketball", tier, ref: "t" });
      assert.equal(payload.v, 1);
      assert.ok(!("exp" in payload));
    }
    assert.throws(() => signLicense({ app: "basketball", tier: "trial", ref: "t" }));
    assert.throws(() => signLicense({ app: "basketball", tier: "free", ref: "t", exp: 1 }));
  });

  test("same device gets the same trial back; it can't be extended", async () => {
    const a = await start();
    const b = await start();
    assert.equal(b.body.token, a.body.token);
  });

  test("another device using the same email gets no key", async () => {
    await start();
    const r = await start({ device: DEV_B });
    assert.equal(r.statusCode, 409);
    assert.ok(!r.body.token);
  });

  test("a second email on the same device gets no new trial", async () => {
    await start();
    assert.equal((await start({ email: "other@example.com" })).statusCode, 409);
  });

  test("only the app itself can start one", async () => {
    for (const origin of ["https://evil.example", "https://evil.vercel.app", "https://volleyball-notepad.vercel.app", ""]) {
      assert.equal((await start({}, { origin })).statusCode, 403, origin);
    }
  });

  test("sports without the new gate, minors and bad input are refused", async () => {
    for (const o of [{ sport: "volleyball" }, { adult: false }, { email: "x" }, { name: "" }, { device: "short" }]) {
      assert.equal((await start(o)).statusCode, 400, JSON.stringify(o));
    }
  });

  test("rate limited per visitor", async () => {
    const ip = freshIp();
    let last;
    for (let i = 0; i < 6; i++) last = await start({ email: `p${i}@example.com`, device: String(i).repeat(32) }, { ip });
    assert.equal(last.statusCode, 429);
  });

  test("storage down -> generic 503", async () => {
    setRedisDown(true);
    const r = await start();
    assert.equal(r.statusCode, 503);
    assert.ok(!/REDIS/.test(JSON.stringify(r.body)));
  });

  test("check-in accepts a live trial and refuses an expired one", async () => {
    const { token } = (await start()).body;
    const check = (t) => call(activate, { method: "POST", origin: APP, body: { token: t, device: DEV_A } });
    assert.equal((await check(token)).statusCode, 200);
    const old = signLicense({ app: "basketball", tier: "trial", ref: "t", exp: Math.floor(Date.now() / 1000) - 1 });
    const r = await check(old.token);
    assert.equal(r.statusCode, 403);
    assert.equal(r.body.reason, "expired");
  });

  test("admin list shows trials separately from the 1,000 launch spots", async () => {
    await start();
    const headers = { authorization: `Bearer ${ADMIN_KEY}` };
    const t = await call(signups, { headers, query: { format: "json", list: "trials" } });
    assert.equal(t.body.count, 1);
    const s = await call(signups, { headers, query: { format: "json" } });
    assert.equal(s.body.count, 0);
    assert.equal((await call(signups, { headers, query: { list: "trials" } })).statusCode, 200);
  });
});
