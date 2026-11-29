// Smoke test against a running stack: `node scripts/smoke.mjs [baseUrl]`
import assert from "node:assert/strict";

const base = process.argv[2] ?? "http://127.0.0.1:3000";

const guarded = await fetch(`${base}/analyses`, { redirect: "manual" });
assert.equal(guarded.status, 307, "/analyses without a session should redirect");
assert.match(guarded.headers.get("location") ?? "", /^\/login\?next=%2Fanalyses$|\/login\?next=%2Fanalyses$/);

const login = await fetch(`${base}/login`);
assert.equal(login.status, 200, "/login should render");
assert.match(await login.text(), /PhishGuard/);
assert.match(login.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);

const health = await fetch(`${base}/api/health`);
assert.equal(health.status, 200, "/api/health should proxy to the API");
assert.equal((await health.json()).status, "ok");

console.log(`smoke ok: ${base}`);
