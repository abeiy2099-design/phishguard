// Smoke test against a running stack: `node scripts/smoke.mjs [baseUrl]`
import assert from "node:assert/strict";

const base = process.argv[2] ?? "http://127.0.0.1:3000";

const page = await fetch(`${base}/analyses`);
assert.equal(page.status, 200, "/analyses should render");
assert.match(await page.text(), /PhishGuard/, "shell should include the app name");

const health = await fetch(`${base}/api/health`);
assert.equal(health.status, 200, "/api/health should proxy to the API");
assert.equal((await health.json()).status, "ok");

console.log(`smoke ok: ${base}`);
