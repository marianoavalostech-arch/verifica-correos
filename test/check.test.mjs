import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const KEYS = ["GOOGLE_SAFE_BROWSING_KEY", "ABUSECH_AUTH_KEY", "VIRUSTOTAL_API_KEY"];
KEYS.forEach((k) => { process.env[k] = ""; });
const { default: handler } = await import("../netlify/functions/check.mjs");
const URL_ = "http://93.184.216.34/"; // IP pública: evita depender del DNS

async function check(t, { gsb, urlhaus, threatfox, vt, keys = KEYS.slice(0, 2) }) {
  keys.forEach((k) => { process.env[k] = "prueba"; });
  const mock = t.mock.method(globalThis, "fetch", async (u) => {
    const pick = u.includes("safebrowsing") ? gsb : u.includes("urlhaus") ? urlhaus
      : u.includes("threatfox") ? threatfox : u.includes("virustotal") ? vt : {};
    return typeof pick === "number" ? new Response("", { status: pick }) : Response.json(pick ?? {});
  });
  const r = await handler(new Request("http://x/check", { method: "POST", body: JSON.stringify({ url: URL_ }) }));
  mock.mock.restore();
  KEYS.forEach((k) => { process.env[k] = ""; });
  return r.json();
}
const ok = { gsb: {}, urlhaus: { query_status: "no_results" }, threatfox: { query_status: "no_result" } };

test("todas las listas responden sin coincidencias: seguro", async (t) => {
  const j = await check(t, ok);
  assert.equal(j.verdict, "safe"); assert.equal(j.results[0].failedSources, undefined);
});

test("si las listas fallan nunca dice seguro", async (t) => {
  const j = await check(t, { gsb: 403, urlhaus: 403, threatfox: 403 });
  assert.equal(j.verdict, "unverified");
  assert.equal(j.results[0].reason, "sources");
  assert.deepEqual(j.results[0].failedSources, ["Google Safe Browsing", "URLhaus", "ThreatFox"]);
});

test("una sola lista caída ya deja la verificación incompleta", async (t) => {
  const j = await check(t, { ...ok, urlhaus: { query_status: "invalid_auth_key" } });
  assert.equal(j.verdict, "unverified"); assert.deepEqual(j.results[0].failedSources, ["URLhaus"]);
});

test("sin claves queda sin verificar", async (t) => {
  assert.equal((await check(t, { keys: [] })).verdict, "unverified");
});

test("URLhaus: query_status ok significa que figura en la lista", async (t) => {
  const j = await check(t, { ...ok, urlhaus: { query_status: "ok", threat: "malware_download" } });
  assert.equal(j.verdict, "dangerous"); assert.deepEqual(j.results[0].threats, ["URLHAUS_MALWARE"]);
});

test("una amenaza se informa aunque otra lista falle", async (t) => {
  const j = await check(t, { gsb: { matches: [{ threat: { url: URL_ }, threatType: "MALWARE" }] }, urlhaus: 500, threatfox: 500 });
  assert.equal(j.verdict, "dangerous");
});

test("que falle VirusTotal (opcional) no invalida el resto", async (t) => {
  assert.equal((await check(t, { ...ok, vt: 429, keys: KEYS })).verdict, "safe");
});

test("el remitente no confunde a empresas reales con imitaciones", async () => {
  const read = (f) => readFileSync(new URL("../public/" + f, import.meta.url), "utf8");
  const stub = new Proxy(function () {}, { get: (_, k) => (k === Symbol.toPrimitive ? () => "" : stub), apply: () => stub, set: () => true });
  const ctx = vm.createContext({ document: stub, window: stub, URL, console, setTimeout, clearTimeout, AbortController });
  vm.runInContext(read("app.js") + read("domain-core.js") + ";globalThis.analyzeSender=analyzeSender", ctx);
  ctx.fetch = async (u) => ({ ok: true, json: async () => (u.includes("rdap")
    ? { events: [{ eventAction: "registration", eventDate: "2010-01-01" }] }
    : { Status: 0, Answer: [{ data: '"v=spf1 -all" "v=DMARC1; p=reject"' }] }) });
  for (const d of ["hp.com", "ge.com", "mail.com", "ymail.com", "hotmail.it", "yahoo.it"]) {
    assert.equal((await ctx.analyzeSender("x@" + d)).state, "safe", d);
  }
  assert.notEqual((await ctx.analyzeSender("x@3m.com")).state, "danger");
  for (const d of ["gmai1.com", "gmial.com", "gmail.co", "hotmal.com", "outIook.com", "yah0o.com"]) {
    assert.equal((await ctx.analyzeSender("x@" + d)).state, "danger", d);
  }
});
