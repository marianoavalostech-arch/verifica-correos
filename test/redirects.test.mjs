import test from "node:test";
import assert from "node:assert/strict";
import { isInternalHost, hostOf } from "../netlify/lib/net-guard.mjs";

process.env.GOOGLE_SAFE_BROWSING_KEY = "prueba";
process.env.ABUSECH_AUTH_KEY = "prueba";
const { default: handler } = await import("../netlify/functions/check.mjs");
const SITE = "http://93.184.216.34/"; // IP pública: evita depender del DNS
const redirect = (location) => new Response(null, { status: 302, headers: { location } });

/** Ejecuta /check con las listas sin coincidencias y `site` como respuesta de los sitios. */
async function check(t, urls, { site = () => new Response(""), gsb = {} } = {}) {
  const visited = [];
  const sent = [];
  const mock = t.mock.method(globalThis, "fetch", async (u, o) => {
    if (/safebrowsing|abuse\.ch/.test(u)) sent.push(decodeURIComponent(String(o.body)));
    if (u.includes("safebrowsing")) return Response.json(gsb);
    if (u.includes("urlhaus")) return Response.json({ query_status: "no_results" });
    if (u.includes("threatfox")) return Response.json({ query_status: "no_result" });
    visited.push(u);
    return site(u, o.method);
  });
  const r = await handler(new Request("http://x/check", { method: "POST", body: JSON.stringify({ urls: [urls].flat() }) }));
  mock.mock.restore();
  return { ...(await r.json()), visited, sent };
}

test("si el sitio no responde no se conoce el destino: sin verificar", async (t) => {
  const j = await check(t, SITE, { site: () => { throw new Error("timeout"); } });
  assert.equal(j.verdict, "unverified");
  assert.equal(j.results[0].reason, "redirect");
});

test("si HEAD falla pero GET responde, el destino se conoce", async (t) => {
  const j = await check(t, SITE, { site: (_, m) => { if (m === "HEAD") throw new Error("x"); return new Response(""); } });
  assert.equal(j.verdict, "safe");
});

test("tres saltos se siguen completos; con cuatro queda sin verificar", async (t) => {
  const hops = (max) => (u) => {
    const n = Number(new URL(u).pathname.slice(1));
    return n < max ? redirect(SITE + (n + 1)) : new Response("");
  };
  assert.equal((await check(t, SITE, { site: hops(3) })).verdict, "safe");
  const j = await check(t, SITE, { site: hops(4) });
  assert.equal(j.results[0].reason, "redirect");
  assert.equal(j.results[0].redirectChain.length, 3);
});

test("una alerta de Google con la dirección escrita distinta no se pierde", async (t) => {
  const match = (url) => ({ matches: [{ threat: { url }, threatType: "MALWARE" }] });
  const other = "http://93.184.216.35/";
  for (const [asked, found] of [["a#x", "a"], ["%61//b", "a/b"], ["a?x=1", ""]]) {
    const j = await check(t, [SITE + asked, other], { gsb: match(SITE + found) });
    assert.deepEqual(j.results.map((r) => r.verdict), ["dangerous", "safe"], asked);
  }
  const orphan = await check(t, SITE, { gsb: match("http://otro.test/") });
  assert.equal(orphan.verdict, "unverified");
});

test("no visita direcciones internas escritas como IPv6", async (t) => {
  for (const ip of ["::ffff:127.0.0.1", "::ffff:169.254.169.254", "::1", "fd00::1", "fe90::1", "64:ff9b::7f00:1", "2002:7f00:1::"]) {
    const j = await check(t, `http://[${ip}]/`);
    assert.equal(j.results[0].reason, "host", ip);
    assert.deepEqual(j.visited, [], ip);
  }
});

test("un salto hacia una dirección interna no se visita ni queda limpio", async (t) => {
  const j = await check(t, SITE, { site: () => redirect("http://[::ffff:127.0.0.1]/") });
  assert.equal(j.verdict, "unverified");
  assert.ok(j.visited.every((u) => u === SITE));
});

test("no confunde dominios normales con direcciones internas", () => {
  for (const h of ["fda.gov", "fcbarcelona.com", "fe80.com"]) assert.equal(isInternalHost(h), false, h);
  assert.equal(isInternalHost(hostOf("http://[2606:4700::1111]/")), false);
  for (const u of ["http://localhost./", "http://2130706433/", "http://0x7f.1/", "http://intranet/", "http://10.0.0.1/"]) {
    assert.equal(isInternalHost(hostOf(u)), true, u);
  }
});

test("el correo que aparece en un salto no se reenvía", async (t) => {
  const j = await check(t, SITE, { site: (u) => (u === SITE ? redirect(SITE + "x?e=juan@empresa.com") : new Response("")) });
  assert.ok(!JSON.stringify([j.visited, j.sent, j.results]).includes("juan"));
  assert.ok(j.visited.includes(SITE + "x?e=usuario@example.com"));
});
