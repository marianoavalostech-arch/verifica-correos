import test from "node:test";
import assert from "node:assert/strict";
import { promises as dns } from "node:dns";
import { isInternalHost, hostOf } from "../netlify/lib/net-guard.mjs";

process.env.GOOGLE_SAFE_BROWSING_KEY = "prueba";
process.env.ABUSECH_AUTH_KEY = "prueba";
const { default: handler } = await import("../netlify/functions/check.mjs");
const SITE = "http://93.184.216.34/"; // IP pública: evita depender del DNS
const redirect = (location) => new Response(null, { status: 302, headers: { location } });

/** Ejecuta /check con las listas sin coincidencias y `site` como respuesta de los sitios. */
async function check(t, urls, { site = () => new Response(""), gsb = {}, urlhaus = { query_status: "no_results" } } = {}) {
  const visited = [];
  const sent = [];
  const mock = t.mock.method(globalThis, "fetch", async (u, o) => {
    if (/safebrowsing|abuse\.ch/.test(u)) sent.push(decodeURIComponent(String(o.body)));
    if (u.includes("safebrowsing")) return Response.json(gsb);
    if (u.includes("urlhaus")) return urlhaus ? Response.json(urlhaus) : new Response("", { status: 500 });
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

// DNS simulado: los nombres que no están en la tabla no existen.
const fakeDns = (t, table = {}) => t.mock.method(dns, "lookup", async (host) => {
  if (/^[\d.]+$/.test(host)) return [{ address: host }];
  if (table[host]) return [{ address: table[host] }];
  throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
});
const LISTED = { query_status: "ok", threat: "malware_download" };

test("un sitio dado de baja no se visita, pero se busca en las listas", async (t) => {
  fakeDns(t);
  const url = "http://caido.example/x";
  const bad = await check(t, url, { urlhaus: LISTED });
  assert.equal(bad.results[0].verdict, "dangerous"); assert.deepEqual(bad.visited, []);
  const none = await check(t, url);
  assert.equal(none.verdict, "unverified"); assert.equal(none.results[0].reason, "host");
  assert.equal(none.results[0].notListed, true); assert.deepEqual(none.visited, []);
  const failed = await check(t, url, { urlhaus: null });
  assert.equal(failed.verdict, "unverified"); assert.equal(failed.results[0].notListed, undefined);
  assert.deepEqual(failed.results[0].failedSources, ["URLhaus"]);
});

test("un salto hacia un sitio dado de baja también se busca en las listas", async (t) => {
  fakeDns(t);
  const site = () => redirect("http://caido.example/x");
  assert.equal((await check(t, SITE, { site, urlhaus: LISTED })).verdict, "dangerous");
  const j = await check(t, SITE, { site });
  assert.equal(j.verdict, "unverified"); assert.equal(j.results[0].reason, "redirect");
  assert.ok(j.sent.some((s) => s.includes("caido.example")));
  assert.ok(!j.visited.some((u) => u.includes("caido")));
});

test("las direcciones internas no se visitan ni se envían a las listas", async (t) => {
  fakeDns(t, { "interno.empresa.com": "10.0.0.5" });
  for (const u of ["http://interno.empresa.com/a", "http://servidor.lan/a", "http://pc.corp/a", "http://router.home.arpa/a", "http://10.0.0.5/a"]) {
    const j = await check(t, u, { urlhaus: LISTED });
    assert.equal(j.verdict, "unverified", u); assert.equal(j.results[0].missing, undefined, u);
    assert.deepEqual(j.visited, [], u); assert.ok(!j.sent.some((s) => s.includes(new URL(u).host)), u);
  }
});
