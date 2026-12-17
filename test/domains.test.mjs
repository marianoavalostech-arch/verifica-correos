import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

process.env.SPAMHAUS_DQS_KEY = process.env.ABUSECH_AUTH_KEY = process.env.GOOGLE_SAFE_BROWSING_KEY = "";
const { default: handler, parseDbl } = await import("../netlify/functions/domains.mjs");

// Los scripts del navegador comparten ámbito global: se cargan juntos con un
// documento simulado y se exponen las funciones que se prueban.
const read = (f) => readFileSync(new URL("../public/" + f, import.meta.url), "utf8");
const stub = new Proxy(function () {}, { get: (_, k) => (k === Symbol.toPrimitive ? () => "" : stub), apply: () => stub, set: () => true });
const ctx = vm.createContext({ document: stub, window: stub, URL, console, setTimeout, fetch: () => Promise.reject() });
vm.runInContext(read("app.js") + read("domain-core.js") +
  ";globalThis.api={parseDomainList,findLookalike,assessDomain,groupByMailServer,isMailProvider,parseDisposableList}", ctx);
const api = ctx.api;
const plain = (v) => JSON.parse(JSON.stringify(v));

const okDns = { exists: true, mx: ["mx.empresa.com"], nullMx: false, spf: true, dmarc: true };
const clean = { spamhaus: { status: "clean" }, threatfox: { status: "clean" }, urlhaus: { status: "clean" }, gsb: { status: "clean" } };
const base = { domain: "empresa.com", disposableSet: new Set(["mailinator.com"]), dns: okDns, ageDays: 2000, lists: clean, site: { status: "ok" } };
const assess = (o) => api.assessDomain({ ...base, ...o });

test("lee correos, enlaces, planillas y cuenta repetidos", () => {
  const r = plain(api.parseDomainList("ana@Empresa.com\njuan@empresa.com;Juan;sitio.net\nhttps://www.otro.com.ar/x?y=1\nsin dominio\n\nñandú.com.ar"));
  assert.deepEqual(r.items, [
    { domain: "empresa.com", count: 2, accounts: 2 }, { domain: "www.otro.com.ar", count: 1, accounts: 0 },
    { domain: "xn--and-6ma2c.com.ar", count: 1, accounts: 0 },
  ]);
  assert.equal(r.ignored, 1);
});

test("no toma IPs ni números como dominios y respeta el máximo", () => {
  assert.equal(api.parseDomainList("192.168.0.1\n1.234,50\nlocalhost").items.length, 0);
  const r = api.parseDomainList(Array.from({ length: 130 }, (_, i) => `d${i}.com`).join("\n"));
  assert.equal(r.items.length, 100); assert.equal(r.truncated, 30);
});

test("detecta imitaciones", () => {
  for (const d of ["gmai1.com", "gmial.com", "gmail.co", "hotmal.com"]) {
    assert.ok(api.findLookalike(d), d);
  }
  const t = ["mibilletera.com.ar"];
  for (const d of ["mibilletera.net", "mibi11etera.com", "mibilletera-soporte.com", "mibiletera.com.ar"]) assert.ok(api.findLookalike(d, t), d);
  assert.equal(api.findLookalike("mail.mibilletera.com.ar", t), null);
});

test("no acusa a dominios reales parecidos", () => {
  for (const d of ["ymail.com", "mail.com", "cloud.com", "photon.com", "hotmail.it", "yahoo.co.uk", "outlook.com.br", "live.com.ar"]) {
    assert.equal(api.findLookalike(d), null, d);
  }
});

test("dominio sano queda sin señales", () => {
  const r = assess({}); assert.equal(r.level, "clear"); assert.equal(r.score, 0);
});

test("cuenta correos distintos por dominio, sin devolver los nombres", () => {
  const r = plain(api.parseDomainList("Ana@x.com.ar\nana@x.com.ar\nluis@x.com.ar\neva@mail.x.com.ar\nx.com.ar\nana@y.com.ar\n@z.com"));
  assert.deepEqual(r.items, [
    { domain: "x.com.ar", count: 4, accounts: 3 }, { domain: "mail.x.com.ar", count: 1, accounts: 3 },
    { domain: "y.com.ar", count: 1, accounts: 1 }, { domain: "z.com", count: 1, accounts: 0 },
  ]);
});

test("avisa por muchas cuentas del mismo dominio", () => {
  assert.equal(assess({ accounts: 4 }).score, 0);
  assert.equal(assess({ accounts: 5 }).level, "review");
  assert.equal(assess({ accounts: 5000 }).level, "review"); // sola nunca llega a riesgo alto
  assert.equal(assess({ accounts: 50, trusted: ["empresa.com"] }).score, 0);
  assert.equal(assess({ accounts: 50, domain: "gmail.com" }).level, "provider");
});

test("el cambio reciente del registro suma poco y no se cuenta dos veces", () => {
  assert.equal(assess({ changedDays: 0 }).score, 10);
  assert.equal(assess({ changedDays: 29 }).level, "clear");
  assert.equal(assess({ changedDays: 30 }).score, 0);
  assert.equal(assess({ ageDays: 10, changedDays: 1 }).score, 40);
  const unknown = assess({ changedDays: null });
  assert.equal(unknown.score, 0);
  assert.ok(unknown.facts.some((f) => f.includes("no informa la fecha del último cambio")));
});

test("altas masivas con un dominio viejo, bien configurado y sin denuncias", () => {
  const caso = { ageDays: 603, dns: { ...okDns, mxPtr: ["a012.hosting.example"] } };
  assert.equal(assess(caso).score, 0); // sin las señales nuevas pasaba desapercibido
  const r = assess({ ...caso, accounts: 12, changedDays: 13, site: { status: "placeholder", detail: "página inicial del hosting" } });
  assert.equal(r.score, 45); assert.equal(r.level, "review");
});

test("sin web propia suma poco, y si no se pudo comprobar queda incompleto", () => {
  for (const site of [{ status: "none" }, { status: "empty", detail: "x" }, { status: "placeholder", detail: "x" }]) {
    assert.equal(assess({ site }).score, 15); assert.equal(assess({ site }).level, "clear");
    assert.equal(assess({ site, trusted: ["empresa.com"] }).score, 0);
  }
  for (const site of [null, undefined, { status: "error" }]) assert.equal(assess({ site }).level, "incomplete");
  assert.equal(assess({ site: { status: "none" }, dns: { exists: false } }).score, 50); // no se suma dos veces
});

test("una consulta fallida nunca queda como limpia", () => {
  assert.equal(assess({ lists: null }).level, "incomplete");
  assert.equal(assess({ lists: { ...clean, spamhaus: { status: "error" } } }).level, "incomplete");
  const off = { status: "off" };
  assert.equal(assess({ lists: { spamhaus: off, threatfox: off, urlhaus: off, gsb: off } }).level, "incomplete");
  assert.equal(assess({ lists: { ...clean, spamhaus: off } }).level, "clear");
  assert.equal(assess({ ageDays: null }).level, "incomplete");
  assert.equal(assess({ disposableSet: null }).level, "incomplete");
  assert.equal(assess({ dns: { ...okDns, mxPtr: null } }).level, "incomplete");
  assert.equal(assess({ dns: { exists: null, mx: null, spf: null, dmarc: null } }).level, "incomplete");
});

test("gradúa las señales", () => {
  assert.equal(assess({ lists: { ...clean, spamhaus: { status: "listed", detail: "phishing" } } }).level, "high");
  assert.equal(assess({ domain: "mailinator.com" }).level, "review");
  assert.equal(assess({ domain: "x.mailinator.com" }).level, "review");
  assert.equal(assess({ domain: "nuevo.com", dns: { ...okDns, mx: ["mx.mailinator.com"] } }).level, "review");
  assert.equal(assess({ domain: "mailinator.com", ageDays: 5 }).level, "high");
  assert.equal(assess({ dns: { exists: false } }).level, "high");
  assert.equal(assess({ dns: { ...okDns, spf: false, dmarc: false } }).level, "clear");
});

test("reconoce el equipo de un servicio temporal por su nombre real", () => {
  const ptr = (mxPtr, o = {}) => assess({ dns: { ...okDns, mxPtr, ...o } });
  assert.equal(ptr(["mail.mailinator.com"]).score, 25);
  assert.equal(ptr(["mail.mailinator.com"]).level, "review");
  assert.equal(ptr(["srv1.hosting.net"]).level, "clear");
  assert.equal(ptr([]).level, "clear");
  // Si ya coincidió el servidor, no suma dos veces.
  assert.equal(ptr(["mail.mailinator.com"], { mx: ["mx.mailinator.com"] }).score, 40);
});

test("rechaza una lista de temporales dudosa", () => {
  const ok = Array.from({ length: 6000 }, (_, i) => `d${i}.com`);
  assert.equal(api.parseDisposableList(ok.join("\n")).size, 6000);
  for (const bad of [[], ok.slice(0, 100), [...ok, "<html>"], [...ok, "gmail.com"], [...ok, "outlook.com"]]) {
    assert.throws(() => api.parseDisposableList(bad.join("\n")));
  }
});

test("correo público no se califica por dominio", () => {
  assert.equal(assess({ domain: "gmail.com", lists: null, dns: null }).level, "provider");
});

test("agrupa solo servidores propios", () => {
  const row = (domain, host, mxIp = null) => ({ domain, dns: { mx: [host], mxIp } });
  const g = plain(api.groupByMailServer([
    row("a.com", "mail.a.com", "203.0.113.5"), row("b.com", "mail.b.com", "203.0.113.5"),
    row("c.com", "aspmx.l.google.com"), row("d.com", "aspmx.l.google.com"), row("x.a.com", "mail.a.com", "203.0.113.5"),
  ]));
  assert.equal(g.length, 1); assert.equal(g[0].domains.length, 2);
});

test("Spamhaus: los códigos de error no son listados ni limpios", () => {
  assert.equal(parseDbl(["127.0.1.4"]).status, "listed");
  assert.equal(parseDbl(["127.0.1.104"]).status, "abused");
  assert.equal(parseDbl(["127.255.255.254"]).status, "error");
  assert.equal(parseDbl(["10.0.0.1"]).status, "error");
});

const post = (body) => handler(new Request("http://x/domains", { method: "POST", body: JSON.stringify(body) }));

test("el servidor rechaza correos completos y listas largas", async () => {
  assert.equal((await post({ domains: ["ana@empresa.com"] })).status, 400);
  assert.equal((await post({ domains: Array(21).fill("a.com") })).status, 400);
  assert.equal((await post({})).status, 400);
  assert.equal((await handler(new Request("http://x/domains", { method: "POST", body: "null" }))).status, 400);
});

test("sin claves, las fuentes figuran apagadas", async () => {
  const { results } = await (await post({ domains: ["empresa.com"] })).json();
  assert.ok(Object.values(results[0].lists).every((l) => l.status === "off"));
});

test("interpreta las fuentes y marca los fallos del proveedor", async (t) => {
  process.env.ABUSECH_AUTH_KEY = process.env.GOOGLE_SAFE_BROWSING_KEY = "prueba";
  t.after(() => { process.env.ABUSECH_AUTH_KEY = process.env.GOOGLE_SAFE_BROWSING_KEY = ""; });
  t.mock.method(globalThis, "fetch", async (url) => {
    if (url.includes("threatfox")) return Response.json({ query_status: "ok", data: [{ ioc: "otro-malo.com", threat_type: "x" }, { ioc: "malo.com:443", threat_type: "botnet_cc" }] });
    if (url.includes("urlhaus")) return Response.json({ query_status: "ok", urls: [{ url_status: "offline" }] });
    return new Response("", { status: 403 });
  });
  const { lists } = (await (await post({ domains: ["malo.com"] })).json()).results[0];
  assert.deepEqual([lists.threatfox.status, lists.urlhaus.status, lists.gsb.status], ["listed", "abused", "error"]);
});
