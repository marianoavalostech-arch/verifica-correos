import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const read = (f) => readFileSync(new URL("../public/" + f, import.meta.url), "utf8");
const stub = new Proxy(function () {}, { get: (_, k) => (k === Symbol.toPrimitive ? () => "" : stub), apply: () => stub, set: () => true });
const ctx = vm.createContext({ document: stub, window: stub, URL, console, setTimeout, clearTimeout, AbortController, atob, btoa });
vm.runInContext(read("url-privacy.js") + read("app.js") + read("domain-core.js") +
  ";Object.assign(globalThis,{analyzeSender,apiCheckUrls,analyzeUrlHeuristics,buildHtmlReport})", ctx);
const { maskUrlEmails } = ctx.UrlPrivacy;
const B64 = (s) => Buffer.from(s).toString("base64");
const S = "https://malo.test/";

test("reemplaza el correo de la persona en todas sus formas", () => {
  for (const [from, to] of [
    ["x?email=juan.perez@empresa.com", "x?email=usuario@example.com"],
    ["x?email=juan.perez%40empresa.com.ar&b=1", "x?email=usuario%40example.com&b=1"],
    ["x?juan@empresa.com=1", "x?usuario@example.com=1"],
    ["juan%2Bok@empresa.com/ver", "usuario@example.com/ver"],
    ["#%6auan@empresa.com", "#usuario@example.com"],
    ["?url=https%3A%2F%2Fb.test%2F%3Fe%3Djuan%2540empresa.com", "?url=https%3A%2F%2Fb.test%2F%3Fe%3Dusuario%2540example.com"],
    ["#" + B64("juan@empresa.com"), "#" + B64("usuario@example.com")],
    ["p/" + B64("juan@empresa.com").replace(/=/g, "") + "/q", "p/" + B64("usuario@example.com").replace(/=/g, "") + "/q"],
  ]) {
    const r = maskUrlEmails(S + from);
    assert.equal(r.url, S + to); assert.equal(r.masked, true, from);
  }
});

test("no toca los enlaces sin correo", () => {
  for (const p of ["", "a/b?x=1&y=%20z%3D", "@usuario/nota", "maps/@-34.6,-58.3,15z", "npm/pkg@1.2.3", "?t=aGVsbG8gd29ybGQhISE="]) {
    const r = maskUrlEmails(S + p);
    assert.equal(r.url, S + p); assert.equal(r.masked, false, p);
  }
});

test("quita lo que va antes de la @ del sitio y no envía lo que no es un enlace", () => {
  assert.equal(maskUrlEmails("https://juan@malo.test/a").url, S + "a");
  assert.equal(maskUrlEmails("malo.test?e=juan@empresa.com").url, "");
  assert.equal(maskUrlEmails(S + "a".repeat(3000)).url, "");
});

test("al servidor no llega el correo y el resultado vuelve al enlace original", async () => {
  let sent;
  ctx.fetch = async (_, o) => {
    sent = JSON.parse(o.body);
    return { ok: true, json: async () => ({ verdict: "safe", results: [{ url: sent.url, verdict: "safe", threats: [] }] }) };
  };
  const url = S + "x?email=juan@empresa.com";
  const r = await ctx.apiCheckUrls([url]);
  assert.equal(sent.url, S + "x?email=usuario@example.com");
  assert.equal(r.results[0].url, url);
  assert.match(r.note, /inventado/);
});

test("un enlace que el servidor no revisó nunca queda limpio", async () => {
  ctx.fetch = async () => ({ ok: true, json: async () => ({ verdict: "safe", results: [{ url: S + "a", verdict: "safe", threats: [] }] }) });
  const r = await ctx.apiCheckUrls([S + "a", S + "b"]);
  assert.equal(r.verdict, "unverified");
  assert.equal(r.results[1].verdict, "unverified");
});

test("un correo en base64 cuenta como señal de phishing dirigido", async () => {
  ctx.fetch = async () => { throw new Error("sin red"); };
  const url = S + "#" + B64("juan@empresa.com");
  assert.equal((await ctx.analyzeUrlHeuristics([url], null)).perUrl.get(url).score, 35);
});

test("un remitente que no se pudo consultar nunca aparece como limpio", async () => {
  ctx.fetch = async () => { throw new Error("sin red"); };
  const s = await ctx.analyzeSender("x@empresa.com");
  assert.equal(s.state, "warn"); assert.equal(s.incomplete, true); assert.equal(s.score, 0);
  assert.equal(s.failed.length, 4);
  const html = ctx.buildHtmlReport({ senderResult: s, onlyIncomplete: true, globalState: "warn", riskScore: 0 });
  assert.match(html, /INCOMPLETO/); assert.doesNotMatch(html, /LIMPIO|Sin señales de alerta/);
});

test("con que falle una sola consulta el remitente queda incompleto", async () => {
  ctx.fetch = async (u) => {
    if (u.includes("rdap")) throw new Error("caído");
    return { ok: true, json: async () => ({ Status: 0, Answer: [{ data: '"v=spf1 -all" "v=DMARC1; p=reject"' }] }) };
  };
  const s = await ctx.analyzeSender("x@empresa.com");
  assert.equal(s.incomplete, true); assert.deepEqual([...s.failed], ["antigüedad"]);
});
