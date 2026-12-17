import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const read = (f) => readFileSync(new URL("../public/" + f, import.meta.url), "utf8");
const stub = new Proxy(function () {}, { get: (_, k) => (k === Symbol.toPrimitive ? () => "" : stub), apply: () => stub, set: () => true });
const ctx = vm.createContext({
  document: stub, window: stub, URL, console, setTimeout, atob, TextDecoder, Uint8Array,
  fetch: () => { throw new Error("los encabezados no deben salir del navegador"); },
});
vm.runInContext(read("app.js") + read("domain-core.js") + read("headers.js") +
  ";globalThis.api={analyzeHeaders,buildHtmlReport,PHISHING_EXAMPLE}", ctx);
const { analyzeHeaders, buildHtmlReport, PHISHING_EXAMPLE } = ctx.api;

const gmail = (auth, rest) => `Delivered-To: yo@gmail.com
Received: by 2002:a05:6a10:1234:b0:1 with SMTP id x1csp1;
        Mon, 14 Dec 2026 05:00:00 -0800 (PST)
ARC-Authentication-Results: i=1; mx.google.com; dmarc=pass header.from=otro.com
Received: from mail.envios.com (mail.envios.com. [203.0.113.7])
        by mx.google.com with ESMTPS id abc;
        Mon, 14 Dec 2026 05:00:00 -0800 (PST)
Authentication-Results: mx.google.com;
       ${auth}
${rest}

From: cuerpo@noimporta.com`;
const outlook = (auth, rest) => `Received: from A.namprd.prod.outlook.com (2603::1) by B.namprd.prod.outlook.com with HTTPS; Mon, 14 Dec 2026 13:00:00 +0000
Authentication-Results: ${auth}
Received: from x.com (203.0.113.7) by C.mail.protection.outlook.com (10.0.0.1) with Microsoft SMTP Server; Mon, 14 Dec 2026 13:00:00 +0000
${rest}`;
const PASS = "dkim=pass header.i=@banco.com.ar header.s=s1;\n       spf=pass (google.com: domain of x@banco.com.ar designates 203.0.113.7 as permitted sender) smtp.mailfrom=x@banco.com.ar;\n       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=banco.com.ar";

test("un correo auténtico queda sin señales (Gmail y Outlook)", () => {
  const g = analyzeHeaders(gmail(PASS, 'From: "Banco" <avisos@mail.banco.com.ar>\nSubject: =?UTF-8?B?UmVzdW1lbg==?= =?UTF-8?Q?_de_a=C3=B1o?='));
  assert.equal(g.state, "safe"); assert.equal(g.verified, true); assert.equal(g.email, "avisos@mail.banco.com.ar");
  assert.equal(g.subject, "Resumen de año");
  const o = analyzeHeaders(outlook("spf=pass (sender IP is 203.0.113.7) smtp.mailfrom=x.com; dkim=pass (signature was verified) header.d=x.com;dmarc=pass action=none header.from=x.com;compauth=pass reason=100", "From: Ana <ana@x.com>"));
  assert.equal(o.state, "safe"); assert.equal(o.verified, true);
});

test("DMARC fallido es peligroso aunque SPF apruebe otro dominio", () => {
  const r = analyzeHeaders(gmail("spf=pass smtp.mailfrom=envios.com; dmarc=fail (p=NONE) header.from=banco.com.ar", "From: Banco <avisos@banco.com.ar>"));
  assert.equal(r.state, "danger"); assert.equal(r.verified, false);
});

test("sin DMARC decide con SPF y DKIM del mismo dominio", () => {
  const f = "From: Ana <ana@empresa.com>";
  const score = (a) => analyzeHeaders(gmail(a, f)).score;
  assert.equal(score("spf=pass smtp.mailfrom=rebotes.empresa.com"), 0);
  assert.equal(score("spf=softfail smtp.mailfrom=empresa.com; dkim=pass header.d=empresa.com"), 0);
  assert.equal(score("spf=pass smtp.mailfrom=envios.com; dkim=pass header.d=envios.com"), 25);
  assert.equal(score("spf=softfail smtp.mailfrom=empresa.com"), 30);
  assert.equal(score("spf=fail smtp.mailfrom=empresa.com; dkim=fail header.d=empresa.com"), 75);
});

test("no acepta resultados escritos por el atacante", () => {
  const forged = "Authentication-Results: evil.com; dmarc=pass header.from=banco.com.ar\n";
  const from = "From: Banco <a@banco.com.ar>";
  const cases = [
    // el receptor no informa nada y el atacante agrega el suyo, con su propio recorrido inventado
    "Received: from evil.com by mx.empresa.com; hoy\nReceived: from banco.com.ar by evil.com; hoy\n" + forged + from,
    "Received: from evil.com by servidor; hoy\nReceived: from a by evil.com; hoy\n" + forged + from,
    "Received: from evil.com by mx.empresa.com; hoy\nAuthentication-Results: spf=pass smtp.mailfrom=banco.com.ar; dmarc=pass header.from=banco.com.ar\n" + from,
    "ARC-Authentication-Results: i=1; mx.empresa.com; dmarc=pass\nReceived: from x by mx.empresa.com; hoy\n" + from,
    forged + from, from,
  ];
  for (const c of cases) {
    const r = analyzeHeaders(c);
    assert.ok(!r.verified, c); assert.equal(r.incomplete, true, c); assert.notEqual(r.state, "safe", c);
  }
  // con el resultado real del receptor, el falso de abajo no cambia nada
  const r = analyzeHeaders(gmail("dmarc=fail header.from=banco.com.ar", "Authentication-Results: mx.google.com; dmarc=pass header.from=banco.com.ar\n" + from));
  assert.equal(r.state, "danger");
});

test("un pase de DMARC para otro dominio no verifica al remitente", () => {
  assert.ok(!analyzeHeaders(gmail("dmarc=pass header.from=evil.com", "From: a@banco.com.ar")).verified);
});

test("detecta nombres visibles engañosos", () => {
  const a = (from) => analyzeHeaders(gmail("dmarc=pass header.from=evil.com", "From: " + from));
  for (const f of ['"avisos@banco.com.ar" <x@evil.com>', '"Soporte <avisos@banco.com.ar>" <x@evil.com>', "=?UTF-8?B?YXZpc29zQGJhbmNvLmNvbS5hcg==?= <x@evil.com>"]) {
    assert.equal(a(f).email, "x@evil.com", f); assert.equal(a(f).state, "danger", f);
  }
  assert.equal(a("PayPal Soporte <x@evil.com>").score, 25);
  assert.equal(a("ana@evil.com <x@evil.com>").score, 0);
  const real = (from, d) => analyzeHeaders(gmail("dmarc=pass header.from=" + d, "From: " + from)).score;
  assert.equal(real("Amazon.com.mx <a@amazon.com.mx>", "amazon.com.mx"), 0);
  assert.equal(real("Facebook <n@facebookmail.com>", "facebookmail.com"), 0);
});

test("detecta varios remitentes y respuestas desviadas", () => {
  assert.equal(analyzeHeaders(gmail(PASS, "From: a@banco.com.ar\nFrom: x@evil.com")).state, "danger");
  assert.equal(analyzeHeaders(gmail(PASS, "From: <a@banco.com.ar>, <x@evil.com>")).state, "danger");
  assert.equal(analyzeHeaders(gmail(PASS, "From: a@banco.com.ar\nReply-To: banco@gmail.com")).score, 35);
  const news = analyzeHeaders(gmail(PASS, "From: a@banco.com.ar\nReply-To: r@boletines.com"));
  assert.equal(news.score, 0); assert.equal(news.facts.length, 2);
});

test("lo que no se pudo comprobar nunca aparece como limpio", () => {
  for (const t of ["hola, esto no son encabezados", "Subject: hola", gmail("dmarc=temperror header.from=a.com; spf=temperror", "From: x@a.com")]) {
    const r = analyzeHeaders(t);
    assert.equal(r.incomplete, true, t); assert.equal(r.state, "warn", t); assert.ok(r.failed.length, t);
    const html = buildHtmlReport({ headersResult: r, onlyIncomplete: true, globalState: "warn", riskScore: 0 });
    assert.match(html, /INCOMPLETO/); assert.doesNotMatch(html, /LIMPIO|Sin señales|undefined|null/);
  }
  assert.equal(analyzeHeaders("  "), null);
});

test("el ejemplo se detecta, y un texto enorme no traba la página", () => {
  assert.equal(analyzeHeaders(PHISHING_EXAMPLE.headers).state, "danger");
  for (const big of ["(".repeat(2e5), '"'.repeat(2e5), "a@".repeat(1e5), "<".repeat(2e5), "=?a?b?".repeat(4e4), "by ".repeat(7e4)]) {
    const t = Date.now();
    analyzeHeaders(`Received: by mx.a.com ${big.slice(0, 6e4)}\nAuthentication-Results: mx.a.com; ${big.slice(0, 6e4)}\nFrom: ${big.slice(0, 6e4)}`);
    assert.ok(Date.now() - t < 1500, big.slice(0, 6) + " " + (Date.now() - t) + " ms");
  }
});
