import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const stub = new Proxy(function () {}, { get: (_, k) => (k === Symbol.toPrimitive ? () => "" : stub), apply: () => stub, set: () => true });
const ctx = vm.createContext({ document: stub, window: stub, URL, console, setTimeout });
vm.runInContext(readFileSync(new URL("../public/app.js", import.meta.url), "utf8") +
  ";globalThis.api={dnsHasMX,dnsHasSPF,dnsHasDMARC}", ctx);
const { dnsHasMX, dnsHasSPF, dnsHasDMARC } = ctx.api;
const reply = (fn) => { ctx.fetch = async (url) => ({ json: async () => fn(new URL(url).searchParams.get("name")) }); };

test("sin registros se informa como ausente, no como error", async () => {
  for (const Status of [0, 3]) {
    reply(() => ({ Status }));
    assert.equal(await dnsHasMX("a.com"), false);
    assert.equal(await dnsHasSPF("a.com"), false);
    assert.equal(await dnsHasDMARC("a.com"), false);
  }
});

test("un fallo del DNS no se informa como ausente", async () => {
  reply(() => ({ Status: 2 }));
  assert.equal(await dnsHasMX("a.com"), null);
  assert.equal(await dnsHasSPF("a.com"), null);
  assert.equal(await dnsHasDMARC("a.com"), null);
});

test("reconoce los registros existentes", async () => {
  reply((n) => ({ Status: 0, Answer: [{ data: n.startsWith("_dmarc") ? '"v=DMARC1; p=none"' : '"v=spf1 -all"' }] }));
  assert.equal(await dnsHasMX("a.com"), true);
  assert.equal(await dnsHasSPF("a.com"), true);
  assert.equal(await dnsHasDMARC("a.com"), true);
});

test("un subdominio hereda el DMARC del dominio principal", async () => {
  reply((n) => (n === "_dmarc.banco.com.ar" ? { Status: 0, Answer: [{ data: '"v=DMARC1; p=reject"' }] } : { Status: 3 }));
  assert.equal(await dnsHasDMARC("mail.banco.com.ar"), true);
});
