import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const read = (f) => readFileSync(new URL("../public/" + f, import.meta.url), "utf8");
const stub = new Proxy(function () {}, { get: (_, k) => (k === Symbol.toPrimitive ? () => "" : stub), apply: () => stub, set: () => true });

const ago = (days) => new Date(Date.now() - days * 86_400_000 - 1000).toISOString();
const reg = (days) => ({ events: [{ eventAction: "registration", eventDate: ago(days) }] });
const DIRECTORY = { services: [[["com"], ["http://viejo.example/", "https://registro.example/com"]], [["xx"], ["http://solo-http.example/"]]] };

/** routes: texto de la URL → cuerpo JSON, código HTTP o "caído". Anota lo consultado. */
function load(routes) {
  const calls = [];
  const ctx = vm.createContext({ document: stub, window: stub, URL, console, setTimeout: (f, ms) => setTimeout(f, ms / 100), clearTimeout, AbortController });
  vm.runInContext(read("app.js") + ";globalThis.rdapDomainAge=rdapDomainAge;globalThis.rdapDomainInfo=rdapDomainInfo", ctx);
  ctx.fetch = (u, { signal }) => {
    calls.push(u);
    const v = routes[Object.keys(routes).find((k) => u.startsWith(k))];
    if (v === "colgado") return new Promise((_, no) => signal.addEventListener("abort", () => no(new Error("tiempo agotado"))));
    if (v === undefined) return Promise.reject(new Error("caído"));
    return Promise.resolve(typeof v === "number" ? { ok: false, status: v } : { ok: true, status: 200, json: async () => v });
  };
  return { age: ctx.rdapDomainAge, info: ctx.rdapDomainInfo, calls, routes };
}
const IANA = "https://data.iana.org/", REGISTRY = "https://registro.example/com/domain/a.com";

test("si rdap.org responde, no se consulta nada más", async () => {
  const { age, calls } = load({ "https://rdap.org/": reg(10) });
  assert.equal(await age("a.com"), 10); assert.equal(calls.length, 1);
});

test("si rdap.org falla o se cuelga, pregunta al registro por https", async () => {
  for (const down of [undefined, "colgado", 429, 503]) {
    const { age, calls } = load({ "https://rdap.org/": down, [IANA]: DIRECTORY, [REGISTRY]: reg(500) });
    assert.equal(await age("a.com"), 500, String(down)); assert.equal(calls.at(-1), REGISTRY);
    await age("a.com");
    assert.equal(calls.filter((u) => u.startsWith(IANA)).length, 1); // el directorio se lee una sola vez
  }
});

test("sin una fecha confiable, la antigüedad queda sin consultar", async () => {
  const nothing = async (routes, d = "a.com") => assert.equal(await load(routes).age(d), null);
  await nothing({});
  await nothing({ [IANA]: DIRECTORY });
  await nothing({ [IANA]: DIRECTORY, [REGISTRY]: 404 });
  await nothing({ [IANA]: DIRECTORY }, "a.xx");
  await nothing({ [IANA]: DIRECTORY }, "a.desconocido");
  await nothing({ "https://rdap.org/": { events: [] } });
  await nothing({ "https://rdap.org/": { events: [{ eventAction: "registration", eventDate: "sin fecha" }] } });
});

test("lee el último cambio, también desde el registro", async () => {
  const both = { events: [...reg(600).events, { eventAction: "last changed", eventDate: ago(13) }] };
  for (const routes of [{ "https://rdap.org/": both }, { [IANA]: DIRECTORY, [REGISTRY]: both }]) {
    assert.deepEqual({ ...(await load(routes).info("a.com")) }, { ageDays: 600, changedDays: 13 });
  }
  assert.deepEqual({ ...(await load({ "https://rdap.org/": reg(600) }).info("a.com")) }, { ageDays: 600, changedDays: null });
  assert.deepEqual({ ...(await load({}).info("a.com")) }, { ageDays: null, changedDays: null });
});

test("un 404 es definitivo y un directorio caído se reintenta", async () => {
  const a = load({ "https://rdap.org/": 404 });
  assert.equal(await a.age("a.com"), null); assert.equal(a.calls.length, 1);
  const b = load({ [REGISTRY]: reg(5) });
  assert.equal(await b.age("a.com"), null);
  b.routes[IANA] = DIRECTORY;
  assert.equal(await b.age("a.com"), 5);
});
