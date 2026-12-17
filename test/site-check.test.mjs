import test from "node:test";
import assert from "node:assert/strict";
import { promises as dns } from "node:dns";
import { checkSite, classifyPage } from "../netlify/lib/site-check.mjs";
import handler from "../netlify/functions/domains.mjs";

const html = (body, status = 200) => new Response(body, { status, headers: { "content-type": "text/html" } });
const redirect = (location) => new Response(null, { status: 302, headers: { location } });
const REAL = "<title>Empresa</title><h1>Ferretería El Tornillo</h1><p>Herramientas y materiales en Rosario.</p>";

/** hosts: nombre → IP o código de error. site: respuesta de cada dirección. */
async function run(t, hosts, site, domain = "a.com") {
  const visited = [];
  const look = t.mock.method(dns, "lookup", async (h) => {
    const v = hosts[h] ?? "ENOTFOUND";
    if (/^E/.test(v)) throw Object.assign(new Error(v), { code: v });
    return [{ address: v }];
  });
  const get = t.mock.method(globalThis, "fetch", async (u) => { visited.push(u); return site(u); });
  try { return { ...(await checkSite(domain)), visited }; } finally { look.mock.restore(); get.mock.restore(); }
}
const PUBLIC = "93.184.216.34", up = { "a.com": PUBLIC, "www.a.com": PUBLIC };

test("reconoce páginas sin sitio propio", () => {
  const is = (h, status) => assert.equal(classifyPage(h).status, status, h.slice(0, 60));
  is("<title>Web Hosting</title><h1>¡Tu hosting ya está listo!</h1><p>Esta página se publicó en forma automática</p>", "placeholder");
  is("<title>Welcome to nginx!</title><h1>Welcome to nginx!</h1>", "placeholder");
  is("<body><h1>It works!</h1></body>", "placeholder");
  is("<p>This domain is for sale</p>", "placeholder");
  is("<p>Sitio en construcci&oacute;n</p>", "placeholder");
  is("<title>Index of /</title><h1>Index of /</h1>", "empty");
  is("<html><body></body></html>", "empty");
  is("", "empty");
});

test("no acusa a sitios reales", () => {
  const is = (h, status) => assert.equal(classifyPage(h).status, status, h.slice(0, 60));
  is(REAL, "ok");
  is(`<div id="root"></div><script src="/app.js"></script>`, "ok"); // aplicación que se arma al abrirla
  is(`<p>${"Guía de servidores. ".repeat(300)} Si ves "Welcome to nginx", ya funciona.</p>`, "ok");
  is(`<meta http-equiv="refresh" content="0;url=/inicio">`, "error"); // no se sabe qué muestra
});

test("sin dirección web es distinto de una consulta fallida", async (t) => {
  assert.equal((await run(t, {}, () => html(REAL))).status, "none");
  assert.equal((await run(t, { "a.com": "EAI_AGAIN" }, () => html(REAL))).status, "error");
  assert.equal((await run(t, { "www.a.com": PUBLIC }, () => html(REAL))).status, "ok");
});

test("un sitio que falla o bloquea nunca queda como bueno", async (t) => {
  assert.equal((await run(t, up, () => { throw new Error("caído"); })).status, "error");
  for (const code of [401, 403, 429, 500, 503]) assert.equal((await run(t, up, () => html("x", code))).status, "error", String(code));
  assert.equal((await run(t, up, () => html("x", 404))).status, "empty");
  assert.equal((await run(t, up, (u) => redirect(u + "x"))).status, "error"); // saltos sin fin
});

test("si https falla prueba con http, y sigue los saltos", async (t) => {
  const r = await run(t, up, (u) => { if (u.startsWith("https:")) throw new Error("certificado"); return html(REAL); });
  assert.equal(r.status, "ok"); assert.deepEqual(r.visited, ["https://a.com/", "http://a.com/"]);
  assert.equal((await run(t, up, (u) => (u.includes("www") ? html(REAL) : redirect("https://www.a.com/")))).status, "ok");
  assert.equal((await run(t, up, () => redirect("https://www.sedo.com/x"))).status, "placeholder");
});

test("nunca visita direcciones internas", async (t) => {
  for (const ip of ["127.0.0.1", "169.254.169.254", "10.0.0.1", "::1"]) {
    const r = await run(t, { "a.com": ip }, () => html(REAL));
    assert.equal(r.status, "error"); assert.deepEqual(r.visited, []);
  }
  for (const to of ["http://169.254.169.254/", "http://localhost/", "http://interno.test/", "http://a.com:8080/", "file:///etc/passwd"]) {
    const r = await run(t, { ...up, "interno.test": "192.168.0.1" }, () => redirect(to));
    assert.equal(r.status, "error", to); assert.equal(r.visited.length, 1, to);
  }
});

test("el servidor valida la lista de sitios", async (t) => {
  const post = (body) => handler(new Request("http://x/domains", { method: "POST", body: JSON.stringify(body) }));
  for (const sites of ["a.com", ["ana@a.com"], ["127.0.0.1"], Array(21).fill("a.com")]) {
    assert.equal((await post({ domains: ["a.com"], sites })).status, 400);
  }
  t.mock.method(dns, "lookup", async () => { throw Object.assign(new Error(), { code: "ENOTFOUND" }); });
  const data = await (await post({ domains: ["mail.a.com"], sites: ["a.com"] })).json();
  assert.deepEqual(data.sites, { "a.com": { status: "none" } });
});
