/**
 * ¿El dominio tiene una web propia? Visita su página principal desde el servidor.
 *
 * Estados posibles:
 *   "ok"          → responde con un sitio (no se juzga su contenido)
 *   "placeholder" → página inicial del hosting, en construcción o dominio en venta
 *   "empty"       → responde, pero sin contenido
 *   "none"        → no tiene ninguna dirección web configurada
 *   "error"       → no se pudo comprobar. Nunca se trata como "ok".
 */
import { promises as dns } from "node:dns";
import { hostOf, isInternalHost, isPrivateIp } from "./net-guard.mjs";

const TOTAL_MS  = 7000;   // por dominio, con todos los intentos
const ATTEMPT_MS = 3000;
const MAX_HOPS  = 3;
const MAX_BYTES = 100_000;
const SHORT_TEXT = 3000;  // una página real que solo menciona estas frases suele ser más larga
const USER_AGENT = "Mozilla/5.0 (compatible; VerificaCorreos/1.6; +https://verifica-correos.netlify.app)";

const ERROR = { status: "error" };
const FOR_SALE = { status: "placeholder", detail: "dominio en venta o estacionado" };
const DEFAULT_PAGE = { status: "placeholder", detail: "página inicial del hosting" };
const BUILDING = { status: "placeholder", detail: "sitio en construcción" };

const PARKING_HOST_RE = /(?:^|\.)(?:sedo\.com|sedoparking\.com|dan\.com|afternic\.com|hugedomains\.com|parkingcrew\.net|bodis\.com|above\.com)$/;

// Se comparan sin tildes y en minúsculas.
const RULES = [
  [FOR_SALE, /\b(?:this )?domain (?:name )?(?:is|may be) for sale\b|\bbuy this domain\b|\bdomain is parked\b|\bparked (?:free|domain)\b|\bdominio (?:esta )?(?:en venta|estacionado)\b|\bcompra(?:r)? este dominio\b/],
  [DEFAULT_PAGE, /\btu hosting ya esta listo\b|\besta pagina se publico en forma automatica\b|\bsera reemplazada por tu sitio\b|\bwelcome to nginx\b|\bapache2? (?:ubuntu |debian )?default page\b|^it works!?$|\bdefault web ?site page\b|\bthis is the default (?:web ?page|welcome page)\b|\biis windows server\b|\bhosting (?:account )?(?:is )?(?:ready|activo|activado)\b/],
  [BUILDING, /\b(?:sitio|pagina|web) en construccion\b|\bsite (?:is )?under construction\b|\bcoming soon\b|\bproximamente\b/],
];

/** Interpreta el HTML de la página principal. Exportada para las pruebas. */
export function classifyPage(html) {
  const title = (/<title[^>]*>([^<]*)/i.exec(html)?.[1] || "").trim();
  if (/^index of \//i.test(title)) return { status: "empty", detail: "solo muestra una carpeta sin sitio" };
  const text = html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<(script|style|noscript|title)\b[\s\S]*?<\/\1\s*>/gi, " ")
    .replace(/<[^>]*>/g, " ")
    .replace(/&[a-z]+;|&#\d+;/gi, (e) => ({ "&aacute;": "a", "&eacute;": "e", "&iacute;": "i", "&oacute;": "o", "&uacute;": "u" })[e.toLowerCase()] ?? " ");
  const plain = (s) => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/\s+/g, " ").trim();
  const body = plain(text);
  if (body.length < SHORT_TEXT) {
    for (const [result, re] of RULES) if (re.test(body) || re.test(plain(title))) return result;
  }
  if (body.length < 5) {
    // Puede llevar a otro lado desde la propia página: no se sabe qué muestra.
    if (/<meta[^>]+http-equiv=["']?refresh/i.test(html)) return ERROR;
    // Con scripts, marcos o imágenes el contenido puede aparecer al abrirla.
    if (!/<(?:script|iframe|frame|img|svg|video|canvas)\b/i.test(html)) return { status: "empty", detail: "la página está vacía" };
  }
  return { status: "ok" };
}

/** "public", "internal", "missing" (el nombre no tiene dirección) o "unknown" (falló la consulta). */
async function hostKind(host) {
  if (isInternalHost(host)) return "internal";
  try {
    const addrs = await dns.lookup(host, { all: true, verbatim: true });
    if (addrs.length === 0) return "missing";
    return addrs.some((a) => isPrivateIp(a.address)) ? "internal" : "public";
  } catch (err) {
    return err.code === "ENOTFOUND" || err.code === "ENODATA" ? "missing" : "unknown";
  }
}

async function readStart(resp) {
  if (!resp.body) return "";
  const decoder = new TextDecoder();
  let html = "", size = 0;
  for await (const chunk of resp.body) {
    html += decoder.decode(chunk, { stream: true });
    if ((size += chunk.length) >= MAX_BYTES) break; // al salir se corta la descarga
  }
  return html;
}

/** Visita una dirección y sigue sus saltos, validando cada uno antes de visitarlo. */
async function visit(startUrl, total) {
  let url = startUrl;
  for (let hop = 0; hop <= MAX_HOPS; hop++) {
    const { protocol, port } = new URL(url);
    const host = hostOf(url);
    if (!/^https?:$/.test(protocol) || port) return ERROR;
    if (PARKING_HOST_RE.test(host)) return FOR_SALE;
    // SEGURIDAD: nunca visitar hosts internos o IPs privadas (SSRF).
    if (await hostKind(host) !== "public") return ERROR;
    const resp = await fetch(url, {
      redirect: "manual",
      headers: { "User-Agent": USER_AGENT, Accept: "text/html" },
      signal: AbortSignal.any([total, AbortSignal.timeout(ATTEMPT_MS)]),
    });
    const location = resp.status >= 300 && resp.status < 400 && resp.headers.get("location");
    if (location) {
      await resp.body?.cancel();
      url = new URL(location, url).href;
      continue;
    }
    if (resp.status === 404 || resp.status === 410) {
      await resp.body?.cancel();
      return { status: "empty", detail: "su dirección principal no muestra ninguna página" };
    }
    if (!resp.ok) { await resp.body?.cancel(); return ERROR; } // bloqueado o con fallas
    if (!/html/i.test(resp.headers.get("content-type") || "html")) { await resp.body?.cancel(); return { status: "ok" }; }
    return classifyPage(await readStart(resp));
  }
  return ERROR; // demasiados saltos
}

export async function checkSite(domain) {
  const total = AbortSignal.timeout(TOTAL_MS);
  const hosts = [domain, "www." + domain];
  const kinds = await Promise.all(hosts.map(hostKind));
  if (kinds.every((k) => k === "missing")) return { status: "none" };
  for (const host of hosts.filter((_, i) => kinds[i] === "public")) {
    for (const scheme of ["https", "http"]) {
      if (total.aborted) return ERROR;
      try { return await visit(`${scheme}://${host}/`, total); } catch { /* se prueba la siguiente */ }
    }
  }
  return ERROR;
}
