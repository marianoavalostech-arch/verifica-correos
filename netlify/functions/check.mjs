/**
 * Verifica Correos — Función serverless para Netlify (Functions v2, ESM)
 *
 * Fuentes de verificación (consultadas en paralelo):
 *   1. URLhaus / abuse.ch        — requiere ABUSECH_AUTH_KEY (gratuita, auth.abuse.ch)
 *   2. ThreatFox / abuse.ch      — requiere ABUSECH_AUTH_KEY (misma clave)
 *   3. Google Safe Browsing v4   — requiere GOOGLE_SAFE_BROWSING_KEY
 *   4. VirusTotal v3             — requiere VIRUSTOTAL_API_KEY (opcional)
 *
 * Nota: desde 2025 abuse.ch exige autenticación con Auth-Key en sus APIs.
 * Sin la clave, las consultas a URLhaus/ThreatFox se omiten.
 *
 * Recibe { url } o { urls: [...] }
 * Devuelve { verdict, results, source, note }
 *
 * Endpoint: /check (definido en `config.path`, sin redirect en netlify.toml).
 *
 * MIGRACIÓN A V2: la sintaxis v1 (exports.handler) ignoraba `exports.config`,
 * por lo que el rate limiting nunca se aplicaba. Con v2 (export default +
 * export const config) Netlify sí registra la regla de rate limit.
 */

import { promises as dns } from "node:dns";
import { hostOf, isInternalHost, isPrivateIp } from "../lib/net-guard.mjs";
import "../../public/url-privacy.js"; // define globalThis.UrlPrivacy

const GSB_ENDPOINT    = "https://safebrowsing.googleapis.com/v4/threatMatches:find";
const URLHAUS_URL     = "https://urlhaus-api.abuse.ch/v1/url/";
const THREATFOX_URL   = "https://threatfox-api.abuse.ch/api/v1/";
const VIRUSTOTAL_BASE = "https://www.virustotal.com/api/v3/urls";

const GSB_THREAT_TYPES = [
  "MALWARE",
  "SOCIAL_ENGINEERING",
  "UNWANTED_SOFTWARE",
  "POTENTIALLY_HARMFUL_APPLICATION",
];

// SEGURIDAD: ALLOWED_ORIGIN debe configurarse en producción.
// Sin ella, cualquier sitio puede llamar a este endpoint y abusar de las API keys.
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "*";
if (!process.env.ALLOWED_ORIGIN) {
  console.warn(
    "[seguridad] ALLOWED_ORIGIN no está configurada: el endpoint /check " +
    "acepta peticiones CORS desde CUALQUIER origen. Configúrala en " +
    "Site settings → Environment variables antes de usar en producción."
  );
}

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

// Solo se aceptan URLs con protocolo http(s) y longitud razonable.
// 2048 coincide con el maxlength del input de URL en index.html.
const VALID_URL_RE = /^https?:\/\/.{3,2048}$/;

// --- Protección SSRF -------------------------------------------------------
// followRedirects() hace fetch desde el servidor a URLs controladas por el
// usuario. Sin este filtro, una URL como http://169.254.169.254/ o
// http://localhost:8080/ haría que la función consulte servicios internos.

/**
 * Clasifica el host de una URL:
 *   "public"   → se puede visitar.
 *   "internal" → nombre o IP interna: no se visita ni se envía a las listas.
 *   "missing"  → no responde a su nombre (dado de baja, por ejemplo): no se
 *                visita, pero sí se busca en las listas.
 */
async function classifyHost(url) {
  const host = hostOf(url);
  if (isInternalHost(host)) return "internal";
  try {
    const addrs = await dns.lookup(host, { all: true, verbatim: true });
    if (addrs.length === 0) return "missing";
    return addrs.some((a) => isPrivateIp(a.address)) ? "internal" : "public";
  } catch {
    return "missing";
  }
}

// Límite de URLs por llamada y tamaño máximo del body (bytes).
const MAX_URLS           = 100;
const MAX_BODY_SIZE      = 50_000;
// Cap de seguridad: evita que redirect expansion genere cientos de requests a abuse.ch.
// En el peor caso teórico: 100 URLs × 3 saltos = 300; el cap lo acota a este valor.
const MAX_ALLCHECK_URLS  = 300;
// Concurrencia máxima hacia cada API externa (URLhaus/ThreatFox/VirusTotal).
// Evita disparar hasta MAX_ALLCHECK_URLS peticiones simultáneas con la misma
// API key, lo que podría agotar cuotas o activar throttling/baneo temporal.
const EXTERNAL_API_CONCURRENCY = 10;
// Concurrencia máxima para el seguimiento de redirects (antes era ilimitada:
// hasta 100 fetch simultáneos desde la función).
const REDIRECT_CONCURRENCY = 10;
// Presupuesto total de tiempo para la fase de redirects. Las funciones
// síncronas de Netlify tienen ~10 s de límite; sin presupuesto, el peor caso
// era 3 saltos × (HEAD 5s + GET 5s) = 30 s por URL → timeout 502.
const REDIRECT_PHASE_BUDGET_MS = 6500;
const REDIRECT_FETCH_TIMEOUT_MS = 4000;

/**
 * Aplica `fn` a cada elemento de `items`, ejecutando como máximo `limit`
 * llamadas en paralelo. El orden del array resultado coincide con `items`.
 */
async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }
  const workers = Array.from({ length: Math.min(limit, items.length) }, worker);
  await Promise.all(workers);
  return results;
}

// --- Funciones de consulta por fuente ---
// Contrato: [] = la fuente respondió y no encontró nada.
//           null = no se pudo consultar. Nunca se debe tratar como "limpia".

async function queryGSB(urls, apiKey) {
  const ctrl = new AbortController();
  const tid  = setTimeout(() => ctrl.abort(), 10000);
  try {
    // SEGURIDAD: la clave viaja en el header, no en la URL (evita exposición en logs).
    const resp = await fetch(GSB_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-goog-api-key": apiKey },
      signal: ctrl.signal,
      body: JSON.stringify({
        client: { clientId: "verifica-correos", clientVersion: "1.6.0" },
        threatInfo: {
          threatTypes:      GSB_THREAT_TYPES,
          platformTypes:    ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries:    urls.map((u) => ({ url: u })),
        },
      }),
    });
    if (!resp.ok) {
      console.error("GSB error:", resp.status);
      return null;
    }
    const data = await resp.json();
    return data.matches || [];
  } catch (err) {
    console.error("GSB exception:", err.message);
    return null;
  } finally {
    clearTimeout(tid);
  }
}

/**
 * URLhaus (abuse.ch) — base de datos abierta de URLs maliciosas.
 * query_status: "ok" = figura en la base; "no_results" = no figura.
 * Cualquier otro valor (clave inválida, formato…) es un fallo, no un "limpio".
 */
async function queryUrlhaus(url, authKey) {
  if (!authKey) return null;
  const ctrl = new AbortController();
  const tid  = setTimeout(() => ctrl.abort(), 8000);
  try {
    const resp = await fetch(URLHAUS_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "Auth-Key":     authKey,
      },
      body:    new URLSearchParams({ url }),
      signal:  ctrl.signal,
    });
    if (!resp.ok) return null;
    const data = await resp.json();

    if (data.query_status === "no_results") return [];
    if (data.query_status !== "ok" && data.query_status !== "is_listed") return null;

    const raw = (data.threat || "malware").toLowerCase();
    const map = {
      malware_download: "URLHAUS_MALWARE",
      botnet_cc:        "URLHAUS_BOTNET",
      phishing:         "URLHAUS_PHISHING",
    };
    return [map[raw] ?? "URLHAUS_MALWARE"];
  } catch {
    return null;
  } finally {
    clearTimeout(tid);
  }
}

/**
 * ThreatFox (abuse.ch) — base de datos de IOCs (dominios e IPs maliciosas).
 * Consulta por hostname extraído de la URL.
 * Cubre infraestructura de C2, distribución de malware y phishing.
 */
async function queryThreatFox(url, authKey) {
  if (!authKey) return null;
  let hostname;
  try {
    hostname = new URL(url).hostname;
  } catch {
    return [];
  }

  const ctrl = new AbortController();
  const tid  = setTimeout(() => ctrl.abort(), 8000);
  try {
    const resp = await fetch(THREATFOX_URL, {
      method:  "POST",
      headers: { "Content-Type": "application/json", "Auth-Key": authKey },
      body:    JSON.stringify({ query: "search_ioc", search_term: hostname }),
      signal:  ctrl.signal,
    });
    if (!resp.ok) return null;
    const data = await resp.json();

    // "no_result(s)" significa que el dominio no figura en la base de datos.
    if (data.query_status === "no_result" || data.query_status === "no_results") return [];
    if (data.query_status !== "ok" || !Array.isArray(data.data)) return null;

    // PRECISIÓN: search_ioc devuelve coincidencias parciales (p. ej. buscar
    // "example.com" trae IOCs que solo *mencionan* ese dominio). Para evitar
    // falsos positivos, solo se acepta el IOC si su host coincide EXACTAMENTE
    // con el hostname consultado. Formatos de IOC: "dominio", "host:puerto",
    // "ip:puerto" o URL completa.
    const target = hostname.toLowerCase();
    const matches = data.data.filter((entry) => {
      const ioc = String(entry?.ioc ?? "").toLowerCase().trim();
      if (!ioc) return false;
      if (ioc === target) return true;
      try {
        const u = new URL(ioc.includes("://") ? ioc : "http://" + ioc);
        return u.hostname === target;
      } catch {
        return false;
      }
    });
    if (matches.length === 0) return [];

    const map = {
      botnet_cc:        "THREATFOX_BOTNET",
      payload_delivery: "THREATFOX_MALWARE",
      phishing:         "THREATFOX_PHISHING",
    };
    const threatType = matches[0]?.threat_type ?? "";
    return [map[threatType] ?? "THREATFOX_MALWARE"];
  } catch {
    return null;
  } finally {
    clearTimeout(tid);
  }
}

/**
 * VirusTotal v3 — mas de 90 motores antivirus.
 */
async function queryVirusTotal(url, apiKey) {
  if (!apiKey) return null;

  const urlId = Buffer.from(url).toString("base64url");
  const ctrl  = new AbortController();
  const tid   = setTimeout(() => ctrl.abort(), 12000);
  try {
    const resp = await fetch(`${VIRUSTOTAL_BASE}/${urlId}`, {
      headers: { "x-apikey": apiKey },
      signal:  ctrl.signal,
    });
    if (resp.status === 404) return null; // VirusTotal no la conoce: no dice nada
    if (!resp.ok) return null;
    const data  = await resp.json();
    const stats = data?.data?.attributes?.last_analysis_stats ?? {};
    if ((stats.malicious  ?? 0) >= 2) return ["VIRUSTOTAL_MALICIOSO"];
    if ((stats.suspicious ?? 0) >= 3) return ["VIRUSTOTAL_SOSPECHOSO"];
    return [];
  } catch {
    return null;
  } finally {
    clearTimeout(tid);
  }
}

/**
 * Sigue redirects HTTP para una URL (máx. maxHops saltos).
 * Intenta HEAD primero (sin body); si el servidor bloquea HEAD (405/400/error)
 * o devuelve 2xx sin redirigir, reintenta con GET + redirect:"manual".
 * Con redirect:"manual" el body nunca se descarga para respuestas 3xx.
 * Devuelve { chain, unsafeUrls, missingUrls, complete }: `chain` es la secuencia completa
 * [urlOriginal, salto1, salto2, ...] (para mostrarla al usuario), y
 * `unsafeUrls` contiene los saltos que apuntan a hosts privados/internos
 * y que por tanto NO deben enviarse a las APIs externas de amenazas.
 * `missingUrls` contiene los que no responden a su nombre: no se visitan, pero
 * sí se buscan en las listas, porque el phishing se da de baja rápido.
 * `complete` es false si no se llegó a conocer el destino final (el sitio no
 * respondió, se acabó el tiempo, hay más saltos que el máximo o un ciclo).
 */
async function followRedirects(startUrl, maxHops = 3, deadline = Infinity) {
  const BROWSER_UA =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

  const chain      = [startUrl];
  const unsafeUrls = [];
  const missingUrls = [];
  /** true si se puede visitar; si no, la anota donde corresponde. */
  const canVisit = async (url) => {
    const kind = await classifyHost(url);
    if (kind === "internal") unsafeUrls.push(url);
    if (kind === "missing") missingUrls.push(url);
    return kind === "public";
  };
  let current      = startUrl;

  // SEGURIDAD: nunca hacer fetch a hosts internos o IPs privadas (SSRF).
  if (!(await canVisit(startUrl))) return { chain, unsafeUrls, missingUrls, complete: false };

  // Una vuelta más que maxHops: la última solo comprueba si la cadena sigue.
  for (let i = 0; i <= maxHops; i++) {
    let location = null;
    let answered = false; // ¿respondió el último método probado?

    // Intenta HEAD; si falla (error de red), responde 405/400 o devuelve
    // 2xx sin redirigir, reintenta con GET (algunos servidores responden
    // 200 a HEAD pero 302 a GET).
    for (const method of ["HEAD", "GET"]) {
      // Presupuesto de tiempo: si la fase de redirects agotó su budget
      // global, se devuelve la cadena parcial en lugar de exceder el
      // límite de ejecución de la función (~10 s).
      const remaining = deadline - Date.now();
      if (remaining <= 200) return { chain, unsafeUrls, missingUrls, complete: false };

      const ctrl = new AbortController();
      const tid  = setTimeout(
        () => ctrl.abort(),
        Math.min(REDIRECT_FETCH_TIMEOUT_MS, remaining)
      );
      let resp = null;
      try {
        resp = await fetch(current, {
          method,
          redirect: "manual",
          signal:   ctrl.signal,
          headers:  { "User-Agent": BROWSER_UA },
        });
      } catch {
        // HEAD falló por red/timeout → se reintenta con GET; si falló GET, fin.
      } finally {
        clearTimeout(tid);
      }

      answered = !!resp;

      if (resp && resp.status >= 300 && resp.status < 400) {
        location = resp.headers.get("location");
        break;                          // redirect encontrado
      }
      // HEAD sin redirect (error, 405, 400, 2xx…) → probar GET.
      // Tras GET el bucle termina solo.
    }

    if (!location) return { chain, unsafeUrls, missingUrls, complete: answered };
    if (i === maxHops) break;            // hay más saltos de los que se siguen
    let next;
    try { next = new URL(location, current).href; } catch { break; }
    if (!VALID_URL_RE.test(next)) break; // solo http/https
    // PRIVACIDAD: el salto puede traer el correo de la persona (ej. un acortador).
    next = UrlPrivacy.maskUrlEmails(next).url;
    if (!next || chain.includes(next)) break; // demasiado largo o ciclo
    // SEGURIDAD: el salto se registra en la cadena (para mostrarlo), pero si
    // apunta a un host privado/interno no se sigue (SSRF) NI se envía a las
    // APIs externas de amenazas (se marca en `unsafeUrls`).
    chain.push(next);
    if (!(await canVisit(next))) break;
    current = next;
  }
  return { chain, unsafeUrls, missingUrls, complete: false };
}

/**
 * Forma comparable de una URL. Google puede devolver la dirección escrita de
 * otro modo (sin fragmento, con los escapes resueltos o barras repetidas).
 */
function comparableUrl(url) {
  try {
    const u = new URL(url);
    const host = u.hostname.replace(/\.+$/, "") + (u.port ? ":" + u.port : "");
    let path = u.pathname + u.search;
    for (let i = 0; i < 5; i++) {
      const decoded = path.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
      if (decoded === path) break;
      path = decoded;
    }
    return u.protocol + "//" + host + path.replace(/^[^?]*/, (p) => p.replace(/\/{2,}/g, "/"));
  } catch { return url; }
}

/**
 * Reparte las coincidencias de Google entre las URLs consultadas.
 * Devuelve { byUrl, orphans }. Si una alerta no se puede asociar por dirección,
 * se asigna a las URLs del mismo host; si tampoco hay, cuenta como huérfana.
 */
function assignGsbMatches(matches, urls) {
  const byUrl = new Map();
  let orphans = 0;
  for (const m of matches) {
    const found = m.threat?.url ?? "";
    let targets = urls.filter((u) => u === found);
    if (!targets.length) targets = urls.filter((u) => comparableUrl(u) === comparableUrl(found));
    if (!targets.length) targets = urls.filter((u) => hostOf(u) && hostOf(u) === hostOf(found));
    if (!targets.length) orphans++;
    for (const u of targets) byUrl.set(u, [...(byUrl.get(u) || []), m.threatType]);
  }
  return { byUrl, orphans };
}

// --- Helper de respuesta JSON (API Response de Functions v2) ---

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
  });
}

// --- Handler principal (Netlify Functions v2) ---

export default async function handler(req) {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (req.method !== "POST") {
    return json({ error: "Method not allowed" }, 405);
  }

  // SEGURIDAD: el header CORS solo restringe a los navegadores; no impide
  // que un script (curl, bot) consuma las API keys. Si ALLOWED_ORIGIN está
  // configurada, se exige además que el header Origin coincida exactamente.
  // (Los navegadores siempre envían Origin en un POST con fetch.)
  if (process.env.ALLOWED_ORIGIN) {
    const origin = req.headers.get("origin") || "";
    if (origin !== process.env.ALLOWED_ORIGIN) {
      return json({ error: "Origen no permitido" }, 403);
    }
  }

  // SEGURIDAD: rechazar payloads excesivamente grandes antes de parsear.
  const rawBody = await req.text();
  if (rawBody.length > MAX_BODY_SIZE) {
    return json({ error: "Payload demasiado grande" }, 413);
  }

  let body;
  try {
    body = JSON.parse(rawBody || "{}");
  } catch {
    return json({ error: "JSON invalido" }, 400);
  }

  const rawUrls = Array.isArray(body.urls)
    ? body.urls.filter(Boolean)
    : body.url
    ? [body.url]
    : [];

  // SEGURIDAD: filtrar solo URLs con protocolo http/https y longitud razonable.
  const urls = rawUrls.filter(
    (u) => typeof u === "string" && VALID_URL_RE.test(u)
  );

  if (urls.length === 0) {
    return json(
      { error: "Se requiere el campo url o urls (con protocolo http/https)" },
      400
    );
  }

  const batch     = urls.slice(0, MAX_URLS);
  const truncated = urls.length > MAX_URLS;

  // useVT: el cliente puede deshabilitar VirusTotal aunque la clave esté configurada.
  // Por defecto true para mantener compatibilidad con llamadas sin el campo.
  const useVT = body.useVT !== false;

  const GSB_KEY     = process.env.GOOGLE_SAFE_BROWSING_KEY || "";
  const ABUSECH_KEY = process.env.ABUSECH_AUTH_KEY || "";
  const VT_KEY      = (useVT && process.env.VIRUSTOTAL_API_KEY) || "";

  const activeSources = [];
  if (GSB_KEY)     activeSources.push("Google Safe Browsing");
  if (ABUSECH_KEY) activeSources.push("URLhaus", "ThreatFox");
  if (VT_KEY)      activeSources.push("VirusTotal");

  // Seguir redirects HTTP para detectar cadenas multi-salto
  // (ej: redirector corporativo → landing → página de phishing real).
  // Concurrencia acotada (REDIRECT_CONCURRENCY) + presupuesto global de
  // tiempo (REDIRECT_PHASE_BUDGET_MS) para no exceder el límite de la función.
  const redirectChainMap = new Map(); // url original → { chain, unsafeUrls, missingUrls }
  const unsafeUrlSet     = new Set(); // saltos a hosts privados/internos (no se consultan)
  const missingUrlSet    = new Set(); // hosts que no responden a su nombre (se consultan sin visitarlos)
  const redirectDeadline = Date.now() + REDIRECT_PHASE_BUDGET_MS;
  await mapLimit(batch, REDIRECT_CONCURRENCY, async (url) => {
    const result = await followRedirects(url, 3, redirectDeadline);
    redirectChainMap.set(url, result);
    for (const u of result.unsafeUrls) unsafeUrlSet.add(u);
    for (const u of result.missingUrls) missingUrlSet.add(u);
  });

  // URLs únicas a verificar: originales + todos los saltos descubiertos,
  // excluyendo los que apuntan a hosts privados/internos (SSRF).
  // Se aplica MAX_ALLCHECK_URLS para acotar el número de requests a las APIs externas.
  const allCheckUrls = [...new Set(
    batch.concat([...redirectChainMap.values()].flatMap((r) => r.chain))
  )]
    .filter((u) => !unsafeUrlSet.has(u))
    .slice(0, MAX_ALLCHECK_URLS);

  // SEGURIDAD: las consultas a APIs externas se limitan con mapLimit
  // (EXTERNAL_API_CONCURRENCY peticiones simultaneas como maximo) para no
  // agotar ni abusar de las cuotas compartidas.
  const [gsbMatches, urlhausAll, threatfoxAll, vtAll] = await Promise.all([
    GSB_KEY
      ? queryGSB(allCheckUrls, GSB_KEY)
      : Promise.resolve(null),
    mapLimit(allCheckUrls, EXTERNAL_API_CONCURRENCY, (u) => queryUrlhaus(u, ABUSECH_KEY)),
    mapLimit(allCheckUrls, EXTERNAL_API_CONCURRENCY, (u) => queryThreatFox(u, ABUSECH_KEY)),
    mapLimit(allCheckUrls, EXTERNAL_API_CONCURRENCY, (u) => queryVirusTotal(u, VT_KEY)),
  ]);

  // Mapa url → threats[] para búsqueda rápida en toda la cadena
  const threatsByUrl = new Map();
  // url → fuentes principales que no respondieron, y cuántas sí lo hicieron.
  // VirusTotal queda aparte: es opcional y su plan gratuito falla seguido por cuota.
  const coverageByUrl = new Map();
  const gsb = assignGsbMatches(gsbMatches || [], allCheckUrls);
  // Una alerta de Google que no se sabe a qué URL corresponde no se descarta:
  // se trata como si Google no hubiera respondido, para no mostrar "limpia".
  const gsbOk = gsbMatches && gsb.orphans === 0;
  for (let i = 0; i < allCheckUrls.length; i++) {
    const u = allCheckUrls[i];
    const threats = [
      ...(gsb.byUrl.get(u) || []),
      ...(urlhausAll[i] || []),
      ...(threatfoxAll[i] || []),
      ...(vtAll[i] || []),
    ];
    if (threats.length) threatsByUrl.set(u, threats);

    const failed = [];
    let answered = vtAll[i] ? 1 : 0;
    for (const [active, name, ok] of [
      [GSB_KEY,     "Google Safe Browsing", gsbOk],
      [ABUSECH_KEY, "URLhaus",              urlhausAll[i]],
      [ABUSECH_KEY, "ThreatFox",            threatfoxAll[i]],
    ]) {
      if (!active) continue;
      if (ok) answered++; else failed.push(name);
    }
    coverageByUrl.set(u, { failed, answered });
  }

  const results = batch.map((url) => {
    const { chain, complete } = redirectChainMap.get(url);
    const threats = [...new Set(chain.flatMap(u => threatsByUrl.get(u) || []))];
    const redirectHops = chain.slice(1);
    const reachable = chain.filter((u) => !unsafeUrlSet.has(u));
    const failedSources = [...new Set(reachable.flatMap((u) => coverageByUrl.get(u)?.failed || []))];
    // Incompleta: falló alguna fuente, no había ninguna activa o la URL quedó
    // fuera del tope de consultas.
    const incomplete = failedSources.length > 0 ||
      reachable.some((u) => !coverageByUrl.get(u)?.answered);
    // SEGURIDAD/UX: una URL que apunta a un host privado/interno se excluye
    // de las APIs externas (anti-SSRF), por lo que NUNCA debe reportarse
    // como "safe" — se marca "unverified" para que la UI muestre
    // "Sin verificar" en lugar de "Sin amenazas".
    const missing = missingUrlSet.has(url);
    const hostIssue = missing || unsafeUrlSet.has(url);
    const verdict = threats.length
      ? "dangerous"
      : hostIssue || incomplete || !complete
      ? "unverified"
      : "safe";
    return {
      url,
      verdict,
      threats,
      // "host": no responde a su nombre o es interno. "missing" distingue el
      // primer caso; "notListed" dice que todas las listas respondieron y no figura. "sources": las listas no respondieron.
      // "redirect": no se pudo llegar al destino final del enlace.
      ...(verdict === "unverified" && { reason: hostIssue ? "host" : incomplete ? "sources" : "redirect" }),
      ...(missing && { missing: true, ...(verdict === "unverified" && !incomplete && { notListed: true }) }),
      ...(failedSources.length > 0 && { failedSources }),
      ...(redirectHops.length > 0 && { redirectChain: redirectHops }),
    };
  });

  const anyDangerous  = results.some((r) => r.verdict === "dangerous");
  const anyUnverified = results.some((r) => r.verdict === "unverified");
  const allFailed     = [...new Set(results.flatMap((r) => r.failedSources || []))];
  const sourceStr     = activeSources.length
    ? activeSources.map((n) => (allFailed.includes(n) ? `${n} (con fallas)` : n)).join(" + ")
    : "ninguna (sin claves de API configuradas)";

  let note =
    "Resultado orientativo. Fuentes consultadas: " + sourceStr + ". " +
    "Se analizan también los destinos de redirects HTTP (hasta 3 saltos). " +
    "Ninguna herramienta detecta el 100 % de las amenazas: " +
    "un correo puede ser peligroso aunque aparezca como limpio.";
  if (allFailed.length) {
    note += " No respondieron correctamente: " + allFailed.join(", ") + ". Vuelve a intentarlo o revisa sus claves.";
  }
  if (truncated) {
    note += " Solo se verificaron las primeras " + MAX_URLS + " de " + urls.length + " URLs.";
  }
  if (!GSB_KEY || !ABUSECH_KEY) {
    note += " Para mayor cobertura, configura GOOGLE_SAFE_BROWSING_KEY y ABUSECH_AUTH_KEY (ambas gratuitas).";
  }

  return json({
    verdict: anyDangerous ? "dangerous" : anyUnverified ? "unverified" : "safe",
    results,
    source: sourceStr,
    note,
  });
}

// --- Configuración: ruta + rate limiting ------------------------------------
// Con Functions v2 esta configuración SÍ se registra (en v1 se ignoraba).
// 20 requests/min por IP ≈ protege la cuota diaria de Google Safe Browsing (~10 000 req/día).
export const config = {
  path: "/check",
  rateLimit: {
    windowLimit: 20,
    windowSize: 60,
    aggregateBy: ["ip", "domain"],
  },
};
// (v1.6.0)
