/**
 * Verifica Correos — Reputación de dominios (Netlify Functions v2, ESM)
 *
 * Recibe  { domains: ["dominio.com", ...] }  (máx. 20 por llamada)
 * Opcional: { sites: ["dominio.com", ...] } (máx. 20), para saber si tienen web propia.
 * Devuelve { results: [{ domain, lists: { fuente: {status, detail} } }], sites: { dominio: {status, detail} } }
 *
 * Fuentes:
 *   - Spamhaus DBL          — opcional, requiere SPAMHAUS_DQS_KEY
 *   - ThreatFox y URLhaus   — requieren ABUSECH_AUTH_KEY (gratuita)
 *   - Google Safe Browsing  — requiere GOOGLE_SAFE_BROWSING_KEY
 *
 * REGLA CENTRAL: una consulta fallida NUNCA se informa como limpia.
 * Estados posibles por fuente:
 *   "listed" → figura en la lista
 *   "abused" → sitio legítimo que fue vulnerado o usado por terceros
 *   "clean"  → la fuente respondió y el dominio no figura
 *   "error"  → no se pudo consultar
 *   "off"    → la fuente no tiene clave configurada
 *
 * PRIVACIDAD: solo se aceptan dominios. El cliente descarta lo que va antes
 * de la @ y el servidor rechaza cualquier entrada que contenga una @.
 */

import { promises as dns } from "node:dns";
import { checkSite } from "../lib/site-check.mjs";

const GSB_ENDPOINT  = "https://safebrowsing.googleapis.com/v4/threatMatches:find";
const URLHAUS_HOST  = "https://urlhaus-api.abuse.ch/v1/host/";
const THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/";

const MAX_DOMAINS   = 20;
const MAX_BODY_SIZE = 12_000;
const CONCURRENCY   = 10;
const TIMEOUT_MS    = 4000;

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": process.env.ALLOWED_ORIGIN || "*",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const CLEAN = { status: "clean" };
const ERROR = { status: "error" };
const OFF   = { status: "off" };

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
  });
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i]);
    }
  }));
  return results;
}

// --- Spamhaus DBL -----------------------------------------------------------

const DBL_LISTED = {
  "127.0.1.2": "spam o mala reputación",
  "127.0.1.4": "phishing",
  "127.0.1.5": "malware",
  "127.0.1.6": "control de equipos infectados",
};

/** Interpreta las respuestas A de la DBL. Exportada para las pruebas. */
export function parseDbl(addresses) {
  // 127.255.255.x son códigos de ERROR (clave inválida, exceso de uso), no listados.
  if (addresses.some((ip) => ip.startsWith("127.255.255."))) return ERROR;
  const hit = addresses.find((ip) => DBL_LISTED[ip]);
  if (hit) return { status: "listed", detail: DBL_LISTED[hit] };
  if (addresses.some((ip) => /^127\.0\.1\.10[2-6]$/.test(ip))) {
    return { status: "abused", detail: "sitio legítimo usado por atacantes" };
  }
  return ERROR; // código desconocido: no se asume ni limpio ni malicioso
}

async function resolveDbl(domain, key) {
  const resolver = new dns.Resolver({ timeout: 2000, tries: 2 });
  try {
    return parseDbl(await resolver.resolve4(`${domain}.${key}.dbl.dq.spamhaus.net`));
  } catch (err) {
    return err.code === "ENOTFOUND" || err.code === "ENODATA" ? CLEAN : ERROR;
  }
}

async function querySpamhaus(domains, key) {
  if (!key) return domains.map(() => OFF);
  // Con una clave mal escrita el DNS podría responder "no existe", que es igual
  // a "no figura". dbltest.com está siempre listado: si no aparece, la fuente
  // no está funcionando y todo el lote se informa como error.
  const probe = await resolveDbl("dbltest.com", key);
  if (probe.status !== "listed") {
    console.error("Spamhaus: la clave no respondió al dominio de prueba");
    return domains.map(() => ERROR);
  }
  return mapLimit(domains, CONCURRENCY, (d) => resolveDbl(d, key));
}

// --- abuse.ch ---------------------------------------------------------------

async function postJson(url, options) {
  const resp = await fetch(url, {
    method: "POST", ...options, signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!resp.ok) throw new Error("HTTP " + resp.status);
  return resp.json();
}

async function queryThreatFox(domain, key) {
  if (!key) return OFF;
  try {
    const data = await postJson(THREATFOX_URL, {
      headers: { "Content-Type": "application/json", "Auth-Key": key },
      body: JSON.stringify({ query: "search_ioc", search_term: domain }),
    });
    if (data.query_status === "no_result" || data.query_status === "no_results") return CLEAN;
    if (data.query_status !== "ok" || !Array.isArray(data.data)) return ERROR;
    // search_ioc trae coincidencias parciales: solo vale el host exacto.
    const hit = data.data.find((entry) => {
      const ioc = String(entry?.ioc ?? "").toLowerCase().trim();
      try {
        return new URL(ioc.includes("://") ? ioc : "http://" + ioc).hostname === domain;
      } catch { return false; }
    });
    return hit
      ? { status: "listed", detail: String(hit.malware_printable || hit.threat_type || "malware").slice(0, 60) }
      : CLEAN;
  } catch { return ERROR; }
}

async function queryUrlhaus(domain, key) {
  if (!key) return OFF;
  try {
    const data = await postJson(URLHAUS_HOST, {
      headers: { "Content-Type": "application/x-www-form-urlencoded", "Auth-Key": key },
      body: new URLSearchParams({ host: domain }),
    });
    if (data.query_status === "no_results") return CLEAN;
    if (data.query_status !== "ok") return ERROR;
    const online = (data.urls || []).some((u) => u.url_status === "online");
    return online
      ? { status: "listed", detail: "distribuye malware actualmente" }
      : { status: "abused", detail: "distribuyó malware en el pasado" };
  } catch { return ERROR; }
}

// --- Google Safe Browsing ---------------------------------------------------

async function queryGsb(domains, key) {
  if (!key) return domains.map(() => OFF);
  try {
    const data = await postJson(GSB_ENDPOINT, {
      headers: { "Content-Type": "application/json", "x-goog-api-key": key },
      body: JSON.stringify({
        client: { clientId: "verifica-correos", clientVersion: "1.6.0" },
        threatInfo: {
          threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: domains.map((d) => ({ url: `http://${d}/` })),
        },
      }),
    });
    const hits = new Map((data.matches || []).map((m) => [m.threat?.url, m.threatType]));
    return domains.map((d) => {
      const type = hits.get(`http://${d}/`);
      if (!type) return CLEAN;
      return { status: "listed", detail: type === "SOCIAL_ENGINEERING" ? "phishing" : "malware" };
    });
  } catch { return domains.map(() => ERROR); }
}

// --- Handler ----------------------------------------------------------------

export default async function handler(req) {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  const allowed = process.env.ALLOWED_ORIGIN;
  if (allowed && req.headers.get("origin") !== allowed) {
    return json({ error: "Origen no permitido" }, 403);
  }

  const raw = await req.text();
  if (raw.length > MAX_BODY_SIZE) return json({ error: "Payload demasiado grande" }, 413);

  let body;
  try { body = JSON.parse(raw || "{}"); } catch { return json({ error: "JSON inválido" }, 400); }

  const input = body?.domains;
  if (!Array.isArray(input) || input.length === 0 || input.length > MAX_DOMAINS) {
    return json({ error: `Se requiere "domains" con 1 a ${MAX_DOMAINS} dominios` }, 400);
  }
  if (!input.every((d) => typeof d === "string" && DOMAIN_RE.test(d))) {
    return json({ error: "Hay entradas que no son dominios válidos" }, 400);
  }
  const domains = [...new Set(input)];

  const askedSites = body.sites ?? [];
  if (!Array.isArray(askedSites) || askedSites.length > MAX_DOMAINS ||
      !askedSites.every((d) => typeof d === "string" && DOMAIN_RE.test(d))) {
    return json({ error: `"sites" admite hasta ${MAX_DOMAINS} dominios válidos` }, 400);
  }
  const sites = [...new Set(askedSites)];

  const dqsKey   = process.env.SPAMHAUS_DQS_KEY || "";
  const abuseKey = process.env.ABUSECH_AUTH_KEY || "";
  const gsbKey   = process.env.GOOGLE_SAFE_BROWSING_KEY || "";

  const [spamhaus, threatfox, urlhaus, gsb, siteResults] = await Promise.all([
    querySpamhaus(domains, dqsKey),
    mapLimit(domains, CONCURRENCY, (d) => queryThreatFox(d, abuseKey)),
    mapLimit(domains, CONCURRENCY, (d) => queryUrlhaus(d, abuseKey)),
    queryGsb(domains, gsbKey),
    Promise.all(sites.map((d) => checkSite(d).catch(() => ERROR))),
  ]);

  return json({
    results: domains.map((domain, i) => ({
      domain,
      lists: { spamhaus: spamhaus[i], threatfox: threatfox[i], urlhaus: urlhaus[i], gsb: gsb[i] },
    })),
    sites: Object.fromEntries(sites.map((d, i) => [d, siteResults[i]])),
  });
}

export const config = {
  path: "/domains",
  rateLimit: { windowLimit: 20, windowSize: 60, aggregateBy: ["ip", "domain"] },
};
