// ═══════════════════════════════════════════════════════
//  Encabezados del correo — detecta remitentes falsificados (100 % local)
//  Usa de app.js: getDomainInfo. De domain-core.js: normalizeDomain, isMailProvider
// ═══════════════════════════════════════════════════════

const HEADERS_MAX = 200_000;

// Marcas muy suplantadas → nombres de dominio que usan de verdad.
const BRAND_LABELS = {
  "paypal": ["paypal"], "netflix": ["netflix"], "amazon": ["amazon", "amazonaws", "amazonses"],
  "mercado pago": ["mercadopago", "mercadolibre", "mercadolivre"],
  "mercado libre": ["mercadolibre", "mercadolivre", "mercadopago"],
  "santander": ["santander", "santanderrio", "gruposantander"], "bbva": ["bbva", "bbvanet"],
  "microsoft": ["microsoft", "microsoftonline", "office", "office365", "outlook"],
  "facebook": ["facebook", "facebookmail", "meta"], "instagram": ["instagram", "facebookmail"],
  "whatsapp": ["whatsapp", "facebookmail"],
};

const orgOf = (domain) => (domain ? getDomainInfo(domain).orgDomain : null);

/** Separa los encabezados. Devuelve [{ name, value }] en orden, sin el cuerpo. */
function parseHeaders(text) {
  const list = [];
  for (const line of String(text).slice(0, HEADERS_MAX).split(/\r\n|\r|\n/)) {
    if (!line.trim()) {
      if (list.length) break; // línea en blanco: termina la cabecera y empieza el cuerpo
      continue;
    }
    const m = /^([A-Za-z][A-Za-z0-9-]*):(.*)$/.exec(line);
    if (m) list.push({ name: m[1].toLowerCase(), value: m[2].trim() });
    else if (/^[ \t]/.test(line) && list.length) list[list.length - 1].value += " " + line.trim();
  }
  // Un encabezado normal no llega a este largo: el tope evita trabar la página.
  return list.map((h) => ({ name: h.name, value: h.value.slice(0, 8000) }));
}

/** Decodifica textos como =?UTF-8?B?...?= */
function decodeWords(text) {
  return String(text).replace(/(=\?[^?\s]+\?[bq]\?[^?\s]*\?=)\s+(?==\?)/gi, "$1")
    .replace(/=\?([^?\s*]+)(?:\*[^?\s]*)?\?([bq])\?([^?\s]*)\?=/gi, (all, charset, enc, data) => {
      try {
        const bin = enc.toLowerCase() === "b" ? atob(data)
          : data.replace(/_/g, " ").replace(/=([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
        return new TextDecoder(charset).decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
      } catch { return all; }
    });
}

/** Lee From o Reply-To: { display, email, domain, several }. email null si no hay una dirección válida. */
function parseAddress(value) {
  // Lo que va entre comillas es solo el nombre: no puede contener la dirección real.
  const outside = value.replace(/"(?:\\.|[^"\\])*"/g, " ");
  const angles = [...outside.matchAll(/<([^<>]*)>/g)].map((m) => m[1].trim());
  const found = angles.length ? angles : outside.replace(/\([^()]*\)/g, " ").match(/[^\s<>,;]+@[^\s<>,;]+/g) || [];
  const email = found[0] || "";
  const at = email.lastIndexOf("@");
  const domain = at > 0 ? normalizeDomain(email.slice(at + 1)) : null;
  const display = angles.length ? decodeWords(value.slice(0, value.lastIndexOf("<"))).replace(/\\(.)/g, "$1").replace(/^[\s"]+|[\s"]+$/g, "") : "";
  return { display, email: domain ? email.slice(0, at) + "@" + domain : null, domain, several: found.length > 1 };
}

/**
 * Dominio del servidor que recibió el correo: el de la línea "Received" de más
 * arriba, que es la última que se agregó. Las de más abajo pueden ser inventadas
 * por el atacante. Se saltean las que solo traen una IP interna (Gmail, Yahoo).
 */
function receivingServer(headers) {
  for (const h of headers) {
    if (h.name !== "received") continue;
    const host = /\bby\s+\[?([^\s;()\]]+)/i.exec(h.value)?.[1] || "";
    if (/^(?:[0-9a-f]*:[0-9a-f:.]+|\d+(?:\.\d+){3})$/i.test(host)) continue;
    return orgOf(normalizeDomain(host));
  }
  return null;
}

/**
 * Resultados SPF, DKIM y DMARC que anotó el servidor que RECIBIÓ el correo.
 * El atacante puede escribir un "Authentication-Results" falso: solo se acepta
 * el de ese servidor. Devuelve null si no hay uno confiable.
 */
function readAuthResults(headers) {
  const server = receivingServer(headers);
  if (!server) return null;
  const entries = [];
  for (const h of headers) {
    if (h.name !== "authentication-results") continue;
    let value = h.value;
    for (let n = 0; n < 5; n++) value = value.replace(/\([^()]*\)/g, " "); // comentarios
    const [first, ...rest] = value.split(";");
    if (/^\s*(?:spf|dkim|dmarc)\s*=/i.test(first)) { // Microsoft no pone su nombre
      if (server === "outlook.com") entries.push(first, ...rest);
    } else if (orgOf(normalizeDomain(first.trim().split(/\s+/)[0] || "")) === server) {
      entries.push(...rest);
    }
  }
  if (!entries.length) return null;

  const auth = { server, spf: null, dkim: [], dmarc: null };
  const prop = (part, name) => {
    const v = new RegExp(name.replace(".", "\\.") + "\\s*=\\s*\"?([^\\s;\"]+)", "i").exec(part)?.[1];
    return v ? normalizeDomain(v.replace(/[<>]/g, "").split("@").pop()) : null;
  };
  for (const part of entries) {
    const m = /^\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)/i.exec(part);
    if (!m) continue;
    const method = m[1].toLowerCase(), result = m[2].toLowerCase();
    if (method === "dkim") auth.dkim.push({ result, domain: prop(part, "header.d") || prop(part, "header.i") });
    else if (!auth[method]) auth[method] = { result, domain: prop(part, method === "spf" ? "smtp.mailfrom" : "header.from") };
  }
  return auth;
}

const AUTH_TEXT = {
  pass: "Aprobado", bestguesspass: "Aprobado (estimado)", fail: "Falló ⚠", softfail: "Falló (leve) ⚠",
  none: "Sin datos", neutral: "Neutral", policy: "Rechazado por política", temperror: "No se pudo comprobar", permerror: "Error de configuración",
};
const authText = (result) => (result ? AUTH_TEXT[result] || result : "No informado");

/** Analiza los encabezados pegados. Devuelve null si no hay texto. */
function analyzeHeaders(text) {
  if (!text || !text.trim()) return null;
  const headers = parseHeaders(text);
  const all = (name) => headers.filter((h) => h.name === name).map((h) => h.value);
  const issues = [], facts = [], failed = [];
  let score = 0;
  const add = (points, reason) => { score += points; issues.push(reason); };

  const froms = all("from");
  const from = froms.length ? parseAddress(froms[0]) : null;
  const subject = decodeWords(all("subject")[0] || "");

  if (!from) {
    return {
      state: "warn", score: 0, incomplete: true, email: null, subject, issues, facts, stats: null,
      failed: ["remitente: el texto no incluye la línea \"From:\". Copia los encabezados completos"],
    };
  }

  const domain = from.domain, org = orgOf(domain);
  if (froms.length > 1 || from.several) add(60, "El correo declara más de un remitente: es una técnica para mostrar uno falso.");
  if (!domain) add(40, "El remitente no tiene una dirección de correo válida.");

  // ── ¿El servidor que lo recibió confirmó el dominio del remitente? ──
  const auth = readAuthResults(headers);
  let verified = false;
  if (!auth) {
    failed.push("autenticación: no hay un resultado SPF, DKIM o DMARC en el que se pueda confiar");
  } else if (domain) {
    const ok = (r) => r === "pass" || r === "bestguesspass";
    const same = (d) => !!d && orgOf(d) === org;
    const { spf, dkim, dmarc } = auth;
    const dkimOk = dkim.some((d) => ok(d.result) && same(d.domain));
    const spfOk = ok(spf?.result) && same(spf.domain);
    if (dmarc?.result === "fail") {
      add(60, `El correo dice venir de ${domain}, pero no pasó la verificación (DMARC). Es una señal fuerte de remitente falsificado, aunque también puede ocurrir con correos reenviados o listas de correo.`);
    } else if ((ok(dmarc?.result) && (!dmarc.domain || same(dmarc.domain))) || dkimOk || spfOk) {
      verified = true;
      facts.push(`El correo salió realmente de ${org}. Eso no garantiza que sea confiable: la cuenta pudo ser robada o el dominio puede ser del atacante.`);
    } else if ([spf?.result, dmarc?.result, ...dkim.map((d) => d.result)].includes("temperror")) {
      failed.push("autenticación: el servidor no pudo completar el control");
    } else {
      const before = score;
      if (spf?.result === "fail") add(45, "El servidor que lo envió no está autorizado por el dominio (SPF falló).");
      if (spf?.result === "softfail") add(30, "El servidor que lo envió probablemente no está autorizado por el dominio (SPF falló).");
      if (dkim.some((d) => d.result === "fail")) add(30, "La firma del correo no es válida (DKIM falló): pudo ser falsificado o modificado en el camino.");
      if (score === before) add(25, `Ningún control confirma que el correo venga de ${domain}.`);
    }
  }

  // ── Nombre visible ──
  const shown = from.display.match(/[^\s<>"'(),;]+@([^\s<>"'(),;]+\.[^\s<>"'(),;]+)/);
  const shownDomain = shown && normalizeDomain(shown[1]);
  if (shownDomain && domain && orgOf(shownDomain) !== org) {
    add(50, `El nombre visible muestra una dirección de ${shownDomain}, pero el correo es de ${domain}.`);
  }
  const name = " " + from.display.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9]+/g, " ") + " ";
  const brand = Object.keys(BRAND_LABELS).find((b) => name.includes(` ${b} `) || name.includes(` ${b.replace(" ", "")} `));
  if (brand && domain && !BRAND_LABELS[brand].includes(org.split(".")[0])) {
    add(25, `El nombre visible menciona a "${brand}", pero el dominio ${domain} no parece ser suyo.`);
  }

  // ── Respuestas desviadas ──
  const reply = all("reply-to")[0] ? parseAddress(all("reply-to")[0]) : null;
  if (reply?.domain && domain && orgOf(reply.domain) !== org) {
    if (isMailProvider(reply.domain) && !isMailProvider(domain)) {
      add(35, `Si respondes, el mensaje va a una cuenta de correo público (${reply.domain}) y no a ${domain}.`);
    } else if (!verified) {
      add(20, `Si respondes, el mensaje va a otro dominio: ${reply.domain}.`);
    } else {
      facts.push(`Las respuestas van a otro dominio (${reply.domain}). Es común en boletines.`);
    }
  }

  score = Math.min(100, score);
  const incomplete = failed.length > 0 && score === 0;
  const dkimResults = auth?.dkim.map((d) => d.result) || [];
  return {
    state: score >= 50 ? "danger" : score > 0 || incomplete ? "warn" : "safe",
    score, incomplete, verified, email: from.email, subject, issues, facts, failed,
    stats: [
      ["Nombre visible", from.display || "—"],
      ["Responder a", reply?.domain || "Igual al remitente"],
      ["SPF", authText(auth?.spf?.result)],
      ["DKIM", authText(dkimResults.includes("pass") ? "pass" : dkimResults[0])],
      ["DMARC", authText(auth?.dmarc?.result)],
      ["Comprobado por", auth?.server || "No se sabe"],
    ],
  };
}
