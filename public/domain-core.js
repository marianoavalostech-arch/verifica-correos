// ═══════════════════════════════════════════════════════
//  Verificación de dominios — lógica pura (sin red ni DOM)
//  Usa de app.js: COMMON_DOMAINS, SUSPICIOUS_TLDS, getDomainInfo, levenshtein
// ═══════════════════════════════════════════════════════

const DOMAIN_MAX = 100;
const MANY_ACCOUNTS = 5;        // correos distintos de un mismo dominio que conviene revisar juntos
const RECENT_CHANGE_DAYS = 30;  // cambio reciente en el registro del dominio

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

// Proveedores de correo conocidos: cualquiera puede abrir una cuenta, así que
// el dominio no dice nada sobre la persona. No se buscan en listas negras.
const MAIL_PROVIDERS = new Set([
  ...COMMON_DOMAINS,
  "ymail.com","rocketmail.com","mail.com","email.com","aol.com","gmx.com","gmx.net","gmx.es",
  "zoho.com","zohomail.com","yandex.com","yandex.ru","mail.ru","pm.me","mac.com","fastmail.com",
  "hey.com","tuta.com","tuta.io","duck.com","qq.com","163.com","126.com","naver.com",
  "terra.com","terra.com.br","uol.com.br","bol.com.br",
  "fibertel.com.ar","arnet.com.ar","speedy.com.ar","ciudad.com.ar","telecentro.com.ar","arnetbiz.com.ar",
]);
// Versiones por país: hotmail.it, yahoo.co.uk, outlook.com.br… (se excluyen
// .co, .cm y .om porque se usan para imitar a .com)
const REGIONAL_PROVIDER_RE = /^(?:yahoo|hotmail|outlook|live)\.(?:co\.[a-z]{2}|com\.[a-z]{2}|(?!co$|cm$|om$)[a-z]{2})$/;

function isMailProvider(domain) {
  return MAIL_PROVIDERS.has(domain) || REGIONAL_PROVIDER_RE.test(domain);
}

// Servicios de correo compartidos por millones de empresas: que dos dominios
// los usen no los relaciona entre sí.
const SHARED_MX = [
  "google.com","googlemail.com","outlook.com","protection.outlook.com","zoho.com","zoho.eu",
  "yahoodns.net","icloud.com","protonmail.ch","secureserver.net","mimecast.com","pphosted.com",
  "messagelabs.com","barracudanetworks.com","hostinger.com","titan.email","registrar-servers.com",
  "ovh.net","ionos.com","ionos.es","kundenserver.de","amazonaws.com","cloudflare.net","improvmx.com",
  "mailgun.org","sendgrid.net","donweb.com","ferozo.com","dattaweb.com","emailsrvr.com","yandex.net",
  "gandi.net","fastmail.com","messagingengine.com","mxrouting.net","privateemail.com","iphmx.com",
];

function isSharedMx(host) {
  return SHARED_MX.some((s) => host === s || host.endsWith("." + s));
}

/** Pasa un texto a dominio normalizado, o null si no lo es. */
function normalizeDomain(text) {
  let host = String(text).trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/[/?#:].*$/, "").replace(/\.+$/, "");
  if (!host.includes(".")) return null;
  try { host = new URL("http://" + host).hostname; } catch { return null; } // convierte ñ, á… a punycode
  return DOMAIN_RE.test(host) ? host : null;
}

/**
 * Lee la lista pegada. Acepta dominios, correos, enlaces o columnas de una
 * planilla. De un correo solo conserva lo que va después de la @.
 * Devuelve { items: [{domain, count, accounts}], ignored, truncated }.
 * count: apariciones. accounts: correos distintos, sumando los subdominios
 * (a@x.com y b@mail.x.com son dos cuentas de x.com). Los correos se comparan acá
 * y se descartan: solo se devuelve la cantidad.
 */
function parseDomainList(text) {
  const counts = new Map();
  const emailsByOrg = new Map();
  let ignored = 0;
  for (const line of String(text).split(/\r?\n/)) {
    if (!line.trim()) continue;
    const tokens = line.split(/[\s,;|"'<>()]+/).filter(Boolean);
    const emails = tokens.filter((t) => t.includes("@"));
    // Si la línea trae correos, el resto de las columnas se descarta.
    const candidates = emails.length ? emails.map((t) => t.slice(t.lastIndexOf("@") + 1)) : tokens;
    const found = candidates.map(normalizeDomain).filter(Boolean);
    if (found.length === 0) ignored++;
    for (const d of found) counts.set(d, (counts.get(d) || 0) + 1);
    for (const email of emails) {
      const at = email.lastIndexOf("@");
      const domain = normalizeDomain(email.slice(at + 1));
      if (!domain || at < 1) continue;
      const { orgDomain } = getDomainInfo(domain);
      if (!emailsByOrg.has(orgDomain)) emailsByOrg.set(orgDomain, new Set());
      emailsByOrg.get(orgDomain).add(email.slice(0, at).toLowerCase() + "@" + domain);
    }
  }
  const all = [...counts].map(([domain, count]) => ({
    domain, count, accounts: emailsByOrg.get(getDomainInfo(domain).orgDomain)?.size || 0,
  }));
  return { items: all.slice(0, DOMAIN_MAX), ignored, truncated: Math.max(0, all.length - DOMAIN_MAX) };
}

function domainLabel(domain) {
  const { orgDomain } = getDomainInfo(domain);
  return orgDomain.split(".")[0];
}

// Reemplazos visuales típicos: g00gle, paypa1, rnercado…
function unmask(label) {
  return label.replace(/0/g, "o").replace(/[1|]/g, "l").replace(/3/g, "e").replace(/4/g, "a")
    .replace(/5/g, "s").replace(/7/g, "t").replace(/rn/g, "m").replace(/vv/g, "w").replace(/-/g, "");
}

/** true si `a` es `b` con dos letras vecinas invertidas (gmial / gmail). */
function isSwap(a, b) {
  if (a.length !== b.length || a === b) return false;
  let i = 0;
  while (a[i] === b[i]) i++;
  return a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
}

/**
 * Busca a qué dominio conocido imita. `trusted` son los que indicó la persona.
 * Devuelve { target, why, weak } o null (weak: puede ser coincidencia).
 */
function findLookalike(domain, trusted = []) {
  const { orgDomain } = getDomainInfo(domain);
  if (isMailProvider(orgDomain) || trusted.some((t) => getDomainInfo(t).orgDomain === orgDomain)) return null;
  const label = domainLabel(domain);

  for (const target of [...trusted, ...COMMON_DOMAINS]) {
    const isTrusted = trusted.includes(target);
    const brand = domainLabel(target);
    if (brand.length < 4) continue; // "me", "msn": demasiado cortos para comparar

    if (label === brand) {
      // Misma marca con otra terminación. Solo es señal clara para los dominios
      // indicados o para terminaciones que imitan a .com.
      if (isTrusted || /\.(?:co|cm|om|con)$/.test(orgDomain)) return { target, why: "usa el mismo nombre con otra terminación" };
      continue;
    }
    if (unmask(label) === unmask(brand)) return { target, why: "cambia letras por otras parecidas" };
    if (brand.length >= 5 && (isSwap(label, brand) || levenshtein(label, brand) <= (brand.length >= 9 ? 2 : 1))) {
      // Contra los proveedores comunes se exige más, para no acusar a nombres
      // reales: "cloud.com" no imita a "icloud.com" ni "photon.com" a "proton.me".
      const sameSuffix = orgDomain.slice(label.length) === target.slice(brand.length);
      const sameShape  = label[0] === brand[0] || label.length === brand.length;
      if (isTrusted || (sameSuffix && sameShape)) {
        return { target, why: "se diferencia en una o dos letras", weak: !isTrusted };
      }
    }
    if (isTrusted && brand.length >= 5 && label.includes(brand)) {
      return { target, why: "agrega palabras al nombre real" };
    }
  }
  return null;
}

/**
 * Lee la lista de correos temporales que se descarga en vivo. Lanza un error si
 * no es confiable: muy corta, con líneas raras o con servicios conocidos.
 */
function parseDisposableList(text) {
  const lines = String(text).split(/\r?\n/).map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith("#"));
  const set = new Set(lines);
  if (set.size < 5000) throw new Error("lista incompleta");
  if (lines.some((l) => !DOMAIN_RE.test(l))) throw new Error("lista con líneas inválidas");
  if ([...MAIL_PROVIDERS, ...SHARED_MX].some((d) => set.has(d))) throw new Error("lista con servicios conocidos");
  return set;
}

function isDisposable(domain, disposableSet) {
  return disposableSet.has(domain) || disposableSet.has(getDomainInfo(domain).orgDomain);
}

const LIST_NAMES = {
  spamhaus: "Spamhaus", threatfox: "ThreatFox", urlhaus: "URLhaus", gsb: "Google Safe Browsing",
};

/**
 * Combina las señales en un resultado.
 * info: { domain, trusted, accounts, disposableSet|null, dns, ageDays|null, changedDays|null, lists|null, site|null }
 * dns:  { exists, mx: [hosts]|null, nullMx, mxIp, mxPtr: [hosts]|null, spf, dmarc }  (null = no se pudo consultar)
 */
function assessDomain({ domain, trusted = [], accounts = 0, disposableSet, dns, ageDays, changedDays, lists, site }) {
  const provider = isMailProvider(domain);
  const reasons = [];   // señales que suman riesgo
  const facts = [];     // datos informativos
  const failed = [];    // controles que no se pudieron completar
  let score = 0;
  const add = (points, text) => { score += points; reasons.push(text); };

  if (provider) {
    return {
      domain, level: "provider", score: 0, reasons: [], failed: [],
      facts: ["Proveedor de correo público: cualquiera puede abrir una cuenta. Hay que evaluar la cuenta, no el dominio."],
    };
  }

  // Listas públicas
  if (!lists) {
    failed.push("listas de reputación");
  } else {
    const clean = [];
    for (const [id, name] of Object.entries(LIST_NAMES)) {
      const r = lists[id];
      if (r?.status === "listed") add(70, `Figura en ${name}: ${r.detail}.`);
      else if (r?.status === "abused") add(25, `${name}: ${r.detail}.`);
      else if (r?.status === "clean") clean.push(name);
      else if (r?.status !== "off") failed.push(name);
    }
    // Sin ninguna lista activa no se puede afirmar que no haya señales.
    if (Object.keys(LIST_NAMES).every((id) => lists[id]?.status === "off")) failed.push("listas de reputación (sin activar)");
    if (clean.length) facts.push(`No figura en: ${clean.join(", ")}.`);
  }

  // Correo temporal
  if (!disposableSet) {
    failed.push("lista de correos temporales");
  } else if (isDisposable(domain, disposableSet)) {
    add(40, "Es un servicio de correo temporal o descartable.");
  } else {
    const host = (dns?.mx || []).find((h) => isDisposable(h, disposableSet));
    // Nombre real del equipo (DNS inverso): delata al servicio aunque use otro nombre.
    const ptr = (dns?.mxPtr || []).find((h) => isDisposable(h, disposableSet));
    if (host) add(40, `Recibe el correo en el servidor de un servicio temporal (${host}).`);
    else if (ptr) add(25, `Su servidor de correo parece ser de un servicio temporal (${ptr}).`);
    else if (dns?.mxPtr === null) failed.push("nombre real del servidor de correo");
  }

  // Imitación
  const look = findLookalike(domain, trusted);
  if (look) add(look.weak ? 35 : 50, `Se parece a ${look.target}: ${look.why}.`);
  if (domain.includes("xn--")) add(25, "Usa caracteres especiales que pueden imitar letras comunes.");

  // Muchas cuentas del mismo dominio (los propios se esperan: no suman)
  const { orgDomain } = getDomainInfo(domain);
  const isOwn = trusted.some((t) => getDomainInfo(t).orgDomain === orgDomain);
  if (accounts >= MANY_ACCOUNTS && !isOwn) {
    add(20, `La lista tiene ${accounts} cuentas distintas de ${orgDomain}. Puede ser una empresa real o altas masivas: conviene validar la identidad antes de aprobarlas.`);
  }

  // DNS
  if (!dns || dns.exists === null) {
    failed.push("registros de correo");
  } else if (!dns.exists) {
    add(50, "El dominio no existe: no puede recibir correos.");
  } else {
    if (dns.mx === null) failed.push("servidor de correo (MX)");
    else if (dns.nullMx) add(30, "El dominio declara que no recibe correos.");
    else if (dns.mx.length === 0) add(30, "No tiene servidor de correo configurado (MX).");
    else facts.push(`Servidor de correo: ${dns.mx[0]}.`);

    if (dns.spf === null) failed.push("SPF");
    else if (dns.spf === "permissive") add(20, "Su SPF permite que cualquiera envíe correos en su nombre.");
    else if (!dns.spf) add(5, "No tiene SPF.");
    if (dns.dmarc === null) failed.push("DMARC");
    else if (!dns.dmarc) add(5, "No tiene DMARC.");
  }

  // Web propia (si el dominio no existe, no corresponde)
  if (dns?.exists !== false && !isOwn) {
    if (site?.status === "none") add(15, "No tiene un sitio web propio.");
    else if (site?.status === "placeholder" || site?.status === "empty") add(15, `No tiene un sitio web propio: ${site.detail}.`);
    else if (site?.status === "ok") facts.push("Tiene un sitio web que responde (no se evaluó su contenido).");
    else failed.push("sitio web");
  }

  // Antigüedad (si el dominio no existe, no corresponde)
  if (dns?.exists !== false) {
    if (ageDays === null || ageDays === undefined) {
      failed.push("antigüedad");
    } else if (ageDays < 30) {
      add(40, `Registrado hace ${ageDays} día${ageDays === 1 ? "" : "s"}.`);
    } else if (ageDays < 180) {
      add(20, `Registrado hace menos de 6 meses (${ageDays} días).`);
    } else {
      facts.push(ageDays < 365
        ? `Registrado hace ${Math.floor(ageDays / 30)} meses.`
        : `Registrado hace ${Math.floor(ageDays / 365)} año${ageDays < 730 ? "" : "s"}.`);
      // En un dominio nuevo el cambio es parte del alta: por eso solo se mira acá.
      if (changedDays === null || changedDays === undefined) {
        facts.push("El registro no informa la fecha del último cambio.");
      } else if (changedDays < RECENT_CHANGE_DAYS) {
        const when = changedDays < 1 ? "hoy" : `hace ${changedDays} día${changedDays === 1 ? "" : "s"}`;
        add(10, `Su registro cambió ${when}. Puede ser una renovación, un cambio de configuración o de dueño.`);
      }
    }
  }

  const tld = domain.split(".").pop();
  if (SUSPICIOUS_TLDS.has(tld)) add(15, `La terminación .${tld} se usa mucho en abusos.`);

  score = Math.min(100, score);
  const level = score >= 50 ? "high" : score >= 20 ? "review" : failed.length ? "incomplete" : "clear";
  return { domain, level, score, reasons, facts, failed };
}

/**
 * Agrupa dominios distintos que comparten un servidor de correo propio.
 * rows: [{ domain, dns: { mx, mxIp } }]. Devuelve [{ key, domains }].
 */
function groupByMailServer(rows) {
  const groups = new Map();
  for (const { domain, dns } of rows) {
    const host = dns?.mx?.[0];
    if (!host || isMailProvider(domain) || isSharedMx(host)) continue;
    // Se agrupa por IP cuando se conoce: mail.a.com y mail.b.com pueden ser el mismo equipo.
    const key = dns.mxIp || host;
    if (!groups.has(key)) groups.set(key, new Map());
    groups.get(key).set(getDomainInfo(domain).orgDomain, domain);
  }
  return [...groups]
    .filter(([, m]) => m.size >= 2)
    .map(([key, m]) => ({ key, domains: [...m.values()] }))
    .sort((a, b) => b.domains.length - a.domains.length);
}
