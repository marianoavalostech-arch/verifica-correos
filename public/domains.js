// ═══════════════════════════════════════════════════════
//  Modo "Verificar dominios" — consultas e interfaz
//  Depende de app.js (esc, getDomainInfo, rdapDomainInfo) y domain-core.js
// ═══════════════════════════════════════════════════════

const DOMAINS_ENDPOINT = "/domains";
const DOMAINS_BATCH    = 20;     // máximo que acepta el servidor por llamada
const RDAP_INTERVAL_MS = 1100;   // rdap.org limita las consultas por segundo

const DOMAINS_EXAMPLE = {
  list: "nombre@gmail.com\nusuario@mailinator.com\nventas@wikipedia.org\nsoporte@w1kipedia.example",
  trusted: "wikipedia.org",
};

const LEVELS = {
  high:       { cls: "danger",  label: "RIESGO ALTO",  order: 0 },
  review:     { cls: "warn",    label: "REVISAR",      order: 1 },
  incomplete: { cls: "neutral", label: "INCOMPLETO",   order: 2 },
  clear:      { cls: "safe",    label: "SIN SEÑALES",  order: 3 },
  provider:   { cls: "neutral", label: "CORREO PÚBLICO", order: 4 },
};

// ── Consultas ──────────────────────────────────────────

/** Consulta DNS. Devuelve { status, answers } o null si falló. */
async function dohQuery(name, type) {
  try {
    const r = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`,
      { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(8000) }
    );
    if (!r.ok) return null;
    const d = await r.json();
    // 0 = respuesta válida, 3 = el nombre no existe. Cualquier otro es un fallo.
    if (d.Status !== 0 && d.Status !== 3) return null;
    return { status: d.Status, answers: Array.isArray(d.Answer) ? d.Answer : [] };
  } catch { return null; }
}

function txtValues(result) {
  return result.answers.filter((a) => a.type === 16)
    .map((a) => String(a.data).replace(/"\s*"/g, "").replace(/^"|"$/g, ""));
}

async function lookupDomainDns(domain) {
  const { orgDomain } = getDomainInfo(domain);
  const [mxRes, txtRes, dmarcRes] = await Promise.all([
    dohQuery(domain, "MX"), dohQuery(domain, "TXT"), dohQuery("_dmarc." + domain, "TXT"),
  ]);

  const info = { exists: null, mx: null, nullMx: false, mxIp: null, mxPtr: [], spf: null, dmarc: null };
  if (mxRes) {
    info.exists = mxRes.status !== 3;
    const hosts = mxRes.answers.filter((a) => a.type === 15).map((a) => {
      const [pref, host = ""] = String(a.data).trim().split(/\s+/);
      return { pref: Number(pref), host: host.toLowerCase().replace(/\.$/, "") };
    }).sort((a, b) => a.pref - b.pref);
    info.nullMx = hosts.length > 0 && hosts.every((h) => h.host === "");
    info.mx = hosts.map((h) => h.host).filter(Boolean);
  }
  if (txtRes) {
    const spf = txtValues(txtRes).find((t) => /^v=spf1\b/i.test(t));
    info.spf = !spf ? false : /\s\+?all\b/i.test(spf) ? "permissive" : true;
  }
  const hasDmarc = (res) => txtValues(res).some((t) => /^v=DMARC1\b/i.test(t));
  if (dmarcRes) {
    info.dmarc = hasDmarc(dmarcRes);
    if (!info.dmarc && orgDomain !== domain) {
      const org = await dohQuery("_dmarc." + orgDomain, "TXT");
      info.dmarc = org ? hasDmarc(org) : null;
    }
  }
  if (info.mx?.length && !isSharedMx(info.mx[0])) {
    const a = await dohQuery(info.mx[0], "A");
    info.mxIp = a?.answers.find((x) => x.type === 1)?.data || null;
    if (!a) info.mxPtr = null;
    if (info.mxIp) {
      const ptr = await dohQuery(info.mxIp.split(".").reverse().join(".") + ".in-addr.arpa", "PTR");
      info.mxPtr = ptr && ptr.answers.filter((x) => x.type === 12)
        .map((x) => String(x.data).toLowerCase().replace(/\.$/, ""));
    }
  }
  return info;
}

// La lista se lee en vivo de su origen: el proyecto no guarda ninguna copia.
// La segunda dirección es un espejo del mismo archivo, por si falla la primera.
const DISPOSABLE_URLS = [
  "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf",
  "https://cdn.jsdelivr.net/gh/disposable-email-domains/disposable-email-domains@main/disposable_email_blocklist.conf",
];

let disposablePromise = null;
async function fetchDisposableSet() {
  for (const url of DISPOSABLE_URLS) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(10000) });
      if (!r.ok) throw new Error("HTTP " + r.status);
      return parseDisposableList(await r.text());
    } catch (err) { console.warn("Lista de correos temporales:", err.message); }
  }
  disposablePromise = null; // se reintenta en la próxima verificación
  return null;
}
function loadDisposableSet() {
  return (disposablePromise ??= fetchDisposableSet());
}

/** Listas de reputación y web propia, en lotes. Devuelve { map, sites, error }. */
async function lookupLists(domains) {
  const map = new Map();
  const sites = new Map();
  let error = null;
  for (let i = 0; i < domains.length; i += DOMAINS_BATCH) {
    try {
      const batch = domains.slice(i, i + DOMAINS_BATCH);
      // La web se busca en el dominio principal: mail.empresa.com no suele tener una.
      const batchSites = [...new Set(batch.map((d) => getDomainInfo(d).orgDomain))].filter((d) => !sites.has(d));
      const resp = await fetch(DOMAINS_ENDPOINT, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domains: batch, sites: batchSites }),
        signal: AbortSignal.timeout(15000),
      });
      const data = await resp.json().catch(() => null);
      if (!resp.ok || !Array.isArray(data?.results)) {
        throw new Error(data?.error || `Error del servidor (HTTP ${resp.status})`);
      }
      for (const r of data.results) map.set(r.domain, r.lists);
      for (const [d, site] of Object.entries(data.sites || {})) sites.set(d, site);
    } catch (err) {
      error = err.name === "TimeoutError" || err instanceof TypeError
        ? "No se pudo contactar con el servidor." : err.message;
    }
  }
  return { map, sites, error };
}

/** Antigüedad y último cambio por dominio, espaciando las consultas. */
async function lookupRegistrations(domains, onProgress, isCancelled) {
  const unique = [...new Set(domains.map((d) => getDomainInfo(d).orgDomain))];
  const registrations = new Map();
  let done = 0;
  await Promise.all(unique.map(async (d, i) => {
    // Las primeras salen juntas; el resto, de a una por intervalo.
    await new Promise((r) => setTimeout(r, Math.max(0, i - 4) * RDAP_INTERVAL_MS));
    if (isCancelled()) return;
    registrations.set(d, await rdapDomainInfo(d));
    onProgress(++done, unique.length);
  }));
  return registrations;
}

// ── Interfaz ───────────────────────────────────────────

const $d = (id) => document.getElementById(id);
let domainsRun = 0;        // identifica la verificación en curso (para cancelar)
let lastDomainRows = [];

function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }

function selectMode(mode, focus = false) {
  for (const [tab, panel, name] of [["tabEmail","panelEmail","email"], ["tabDomains","panelDomains","domains"]]) {
    const active = name === mode;
    $d(tab).setAttribute("aria-selected", String(active));
    $d(tab).tabIndex = active ? 0 : -1;
    $d(panel).hidden = !active;
    if (active && focus) $d(tab).focus();
  }
}

function renderDomainRow(row) {
  const { cls, label } = LEVELS[row.level];
  const summary = row.reasons[0] || row.facts[0] || "";
  const list = (items, name) => items.length
    ? `<ul class="${name}">${items.map((t) => `<li>${esc(t)}</li>`).join("")}</ul>` : "";
  return `
    <details class="domain-row ${cls}">
      <summary>
        <div class="domain-main">
          <div class="domain-name">${esc(row.domain)}${row.count > 1 ? ` <span class="domain-count">× ${row.count}</span>` : ""}</div>
          <div class="domain-why">${esc(summary)}</div>
        </div>
        <span class="section-badge">${label}</span>
      </summary>
      <div class="domain-detail">
        ${list(row.reasons, "signals")}
        ${list(row.facts, "facts")}
        ${row.failed.length ? `<p class="failed">No se pudo consultar: ${esc(row.failed.join(", "))}.</p>` : ""}
        ${row.level !== "provider" ? `<p><a href="https://www.virustotal.com/gui/domain/${encodeURIComponent(row.domain)}" target="_blank" rel="noopener noreferrer">Ver en VirusTotal</a></p>` : ""}
      </div>
    </details>`;
}

function renderDomainResults(rows, groups, notes) {
  const n = (level) => rows.filter((r) => r.level === level).length;
  const [high, review, incomplete] = [n("high"), n("review"), n("incomplete")];
  const cls = high ? "danger" : review || incomplete ? "warn" : "safe";
  const title = high ? plural(high, "dominio con riesgo alto", "dominios con riesgo alto")
    : review ? plural(review, "dominio para revisar", "dominios para revisar")
    : incomplete ? "Verificación incompleta"
    : "Sin señales de alerta";
  const parts = [plural(rows.length, "dominio verificado", "dominios verificados")];
  if (high && review) parts.push(`${review} para revisar`);
  if (incomplete) parts.push(plural(incomplete, "incompleto", "incompletos"));

  $d("domainsResults").innerHTML = `
    <div class="overall-banner ${cls}">
      <div class="banner-top"><span class="banner-dot"></span><span>${esc(title)}</span></div>
      <div class="risk-label" style="text-align:left">${esc(parts.join(" · "))}</div>
    </div>
    ${groups.map((g) => `
      <div class="domain-group">
        <strong>🔗 ${g.domains.length} dominios usan el mismo servidor de correo (${esc(g.key)})</strong>
        <code>${g.domains.map(esc).join(", ")}</code><br>
        Pueden tener el mismo dueño, o solo el mismo proveedor de hosting.
      </div>`).join("")}
    ${rows.map(renderDomainRow).join("")}
    <div class="report-actions">
      <button class="btn-report-html" id="domainsCsvBtn" type="button">⬇ Descargar planilla (CSV)</button>
    </div>
    <div class="note">
      ${notes.map((t) => `${esc(t)}<br>`).join("")}
      Resultado orientativo. Que un dominio no figure en las listas no significa que sea confiable,
      y una señal de alerta no prueba un fraude: conviene revisar el caso antes de actuar.
    </div>`;
  $d("domainsCsvBtn").addEventListener("click", downloadDomainsCsv);
}

function domainsCsv(rows) {
  const cell = (v) => `"${String(v).replace(/"/g, '""')}"`;
  const header = ["Dominio", "Apariciones", "Resultado", "Puntaje", "Señales", "Datos", "No se pudo consultar"];
  const lines = rows.map((r) => [
    r.domain, r.count, LEVELS[r.level].label, r.score,
    r.reasons.join(" "), r.facts.join(" "), r.failed.join(", "),
  ]);
  // Punto y coma + BOM: así Excel en español separa columnas y respeta las tildes.
  return "﻿" + [header, ...lines].map((l) => l.map(cell).join(";")).join("\r\n");
}

function downloadDomainsCsv() {
  const url = URL.createObjectURL(new Blob([domainsCsv(lastDomainRows)], { type: "text/csv;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `dominios-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function setDomainsLoading(loading) {
  $d("domainsBtn").disabled = loading;
  $d("domainsBtn").classList.toggle("loading", loading);
  $d("domainsBtnText").textContent = loading ? "Verificando…" : "Verificar dominios";
}

async function runDomainCheck() {
  const { items, ignored, truncated } = parseDomainList($d("domainsInput").value);
  $d("domainsResults").innerHTML = "";
  if (items.length === 0) {
    $d("domainsStatus").textContent = "No encontré ningún dominio válido. Escribe, por ejemplo: empresa.com.ar";
    $d("domainsInput").focus();
    return;
  }
  const trusted = parseDomainList($d("trustedInput").value).items.map((i) => i.domain);
  const run = ++domainsRun;
  const cancelled = () => run !== domainsRun;
  const status = (t) => { if (!cancelled()) $d("domainsStatus").textContent = t; };

  setDomainsLoading(true);
  status(`Verificando ${plural(items.length, "dominio", "dominios")}…`);
  try {
    const domains = items.map((i) => i.domain).filter((d) => !isMailProvider(d));
    const dnsMap = new Map();
    const queue = [...domains];
    const dnsWorker = async () => {
      while (queue.length && !cancelled()) {
        const d = queue.shift();
        dnsMap.set(d, await lookupDomainDns(d));
      }
    };
    const [disposableSet, lists, registrations] = await Promise.all([
      loadDisposableSet(),
      lookupLists(domains),
      lookupRegistrations(domains, (done, total) => {
        if (total > 5) status(`Consultando la antigüedad: ${done} de ${total}…`);
      }, cancelled),
      ...Array.from({ length: 6 }, dnsWorker),
    ]);
    if (cancelled()) return;

    const rows = items.map(({ domain, count, accounts }) => ({
      count,
      dns: dnsMap.get(domain),
      ...assessDomain({
        domain, trusted, accounts, disposableSet,
        dns: dnsMap.get(domain),
        ...registrations.get(getDomainInfo(domain).orgDomain), // ageDays y changedDays
        lists: lists.map.get(domain) || null,
        site: lists.sites.get(getDomainInfo(domain).orgDomain) || null,
      }),
    })).sort((a, b) => LEVELS[a.level].order - LEVELS[b.level].order || b.score - a.score || b.count - a.count);

    const notes = [];
    if (lists.error) notes.push(`Las listas de reputación no se pudieron consultar por completo: ${lists.error}`);
    // Spamhaus es opcional: si no tiene clave, no se menciona.
    const sample = [...lists.map.values()][0];
    const off = sample ? Object.keys(LIST_NAMES).filter((id) => sample[id]?.status === "off" && id !== "spamhaus") : [];
    if (off.length) notes.push(`Listas sin activar (falta configurar su clave): ${off.map((id) => LIST_NAMES[id]).join(", ")}.`);
    if (truncated) notes.push(`Se verificaron los primeros ${DOMAIN_MAX} dominios; quedaron ${truncated} sin revisar.`);
    if (ignored) notes.push(`${plural(ignored, "línea no tenía", "líneas no tenían")} un dominio válido.`);

    lastDomainRows = rows;
    $d("domainsStatus").textContent = "";
    renderDomainResults(rows, groupByMailServer(rows), notes);
    $d("domainsResults").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (err) {
    console.error(err);
    status("Ocurrió un error durante la verificación. Vuelve a intentarlo.");
  } finally {
    if (!cancelled()) setDomainsLoading(false);
  }
}

function updateDomainsCounter() {
  const { items, truncated } = parseDomainList($d("domainsInput").value);
  $d("domainsCounter").textContent = truncated
    ? `${items.length + truncated} dominios · se verifican los primeros ${DOMAIN_MAX}`
    : plural(items.length, "dominio", "dominios");
}

$d("tabEmail").addEventListener("click", () => selectMode("email"));
$d("tabDomains").addEventListener("click", () => selectMode("domains"));
document.querySelector(".mode-tabs").addEventListener("keydown", (e) => {
  if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
  e.preventDefault();
  selectMode($d("panelEmail").hidden ? "email" : "domains", true);
});
$d("domainsInput").addEventListener("input", updateDomainsCounter);
$d("domainsBtn").addEventListener("click", runDomainCheck);
$d("domainsExampleBtn").addEventListener("click", () => {
  $d("domainsInput").value = DOMAINS_EXAMPLE.list;
  $d("trustedInput").value = DOMAINS_EXAMPLE.trusted;
  updateDomainsCounter();
});
$d("domainsClearBtn").addEventListener("click", () => {
  domainsRun++; // cancela la verificación en curso
  setDomainsLoading(false);
  $d("domainsInput").value = "";
  $d("trustedInput").value = "";
  $d("domainsStatus").textContent = "";
  $d("domainsResults").innerHTML = "";
  lastDomainRows = [];
  updateDomainsCounter();
});
