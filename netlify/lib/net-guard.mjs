/**
 * Reglas anti-SSRF compartidas por /check y /sandbox: deciden qué direcciones
 * son internas y por lo tanto nunca se visitan.
 */
import { isIP } from "node:net";

function isPrivateIpv4(ip) {
  const [a, b, c] = ip.split(".").map(Number);
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||            // CGNAT 100.64/10
    (a === 169 && b === 254) ||                      // link-local / metadata
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 168 || (b === 0 && c === 0))) ||
    (a === 198 && (b === 18 || b === 19)) ||         // benchmarking 198.18/15
    a >= 224                                         // multicast / reservado
  );
}

// Solo se admite el rango público de IPv6 (2000::/3). Queda afuera todo lo
// demás: ::1, fc00::/7, fe80::/10 y las formas que esconden una IPv4, como
// ::ffff:7f00:1 (127.0.0.1) o 64:ff9b::/96. Dentro del rango se excluyen
// Teredo (2001:0::/32) y 6to4 (2002::/16), que también llevan una IPv4.
function isPrivateIpv6(ip) {
  const [first, second] = ip.split(":");
  const a = parseInt(first || "0", 16);
  const b = parseInt(second || "0", 16);
  return a < 0x2000 || a > 0x3fff || a === 0x2002 || (a === 0x2001 && b === 0);
}

/** true si la IP no es pública. Cualquier cosa que no sea una IP: false. */
export function isPrivateIp(ip) {
  const kind = isIP(ip);
  return kind === 4 ? isPrivateIpv4(ip) : kind === 6 ? isPrivateIpv6(ip) : false;
}

/** Host de una URL en minúsculas, sin corchetes ni punto final; null si no es válida. */
export function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  } catch { return null; }
}

/** true si el host es interno por su nombre o por ser una IP no pública. */
export function isInternalHost(host) {
  return (
    !host || host === "localhost" ||
    /\.(localhost|localdomain|local|internal|intranet|lan|home|corp|home\.arpa)$/.test(host) ||
    (!host.includes(".") && !host.includes(":")) ||
    isPrivateIp(host)
  );
}
