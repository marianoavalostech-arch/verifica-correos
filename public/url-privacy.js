// ═══════════════════════════════════════════════════════
//  Privacidad de enlaces
//  Reemplaza los correos que vienen dentro de un enlace antes de enviarlo.
//  Lo usan el navegador (app.js) y el servidor (check.mjs, para los saltos).
// ═══════════════════════════════════════════════════════
(function () {
  const FAKE_USER   = "usuario";
  const FAKE_DOMAIN = "example.com"; // reservado: no es de nadie
  const MAX_LENGTH  = 2048;          // el servidor rechaza los más largos
  const FAKE_EMAIL  = FAKE_USER + "@" + FAKE_DOMAIN;

  // Primera rama: un correo, con la @ literal o codificada (%40, %2540).
  // Segunda rama: cualquier otro escape, que se deja igual. Así, en
  // "%3Djuan%40x.com" el correo empieza en "juan" y no en "3Djuan".
  const EMAIL_OR_ESCAPE =
    /(?:[a-z0-9._+-]|%(?:25)*2B)+(@|%(?:25)*40)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|%(?:25)*[0-9a-f]{2}/gi;

  const maskText = (text) =>
    text.replace(EMAIL_OR_ESCAPE, (all, at) => (at ? FAKE_USER + at + FAKE_DOMAIN : all));

  // Correos en base64: frecuentes en phishing (ej. "#anVhbkBlbXByZXNhLmNvbQ==").
  function maskBase64(token) {
    try {
      const plain  = token.replace(/%3D/gi, "=");
      const text   = atob(plain.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/"));
      if (!/^[\x20-\x7e]+$/.test(text)) return token;
      const masked = maskText(text);
      if (masked === text) return token;
      const out = btoa(masked);
      return /=$/.test(plain) ? out : out.replace(/=+$/, "");
    } catch { return token; }
  }

  /**
   * Devuelve { url, masked }. `masked` indica si había un correo.
   * Si no es un enlace http(s) o es demasiado largo, `url` queda vacía: no se envía.
   * También quita lo que va antes de la @ del host ("https://x@sitio.com"):
   * no cambia el destino y puede traer datos de la persona.
   */
  function maskUrlEmails(url) {
    const m = /^(https?:\/\/)([^/?#]*)([^]*)$/i.exec(url);
    if (!m || url.length > MAX_LENGTH) return { url: "", masked: false };
    const host = m[2].slice(m[2].lastIndexOf("@") + 1);
    const rest = m[3];

    // Letras, números, ".", "_", "~" y "-" escapados equivalen a los literales.
    const plain = rest.replace(/%([0-9a-f]{2})/gi, (esc, hex) => {
      const c = String.fromCharCode(parseInt(hex, 16));
      return /[a-z0-9._~-]/i.test(c) ? c : esc;
    });
    const clean = maskText(plain).replace(/[a-z0-9+_-]{8,}(?:=|%3D){0,2}/gi, maskBase64);

    const masked = clean !== plain;
    return { url: m[1] + host + (masked ? clean : rest), masked };
  }

  globalThis.UrlPrivacy = { maskUrlEmails, FAKE_EMAIL };
})();
