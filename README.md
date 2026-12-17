# Verifica Correos

Herramienta web para analizar correos electrónicos sospechosos. Detecta phishing, malware y señales de ingeniería social analizando el remitente, asunto, cuerpo y URLs del correo — incluyendo destinos ocultos detrás de redirectores y cadenas de redireccionamiento.

## Cómo funciona

El análisis se divide en cinco dimensiones, cada una con un puntaje de 0 a 100. El banner principal muestra el **riesgo estimado** (el máximo entre las cinco) con una barra de color.

### 1. Remitente

Análisis heurístico del dominio + consultas DNS en el navegador (sin backend):

| Señal | Fuente | Peso |
|---|---|---|
| TLD sospechoso | Lista interna (60+ TLDs) | +35 |
| Typosquatting (ej. `gmai1.com`) | Comparación con proveedores comunes (`domain-core.js`) | +60 |
| Subdominios excesivos | Heurística | +20 |
| Mezcla números/letras en dominio | Heurística | +20 |
| Punycode / ataque de homógrafo | Heurística | +30 |
| Sin registros MX | Cloudflare DoH | +50 |
| Sin registro SPF | Cloudflare DoH | +20 |
| Sin política DMARC | Cloudflare DoH | +15 |
| Dominio < 30 días | RDAP (rdap.org) | +40 |
| Dominio 30–180 días | RDAP (rdap.org) | +15 |

### 2. Asunto

Detecta urgencia, palabras en mayúsculas y exclamaciones.

### 3. Cuerpo

Reglas heurísticas en **español e inglés** para:

| Regla | Ejemplos detectados | Peso |
|---|---|---|
| Urgencia | "urgente", "inmediatamente", "urgent", "action required" | +20 |
| Solicitud de credenciales | "contraseña", "datos bancarios", "CVV" | +45 |
| Amenaza de suspensión | "cuenta bloqueada", "account restricted", "temporarily limited" | +35 |
| Promesa de premio | "ganador", "lotería", "regalo gratis" | +30 |
| Solicitud de verificación | "verificar su cuenta", "verify your identity", "suspicious sign-in" | +30 |
| Promesa de reembolso | "reembolso", "pago pendiente" | +25 |
| Presión para hacer clic | "haga clic", "click here", "verify account access" | +15 |
| Suplantación de marca | PayPal, Netflix, Amazon, American Express, BBVA, MercadoPago, AFIP… | +10 |
| Mayúsculas excesivas | Detección dinámica | +10 |

### 4. URLs

Las URLs se verifican en cuatro pasos:

**Paso 1 — Extracción:** se extraen todas las URLs del cuerpo del correo más cualquier URL introducida manualmente.

**Paso 2 — Decodificación de redirectores:** se detectan y decodifican URLs que ocultan el destino real a través de:
- Parámetros `?url=`, `?redirect=`, `?dest=` y similares (ej. redirectores corporativos o gubernamentales)
- Plataformas de email marketing (Customer.io, SendGrid, Mailchimp, HubSpot, Klaviyo, etc.)
- Suplantación via `@` en la URL (ej. `https://banco.com@sitio-malicioso.com`)
- Acortadores de URL (bit.ly, tinyurl, etc.)

**Paso 3 — Seguimiento de redirects HTTP:** el servidor sigue la cadena de redireccionamientos HTTP (302/301) de cada URL hasta 3 saltos, descubriendo el destino final aunque esté oculto detrás de múltiples intermediarios. Si no se llega al destino final (el sitio no responde, hay más saltos o se acaba el tiempo), el enlace queda "sin verificar".

Un sitio que no existe o ya no responde a su nombre no se visita, pero igual se busca en las listas: el phishing se da de baja rápido y los correos siguen circulando. Si ninguna lo marca, queda "sin verificar".

**Paso 4 — Verificación contra APIs:** todas las URLs (originales + destinos descubiertos) se verifican en paralelo contra:

| Fuente | Tipo | API key |
|---|---|---|
| **URLhaus** (abuse.ch) | URLs maliciosas activas | Sí, gratuita (`ABUSECH_AUTH_KEY`) |
| **ThreatFox** (abuse.ch) | IOCs: dominios C2, malware, phishing | Sí, gratuita (`ABUSECH_AUTH_KEY`) |
| **Google Safe Browsing** | Malware, phishing, software no deseado | Sí (`GOOGLE_SAFE_BROWSING_KEY`) |
| **VirusTotal** | +90 motores antivirus | Opcional (`VIRUSTOTAL_API_KEY`) |

> **Nota:** desde 2025, abuse.ch exige autenticación con Auth-Key en sus APIs. La clave se obtiene gratis en [auth.abuse.ch](https://auth.abuse.ch/) y sirve para URLhaus y ThreatFox a la vez. Sin ella, esas dos fuentes se omiten.

**Privacidad:** si un enlace trae un correo adentro (`?email=ana@empresa.com`, también codificado con `%40` o en base64), el navegador lo reemplaza por `usuario@example.com` antes de enviarlo a `/check` o a la captura. El servidor hace lo mismo con los saltos que descubre. El informe avisa cuando ocurre, porque una lista que busque la dirección exacta podría no reconocerla. Un nombre suelto o un código de seguimiento que no tenga forma de correo no se detecta.

**Captura del destino (opcional):** con `URLSCAN_API_KEY` configurada, se puede pedir una imagen del destino final. La genera [urlscan.io](https://urlscan.io/user/signup/) en un entorno aislado y el enlace se envía como "no listado".

### 5. Encabezados completos (opcional)

Pegando el "original" del correo se detectan remitentes falsificados. Todo ocurre en el navegador (`headers.js`): los encabezados no se envían. El remitente y el asunto se toman de ahí.

| Señal | Peso |
|---|---|
| DMARC falló: el correo no demostró venir de ese dominio | +60 |
| Más de un remitente declarado | +60 |
| El nombre visible muestra una dirección de otro dominio | +50 |
| SPF falló / falló leve (sin DMARC) | +45 / +30 |
| Remitente sin una dirección válida | +40 |
| Las respuestas van a un correo público (Gmail, etc.) | +35 |
| DKIM falló (sin DMARC) | +30 |
| Ningún control confirma el dominio | +25 |
| El nombre visible menciona una marca y el dominio no es suyo | +25 |
| Las respuestas van a otro dominio (sin verificar) | +20 |

Un atacante puede escribir resultados falsos, así que solo se aceptan los del servidor que recibió el correo (el "Received" de más arriba). Si no hay uno confiable, el resultado es "incompleto". Que un correo esté verificado solo significa que salió de ese dominio, no que sea confiable.

## Verificar dominios

La pestaña **Verificar dominios** revisa uno o muchos dominios (hasta 100 por vez) sin necesidad de tener un correo. Sirve para altas de clientes o usuarios, proveedores, remitentes o cualquier lista de correos.

Se puede pegar una columna de una planilla con dominios, correos o enlaces. De cada correo solo se usa lo que va después de la `@`: el nombre de la persona no sale del navegador y el servidor rechaza cualquier entrada con `@`.

| Señal | Fuente | Peso |
|---|---|---|
| Figura en una lista negra | ThreatFox, URLhaus, Google Safe Browsing (y Spamhaus DBL, opcional) | +70 |
| Sitio que distribuyó malware en el pasado, o legítimo vulnerado | URLhaus (y Spamhaus DBL, opcional) | +25 |
| Correo temporal o descartable | Lista pública en vivo (o su servidor de correo) | +40 |
| El equipo que recibe el correo es de un servicio temporal | DNS inverso (Cloudflare DoH) | +25 |
| Imita un dominio propio | Comparación con los dominios indicados | +50 |
| Imita a un proveedor de correo | Comparación con proveedores comunes | +35 a +50 |
| Caracteres especiales (punycode) | Heurística | +25 |
| El dominio no existe | Cloudflare DoH | +50 |
| Sin servidor de correo (MX) | Cloudflare DoH | +30 |
| SPF con `+all` / sin SPF / sin DMARC | Cloudflare DoH | +20 / +5 / +5 |
| Registrado hace < 30 / < 180 días | RDAP | +40 / +20 |
| 5 o más cuentas distintas del mismo dominio | Conteo en el navegador | +20 |
| Sin web propia: no tiene, está vacía, en construcción, en venta o muestra la página inicial del hosting | Visita desde el servidor | +15 |
| El registro cambió hace < 30 días (dominios de más de 180 días) | RDAP | +10 |
| TLD muy abusado | Lista interna | +15 |

**Resultados:** riesgo alto (50 o más), revisar (20 a 49), sin señales, incompleto (falló algún control) y correo público (Gmail, Outlook, etc.: se debe evaluar la cuenta, no el dominio). Una consulta fallida nunca se muestra como limpia.

**Altas masivas:** al pegar la lista completa de correos se cuentan las cuentas distintas de cada dominio, sumando sus subdominios. No se cuentan los correos públicos ni los dominios propios indicados. El conteo se hace en el navegador y los nombres no se envían. Una empresa real también puede dar de alta a muchas personas, así que esta señal sola llega a "revisar", no a "riesgo alto". El cambio reciente pesa poco porque también ocurre al renovar el dominio.

Ejemplo: un dominio de 20 meses, bien configurado y sin denuncias, pero con 12 altas juntas, un cambio en su registro hace 13 días y sin web propia, pasa de 0 a 45 puntos ("revisar").

**Web propia:** el servidor visita la página principal del dominio (no el navegador de quien consulta) y lee solo el comienzo. Si el sitio bloquea la visita, falla o tarda demasiado, figura como no consultado y el resultado queda "incompleto". Muchas personas y empresas usan un dominio solo para correo, por eso esta señal sola no alcanza para "revisar". Que un sitio responda no significa que sea confiable.

También agrupa los dominios que comparten un servidor de correo propio. Es un dato informativo y no suma puntaje, porque pueden compartir solo el hosting. Los resultados se descargan en CSV.

La lista de correos temporales es de [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) (CC0). El navegador la lee en vivo desde GitHub (o desde jsDelivr, si falla), así que el proyecto no guarda ninguna copia y siempre está al día. Se descarga entera y se compara en el navegador: ni GitHub ni jsDelivr reciben los dominios verificados. Si no se puede descargar, viene incompleta o incluye servicios conocidos, el control figura como no realizado.

Con listas largas, la antigüedad se consulta de a un dominio por segundo para respetar los límites de rdap.org: 100 dominios tardan unos 2 minutos.

**Si una lista no responde**, el enlace queda como "sin verificar" y el informe indica qué fuente falló. Nunca se muestra como limpio. Lo mismo ocurre si no hay ninguna clave configurada.

## Ejemplo de detección: phishing de American Express

Este correo no habría sido detectado con la versión anterior de la herramienta:

```
De:      mwitcher@fpcwaste.com  (cuenta legítima comprometida)
Asunto:  American Express
Cuerpo:  Account access restricted — Suspicious sign-in attempt detected.
         Verify account access (takes less than two minutes)
URL:     https://smail.chaco.gob.ar/fmlurlsvc/?url=https://videos.guidemesupport.com/...
```

Cadena completa detectada ahora:

```
smail.chaco.gob.ar/?url=...
  └─ (param ?url=) → videos.guidemesupport.com     [verificado contra APIs]
       └─ (HTTP 302) → mdayanahsan.online/amez/    [verificado + TLD .online sospechoso]
```

Resultado: **DANGER — score 80/100** (amenaza +35, verificación +30, clic +15)

## Fuentes externas sin API key (consultadas desde el navegador)

| Servicio | URL | Uso |
|---|---|---|
| Cloudflare DoH | `cloudflare-dns.com/dns-query` | Registros MX, SPF, DMARC |
| RDAP | `rdap.org/domain/<dominio>` | Antigüedad del dominio |
| Directorio RDAP de IANA | `data.iana.org/rdap/dns.json` | Encontrar el registro de cada terminación si rdap.org falla |

Si rdap.org no responde en 4 segundos, se le pregunta directo al registro de la terminación (ej. `.com` → Verisign). Si tampoco responde, la antigüedad figura como no consultada.

RDAP responde con un redirect 302 al servidor del registro correspondiente (ej. `rdap.verisign.com`); por eso la CSP usa `connect-src https:` en lugar de una lista cerrada de dominios.

## Configuración en Netlify

Variables de entorno (Settings → Environment variables):

| Variable | Descripción | Requerida |
|---|---|---|
| `GOOGLE_SAFE_BROWSING_KEY` | Clave de Google Safe Browsing v4 | Recomendada |
| `ABUSECH_AUTH_KEY` | Auth-Key de abuse.ch (URLhaus + ThreatFox), gratis en [auth.abuse.ch](https://auth.abuse.ch/) | Recomendada |
| `SPAMHAUS_DQS_KEY` | Suma Spamhaus DBL a "Verificar dominios". Su [cuenta gratuita](https://www.spamhaus.com/data-access/free-data-query-service/) exige tener un servidor de correo propio y un uso no comercial | Opcional |
| `VIRUSTOTAL_API_KEY` | Clave de VirusTotal v3 | Opcional |
| `URLSCAN_API_KEY` | Clave de urlscan.io para la captura del destino | Opcional |
| `ALLOWED_ORIGIN` | Dominio permitido en CORS (ej. `https://tu-sitio.netlify.app`) | Recomendada en producción |

Sin ninguna variable, el servidor solo sigue redirects HTTP (sin verificar contra listas negras); el análisis del navegador (heurística, DNS, RDAP) funciona igual.

## Estructura del proyecto

```
├── public/
│   ├── index.html                # UI principal
│   ├── app.css                   # Estilos
│   ├── app.js                    # Lógica del cliente (heurística, DNS, decodificación de redirects)
│   ├── url-privacy.js            # Reemplaza los correos que vienen dentro de los enlaces
│   ├── headers.js                # Encabezados del correo: remitentes falsificados
│   ├── domain-core.js            # Verificar dominios: reglas y puntaje
│   ├── domains.js                # Verificar dominios: consultas e interfaz
│   └── file-worker.js            # Análisis local de archivos adjuntos (Web Worker)
├── test/                         # Pruebas automáticas (npm test)
├── netlify/lib/net-guard.mjs     # Reglas para no visitar direcciones internas
├── netlify/lib/site-check.mjs    # ¿El dominio tiene web propia?
├── netlify/functions/
│   ├── sandbox.mjs               # Función serverless (captura del destino con urlscan.io)
│   ├── domains.mjs               # Función serverless (reputación de dominios)
│   └── check.mjs                 # Función serverless (APIs de amenazas + seguimiento de redirects HTTP)
├── netlify.toml                  # Configuración de Netlify (headers de seguridad)
└── .env.example                  # Variables de entorno de ejemplo
```

## Análisis de archivos adjuntos (100 % local)

Además del correo, la herramienta puede analizar un archivo adjunto **sin subirlo a internet**: todo ocurre en un Web Worker del navegador. Se calcula el hash SHA-256 (con enlace para buscarlo en VirusTotal), se detecta el tipo real por firma binaria (magic bytes) y se compara con la extensión declarada (incluye doble extensión tipo `factura.pdf.exe`), se inspecciona la estructura ZIP/OOXML leyendo el central directory (macros VBA, ejecutables embebidos, heurística de zip bomb) y, en PDFs, se buscan elementos activos (`/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`). Límite: 25 MB.

## Límites y rate limiting

- La función serverless acepta hasta **100 URLs por llamada**.
- El seguimiento de redirects HTTP verifica hasta **300 URLs únicas** por llamada (originales + saltos descubiertos).
- El seguimiento de redirects tiene un **presupuesto global de ~6,5 s** (concurrencia 10): si se agota, se devuelven cadenas parciales en lugar de exceder el límite de ejecución de la función (~10 s).
- Rate limiting: **20 requests por minuto por IP**, configurado en `netlify/functions/check.mjs` (`export const config.rateLimit`). Protege la cuota diaria de Google Safe Browsing (~10.000 req/día en el plan gratuito). **Nota:** la disponibilidad del rate limiting declarativo depende del plan de Netlify — verifica en los deploy logs que la regla se registre.

## Seguridad

- **Anti-SSRF:** antes de seguir redirects, el servidor valida que cada URL apunte a un host público. Se rechazan `localhost`, dominios de redes internas (`.local`, `.internal`, `.lan`, `.corp`, etc.), IPs privadas literales (10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, CGNAT, IPv6 fuera del rango público y las que esconden una IPv4) y hostnames que resuelven a IPs privadas. Las URLs excluidas se reportan con veredicto `unverified` (nunca "sin amenazas"). *Riesgo residual conocido:* la validación resuelve DNS antes del fetch (ventana TOCTOU de DNS rebinding); el impacto es bajo porque el body de las respuestas nunca se devuelve al cliente.
- **CORS + Origin:** configura `ALLOWED_ORIGIN` en producción. Con ella definida, el servidor además **rechaza con 403** cualquier petición cuyo header `Origin` no coincida (el header CORS por sí solo no impide el abuso desde scripts). Sin ella, el endpoint acepta peticiones desde cualquier origen y terceros pueden consumir tus cuotas de API.
- **API keys:** la clave de Google Safe Browsing viaja en el header `x-goog-api-key` (no en la URL) para evitar exposición en logs.
- **Límites de entrada:** body máximo 50 KB (el cliente recorta su payload a ~45 KB), solo URLs `http(s)` de hasta 2048 caracteres.

## Limitaciones conocidas

- **Cuentas comprometidas:** si el atacante usa una cuenta legítima robada (ej. `usuario@empresa-real.com`), el dominio del remitente pasa todos los controles DNS. Los encabezados tampoco lo delatan, porque el correo sale de verdad de ese dominio.
- **Reenvíos y listas de correo:** pueden romper SPF, DKIM y DMARC en correos legítimos. Un correo reenviado tiene los encabezados de quien lo reenvió.
- **Redirects via JavaScript:** el seguimiento de redirects HTTP solo detecta respuestas 3xx. Redirects implementados con JavaScript o meta-refresh no son detectados por el servidor (sí podrían serlo abriendo el enlace en un navegador con VirusTotal habilitado).
- **VirusTotal en lote:** el plan gratuito de VirusTotal permite ~4 consultas/minuto. Con muchas URLs en un correo, parte de las consultas a VT pueden fallar silenciosamente (las demás fuentes no se ven afectadas).
- **Alertas de Google con otra escritura:** si Google devuelve la dirección escrita de otra forma, la alerta se asocia por equivalencia o por sitio. Si no se puede asociar, los enlaces quedan "sin verificar".
- **Dominios de phishing nuevos:** un dominio registrado hace pocas horas puede no estar todavía en las bases de datos de URLhaus, ThreatFox, GSB o VirusTotal.
- **Falsos positivos:** patrones heurísticos en inglés pueden generar avisos (WARN) en correos legítimos de marketing. El score necesita superar 50/100 para marcar DANGER, lo que requiere múltiples señales simultáneas.
