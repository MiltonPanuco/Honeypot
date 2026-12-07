/* "Lo que esta página sabe de ti" — demo educativa, AVISADA PREVIAMENTE a quienes escanean el QR.
 *
 * Al abrir el dashboard, el navegador reporta lo que cualquier sitio web puede leer SIN pedir
 * permiso (nada de GPS, cámara, micrófono, contactos ni archivos). El servidor le suma lo que se
 * deduce de la IP (ciudad, proveedor, si es red móvil o VPN). Todo se borra solo en 48 h.
 *
 * Panel oculto: triple clic (o triple toque) en el logo, o Shift+V.
 * SEGURIDAD: los datos vienen de navegadores ajenos → sólo textContent, nunca innerHTML con datos.
 */
(function () {
  "use strict";

  const BASE = location.pathname.replace(/[^/]*$/, "");
  const $ = (s) => document.querySelector(s);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };

  // ============================================================ técnicas (todas sin permisos)
  /** Hash rápido no criptográfico (funciona también sin HTTPS). */
  function cyrb53(str, seed = 7) {
    let h1 = 0xdeadbeef ^ seed, h2 = 0x41c6ce57 ^ seed;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36).toUpperCase().padStart(10, "0").slice(-10);
  }

  /** Huella de canvas: cada combinación de GPU + sistema + fuentes dibuja pixeles ligeramente distintos. */
  function canvasPrint() {
    try {
      const c = document.createElement("canvas");
      c.width = 280; c.height = 60;
      const x = c.getContext("2d");
      x.textBaseline = "top";
      x.font = "16px Arial";
      x.fillStyle = "#f60"; x.fillRect(110, 2, 70, 22);
      x.fillStyle = "#069"; x.fillText("flytrap · Ñandú 1.0 ☺", 2, 14);
      x.fillStyle = "rgba(102,204,0,.7)"; x.fillText("flytrap · Ñandú 1.0 ☺", 4, 16);
      x.globalCompositeOperation = "multiply";
      x.fillStyle = "#f0f"; x.beginPath(); x.arc(50, 30, 25, 0, Math.PI * 2); x.fill();
      return c.toDataURL();
    } catch { return ""; }
  }

  /** Huella de audio: el mismo sonido sintético sale con decimales distintos según el dispositivo. */
  async function audioPrint() {
    try {
      const AC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (!AC) return "";
      const ctx = new AC(1, 5000, 44100);
      const o = ctx.createOscillator();
      o.type = "triangle"; o.frequency.value = 10000;
      const comp = ctx.createDynamicsCompressor();
      o.connect(comp); comp.connect(ctx.destination); o.start(0);
      const buf = await ctx.startRendering();
      const d = buf.getChannelData(0);
      let sum = 0;
      for (let i = 4500; i < 5000; i++) sum += Math.abs(d[i]);
      return sum.toFixed(8);
    } catch { return ""; }
  }

  // Fuentes instaladas: algunas delatan programas o la marca del celular.
  const FONT_HINTS = {
    "Algerian": "Microsoft Office", "Bauhaus 93": "Microsoft Office", "Agency FB": "Microsoft Office",
    "Calibri": "Windows / Office", "Segoe UI": "Windows", "Bahnschrift": "Windows 10/11",
    "Myriad Pro": "Adobe (Photoshop / Illustrator)", "Minion Pro": "Adobe (Photoshop / Illustrator)",
    "Adobe Garamond Pro": "Adobe", "Source Sans Pro": "Adobe",
    "Helvetica Neue": "Apple", "SF Pro Display": "Apple", "Menlo": "Mac",
    "SamsungOne": "Samsung", "Samsung Sans": "Samsung", "MiSans": "Xiaomi", "HarmonyOS Sans": "Huawei",
    "Roboto": null, "Google Sans": "Google", "Ubuntu": "Linux Ubuntu",
    "Comic Sans MS": null, "Courier New": null, "Georgia": null, "Impact": null, "Times New Roman": null,
    "Trebuchet MS": null, "Verdana": null, "Tahoma": null, "Consolas": null, "Gill Sans": null,
    "Futura": null, "Avenir": null, "Noto Sans": null, "DejaVu Sans": null, "Century Gothic": null,
    "Lucida Console": null, "Palatino Linotype": null, "Garamond": null, "Franklin Gothic Medium": null,
  };
  function detectFonts() {
    try {
      const span = document.createElement("span");
      span.textContent = "mmmmmmmmmmlli1WQ@#";
      span.style.cssText = "position:absolute;left:-9999px;top:-9999px;font-size:72px;visibility:hidden";
      document.body.appendChild(span);
      const bases = ["monospace", "serif", "sans-serif"];
      const base = {};
      bases.forEach((b) => { span.style.fontFamily = b; base[b] = `${span.offsetWidth}x${span.offsetHeight}`; });
      const found = Object.keys(FONT_HINTS).filter((f) => bases.some((b) => {
        span.style.fontFamily = `"${f}", ${b}`;
        return `${span.offsetWidth}x${span.offsetHeight}` !== base[b];
      }));
      span.remove();
      return found;
    } catch { return []; }
  }

  /** Frecuencia de la pantalla (60 / 90 / 120 Hz): delata celulares de gama alta. */
  function refreshRate() {
    return new Promise((resolve) => {
      let frames = 0;
      const t0 = performance.now();
      const tick = (t) => {
        frames++;
        if (t - t0 < 700) { requestAnimationFrame(tick); return; }
        const hz = (frames * 1000) / (t - t0);
        resolve([60, 75, 90, 120, 144, 165].reduce((a, b) => (Math.abs(b - hz) < Math.abs(a - hz) ? b : a)));
      };
      requestAnimationFrame(tick);
      setTimeout(() => resolve(null), 1500);          // pestaña en segundo plano
    });
  }

  /** Acelerómetro (Android lo da sin pedir permiso con HTTPS): ¿en la mano o sobre la mesa? */
  function motion() {
    return new Promise((resolve) => {
      if (typeof DeviceMotionEvent === "undefined" || typeof DeviceMotionEvent.requestPermission === "function") {
        resolve(null);                                 // iPhone pide permiso: no lo pedimos
        return;
      }
      const mags = [];
      let beta = null;
      const onMotion = (e) => {
        const a = e.accelerationIncludingGravity;
        if (a && a.x != null) mags.push(Math.hypot(a.x, a.y, a.z));
      };
      const onOrient = (e) => { if (e.beta != null) beta = e.beta; };
      addEventListener("devicemotion", onMotion);
      addEventListener("deviceorientation", onOrient);
      setTimeout(() => {
        removeEventListener("devicemotion", onMotion);
        removeEventListener("deviceorientation", onOrient);
        if (mags.length < 5) { resolve(null); return; }
        const mean = mags.reduce((x, y) => x + y, 0) / mags.length;
        const sd = Math.sqrt(mags.reduce((x, y) => x + (y - mean) ** 2, 0) / mags.length);
        resolve({ shake: +sd.toFixed(3), tilt: beta == null ? null : Math.round(beta) });
      }, 2500);
    });
  }

  /** ¿Bloqueador de anuncios? Un elemento "cebo" con clases típicas de anuncios. */
  function adblock() {
    return new Promise((resolve) => {
      const bait = document.createElement("div");
      bait.className = "ad ads adsbox ad-banner ad-placeholder doubleclick textads";
      bait.style.cssText = "position:absolute;left:-999px;top:-999px;width:2px;height:2px";
      bait.textContent = " ";
      document.body.appendChild(bait);
      setTimeout(() => {
        const blocked = !bait.offsetParent || bait.offsetHeight === 0 || getComputedStyle(bait).display === "none";
        bait.remove();
        resolve(blocked);
      }, 400);
    });
  }

  // ============================================================ recolección
  async function collect() {
    const n = navigator, s = screen;
    const mq = (q) => window.matchMedia && matchMedia(q).matches;
    const d = {
      ua: n.userAgent, platform: n.platform, vendor: n.vendor,
      language: n.language, languages: Array.from(n.languages || []),
      tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
      localTime: new Date().toLocaleString("es-MX"),
      screen: { w: s.width, h: s.height, dpr: window.devicePixelRatio, depth: s.colorDepth,
                orientation: s.orientation && s.orientation.type },
      viewport: { w: innerWidth, h: innerHeight },
      dark: mq("(prefers-color-scheme: dark)"), reducedMotion: mq("(prefers-reduced-motion: reduce)"),
      standalone: mq("(display-mode: standalone)"),
      p3: mq("(color-gamut: p3)"), hdr: mq("(dynamic-range: high)"), highContrast: mq("(prefers-contrast: more)"),
      touch: n.maxTouchPoints || 0, cores: n.hardwareConcurrency || null, memory: n.deviceMemory || null,
      cookies: n.cookieEnabled, dnt: n.doNotTrack === "1", pdf: n.pdfViewerEnabled ?? null,
      referrer: document.referrer || "", online: n.onLine, secure: window.isSecureContext,
      inApp: /Instagram|FBAN|FBAV|Line\/|WhatsApp|GSA\//.test(n.userAgent),
      fonts: detectFonts(),
    };
    if (n.connection) {
      const c = n.connection;
      d.connection = { effective: c.effectiveType, type: c.type || null, downlink: c.downlink, rtt: c.rtt, saveData: c.saveData };
    }
    let audio = "";
    const tasks = [
      refreshRate().then((hz) => { d.hz = hz; }),
      motion().then((m) => { d.motion = m; }),
      adblock().then((b) => { d.adblock = b; }),
      audioPrint().then((a) => { audio = a; }),
    ];
    if (n.getBattery) {
      tasks.push(n.getBattery().then((b) => {
        d.battery = {
          level: Math.round(b.level * 100), charging: b.charging,
          chargingTime: isFinite(b.chargingTime) ? Math.round(b.chargingTime / 60) : null,
          dischargingTime: isFinite(b.dischargingTime) ? Math.round(b.dischargingTime / 60) : null,
        };
      }));
    }
    if (n.userAgentData && n.userAgentData.getHighEntropyValues) {
      tasks.push(n.userAgentData.getHighEntropyValues(["model", "platformVersion", "architecture", "bitness", "fullVersionList"])
        .then((h) => {
          d.uaData = { mobile: n.userAgentData.mobile, platform: n.userAgentData.platform, model: h.model,
                       platformVersion: h.platformVersion, architecture: h.architecture, bitness: h.bitness,
                       brands: (h.fullVersionList || []).map((b) => `${b.brand} ${b.version}`) };
        }));
    }
    if (n.storage && n.storage.estimate) tasks.push(n.storage.estimate().then((e) => { d.storageGB = Math.round((e.quota || 0) / 1e9); }));
    if (n.mediaDevices && n.mediaDevices.enumerateDevices) {
      tasks.push(n.mediaDevices.enumerateDevices().then((ds) => {
        d.media = { cams: ds.filter((x) => x.kind === "videoinput").length,
                    mics: ds.filter((x) => x.kind === "audioinput").length,
                    speakers: ds.filter((x) => x.kind === "audiooutput").length };
      }));
    }
    try {
      const gl = document.createElement("canvas").getContext("webgl");
      const ext = gl && gl.getExtension("WEBGL_debug_renderer_info");
      if (gl) d.gpu = ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    } catch { /* sin WebGL */ }
    await Promise.allSettled(tasks.map((t) => Promise.race([t, new Promise((r) => setTimeout(r, 3000))])));
    // Huella única: combina todo. Sobrevive a borrar cookies, modo incógnito y cambiar de WiFi a datos.
    d.fp = cyrb53([canvasPrint(), audio, d.gpu, d.screen.w, d.screen.h, d.screen.dpr, d.screen.depth,
                   d.tz, d.languages.join(","), d.cores, d.memory, d.touch, d.platform,
                   d.fonts.join(","), d.hdr, d.p3].join("|"));
    return d;
  }

  // ============================================================ comportamiento en la página
  const behavior = { seconds: 0, scroll: 0, taps: 0, leftApp: 0, panelOpened: false };
  const started = Date.now();
  let visitId = null;
  addEventListener("scroll", () => {
    const max = document.documentElement.scrollHeight - innerHeight;
    if (max > 0) behavior.scroll = Math.max(behavior.scroll, Math.min(100, Math.round((scrollY / max) * 100)));
  }, { passive: true });
  addEventListener("pointerdown", () => { behavior.taps++; }, { passive: true });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") { behavior.leftApp++; sendBehavior(true); }
  });
  addEventListener("pagehide", () => sendBehavior(true));
  function sendBehavior(beacon) {
    if (!visitId) return;
    behavior.seconds = Math.round((Date.now() - started) / 1000);
    const url = `${BASE}api/visit/${visitId}/behavior`;
    const body = JSON.stringify(behavior);
    if (beacon && navigator.sendBeacon) navigator.sendBeacon(url, new Blob([body], { type: "application/json" }));
    else fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body, keepalive: true }).catch(() => {});
  }
  setInterval(() => { if (document.visibilityState === "visible") sendBehavior(false); }, 15000);

  async function report() {
    try {
      if (sessionStorage.getItem("ft-visit")) {           // una vez por pestaña; sigue midiendo comportamiento
        visitId = Number(sessionStorage.getItem("ft-visit-id")) || null;
        return;
      }
      sessionStorage.setItem("ft-visit", "1");
    } catch { /* modo privado: igual reporta */ }
    try {
      const data = await collect();
      const res = await fetch(BASE + "api/visit", {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(data),
      });
      const out = await res.json();
      visitId = out.id;
      try { sessionStorage.setItem("ft-visit-id", String(visitId)); } catch { /* nada */ }
      sendBehavior(false);
    } catch { /* sin red: no pasa nada */ }
  }

  // ============================================================ interpretación
  function describeDevice(d) {
    const ua = d.ua || "", h = d.uaData || {};
    let model = "", os = "", browser = "", m;
    if (/iPhone/.test(ua)) { model = "iPhone"; m = ua.match(/OS (\d+)_(\d+)/); os = m ? `iOS ${m[1]}.${m[2]}` : "iOS"; }
    else if (/iPad/.test(ua) || (/Macintosh/.test(ua) && d.touch > 1)) { model = "iPad"; m = ua.match(/OS (\d+)_(\d+)/); os = m ? `iPadOS ${m[1]}.${m[2]}` : "iPadOS"; }
    else if (/Android/.test(ua)) {
      m = ua.match(/Android ([\d.]+)/);
      os = `Android ${h.platformVersion ? h.platformVersion.split(".")[0] : (m ? m[1] : "")}`.trim();
      const uaModel = (ua.match(/Android [\d.]+; ([^;)]+)/) || [])[1];
      model = h.model || (uaModel && uaModel !== "K" ? uaModel : "") || "Celular Android";
    }
    else if (/Windows NT/.test(ua)) { model = "Computadora"; os = h.platformVersion && parseInt(h.platformVersion, 10) >= 13 ? "Windows 11" : "Windows"; }
    else if (/Mac OS X/.test(ua)) { model = "Mac"; os = "macOS"; }
    else if (/CrOS/.test(ua)) { model = "Chromebook"; os = "ChromeOS"; }
    else if (/Linux/.test(ua)) { model = "Computadora"; os = "Linux"; }
    const v = (re) => ((ua.match(re) || [])[1] || "").split(".")[0];
    if (/EdgA?\//.test(ua)) browser = `Edge ${v(/EdgA?\/([\d.]+)/)}`;
    else if (/OPR\//.test(ua)) browser = `Opera ${v(/OPR\/([\d.]+)/)}`;
    else if (/SamsungBrowser/.test(ua)) browser = `Samsung Internet ${v(/SamsungBrowser\/([\d.]+)/)}`;
    else if (/CriOS/.test(ua)) browser = `Chrome ${v(/CriOS\/([\d.]+)/)}`;
    else if (/FxiOS/.test(ua)) browser = `Firefox ${v(/FxiOS\/([\d.]+)/)}`;
    else if (/Firefox\//.test(ua)) browser = `Firefox ${v(/Firefox\/([\d.]+)/)}`;
    else if (/Instagram/.test(ua)) browser = "navegador de Instagram";
    else if (/FBAN|FBAV/.test(ua)) browser = "navegador de Facebook";
    else if (/Chrome\//.test(ua)) browser = `Chrome ${v(/Chrome\/([\d.]+)/)}`;
    else if (/Safari\//.test(ua)) browser = `Safari ${v(/Version\/([\d.]+)/)}`;
    const kind = /iPhone|iPad/.test(model) ? "apple" : /Android/i.test(os) ? "android" : "pc";
    return { model, os, browser, kind };
  }

  function tier(d, dev) {
    // Estimación (juguetona) de la gama del dispositivo a partir de señales técnicas.
    let score = 0;
    if (d.memory >= 8) score += 2; else if (d.memory >= 4) score += 1;
    if (d.cores >= 8) score += 1;
    if (d.hz >= 90) score += 2;
    if (d.p3) score += 1;
    if (d.hdr) score += 1;
    if (d.screen && d.screen.dpr >= 3) score += 1;
    if (dev.kind === "apple" && d.hz >= 120) score += 2;             // iPhone Pro (ProMotion)
    if (score >= 6) return "Alta (equipo caro)";
    if (score >= 3) return "Media";
    return "Básica / económica";
  }

  function posture(m) {
    if (!m) return null;
    const how = m.shake < 0.06 ? "Apoyado (mesa o banca)" : m.shake < 0.6 ? "En la mano" : "En movimiento";
    return m.tilt == null ? how : `${how} · inclinado ${Math.abs(m.tilt)}°`;
  }

  function programs(fonts) {
    const set = new Set((fonts || []).map((f) => FONT_HINTS[f]).filter(Boolean));
    return set.size ? [...set].join(", ") : null;
  }

  function mins(m) {
    if (m == null) return null;
    return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min`;
  }

  function secs(t) {
    if (t == null) return null;
    return t >= 60 ? `${Math.floor(t / 60)} min ${t % 60} s` : `${t} s`;
  }

  function arrival(ref) {
    if (!ref) return "Directo (QR o link escrito)";
    if (/whatsapp/i.test(ref)) return "Desde WhatsApp";
    if (/instagram/i.test(ref)) return "Desde Instagram";
    if (/facebook|fb\./i.test(ref)) return "Desde Facebook";
    try { return `Desde ${new URL(ref).hostname}`; } catch { return "Desde otro sitio"; }
  }

  function ago(ts) {
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return "hace un momento";
    if (s < 3600) return `hace ${Math.floor(s / 60)} min`;
    return `hace ${Math.floor(s / 3600)} h`;
  }

  // ============================================================ render
  function card(v, idx, total) {
    const d = v.data || {}, g = v.geo || {}, b = d.behavior;
    const dev = describeDevice(d);
    const c = el("article", "v-card" + (v.me ? " me" : ""));
    const head = el("header", "v-head");
    head.appendChild(el("span", "v-num mono", `#${total - idx}`));
    head.appendChild(el("strong", "v-dev", [dev.model, dev.os].filter(Boolean).join(" · ") || "Dispositivo desconocido"));
    if (v.me) head.appendChild(el("span", "tag ai", "tú"));
    if (v.fp_visits > 1) head.appendChild(el("span", "tag", `${v.fp_visits} visitas`));
    head.appendChild(el("span", "v-when mono", ago(v.ts)));
    c.appendChild(head);

    const groups = [
      ["Red e IP", [
        ["IP pública", v.ip],
        ["Ubicación aprox.", g.local ? "Red local" : [g.city, g.regionName, g.country].filter(Boolean).join(", ")],
        ["Proveedor", g.isp || g.org],
        ["Tipo de red", g.mobile === true ? "Datos móviles" : g.mobile === false ? "WiFi / fija" : null],
        ["VPN o proxy", g.proxy || g.hosting ? "Sí, parece VPN/proxy" : g.proxy === false ? "No" : null],
        ["Conexión", d.connection ? [d.connection.type, d.connection.effective && d.connection.effective.toUpperCase(),
          d.connection.downlink && `~${d.connection.downlink} Mbps`, d.connection.rtt && `${d.connection.rtt} ms`].filter(Boolean).join(" · ") : null],
        ["Zona horaria vs. IP", g.timezone && d.tz ? (g.timezone === d.tz ? "Coinciden" : `No coinciden (${g.timezone}): ¿VPN o viaje?`) : null],
      ]],
      ["Dispositivo", [
        ["Navegador", dev.browser],
        ["Procesador", d.cores ? `${d.cores} núcleos${d.uaData && d.uaData.architecture ? ` · ${d.uaData.architecture}` : ""}` : null],
        ["RAM", d.memory ? `${d.memory} GB o más` : null],
        ["Gráficos (GPU)", d.gpu],
        ["Pantalla", d.screen ? `${d.screen.w}×${d.screen.h} · densidad ${d.screen.dpr}x` : null],
        ["Pantalla a", d.hz ? `${d.hz} Hz${d.hdr ? " · HDR" : ""}${d.p3 ? " · color amplio (P3)" : ""}` : null],
        ["Batería", d.battery ? `${d.battery.level}%${d.battery.charging ? " · cargando" : ""}` : null],
        ["Le dura aún", d.battery && !d.battery.charging ? mins(d.battery.dischargingTime) : null],
        ["Carga completa en", d.battery && d.battery.charging && d.battery.level < 100 && d.battery.chargingTime ? mins(d.battery.chargingTime) : null],
        ["Cámaras / micrófonos", d.media ? `${d.media.cams} / ${d.media.mics}` : null],
        ["Espacio para webs", d.storageGB ? `~${d.storageGB} GB (refleja el espacio libre)` : null],
        ["Gama estimada", tier(d, dev)],
      ]],
      ["Hábitos y preferencias", [
        ["Idioma", (d.languages && d.languages.length ? d.languages : [d.language]).filter(Boolean).slice(0, 3).join(", ")],
        ["Zona horaria", d.tz],
        ["Hora en su celular", d.localTime],
        ["Modo oscuro", d.dark ? "Activado" : "Desactivado"],
        ["Cómo llegó", arrival(d.referrer)],
        ["Abierto dentro de una app", d.inApp ? "Sí (Instagram / Facebook / WhatsApp…)" : null],
        ["Bloqueador de anuncios", d.adblock == null ? null : d.adblock ? "Sí" : "No"],
        ["Pide no ser rastreado", d.dnt ? "Sí (Do Not Track)" : "No"],
      ]],
      ["Huella y comportamiento", [
        ["Huella del dispositivo", d.fp],
        ["Visitas reconocidas", d.fp ? `${v.fp_visits || 1} (aunque use incógnito o cambie de red)` : null],
        ["Programas / marca", programs(d.fonts)],
        ["Fuentes detectadas", d.fonts && d.fonts.length ? `${d.fonts.length}: ${d.fonts.slice(0, 6).join(", ")}${d.fonts.length > 6 ? "…" : ""}` : null],
        ["Postura del celular", posture(d.motion)],
        ["Tiempo en la página", b ? secs(b.seconds) : null],
        ["Bajó en la página", b ? `${b.scroll}%` : null],
        ["Toques / clics", b ? b.taps : null],
        ["Se salió a otra app", b ? `${b.leftApp} ${b.leftApp === 1 ? "vez" : "veces"}` : null],
      ]],
    ];
    const grid = el("div", "v-grid");
    groups.forEach(([title, rows]) => {
      const sec = el("section", "v-group");
      sec.appendChild(el("h4", "mono", title));
      const dl = el("dl");
      rows.filter(([, val]) => val !== null && val !== undefined && val !== "").forEach(([k, val]) => {
        dl.appendChild(el("dt", "", k));
        dl.appendChild(el("dd", "", val));
      });
      sec.appendChild(dl);
      grid.appendChild(sec);
    });
    c.appendChild(grid);
    return c;
  }

  function summary(list) {
    const box = $("#v-summary");
    box.replaceChildren();
    if (!list.length) return;
    const devs = list.map((v) => describeDevice(v.data || {}));
    const n = list.length;
    const count = (f) => list.filter(f).length;
    const pct = (k) => `${Math.round((k / n) * 100)}%`;
    const bats = list.map((v) => v.data && v.data.battery).filter(Boolean);
    const isps = {};
    list.forEach((v) => { const i = v.geo && (v.geo.isp || v.geo.org); if (i) isps[i] = (isps[i] || 0) + 1; });
    const topIsp = Object.entries(isps).sort((a, b) => b[1] - a[1])[0];
    const stats = [
      ["Visitas", n],
      ["Dispositivos únicos", new Set(list.map((v) => (v.data && v.data.fp) || v.id)).size],
      ["iPhone / iPad", devs.filter((x) => x.kind === "apple").length],
      ["Android", devs.filter((x) => x.kind === "android").length],
      ["Computadoras", devs.filter((x) => x.kind === "pc").length],
      ["Gama alta", list.filter((v, i) => tier(v.data || {}, devs[i]).startsWith("Alta")).length],
      ["Pantallas 90 Hz+", count((v) => v.data && v.data.hz >= 90)],
      ["Modo oscuro", pct(count((v) => v.data && v.data.dark))],
      ["Con datos móviles", count((v) => v.geo && v.geo.mobile === true)],
      ["Batería promedio", bats.length ? `${Math.round(bats.reduce((a, b) => a + b.level, 0) / bats.length)}%` : "—"],
      ["Batería < 20%", bats.filter((b) => b.level < 20).length],
      ["Con bloqueador", count((v) => v.data && v.data.adblock)],
      ["Celular en la mano", count((v) => v.data && v.data.motion && v.data.motion.shake >= 0.06 && v.data.motion.shake < 0.6)],
      ["Se salieron a otra app", count((v) => v.data && v.data.behavior && v.data.behavior.leftApp > 0)],
      ["Proveedor más común", topIsp ? `${topIsp[0]} (${topIsp[1]})` : "—"],
    ];
    stats.forEach(([k, val]) => {
      const s = el("div", "v-stat");
      s.appendChild(el("span", "mono", k));
      s.appendChild(el("b", "", val));
      box.appendChild(s);
    });
  }

  async function load() {
    try {
      const res = await fetch(BASE + "api/visitors", { cache: "no-store" });
      if (!res.ok) return;
      const { visitors, ttl_hours: ttl } = await res.json();
      $("#v-ttl").textContent = Math.round(ttl);
      summary(visitors);
      const list = $("#v-list");
      list.replaceChildren();
      if (!visitors.length) list.appendChild(el("p", "empty", "Nadie ha abierto la página todavía."));
      visitors.forEach((v, i) => list.appendChild(card(v, i, visitors.length)));
      $("#v-count").textContent = `${visitors.length} visita(s)`;
    } catch { /* reintenta */ }
  }

  // ============================================================ apertura oculta
  let pollTimer = null;
  function open() {
    behavior.panelOpened = true;
    const dlg = $("#visitors");
    if (!dlg.open) dlg.showModal();
    load();
    clearInterval(pollTimer);
    pollTimer = setInterval(() => { if (dlg.open) load(); else clearInterval(pollTimer); }, 8000);
  }
  let taps = [];
  document.querySelector(".brand").addEventListener("click", () => {
    const now = Date.now();
    taps = taps.filter((t) => now - t < 700).concat(now);
    if (taps.length >= 3) { taps = []; open(); }
  });
  document.addEventListener("keydown", (e) => {
    if (e.shiftKey && (e.key === "V" || e.key === "v") && !/input|textarea/i.test(e.target.tagName)) open();
  });
  window.addEventListener("flytrap:visit", () => { if ($("#visitors").open) load(); });
  $("#v-clear").addEventListener("click", async () => {
    if (!confirm("¿Borrar los datos de todos los visitantes? No se puede deshacer.")) return;
    await fetch(BASE + "api/visitors", { method: "DELETE" });
    load();
  });

  report();
})();
