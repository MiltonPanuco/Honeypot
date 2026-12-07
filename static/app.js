/* Dashboard del honeypot.
 * SEGURIDAD: todo lo que viene del atacante (comandos, usuarios, contraseñas, versión de
 * cliente, URLs) es hostil. Aquí SIEMPRE se usa textContent; nunca innerHTML con datos.
 */
(function () {
  "use strict";

  const COLORS = {
    connect: "#8796b8", auth: "#f5a524", login: "#ff4d5e",
    command: "#3ddc97", download: "#e64bd6", session_end: "#7cc7ff", bait: "#ffcc33", pubkey: "#f5a524",
    request: "#9aa7ff",
  };
  const PROTO_LABEL = { ssh: "SSH", telnet: "Telnet", redis: "Redis", mysql: "MySQL", http: "Web" };
  const RISK_COLORS = ["#3ddc97", "#a3d65c", "#f5a524", "#ff7a45", "#ff4d5e"];
  const FEED_MAX = 200;

  const $ = (sel) => document.querySelector(sel);
  // Ruta base del dashboard (p. ej. "/abc123/"): todo se pide relativo a ella.
  const BASE = location.pathname.replace(/[^/]*$/, "");
  const state = {
    config: { lat: 29.42, lon: -98.49, label: "Azure", hostname: "srv-prod-01" },
    totals: {},
    recent: [],            // timestamps (ms) de eventos en vivo, para eventos/min
    feedCount: 0,
    sessionsById: new Map(),
  };
  const sound = new window.Sonifier();

  // ------------------------------------------------------------ helpers DOM
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function flag(cc) {
    const code = String(cc || "").toUpperCase();
    if (!/^[A-Z]{2}$/.test(code) || code === "LO" || code === "XX") return el("span", "flag ph");
    const img = document.createElement("img");
    img.className = "flag";
    img.alt = code;
    img.loading = "lazy";
    img.src = `https://flagcdn.com/w40/${code.toLowerCase()}.png`;
    img.onerror = () => img.replaceWith(el("span", "flag ph"));
    return img;
  }
  const fmt = new Intl.NumberFormat("es-MX");
  function timeStr(ts) {
    return new Date(ts * 1000).toLocaleTimeString("es-MX", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  }
  function ago(ts) {
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return `hace ${Math.floor(s)} s`;
    if (s < 3600) return `hace ${Math.floor(s / 60)} min`;
    if (s < 86400) return `hace ${Math.floor(s / 3600)} h`;
    return `hace ${Math.floor(s / 86400)} d`;
  }
  function clip(s, n) {
    s = String(s ?? "");
    return s.length > n ? s.slice(0, n - 1) + "…" : s;
  }

  // ------------------------------------------------------------ mapa
  let map, arcLayer, serverLatLng;
  let arcBudget = 12, lastArcRefill = performance.now();

  function initMap() {
    const mobile = window.innerWidth < 700;
    map = L.map("map", {
      center: mobile ? [20, -55] : [22, 0], zoom: mobile ? 1 : 2, minZoom: mobile ? 1 : 2,
      maxZoom: 6, worldCopyJump: false, zoomSnap: 0.25, zoomDelta: 0.5,
      zoomControl: false, attributionControl: true, preferCanvas: false, scrollWheelZoom: false,
    });
    // Mapa vectorial (Natural Earth 1:110m): sin API keys ni dependencia de un proveedor de tiles.
    map.attributionControl.addAttribution('<a href="https://www.naturalearthdata.com/">Natural Earth</a>');
    fetch("https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/countries-110m.json")
      .then((r) => r.json())
      .then((topo) => {
        const land = window.topojson.feature(topo, topo.objects.countries);
        land.features = land.features.filter((f) => f.properties && f.properties.name !== "Antarctica");
        // Rusia y Fiji cruzan el meridiano 180°: sin esto, Leaflet dibuja una raya horizontal de lado a lado.
        const fixRing = (ring) => {
          const crosses = ring.some((p) => p[0] > 170) && ring.some((p) => p[0] < -170);
          return crosses ? ring.map((p) => (p[0] < 0 ? [p[0] + 360, p[1]] : p)) : ring;
        };
        land.features.forEach((f) => {
          const g = f.geometry;
          if (!g) return;
          if (g.type === "Polygon") g.coordinates = g.coordinates.map(fixRing);
          if (g.type === "MultiPolygon") g.coordinates = g.coordinates.map((poly) => poly.map(fixRing));
        });
        L.geoJSON(land, {
          interactive: false,
          style: { color: "rgba(255,255,255,0.10)", weight: 0.7, fillColor: "#141518", fillOpacity: 1 },
        }).addTo(map).bringToBack();
      })
      .catch(() => {
        // Respaldo: tiles oscuros de Esri (sin API key).
        L.tileLayer("https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}", {
          attribution: "Esri", maxZoom: 16,
        }).addTo(map);
      });
    const home = { center: map.getCenter(), zoom: map.getZoom() };
    const card = document.querySelector(".map-card");
    map.on("popupopen", () => card.classList.add("popup-open"));
    map.on("popupclose", () => {
      card.classList.remove("popup-open");
      const full = document.fullscreenElement === card || card.classList.contains("expanded");
      if (full) map.flyToBounds([[-50, -165], [72, 170]], { duration: 0.6 });
      else map.flyTo(home.center, home.zoom, { duration: 0.6 });   // vuelve a la vista del mundo
    });
    map.on("click", () => { if (panelIp) closeAttackerPanel(); });
    setupExpand(card, home);
    attackerLayer = L.layerGroup().addTo(map);
    arcLayer = L.layerGroup().addTo(map);
    placeServer();
  }

  /** Botón "Agrandar": mapa a pantalla completa (o a toda la ventana si el navegador no deja, p. ej. iPhone). */
  function setupExpand(card, home) {
    const btn = $("#map-expand");
    const isFull = () => document.fullscreenElement === card || card.classList.contains("expanded");
    const refit = () => {
      setTimeout(() => {
        map.invalidateSize();
        if (isFull()) {
          map.setMinZoom(1);
          map.fitBounds([[-50, -165], [72, 170]], { animate: false });
        } else {
          map.setMinZoom(window.innerWidth < 700 ? 1 : 2);
          map.setView(home.center, home.zoom, { animate: false });
        }
        const full = isFull();
        btn.classList.toggle("on", full);
        btn.setAttribute("aria-label", full ? "Salir de pantalla completa" : "Agrandar mapa");
        $("#map-expand-label").textContent = full ? "Salir" : "Agrandar";
        map.scrollWheelZoom[full ? "enable" : "disable"]();
      }, 60);
    };
    btn.addEventListener("click", async () => {
      if (isFull()) {
        if (document.fullscreenElement) await document.exitFullscreen().catch(() => {});
        card.classList.remove("expanded");
        document.body.classList.remove("no-scroll");
      } else if (card.requestFullscreen) {
        try { await card.requestFullscreen(); } catch { card.classList.add("expanded"); document.body.classList.add("no-scroll"); }
      } else {
        card.classList.add("expanded");
        document.body.classList.add("no-scroll");
      }
      refit();
    });
    document.addEventListener("fullscreenchange", refit);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && card.classList.contains("expanded")) {
        card.classList.remove("expanded"); document.body.classList.remove("no-scroll"); refit();
      }
    });
  }

  let serverMarker;
  function placeServer() {
    serverLatLng = L.latLng(state.config.lat, state.config.lon);
    if (serverMarker) serverMarker.remove();
    serverMarker = L.marker(serverLatLng, {
      icon: L.divIcon({ className: "server-marker", iconSize: [12, 12] }), interactive: false,
    }).addTo(map);
    const label = L.marker(serverLatLng, {
      icon: L.divIcon({ className: "", html: "", iconSize: [0, 0] }), interactive: false,
    }).addTo(map);
    const tag = el("div", "server-label", state.config.hostname || "honeypot");
    label.getElement().appendChild(tag);
  }

  function bezier(a, b, steps) {
    // Curva cuadrática entre dos puntos, con el control desplazado perpendicularmente.
    // Sin "dar la vuelta" por el Pacífico: el mapa no se repite, así que la curva siempre queda dentro.
    const lngB = b.lng;
    const mx = (a.lng + lngB) / 2, my = (a.lat + b.lat) / 2;
    const dx = lngB - a.lng, dy = b.lat - a.lat;
    const dist = Math.hypot(dx, dy);
    const k = Math.min(0.35, 18 / (dist + 1)) + 0.12;
    const cx = mx - dy * k, cy = my + dx * k;
    const pts = [];
    for (let i = 0; i <= steps; i++) {
      const t = i / steps, u = 1 - t;
      pts.push([u * u * a.lat + 2 * u * t * cy + t * t * b.lat, u * u * a.lng + 2 * u * t * cx + t * t * lngB]);
    }
    return pts;
  }

  function fireArc(ev) {
    if (!map || ev.lat == null || ev.lon == null) return;
    const now = performance.now();
    arcBudget = Math.min(12, arcBudget + ((now - lastArcRefill) / 1000) * 10);
    lastArcRefill = now;
    if (arcBudget < 1) return;
    arcBudget -= 1;

    const color = COLORS[ev.type] || COLORS.connect;
    const from = posByIp.get(ev.ip) || L.latLng(ev.lat, ev.lon);   // el arco sale del mismo punto del atacante
    const pts = bezier(from, serverLatLng, 48);
    const glow = L.polyline(pts, { color, weight: 5, opacity: 0.18, className: "arc-glow", interactive: false });
    const line = L.polyline(pts, { color, weight: 1.6, opacity: 0.95, className: "arc", interactive: false });
    glow.addTo(arcLayer);
    line.addTo(arcLayer);
    const dur = ev.type === "download" ? 1500 : 1100;
    [glow, line].forEach((pl) => {
      const p = pl.getElement();
      if (!p) return;
      p.setAttribute("pathLength", "1");
      p.style.strokeDasharray = "1";
      p.style.strokeDashoffset = "1";
      p.getBoundingClientRect();
      p.style.transition = `stroke-dashoffset ${dur}ms cubic-bezier(.3,.7,.2,1), opacity 900ms ease ${dur + 500}ms`;
      p.style.strokeDashoffset = "0";
      p.style.opacity = "0";
    });
    setTimeout(() => { arcLayer.removeLayer(glow); arcLayer.removeLayer(line); }, dur + 1600);

    const pulse = L.marker(from, {
      icon: L.divIcon({ className: "pulse", iconSize: [8, 8] }), interactive: false,
    }).addTo(arcLayer);
    const pe = pulse.getElement();
    if (pe) pe.style.setProperty("--c", color);
    setTimeout(() => arcLayer.removeLayer(pulse), 1800);
  }

  // ------------------------------------------------------------ atacantes en el mapa (persistentes)
  // Cada atacante es un punto con una línea hacia el servidor. El color dice hasta dónde llegó.
  const STAGES = [
    { color: COLORS.connect, label: "Sólo se conectó", why: "Abrió una conexión SSH y se fue: un escáner revisando si el puerto está abierto." },
    { color: COLORS.auth, label: "Probó contraseñas", why: "Intentó adivinar usuario y contraseña (fuerza bruta) sin lograr entrar." },
    { color: COLORS.login, label: "Logró entrar", why: "Adivinó una contraseña débil y entró, pero no ejecutó comandos." },
    { color: COLORS.command, label: "Ejecutó comandos", why: "Entró y exploró el servidor: revisó el sistema, archivos o procesos." },
    { color: COLORS.download, label: "Intentó instalar malware", why: "Entró e intentó descargar y ejecutar programas maliciosos." },
  ];
  const attackers = new Map();          // ip -> { data, marker, line }
  // Preferencias de vista (sólo en este navegador): etiqueta "Más reciente" y recuadro "Último atacante".
  const prefs = { label: true, box: true };
  try { Object.assign(prefs, JSON.parse(localStorage.getItem("ft-map-prefs") || "{}")); } catch { /* sin storage */ }
  function setPref(k, v) {
    prefs[k] = v;
    try { localStorage.setItem("ft-map-prefs", JSON.stringify(prefs)); } catch { /* sin storage */ }
  }
  let attackerLayer = null, latestIp = null;

  function stageOf(a) {
    if (a.downloads > 0) return 4;
    if (a.commands > 0) return 3;
    if (a.logged_in) return 2;
    if (a.attempts > 0) return 1;
    return 0;
  }

  function attackerCard(a) {
    const st = STAGES[stageOf(a)];
    const box = el("div", "atk");
    const head = el("div", "atk-head");
    head.appendChild(flag(a.country_code));
    head.appendChild(el("strong", "mono", a.ip));
    box.appendChild(head);
    box.appendChild(el("div", "atk-place", [a.city, a.country].filter(Boolean).join(", ") || "Ubicación desconocida"));
    const stage = el("div", "atk-stage", st.label);
    stage.style.setProperty("--c", st.color);
    box.appendChild(stage);
    box.appendChild(el("p", "atk-why", st.why));
    const facts = el("ul", "atk-facts mono");
    const add = (k, v) => { const li = el("li"); li.appendChild(el("span", "", k)); li.appendChild(el("b", "", v)); facts.appendChild(li); };
    add("Conexiones", fmt.format(a.sessions || 1));
    add("Contraseñas probadas", fmt.format(a.attempts || 0));
    if (a.logged_in && a.username) add("Entró con", `${clip(a.username, 18)}:${clip(a.password, 18)}`);
    add("Comandos", fmt.format(a.commands || 0));
    if (a.downloads) add("Descargas", fmt.format(a.downloads));
    if (a.baits) add("🪤 Cebos abiertos", fmt.format(a.baits));
    if (a.kind) add("Tipo", a.kind);
    if (a.intent) add("Intención", clip(a.intent, 40));
    add("Última vez", ago(a.last_seen));
    box.appendChild(facts);
    if (a.logged_in && a.last_session) {
      const btn = el("button", "btn ghost atk-btn", "Ver replay");
      btn.type = "button";
      btn.addEventListener("click", () => { closeAttackerPanel(); openReplay(a.last_session); });
      box.appendChild(btn);
    }
    return box;
  }

  // ---- Modo del mapa: "Últimos 50" atacantes o "Todos" (con contador de tiempo en línea y promedios)
  let mapMode = "recent";                // al entrar siempre arranca en "Últimos 50"
  const uptimeInfo = { first: null, sessions: 0, ips: 0 };

  function setupMapMode() {
    const buttons = document.querySelectorAll(".map-mode button");
    const apply = () => {
      buttons.forEach((b) => b.classList.toggle("on", b.dataset.mode === mapMode));
      $("#map-uptime").hidden = mapMode !== "all";
      // En "Todos" el contador va en una franja DEBAJO del mapa (no encima): el mapa se encoge.
      document.querySelector(".map-card").classList.toggle("with-uptime", mapMode === "all");
      if (map) setTimeout(() => map.invalidateSize(), 50);
      tickUptime();
    };
    buttons.forEach((b) => b.addEventListener("click", () => {
      mapMode = b.dataset.mode;
      refreshAttackers.sig = null;            // fuerza a redibujar con la nueva lista
      apply();
      refreshAttackers();
    }));
    apply();
    setInterval(tickUptime, 1000);
  }

  function tickUptime() {
    if (mapMode !== "all" || !uptimeInfo.first) return;
    const secs = Math.max(1, Date.now() / 1000 - uptimeInfo.first);
    const d = Math.floor(secs / 86400), h = Math.floor(secs % 86400 / 3600);
    const m = Math.floor(secs % 3600 / 60), s = Math.floor(secs % 60);
    const pad = (n) => String(n).padStart(2, "0");
    $("#up-time").textContent = `${d ? d + " d " : ""}${pad(h)}:${pad(m)}:${pad(s)}`;
    $("#up-ips").textContent = fmt.format(uptimeInfo.ips);
    $("#up-total").textContent = fmt.format(uptimeInfo.sessions);
    const perMin = uptimeInfo.sessions / (secs / 60);
    $("#up-min").textContent = perMin >= 10 ? Math.round(perMin) : perMin.toFixed(2);
    $("#up-hour").textContent = fmt.format(Math.round(uptimeInfo.sessions / (secs / 3600)));
  }

  /** Posición de cada atacante en el mapa. Un atacante solo queda EXACTAMENTE en su ubicación.
   *  Sólo si varios caen en el mismo punto (mismo centro de datos) se acomodan en un círculo
   *  pequeño alrededor de él, para que no se vean como uno solo. */
  const posByIp = new Map();
  function layoutAttackers(list) {
    posByIp.clear();
    const groups = new Map();
    list.forEach((a) => {
      if (a.lat == null || a.lon == null) return;
      const key = `${Math.round(a.lat * 4) / 4},${Math.round(a.lon * 4) / 4}`;   // ~25 km
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(a);
    });
    groups.forEach((g) => {
      if (g.length === 1) {
        posByIp.set(g[0].ip, L.latLng(g[0].lat, g[0].lon));
        return;
      }
      const lat = g.reduce((s, a) => s + a.lat, 0) / g.length;
      const lon = g.reduce((s, a) => s + a.lon, 0) / g.length;
      const r = Math.min(0.12 + g.length * 0.04, 0.7);                 // grados: círculo pequeño
      g.forEach((a, i) => {
        const ang = (2 * Math.PI * i) / g.length;
        posByIp.set(a.ip, L.latLng(lat + Math.sin(ang) * r * 0.75, lon + Math.cos(ang) * r));
      });
    });
  }
  function jitter(a) {
    return posByIp.get(a.ip) || L.latLng(a.lat, a.lon);
  }

  function drawAttacker(a) {
    const prev = attackers.get(a.ip);
    if (prev && prev.marker) { attackerLayer.removeLayer(prev.marker); attackerLayer.removeLayer(prev.line); }
    if (a.lat == null || a.lon == null || !serverLatLng) return;
    const st = STAGES[stageOf(a)];
    const latest = a.ip === latestIp;
    const from = jitter(a);                    // separa atacantes del mismo centro de datos
    const line = L.polyline(bezier(from, serverLatLng, 40), {
      color: st.color, weight: latest ? 2.6 : 1.1, opacity: latest ? 0.95 : 0.32,
      interactive: false, className: latest ? "atk-line latest" : "atk-line",
    });
    const marker = L.circleMarker(from, {
      radius: latest ? 7 : 4.5, color: latest ? "#fff" : st.color, weight: latest ? 2 : 1,
      fillColor: st.color, fillOpacity: 1, className: latest ? "atk-dot latest" : "atk-dot",
    });
    marker.on("click", (e) => { L.DomEvent.stopPropagation(e); openAttackerPanel(a.ip); });
    if (latest && prefs.label) {
      const tip = el("div", "atk-tip");
      tip.title = "Ocultar etiqueta";
      tip.appendChild(el("span", "atk-tip-k", "Más reciente"));
      tip.appendChild(el("span", "atk-tip-x", "✕"));
      tip.appendChild(el("span", "", `${a.ip} · ${st.label}`));
      tip.addEventListener("click", (e) => { e.stopPropagation(); setPref("label", false); marker.unbindTooltip(); });
      marker.bindTooltip(tip, { permanent: true, interactive: true, direction: "right", offset: [10, 0], className: "atk-tooltip" });
    }
    line.addTo(attackerLayer);
    marker.addTo(attackerLayer);
    if (latest) line.bringToFront(), marker.bringToFront();
    attackers.set(a.ip, { data: a, marker, line });
  }

  function renderLatestBox() {
    const box = $("#latest");
    const a = latestIp && attackers.get(latestIp)?.data;
    box.hidden = !a;
    if (!a) return;
    const st = STAGES[stageOf(a)];
    box.style.setProperty("--c", st.color);
    box.replaceChildren();
    box.classList.toggle("mini", !prefs.box);
    box.title = prefs.box ? "Ver detalle del último atacante" : "Mostrar último atacante";
    box.appendChild(el("span", "latest-k mono", "Último atacante"));
    const x = el("button", "latest-x", prefs.box ? "✕" : "＋");
    x.type = "button";
    x.setAttribute("aria-label", prefs.box ? "Minimizar" : "Mostrar");
    x.addEventListener("click", (e) => { e.stopPropagation(); setPref("box", !prefs.box); renderLatestBox(); });
    box.appendChild(x);
    const row = el("span", "latest-row");
    row.appendChild(flag(a.country_code));
    row.appendChild(el("b", "mono", a.ip));
    row.appendChild(el("span", "dim", `${a.country || "—"} · ${ago(a.last_seen)}`));
    box.appendChild(row);
    box.appendChild(el("span", "latest-stage", st.label));
  }

  function focusLatest() {
    const item = latestIp && attackers.get(latestIp);
    if (!item) return;
    if (!prefs.box) { setPref("box", true); renderLatestBox(); return; }
    if (!prefs.label) { setPref("label", true); drawAttacker(item.data); }
    openAttackerPanel(latestIp);
  }

  // ---- Ficha de un atacante: panel fijo DENTRO del mapa (arriba a la derecha, con scroll propio).
  //      Antes era una burbuja de Leaflet sobre el punto y se cortaba si el punto estaba arriba.
  let panelIp = null;
  function openAttackerPanel(ip) {
    const item = attackers.get(ip);
    if (!item) return;
    const card = document.querySelector(".map-card");
    let panel = $("#atk-panel");
    if (!panel) {
      panel = el("div", "atk-panel");
      panel.id = "atk-panel";
      panel.setAttribute("role", "dialog");
      panel.setAttribute("aria-label", "Detalle del atacante");
      card.appendChild(panel);
      L.DomEvent.disableClickPropagation(panel);
      L.DomEvent.disableScrollPropagation(panel);
    }
    panelIp = ip;
    panel.replaceChildren();
    const x = el("button", "atk-panel-x", "✕");
    x.type = "button";
    x.setAttribute("aria-label", "Cerrar");
    x.addEventListener("click", closeAttackerPanel);
    panel.appendChild(x);
    panel.appendChild(attackerCard(item.data));
    panel.hidden = false;
    panel.scrollTop = 0;
    card.classList.add("popup-open");
  }

  function closeAttackerPanel() {
    const panel = $("#atk-panel");
    if (panel) panel.hidden = true;
    panelIp = null;
    document.querySelector(".map-card").classList.remove("popup-open");
  }
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && panelIp) closeAttackerPanel(); });

  async function refreshAttackers() {
    if (!attackerLayer) return;
    if (panelIp) return;                         // no cambiar la ficha que estás leyendo
    try {
      const q = mapMode === "all" ? "?all=1&limit=5000" : "?limit=50";
      const res = await fetch(BASE + "api/attackers" + q, { cache: "no-store" });
      if (!res.ok) return;
      const list = await res.json();
      const sig = JSON.stringify(list);
      if (sig === refreshAttackers.sig) return;       // sin cambios: no redibujar (evita parpadeo)
      refreshAttackers.sig = sig;
      attackerLayer.clearLayers();
      attackers.clear();
      latestIp = list.length ? list[0].ip : null;
      layoutAttackers(list);
      list.slice().reverse().forEach(drawAttacker);      // el más reciente queda encima
      renderLatestBox();
    } catch { /* reintenta luego */ }
  }

  /** Actualiza el atacante con un evento en vivo y lo marca como el más reciente. */
  function liveAttacker(ev) {
    if (!ev.ip || ev.lat == null || ev.type === "session_end") return;
    const cur = attackers.get(ev.ip)?.data || {
      ip: ev.ip, country: ev.country, country_code: ev.cc, city: ev.city, lat: ev.lat, lon: ev.lon,
      sessions: 0, attempts: 0, logged_in: 0, commands: 0, downloads: 0,
    };
    const a = { ...cur, last_seen: ev.ts, last_session: ev.session_id };
    const d = ev.data || {};
    if (ev.type === "connect") a.sessions = (a.sessions || 0) + 1;
    if (ev.type === "auth") a.attempts = (a.attempts || 0) + 1;
    if (ev.type === "login") { a.logged_in = 1; a.username = d.username; a.password = d.password; }
    if (ev.type === "command") a.commands = (a.commands || 0) + 1;
    if (ev.type === "download") a.downloads = (a.downloads || 0) + 1;
    if (ev.type === "bait") a.baits = (a.baits || 0) + 1;
    const prevLatest = latestIp;
    latestIp = a.ip;
    if (prevLatest && prevLatest !== a.ip && attackers.has(prevLatest)) drawAttacker(attackers.get(prevLatest).data);
    attackers.set(a.ip, { ...(attackers.get(a.ip) || {}), data: a });
    drawAttacker(a);
    renderLatestBox();
  }

  // ------------------------------------------------------------ contadores
  function setStat(key, value, bump) {
    const node = document.querySelector(`.stat dd[data-k="${key}"]`);
    if (!node) return;
    const prev = state.totals[key] ?? 0;
    state.totals[key] = value;
    if (value === prev && node.textContent !== "0") return;
    animateNumber(node, prev, value);
    if (bump) {
      node.classList.add("bump");
      clearTimeout(node._t);
      node._t = setTimeout(() => node.classList.remove("bump"), 500);
    }
  }
  function animateNumber(node, from, to) {
    const start = performance.now(), d = 600;
    cancelAnimationFrame(node._raf);
    const step = (now) => {
      const p = Math.min(1, (now - start) / d);
      const v = Math.round(from + (to - from) * (1 - Math.pow(1 - p, 3)));
      node.textContent = fmt.format(v);
      if (p < 1) node._raf = requestAnimationFrame(step);
    };
    node._raf = requestAnimationFrame(step);
  }
  const BUMP = { connect: "sessions", auth: "attempts", login: "logins", command: "commands" };

  // ------------------------------------------------------------ feed
  function describe(ev) {
    const d = ev.data || {};
    switch (ev.type) {
      case "connect": return [["k", d.protocol === "http" ? "visita web" : `conexión ${PROTO_LABEL[d.protocol] || "SSH"}`], ["", ` ${ev.ip || ""}`]];
      case "request": return [["k", "🌐 "], ["", `${clip(d.method, 8)} ${clip(d.path, 180)}`]];
      case "pubkey": return [["k", "🔑 probó una llave SSH "], ["", `${clip(d.username, 20)} · ${clip(d.fingerprint, 32)}${d.comment ? ` (${clip(d.comment, 24)})` : ""} ✗`]];
      case "auth":
        if (d.protocol === "mysql") return [["k", "🗄 MySQL "], ["", `usuario ${clip(d.username || "(vacío)", 24)} `], ["k", "✗"]];
        if (d.panel) return [["k", `🔐 ${clip(d.panel, 20)} `], ["", `${clip(d.username, 24)}:${clip(d.password, 28)} `], ["k", "✗"]];
        if (d.probe) return [["k", "🧪 prueba anti-honeypot "], ["", `${clip(d.username, 24)}:${clip(d.password, 28)} ✗ (no caímos)`]];
        return [["", `${clip(d.username, 24)}:${clip(d.password, 28)} `], ["k", d.success ? "✓" : "✗"]];
      case "login": return [["k", "acceso concedido "], ["", `${clip(d.username, 24)}:${clip(d.password, 28)}`]];
      case "command": return [["k", "$ "], ["", clip(d.cmd, 200)]];
      case "download": return [["k", "⬇ descarga "], ["", clip(d.url, 160)]];
      case "bait": return [["k", "🪤 cayó en el cebo: "], ["", `${d.label || d.file} (${d.how || "abrió"})`]];
      case "session_end": {
        const bits = [d.tipo, d.intencion, d.riesgo ? `riesgo ${d.riesgo}` : null].filter(Boolean);
        return [["k", "sesión cerrada "], ["", bits.join(" · ")]];
      }
      default: return [["", ev.type]];
    }
  }

  // ---- Ráfagas: un mismo atacante repitiendo lo mismo una y otra vez (p. ej. un bot validador de
  //      credenciales) se resume en UNA línea con contadores, en vez de llenar el feed. Los datos
  //      completos siguen guardados (sesiones, replay, estadísticas).
  const BURST_WINDOW = 180;            // segundos
  const BURST_MIN_SESSIONS = 4;        // conexiones de la misma IP dentro de la ventana
  const ipConnects = new Map();        // ip -> [ts de conexiones recientes]
  const bursts = new Map();            // ip -> { li, first, last, sessions, attempts, logins, commands, downloads, baits }

  function burstFor(ev) {
    if (!ev.ip || ev.demo) return null;              // la demo de la expo se ve completa, línea por línea
    const now = ev.ts;
    if (ev.type === "connect") {
      const list = (ipConnects.get(ev.ip) || []).filter((t) => now - t <= BURST_WINDOW);
      list.push(now);
      ipConnects.set(ev.ip, list);
    }
    let b = bursts.get(ev.ip);
    if (b && now - b.last > BURST_WINDOW) {          // ráfaga vieja: la próxima repetición abre otra
      b.li.classList.add("burst-done");
      bursts.delete(ev.ip);
      b = null;
    }
    if (!b && (ipConnects.get(ev.ip) || []).length >= BURST_MIN_SESSIONS) {
      b = { li: null, first: now, last: now, sessions: 0, attempts: 0, logins: 0, commands: 0, downloads: 0, baits: 0, ev };
      bursts.set(ev.ip, b);
      // Quita del feed las líneas sueltas de esa IP: ya quedan resumidas en la ráfaga.
      document.querySelectorAll(`#feed li[data-ip="${CSS.escape(ev.ip)}"]:not(.burst)`).forEach((li) => li.remove());
      b.sessions = Math.max(0, (ipConnects.get(ev.ip) || []).length - (ev.type === "connect" ? 1 : 0));
    }
    return b;
  }

  function renderBurst(b, ev) {
    const feed = $("#feed");
    b.last = ev.ts;
    if (ev.type === "connect") b.sessions += 1;
    if (ev.type === "auth" || ev.type === "pubkey") b.attempts += 1;
    if (ev.type === "login") b.logins += 1;
    if (ev.type === "command") b.commands += 1;
    if (ev.type === "download") b.downloads += 1;
    if (ev.type === "bait") b.baits += 1;
    if (!b.li) {
      // Se arma UNA vez; luego sólo se actualizan los textos (así el marquee no se reinicia en cada evento).
      const li = el("li", "burst" + (ev.historical ? " hist" : ""));
      li.dataset.ip = ev.ip;
      b.tEl = el("span", "t");
      li.appendChild(b.tEl);
      const src = el("span", "src");
      src.appendChild(flag(ev.cc));
      src.appendChild(el("span", "", ev.cc && /^[A-Z]{2}$/.test(ev.cc) ? ev.cc : "··"));
      li.appendChild(src);
      b.msg = el("span", "msg");
      const mq = el("span", "mq");
      mq.appendChild(el("b", "", "⟳ ráfaga "));
      mq.appendChild(el("span", "mono", `${ev.ip} · `));
      b.countsEl = el("span");
      mq.appendChild(b.countsEl);
      b.msg.appendChild(mq);
      b.msg.title = "El mismo atacante repitiendo lo mismo (típico de un bot). Todo queda guardado en Sesiones.";
      li.appendChild(b.msg);
      b.li = li;
    }
    const li = b.li;
    const msg = b.msg;
    b.tEl.textContent = timeStr(ev.ts);
    const parts = [`${b.sessions} conexiones`];
    if (b.attempts) parts.push(`${b.attempts} contraseñas`);
    if (b.logins) parts.push(`${b.logins} accesos`);
    if (b.commands) parts.push(`${b.commands} comandos`);
    if (b.downloads) parts.push(`${b.downloads} descargas`);
    if (b.baits) parts.push(`${b.baits} cebos`);
    const mins = Math.max(1, Math.round((b.last - b.first) / 60));
    const text = `${parts.join(" · ")} en ${mins} min`;
    const grew = b.countsEl.textContent.length !== text.length;
    b.countsEl.textContent = text;
    if (feed.firstChild !== li) {                  // la ráfaga activa sube al principio
      const keep = feed.scrollTop > 4;
      feed.prepend(li);
      if (keep) feed.scrollTop += li.offsetHeight;
    }
    if (grew) marquee(msg);                        // sólo se vuelve a medir si cambió el largo
    li.classList.remove("pulse-row");
    void li.offsetWidth;                           // reinicia la animación
    if (!ev.historical) li.classList.add("pulse-row");
  }

  // Marquee: si el texto no cabe en la línea, al pasar el cursor se desliza para leerlo completo.
  // Se mide un instante después, ya con el layout hecho
  // (setTimeout y no requestAnimationFrame: rAF no corre si la pestaña está en segundo plano).
  function marquee(msg) {
    setTimeout(() => {
      const mq = msg.firstChild;
      if (!mq || !msg.isConnected) return;
      const extra = Math.ceil(mq.getBoundingClientRect().width) - msg.clientWidth;   // .mq es inline en reposo
      if (extra > 6) {
        msg.classList.add("long");
        msg.style.setProperty("--mq-shift", `-${extra + 12}px`);
        msg.style.setProperty("--mq-dur", `${Math.min(18, Math.max(4, extra / 28))}s`);
      } else {
        msg.classList.remove("long");
      }
    }, 30);
  }
  let mqTimer = null;
  if (window.ResizeObserver) {          // el feed cambia de ancho (pantalla completa, layout): volver a medir
    new ResizeObserver(() => {
      clearTimeout(mqTimer);
      mqTimer = setTimeout(() => document.querySelectorAll("#feed .msg").forEach(marquee), 200);
    }).observe(document.getElementById("feed"));
  }
  // Al cargar, el historial llega antes de que terminen las fuentes y el layout: re-medir varias veces.
  const mqSweep = () => document.querySelectorAll("#feed .msg").forEach(marquee);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => setTimeout(mqSweep, 100));
  [1500, 4000, 9000].forEach((ms) => setTimeout(mqSweep, ms));
  window.addEventListener("resize", () => {
    clearTimeout(mqTimer);
    mqTimer = setTimeout(() => document.querySelectorAll("#feed .msg").forEach(marquee), 200);
  });

  // ---- Visitas web: un escáner pide decenas de rutas en segundos. Cada visita (sesión) se resume en
  //      UNA línea que se actualiza en vivo; al hacer clic se despliegan todas las rutas que pidió.
  const webVisits = new Map();         // session_id -> { li, paths: [], countEl, msgEl, list, open }
  const WEB_TOPICS = [
    [/phpinfo|php-?info|phpversion|_profiler|server-(status|info)|_environment|\/info$/i, "phpinfo"],
    [/\.env\b/i, ".env"],
    [/\.git\b|\.svn\b/i, ".git"],
    [/wp-|wordpress|xmlrpc/i, "WordPress"],
    [/phpmyadmin|\/pma\b|myadmin|adminer/i, "phpMyAdmin"],
    [/\.json$|credentials|keyfile|firebase|\.pem$|\.key$|id_rsa/i, "llaves/credenciales"],
    [/backup|\.sql|\.zip|\.tar|\.gz|\.bak|\.old/i, "respaldos"],
    [/cgi-bin|shell|cmd=|exec|\.cgi\b|boaform|setup\.cgi|luci/i, "exploits"],
    [/admin|login|dashboard|manager/i, "paneles"],
    [/aws|s3|\.docker|config/i, "configuración"],
  ];

  function webTopics(paths) {
    const counts = new Map();
    paths.forEach((p) => {
      const hit = WEB_TOPICS.find(([rx]) => rx.test(p));
      if (hit) counts.set(hit[1], (counts.get(hit[1]) || 0) + 1);
    });
    return [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([t]) => t);
  }

  function renderWebVisit(ev) {
    const feed = $("#feed");
    const key = ev.session_id || ev.ip;
    let v = webVisits.get(key);
    if (!v || !v.li.isConnected) {
      const li = el("li", "webvisit" + (ev.historical ? " hist" : ""));
      if (ev.ip) li.dataset.ip = ev.ip;
      li.style.setProperty("--c", COLORS.request);
      li.tabIndex = 0;
      li.setAttribute("role", "button");
      li.setAttribute("aria-expanded", "false");
      const tEl = el("span", "t", timeStr(ev.ts));
      const src = el("span", "src");
      src.appendChild(flag(ev.cc));
      src.appendChild(el("span", "", ev.cc && /^[A-Z]{2}$/.test(ev.cc) ? ev.cc : "··"));
      const msg = el("span", "msg");
      const mq = el("span", "mq");
      mq.appendChild(el("b", "", "🌐 visita web "));
      mq.appendChild(el("span", "mono", `${ev.ip || ""} · `));
      const countEl = el("span", "");
      mq.appendChild(countEl);
      msg.appendChild(mq);
      const caret = el("span", "wv-caret", "▾");
      const list = el("ol", "wv-list mono");
      li.append(tEl, src, msg, caret, list);
      v = { li, tEl, msg, countEl, list, paths: [], open: false };
      const toggle = () => {
        v.open = !v.open;
        li.classList.toggle("open", v.open);
        li.setAttribute("aria-expanded", String(v.open));
        if (v.open) fillList(v);
      };
      li.addEventListener("click", (e) => { if (!e.target.closest(".wv-list")) toggle(); });
      li.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
      webVisits.set(key, v);
      if (webVisits.size > 300) webVisits.delete(webVisits.keys().next().value);
    }
    if (ev.type === "request" && !v.via && (ev.data || {}).via) {
      v.via = ev.data.via;
      const tag = { ip: ["por IP", "Escribió la IP directa: recorre todas las IPs de internet"],
                    dominio: ["por dominio 🔏", "Usó el nombre sslip.io, que sólo aparece en el registro público de certificados HTTPS"],
                    otro: ["otro nombre", "Mandó un nombre de sitio que no es el nuestro"] }[v.via];
      if (tag) {
        const t = el("span", `wv-via via-${v.via}`, tag[0]);
        t.title = tag[1];
        v.msg.firstChild.insertBefore(t, v.countEl);
      }
    }
    if (ev.type === "request") {
      const d = ev.data || {};
      v.paths.push(`${d.method || "GET"} ${d.path || ""}`);
      if (v.paths.length > 500) v.paths.shift();
      if (v.open) v.list.appendChild(el("li", "", clip(v.paths[v.paths.length - 1], 200)));
    }
    v.tEl.textContent = timeStr(ev.ts);
    const n = v.paths.length;
    const topics = webTopics(v.paths).slice(0, 3);
    v.countEl.textContent = n
      ? `${n} ruta${n === 1 ? "" : "s"}${topics.length ? " · buscaba " + topics.join(", ") : ""} · última: ${clip(v.paths[n - 1].replace(/^\S+\s/, ""), 60)}`
      : "entró a la página";
    v.msg.title = "Clic para ver todas las rutas que pidió";
    if (feed.firstChild !== v.li) {
      const keep = feed.scrollTop > 4;
      feed.prepend(v.li);
      if (keep) feed.scrollTop += v.li.offsetHeight;
      while (feed.children.length > FEED_MAX) feed.lastChild.remove();
    }
    marquee(v.msg);
  }

  function fillList(v) {
    v.list.replaceChildren();
    v.paths.forEach((p) => v.list.appendChild(el("li", "", clip(p, 200))));
  }

  function addFeed(ev) {
    if (ev.type === "output" || ev.type === "ping") return;
    const feed = $("#feed");
    state.feedCount += 1;
    $("#feed-count").textContent = `${fmt.format(state.feedCount)} eventos`;
    const burst = burstFor(ev);
    if (burst) {
      renderBurst(burst, ev);
      return;
    }
    if (ev.type === "request" || (ev.type === "connect" && (ev.data || {}).protocol === "http")) {
      renderWebVisit(ev);
      return;
    }
    state.feedCount -= 1;                          // se vuelve a contar abajo
    const li = el("li", ev.historical ? "hist" : "");
    if (ev.ip) li.dataset.ip = ev.ip;
    li.style.setProperty("--c", COLORS[ev.type] || COLORS.connect);
    li.appendChild(el("span", "t", timeStr(ev.ts)));
    const src = el("span", "src");
    src.appendChild(flag(ev.cc));
    src.appendChild(el("span", "", ev.cc && /^[A-Z]{2}$/.test(ev.cc) ? ev.cc : "··"));
    li.appendChild(src);
    const msg = el("span", "msg");
    const mq = el("span", "mq");
    describe(ev).forEach(([cls, text]) => mq.appendChild(el(cls === "k" ? "b" : "span", "", text)));
    msg.appendChild(mq);
    msg.title = msg.textContent;
    li.appendChild(msg);
    const keep = feed.scrollTop > 4;          // si estás leyendo más abajo, no te mueve la vista
    feed.prepend(li);
    if (keep) feed.scrollTop += li.offsetHeight;
    marquee(msg);
    while (feed.children.length > FEED_MAX) feed.lastChild.remove();
    state.feedCount += 1;
    $("#feed-count").textContent = `${fmt.format(state.feedCount)} eventos`;
  }

  // ------------------------------------------------------------ paneles top
  function renderBars(target, rows, { withFlag = false, labelKey = "value" } = {}) {
    const ol = $(target);
    ol.replaceChildren();
    if (!rows || !rows.length) {
      ol.appendChild(el("li", "none", "Sin datos todavía"));
      return;
    }
    const max = Math.max(...rows.map((r) => r.count));
    rows.slice(0, 50).forEach((r) => {
      const li = el("li");
      const bar = el("span", "bar");
      bar.style.width = `calc(${Math.max(4, (r.count / max) * 100)}% - 20px)`;
      li.appendChild(bar);
      if (withFlag) li.appendChild(flag(r.code));
      let label = r[labelKey];
      if (label === "" ) label = "(vacía)";
      li.appendChild(el("span", "label", clip(label ?? "—", 60)));
      li.appendChild(el("span", "n", fmt.format(r.count)));
      li.title = String(label ?? "");
      ol.appendChild(li);
    });
  }

  // ------------------------------------------------------------ comandos explicados
  function renderCommands(rows) {
    const ol = $("#top-commands");
    ol.replaceChildren();
    if (!rows || !rows.length) {
      ol.appendChild(el("li", "none", "Todavía nadie ha ejecutado comandos."));
      return;
    }
    const max = Math.max(...rows.map((r) => r.count));
    rows.slice(0, 50).forEach((r, i) => {
      const li = el("li");
      li.appendChild(el("span", "rank mono", String(i + 1).padStart(2, "0")));
      const main = el("div", "cmd-main");
      const code = el("code", "cmd mono", clip(r.value, 140));
      code.title = String(r.value ?? "");
      main.appendChild(code);
      const why = el("ul", "why");
      window.explainCommand(r.value).forEach((t) => {
        const unknown = t.startsWith("Comando poco común");
        why.appendChild(el("li", unknown ? "unknown" : "", unknown ? "Sin explicación prehecha · ábrelo en el replay" : t));
      });
      main.appendChild(why);
      li.appendChild(main);
      const count = el("div", "cmd-count");
      count.appendChild(el("span", "n mono", fmt.format(r.count)));
      const meter = el("span", "meter");
      const fill = el("i");
      fill.style.width = `${Math.max(6, (r.count / max) * 100)}%`;
      meter.appendChild(fill);
      count.appendChild(meter);
      li.appendChild(count);
      ol.appendChild(li);
    });
  }

  // ------------------------------------------------------------ sesiones (filtros + scroll)
  const FILTERS = {
    access: { test: (s) => s.logged_in, help: "Atacantes que adivinaron una contraseña y entraron a la trampa." },
    all: { test: () => true, help: "Todas las conexiones, incluidos escáneres que sólo tocaron la puerta." },
    r5: { test: (s) => s.risk >= 5, help: "Crítico: intentaron instalar malware, minar cripto o tomar control del servidor." },
    r4: { test: (s) => s.risk === 4, help: "Alto: robaron credenciales, buscaron carteras o intentaron quedarse (persistencia)." },
    r3: { test: (s) => s.risk === 3, help: "Medio: entraron y husmearon archivos sensibles o borraron huellas." },
    r12: { test: (s) => (s.risk || 0) <= 2, help: "Bajo: escaneos, contraseñas fallidas o reconocimiento básico." },
    interesting: { test: (s) => s.interesting, help: "Sesiones con algo peculiar: cayeron en cebos, parecen humanos, bajaron malware, hicieron pruebas anti-honeypot, cambiaron contraseñas…" },
  };
  let sessionFilter = "access";
  try { sessionFilter = localStorage.getItem("ft-session-filter") || "access"; } catch { /* sin storage */ }
  if (!FILTERS[sessionFilter]) sessionFilter = "access";
  let allSessions = [];

  function setupSessionFilters() {
    document.querySelectorAll("#s-filters button").forEach((b) => {
      b.addEventListener("click", () => {
        sessionFilter = b.dataset.f;
        try { localStorage.setItem("ft-session-filter", sessionFilter); } catch { /* nada */ }
        $("#sessions").scrollTop = 0;
        renderSessions(allSessions);
      });
    });
  }

  async function refreshSessions() {
    try {
      const res = await fetch(BASE + "api/sessions", { cache: "no-store" });
      if (!res.ok) return;
      allSessions = await res.json();
      renderSessions(allSessions);
    } catch { /* reintenta en el siguiente ciclo */ }
  }

  function renderSessions(all) {
    const f = FILTERS[sessionFilter];
    document.querySelectorAll("#s-filters button").forEach((b) => {
      const n = all.filter(FILTERS[b.dataset.f].test).length;
      b.querySelector("b").textContent = n;
      b.classList.toggle("on", b.dataset.f === sessionFilter);
      b.setAttribute("aria-selected", String(b.dataset.f === sessionFilter));
    });
    $("#s-filter-help").textContent = f.help;
    const rows = all.filter(f.test);
    const ul = $("#sessions");
    const keep = ul.scrollTop;                 // al refrescar cada 10 s no te mueve la lista
    ul.replaceChildren();
    const empty = $("#sessions-empty");
    empty.hidden = rows.length > 0;
    empty.textContent = all.length ? "Ninguna sesión en este filtro (todavía)." : "Aún no hay intrusiones. Cuando un atacante entre, aquí verás qué hizo.";
    groupSessions(rows).forEach((g) => {
      if (g.length < SESSION_GROUP_MIN && !(Number(g[0].ip_total) > 25)) { g.forEach((s) => ul.appendChild(sessionRow(s))); return; }
      ul.appendChild(sessionGroupRow(g));
    });
    ul.scrollTop = keep;
  }

  function sessionRow(s) {
    state.sessionsById.set(s.id, s);
    const li = el("li");
    li.tabIndex = 0;
    li.setAttribute("role", "button");
    li.setAttribute("aria-label", `Ver replay de la sesión de ${s.ip}`);

    const origin = el("div", "s-origin");
    const ip = el("div", "s-ip");
    ip.appendChild(flag(s.country_code));
    ip.appendChild(el("span", "", s.ip));
    origin.appendChild(ip);
    origin.appendChild(el("div", "s-when", `${s.country || "—"} · ${ago(s.started_at)}`));
    li.appendChild(origin);

    const body = el("div", "s-body");
    const pending = !s.ended_at;
    body.appendChild(el("p", "s-summary" + (pending ? " pending" : ""),
      pending ? "Sesión en curso… se resumirá al terminar." : s.summary || "—"));
    const tags = el("div", "s-tags");
    if (s.kind) tags.appendChild(el("span", `tag ${s.kind === "humano" ? "humano" : "bot"}`, s.kind === "humano" ? "◉ humano" : `⚙ ${s.kind}`));
    if (s.intent) tags.appendChild(el("span", "tag", s.intent));
    if (s.logged_in) {
      tags.appendChild(el("span", "tag", `${clip(s.username, 16)}:${clip(s.password, 18)}`));
      tags.appendChild(el("span", "tag", `${s.n_commands || 0} cmd`));
    } else {
      tags.appendChild(el("span", "tag", s.n_attempts ? `${s.n_attempts} contraseña(s) fallida(s)` : "sin entrar"));
    }
    if (s.protocol && s.protocol !== "ssh") tags.appendChild(el("span", `tag proto-${s.protocol}`, PROTO_LABEL[s.protocol] || s.protocol));
    if (s.demo) tags.appendChild(el("span", "tag demo", "demo"));
    body.appendChild(tags);
    if (s.reasons && s.reasons.length) {
      const why = el("div", "s-reasons");
      s.reasons.forEach((r) => why.appendChild(el("span", r.startsWith("🪤") ? "tag bait" : "tag why", r)));
      body.appendChild(why);
    }
    li.appendChild(body);

    li.appendChild(riskEl(s.risk));
    li.addEventListener("click", () => openReplay(s.id));
    li.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openReplay(s.id); } });
    return li;
}

  // ---- Ráfagas en Sesiones: muchas sesiones casi iguales de la MISMA IP (un bot repitiendo)
  //      se muestran como UNA fila plegable "×N". Al abrirla aparecen todas, como antes.
  const SESSION_GROUP_MIN = 3;           // a partir de cuántas sesiones se agrupa
  const SESSION_GROUP_GAP = 3600;        // s: si pasa más de 1 h sin sesiones de esa IP, empieza otra ráfaga
  const openGroups = new Set();          // grupos que el usuario dejó abiertos (sobreviven al refresco)

  function groupSessions(rows) {
    const out = [];
    const current = new Map();           // ip -> grupo abierto (rows vienen de más nueva a más vieja)
    rows.forEach((s) => {
      if (s.demo || !s.ip) { out.push([s]); return; }
      const g = current.get(s.ip);
      const oldest = g && g[g.length - 1];
      if (g && oldest.started_at - s.started_at <= SESSION_GROUP_GAP) { g.push(s); return; }
      const ng = [s];
      current.set(s.ip, ng);
      out.push(ng);
    });
    return out;
  }

  function sessionGroupRow(g) {
    const first = g[0];
    const key = `${first.ip}|${g[g.length - 1].id}`;   // la sesión más vieja no cambia al llegar nuevas
    const wrap = el("li", "s-group" + (openGroups.has(key) ? " open" : ""));
    const head = el("div", "s-group-head");
    head.tabIndex = 0;
    head.setAttribute("role", "button");
    head.setAttribute("aria-expanded", String(openGroups.has(key)));

    const origin = el("div", "s-origin");
    const ip = el("div", "s-ip");
    ip.appendChild(flag(first.country_code));
    ip.appendChild(el("span", "", first.ip));
    origin.appendChild(ip);
    origin.appendChild(el("div", "s-when", `${first.country || "—"} · ${ago(first.started_at)}`));
    head.appendChild(origin);

    const body = el("div", "s-body");
    const mins = Math.max(1, Math.round((first.started_at - g[g.length - 1].started_at) / 60));
    const title = el("p", "s-summary");
    const total = Math.max(g.length, Number(first.ip_total) || 0);
    title.appendChild(el("b", "", `⟳ ráfaga ×${fmt.format(total)} `));
    title.appendChild(el("span", "", total > g.length
      ? `sesiones de esta IP (se muestran ${g.length}: las más recientes y las más peligrosas) · ${first.summary || "—"}`
      : `sesiones de la misma IP en ${mins} min · ${first.summary || "—"}`));
    body.appendChild(title);
    const tags = el("div", "s-tags");
    const logins = g.filter((s) => s.logged_in).length;
    const cmds = g.reduce((a, s) => a + (s.n_commands || 0), 0);
    const tries = g.reduce((a, s) => a + (s.n_attempts || 0), 0);
    const kinds = [...new Set(g.map((s) => s.kind).filter(Boolean))];
    if (kinds.length) tags.appendChild(el("span", `tag ${kinds.includes("humano") ? "humano" : "bot"}`, kinds.join(" / ")));
    if (first.intent) tags.appendChild(el("span", "tag", first.intent));
    if (logins) tags.appendChild(el("span", "tag", `${logins} accesos`));
    if (cmds) tags.appendChild(el("span", "tag", `${cmds} cmd en total`));
    if (tries) tags.appendChild(el("span", "tag", `${tries} contraseñas fallidas`));
    tags.appendChild(el("span", "tag why", openGroups.has(key) ? "▴ ocultar" : "▾ ver todas"));
    body.appendChild(tags);
    head.appendChild(body);
    head.appendChild(riskEl(Math.max(...g.map((s) => Number(s.risk) || 0))));
    wrap.appendChild(head);

    const inner = el("ul", "s-group-list");
    if (openGroups.has(key)) g.forEach((s) => inner.appendChild(sessionRow(s)));
    wrap.appendChild(inner);
    const toggle = () => {
      if (openGroups.has(key)) openGroups.delete(key); else openGroups.add(key);
      wrap.replaceWith(sessionGroupRow(g));
    };
    head.addEventListener("click", toggle);
    head.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } });
    g.forEach((s) => state.sessionsById.set(s.id, s));
    return wrap;
  }

  function riskEl(risk) {
    const wrap = el("div", "risk");
    const bars = el("div", "risk-bars");
    const r = Number(risk) || 0;
    for (let i = 1; i <= 5; i++) {
      const b = el("i", i <= r ? "on" : "");
      b.style.setProperty("--rc", RISK_COLORS[Math.max(0, r - 1)]);
      bars.appendChild(b);
    }
    wrap.appendChild(bars);
    wrap.appendChild(el("span", "", r ? `riesgo ${r}/5` : "—"));
    return wrap;
  }

  // ------------------------------------------------------------ familias de botnets
  async function refreshFamilies() {
    try {
      const res = await fetch(BASE + "api/families", { cache: "no-store" });
      if (!res.ok) return;
      renderFamilies(await res.json());
    } catch { /* siguiente ciclo */ }
  }

  function renderFamilies(list) {
    const ol = $("#families");
    if (!ol) return;
    ol.replaceChildren();
    $("#families-count").textContent = list.length ? `${list.length} familias` : "";
    if (!list.length) {
      ol.appendChild(el("li", "none", "Todavía no hay suficientes ataques repetidos para encontrar familias."));
      return;
    }
    list.forEach((f) => {
      const li = el("li", "family");
      const head = el("div", "fam-head");
      head.appendChild(el("h3", "", f.name));
      const chips = el("div", "fam-chips");
      chips.appendChild(el("span", "chip strong", `${fmt.format(f.ips)} ${f.ips === 1 ? "IP" : "IPs"}`));
      chips.appendChild(el("span", "chip", `${fmt.format(f.sessions)} sesiones`));
      f.protocols.forEach((p) => chips.appendChild(el("span", `chip proto-${p}`, PROTO_LABEL[p] || p)));
      head.appendChild(chips);
      head.appendChild(riskEl(f.risk));
      li.appendChild(head);
      li.appendChild(el("p", "fam-desc", f.description));
      if (f.commands.length) {
        const pre = el("pre", "fam-cmds mono");
        pre.textContent = f.commands.slice(0, 4).map((c) => "$ " + c).join("\n") +
          (f.n_commands > 4 ? `\n… y ${f.n_commands - 4} más` : "");
        li.appendChild(pre);
      }
      const foot = el("div", "fam-foot");
      const flags = el("span", "fam-flags");
      f.countries.forEach((c) => {
        const w = el("span", "fam-flag");
        w.appendChild(flag(c.code));
        w.appendChild(el("span", "", `${c.count}`));
        w.title = `${c.name}: ${c.count} sesiones`;
        flags.appendChild(w);
      });
      foot.appendChild(flags);
      foot.appendChild(el("span", "fam-when mono", `visto ${ago(f.first)} → ${ago(f.last)}`));
      const btn = el("button", "btn ghost sm", "Ver un ejemplo");
      btn.type = "button";
      btn.addEventListener("click", () => openReplay(f.sample_session));
      foot.appendChild(btn);
      li.appendChild(foot);
      ol.appendChild(li);
    });
  }

  // ------------------------------------------------------------ mapa de calor (día × hora)
  async function refreshHeatmap() {
    try {
      const tz = -new Date().getTimezoneOffset();
      const res = await fetch(BASE + `api/heatmap?tz=${tz}`, { cache: "no-store" });
      if (!res.ok) return;
      renderHeatmap(await res.json());
    } catch { /* siguiente ciclo */ }
  }

  function renderHeatmap(h) {
    const box = $("#heatmap");
    if (!box) return;
    box.replaceChildren();
    box.appendChild(el("span", "hm-corner"));
    for (let hr = 0; hr < 24; hr++) box.appendChild(el("span", "hm-hour mono", hr % 3 === 0 ? String(hr).padStart(2, "0") : ""));
    h.days.forEach((day, d) => {
      box.appendChild(el("span", "hm-day mono", day));
      for (let hr = 0; hr < 24; hr++) {
        const n = h.grid[d][hr];
        const cell = el("span", "hm-cell");
        const k = h.max ? n / h.max : 0;
        cell.style.setProperty("--a", n ? (0.12 + 0.88 * Math.sqrt(k)).toFixed(3) : "0");
        const top = h.top_country[hr];
        cell.title = `${day} ${String(hr).padStart(2, "0")}:00 · ${fmt.format(n)} ataque${n === 1 ? "" : "s"}` +
          (top ? `\nA esa hora ataca más: ${top.name}` : "");
        box.appendChild(cell);
      }
    });
    // Totales por hora (barras)
    const bars = $("#heat-hours");
    bars.replaceChildren();
    const maxH = Math.max(1, ...h.hours);
    h.hours.forEach((n, hr) => {
      const b = el("span", "hh-bar" + (hr === h.peak_hour ? " peak" : ""));
      b.style.height = `${Math.max(2, (n / maxH) * 100)}%`;
      b.title = `${String(hr).padStart(2, "0")}:00 · ${fmt.format(n)} ataques`;
      bars.appendChild(b);
    });
    const sum = $("#heat-summary");
    sum.replaceChildren();
    if (h.peak_hour == null) { sum.textContent = "Todavía no hay datos."; return; }
    const top = h.top_country[h.peak_hour];
    sum.appendChild(el("span", "", "Hora pico: "));
    sum.appendChild(el("b", "", `${String(h.peak_hour).padStart(2, "0")}:00`));
    sum.appendChild(el("span", "", " · día más activo: "));
    sum.appendChild(el("b", "", h.peak_day));
    if (top) {
      sum.appendChild(el("span", "", " · a esa hora ataca más "));
      const f = el("b", "");
      f.appendChild(flag(top.code));
      f.appendChild(document.createTextNode(" " + top.name));
      sum.appendChild(f);
    }
    sum.appendChild(el("span", "dim", ` · ${fmt.format(h.total)} ataques de los últimos 30 días, en tu hora local`));
  }

  // ------------------------------------------------------------ stats
  async function refreshStats() {
    try {
      const res = await fetch(BASE + "api/stats", { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      Object.entries(data.totals).forEach(([k, v]) => setStat(k, v, false));
      Object.entries(data.last_hour || {}).forEach(([k, v]) => {
        const d = document.querySelector(`.delta[data-d="${k}"]`);
        if (!d) return;
        d.textContent = v > 0 ? `+${fmt.format(v)} última hora` : "sin cambios en 1 h";
        d.classList.toggle("up", v > 0);
      });
      renderBars("#top-passwords", data.top_passwords);
      renderBars("#top-countries", data.top_countries, { withFlag: true });
      renderCommands(data.top_commands);
      refreshSessions();
      refreshAttackers();
      $("#active").textContent = data.live.active_sessions;
      uptimeInfo.first = data.live.first_seen;
      uptimeInfo.sessions = data.totals.sessions;
      uptimeInfo.ips = data.totals.unique_ips;
      tickUptime();
      $("#llm-info").textContent = data.live.llm_budget
        ? `IA: ${data.live.llm_used_today}/${data.live.llm_budget} llamadas hoy`
        : "";
    } catch (e) { /* reintenta en el siguiente ciclo */ }
  }
  let statsTimer;
  function scheduleStats(ms) {
    clearTimeout(statsTimer);
    statsTimer = setTimeout(async () => { await refreshStats(); scheduleStats(10000); }, ms);
  }

  // ------------------------------------------------------------ eventos/min
  // ---- Nivel de amenaza para la música: cada evento suma según su gravedad y se "olvida" a la mitad
  //      cada minuto. Un escaneo apenas mueve la aguja; un login, malware o un cebo la disparan.
  const THREAT_WEIGHT = { connect: 0.3, auth: 0.6, pubkey: 0.6, login: 3, command: 1, download: 8, bait: 6, request: 0.4 };
  let threatScore = 0, threatAt = Date.now();
  function decayThreat() {
    const now = Date.now();
    threatScore *= Math.pow(0.5, (now - threatAt) / 60000);
    threatAt = now;
  }
  function bumpThreat(ev) {
    decayThreat();
    let w = THREAT_WEIGHT[ev.type] || 0;
    if (ev.type === "session_end" && ev.data && ev.data.riesgo >= 4) w = 5;
    threatScore += w;
  }
  function threatLevel() {
    decayThreat();
    return 1 - Math.exp(-threatScore / 20);
  }

  function updateRate() {
    const cutoff = Date.now() - 60000;
    while (state.recent.length && state.recent[0] < cutoff) state.recent.shift();
    $("#rate").textContent = state.recent.length;
    sound.setIntensity(state.recent.length);
    const level = threatLevel();
    sound.setThreat(level);
    const t = $("#threat");
    if (t) {
      const name = level >= 0.7 ? "dread" : level >= 0.35 ? "tense" : "calm";
      t.dataset.level = name;
      $("#threat-fill").style.width = `${Math.max(4, Math.round(level * 100))}%`;
      $("#threat-label").textContent = { calm: "Calma", tense: "Tensión", dread: "Pavor" }[name];
    }
    if (sound.enabled) {
      $("#sound-label").textContent = level >= 0.7 ? "Sonido · pavor" : level >= 0.35 ? "Sonido · tensión" : "Sonido activo";
    }
  }
  setInterval(updateRate, 2000);

  // ------------------------------------------------------------ WebSocket
  let ws, retry = 0;
  function setStatus(s, text) {
    $("#status").dataset.state = s;
    $("#status-text").textContent = text;
  }
  function connectWS() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    ws = new WebSocket(`${proto}://${location.host}${BASE}ws`);
    ws.onopen = () => { retry = 0; setStatus("live", "En vivo"); };
    ws.onmessage = (msg) => {
      let ev;
      try { ev = JSON.parse(msg.data); } catch { return; }
      if (!ev || ev.type === "ping") return;
      if (ev.type === "visit") { window.dispatchEvent(new Event("flytrap:visit")); return; }
      onEvent(ev);
    };
    ws.onclose = () => {
      setStatus("down", "Reconectando");
      const wait = Math.min(15000, 1000 * Math.pow(1.7, retry++));
      setTimeout(connectWS, wait);
    };
    ws.onerror = () => ws.close();
  }

  function onEvent(ev) {
    addFeed(ev);
    if (ev.historical) return;
    state.recent.push(Date.now());
    if (ev.type !== "session_end") fireArc(ev);
    liveAttacker(ev);
    bumpThreat(ev);
    sound.play(ev);
    const k = BUMP[ev.type];
    if (k) setStat(k, (state.totals[k] || 0) + 1, true);
    if (ev.type === "login" || ev.type === "session_end") scheduleStats(800);
  }

  // ------------------------------------------------------------ replay
  const replay = { timer: null, speed: 1, session: null, token: 0 };
  async function openReplay(id) {
    const dlg = $("#replay");
    $("#rp-term").replaceChildren();
    $("#rp-summary").textContent = "Cargando…";
    if (!dlg.open) dlg.showModal();
    try {
      const res = await fetch(`${BASE}api/sessions/${encodeURIComponent(id)}`);
      if (!res.ok) throw new Error();
      replay.session = await res.json();
    } catch {
      $("#rp-summary").textContent = "No se pudo cargar la sesión.";
      return;
    }
    const s = replay.session;
    const title = $("#rp-title");
    title.replaceChildren(flag(s.country_code), el("span", "", s.ip));
    $("#rp-eyebrow").textContent = `Replay · ${[s.city, s.country].filter(Boolean).join(", ") || "origen desconocido"} · ${new Date(s.started_at * 1000).toLocaleString("es-MX")}`;
    const meta = $("#rp-meta");
    meta.replaceChildren();
    const add = (cls, text) => text && meta.appendChild(el("span", `tag ${cls}`, text));
    add(s.kind === "humano" ? "humano" : "bot", s.kind);
    add("", s.intent);
    add("", s.risk ? `riesgo ${s.risk}/5` : "");
    add("", `${clip(s.username, 24)}:${clip(s.password, 24)}`);
    add("", s.client_version ? clip(s.client_version, 48) : "");
    add("", s.ended_at ? `${Math.round(s.ended_at - s.started_at)} s` : "en curso");
    
    if (s.demo) add("demo", "demo");
    $("#rp-summary").textContent = s.summary || "Sesión sin resumen todavía.";
    $("#rp-term-title").textContent = `${s.username || "root"}@${state.config.hostname}`;
    playReplay();
  }

  function playReplay() {
    const token = ++replay.token;
    const term = $("#rp-term");
    term.replaceChildren();
    const s = replay.session;
    if (!s) return;
    const user = (s.username || "root").replace(/[^\w.-]/g, "").slice(0, 32) || "root";
    const home = user === "root" ? "/root" : `/home/${user}`;
    let cwd = "~";
    const prompt = () => `${user}@${state.config.hostname}:${cwd}${user === "root" ? "#" : "$"} `;
    const followCd = (cmd) => {
      // Aproximación visual: sigue los "cd" simples para que el prompt cambie como en la sesión real.
      const m = /^\s*cd(?:\s+(\S+))?\s*$/.exec(cmd);
      if (!m) return;
      let p = m[1] || "~";
      if (p.startsWith("/")) cwd = p === home ? "~" : p.replace(/\/+$/, "") || "/";
      else if (p === "~" || p === "~/") cwd = "~";
      else if (p === "..") cwd = cwd === "~" ? home.split("/").slice(0, -1).join("/") || "/" : cwd.split("/").slice(0, -1).join("/") || "/";
      else cwd = `${cwd === "/" ? "" : cwd}/${p}`.replace(/\/+$/, "");
    };
    const steps = [];
    let prevTs = null;
    (s.events || []).forEach((e) => {
      const gap = prevTs == null ? 0 : Math.min(1.8, Math.max(0.15, e.ts - prevTs));
      prevTs = e.ts;
      if (e.type === "connect") steps.push({ kind: "sys", text: `# conexión ${PROTO_LABEL[e.data.protocol] || "SSH"} desde ${s.ip}${e.data.client_version ? " · " + clip(e.data.client_version, 60) : ""}\n`, gap: 0 });
      else if (e.type === "auth" && e.data.protocol === "mysql") steps.push({ kind: "sys", text: `# MySQL: intentó entrar como '${e.data.username || ""}'${e.data.database ? " a la base " + e.data.database : ""} → rechazado (Access denied)\n`, gap });
      else if (e.type === "auth") steps.push({ kind: "sys", text: `# ${e.data.panel ? e.data.panel + " · " : ""}intento ${e.data.attempt ?? ""}: ${e.data.username} / ${e.data.password ?? "(cifrada)"} → ${e.data.success ? "aceptado" : "rechazado"}\n`, gap });
      else if (e.type === "pubkey") steps.push({ kind: "sys", text: `# probó una llave SSH: ${e.data.fingerprint || ""} → rechazada\n`, gap });
      else if (e.type === "request") steps.push({ kind: "cmd", text: `${e.data.method || "GET"} ${e.data.path || ""}`, gap: Math.min(gap, 0.4) });
      else if (e.type === "command") steps.push({ kind: "cmd", text: String(e.data.cmd ?? ""), gap });
      else if (e.type === "output") steps.push({ kind: "out", text: String(e.data.output ?? ""), gap: 0.05 });
      else if (e.type === "download") steps.push({ kind: "dl", text: `# ⬇ descarga registrada (no se descargó): ${e.data.url}\n`, gap: 0.05 });
      else if (e.type === "bait") steps.push({ kind: "bait", text: `# 🪤 CAYÓ EN EL CEBO: ${e.data.label} (${e.data.how}) — ${e.data.file}\n`, gap: 0.05 });
      else if (e.type === "session_end") steps.push({ kind: "sys", text: `\n# sesión cerrada · ${e.data.tipo} · ${e.data.intencion}\n`, gap });
    });
    if (!steps.some((x) => x.kind === "cmd")) steps.push({ kind: "sys", text: "# (el atacante no ejecutó comandos)\n", gap: 0.3 });

    const cursor = el("span", "cursor");
    term.appendChild(cursor);
    const write = (cls, text) => {
      const span = el("span", cls, text);
      term.insertBefore(span, cursor);
      term.scrollTop = term.scrollHeight;
      return span;
    };
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    (async () => {
      for (const st of steps) {
        if (token !== replay.token) return;
        await sleep((st.gap * 1000) / replay.speed);
        if (st.kind === "cmd") {
          write("p", prompt());
          followCd(st.text);
          const span = write("c", "");
          for (const ch of st.text) {
            if (token !== replay.token) return;
            span.textContent += ch;
            term.scrollTop = term.scrollHeight;
            await sleep((18 + Math.random() * 30) / replay.speed);
          }
          write("c", "\n");
        } else if (st.kind === "out") {
          write("o", st.text.endsWith("\n") ? st.text : st.text + "\n");
        } else {
          write(st.kind === "dl" || st.kind === "bait" ? st.kind : "sys", st.text);
        }
      }
    })();
  }

  // ------------------------------------------------------------ QR
  function showQR() {
    const url = state.config.public_url || `${location.origin}${BASE}`;
    const qr = window.qrcode(0, "M");
    qr.addData(url);
    qr.make();
    const n = qr.getModuleCount();
    const canvas = $("#qr-canvas");
    const size = 280, cell = Math.floor(size / n), off = Math.floor((size - cell * n) / 2);
    const g = canvas.getContext("2d");
    g.fillStyle = "#fff";
    g.fillRect(0, 0, size, size);
    g.fillStyle = "#08090a";
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) g.fillRect(off + c * cell, off + r * cell, cell, cell);
    $("#qr-url").textContent = url;
    $("#qr").showModal();
  }

  // ------------------------------------------------------------ sonido encendido al entrar
  // Los navegadores no dejan sonar audio hasta que la persona toca la página. Si el navegador ya lo
  // permite, suena de inmediato; si no, arranca solo con el primer clic, tecla o toque en cualquier lado.
  function autoStartSound() {
    const btn = $("#btn-sound");
    const turnOn = async () => {
      if (sound.enabled) return;
      await sound.start();
      btn.setAttribute("aria-pressed", "true");
      $("#sound-label").textContent = "Sonido activo";
    };
    let allowed = false;
    try {
      const probe = new (window.AudioContext || window.webkitAudioContext)();
      allowed = probe.state === "running";
      probe.close();
    } catch { /* sin Web Audio */ }
    if (allowed) { turnOn(); return; }
    $("#sound-label").textContent = "Sonido: toca la página";
    const kinds = ["pointerdown", "keydown", "touchstart"];
    const once = (e) => {
      kinds.forEach((k) => window.removeEventListener(k, once, true));
      if (e.target instanceof Element && e.target.closest("#btn-sound")) return;   // el botón lo maneja él
      turnOn();
    };
    kinds.forEach((k) => window.addEventListener(k, once, true));
  }

  // ------------------------------------------------------------ init
  function bindUI() {
    $("#btn-sound").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      if (sound.enabled) {
        sound.stop();
        btn.setAttribute("aria-pressed", "false");
        $("#sound-label").textContent = "Activar sonido";
      } else {
        await sound.start();
        btn.setAttribute("aria-pressed", "true");
        $("#sound-label").textContent = "Sonido activo";
      }
    });
    autoStartSound();
    $("#btn-qr").addEventListener("click", showQR);
    document.querySelectorAll("dialog [data-close]").forEach((b) => b.addEventListener("click", () => b.closest("dialog").close()));
    document.querySelectorAll("dialog").forEach((d) => d.addEventListener("click", (e) => { if (e.target === d) d.close(); }));
    $("#replay").addEventListener("close", () => { replay.token++; });
    document.querySelectorAll(".seg button").forEach((b) => b.addEventListener("click", () => {
      document.querySelectorAll(".seg button").forEach((x) => x.classList.toggle("on", x === b));
      replay.speed = Number(b.dataset.speed) || 1;
    }));
    $("#rp-restart").addEventListener("click", playReplay);
    $("#latest").addEventListener("click", focusLatest);
    setupSessionFilters();
    setupMapMode();
  }

  async function init() {
    bindUI();
    try {
      const res = await fetch(BASE + "api/config");
      if (res.ok) state.config = { ...state.config, ...(await res.json()) };
    } catch { /* usa valores por defecto */ }
    $("#server-label").textContent = `${state.config.hostname} · ${state.config.label}`;
    $("#hero-region").textContent = state.config.label.split("·")[0].trim() || "Azure";
    initMap();
    await refreshStats();
    refreshFamilies();
    refreshHeatmap();
    setInterval(() => { refreshFamilies(); refreshHeatmap(); }, 60000);
    scheduleStats(10000);
    connectWS();
  }

  init();
})();
