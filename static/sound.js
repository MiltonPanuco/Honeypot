/* Sonificación de ataques con Web Audio API pura.
 * - Escala pentatónica menor en dos octavas; el país define la nota (hash del código).
 * - El tipo de evento define el instrumento.
 * - Pad ambiental cuya intensidad sube con los ataques por minuto.
 * - Reverb con ConvolverNode (impulso de ruido) y throttle de ~8 notas/s.
 */
(function () {
  "use strict";

  // Escalas según el nivel de amenaza (todas en La):
  //  calma  → pentatónica menor (A C D E G), luminosa y "segura"
  //  tensión → frigia (A Bb C D E F G): el semitono Bb le da un aire oscuro, de película de suspenso
  //  pavor  → disminuida (A C Eb F#) y una octava más abajo: sin centro, inquietante
  const SCALES = {
    calm: [220.0, 261.63, 293.66, 329.63, 392.0, 440.0, 523.25, 587.33, 659.25, 783.99],
    tense: [220.0, 233.08, 261.63, 293.66, 329.63, 349.23, 392.0, 440.0, 466.16, 523.25],
    dread: [110.0, 130.81, 155.56, 185.0, 220.0, 261.63, 311.13, 369.99, 440.0, 523.25],
  };
  const SCALE = SCALES.calm;
  const MAX_PER_SEC = 8;

  class Sonifier {
    constructor() {
      this.ctx = null;
      this.enabled = false;
      this.tokens = MAX_PER_SEC;
      this.lastRefill = 0;
      this.pad = null;
      this.dread = null;
      this.threat = 0;          // 0 = calma … 1 = ataque fuerte en curso
      this.intensity = 0;
    }

    _scale() {
      if (this.threat >= 0.7) return SCALES.dread;
      if (this.threat >= 0.35) return SCALES.tense;
      return SCALES.calm;
    }

    /** Debe llamarse desde un gesto del usuario (clic). */
    async start() {
      if (!this.ctx) this._build();
      if (this.ctx.state === "suspended") await this.ctx.resume();
      this.enabled = true;
      this.master.gain.setTargetAtTime(0.9, this.ctx.currentTime, 0.3);
      this.play({ type: "login", cc: "MX" });   // acorde de bienvenida
    }

    stop() {
      if (!this.ctx) return;
      this.enabled = false;
      this.master.gain.setTargetAtTime(0, this.ctx.currentTime, 0.2);
    }

    _build() {
      const AC = window.AudioContext || window.webkitAudioContext;
      const ctx = (this.ctx = new AC());
      this.master = ctx.createGain();
      this.master.gain.value = 0;
      const comp = ctx.createDynamicsCompressor();
      comp.threshold.value = -18;
      comp.ratio.value = 4;
      this.master.connect(comp).connect(ctx.destination);

      // Bus seco + bus de reverb.
      this.dry = ctx.createGain();
      this.dry.gain.value = 0.8;
      this.dry.connect(this.master);
      this.reverb = ctx.createConvolver();
      this.reverb.buffer = this._impulse(3.2, 2.6);
      this.wet = ctx.createGain();
      this.wet.gain.value = 0.45;
      this.reverb.connect(this.wet).connect(this.master);

      this._buildPad();
      this._buildDread();
    }

    /** Respuesta al impulso: ruido estéreo con caída exponencial. */
    _impulse(seconds, decay) {
      const rate = this.ctx.sampleRate;
      const len = Math.floor(rate * seconds);
      const buf = this.ctx.createBuffer(2, len, rate);
      for (let ch = 0; ch < 2; ch++) {
        const d = buf.getChannelData(ch);
        for (let i = 0; i < len; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / len, decay);
      }
      return buf;
    }

    _buildPad() {
      const ctx = this.ctx;
      const out = ctx.createGain();
      out.gain.value = 0.015;
      const filter = ctx.createBiquadFilter();
      filter.type = "lowpass";
      filter.frequency.value = 400;
      filter.Q.value = 0.7;
      filter.connect(out);
      out.connect(this.dry);
      out.connect(this.reverb);
      // A2 + E3 + A3 ligeramente desafinados → colchón suave.
      [[110, -6], [110, 6], [164.81, -4], [220, 3]].forEach(([f, det]) => {
        const o = ctx.createOscillator();
        o.type = "sawtooth";
        o.frequency.value = f;
        o.detune.value = det;
        const g = ctx.createGain();
        g.gain.value = 0.25;
        o.connect(g).connect(filter);
        o.start();
      });
      // LFO lento en el filtro para que "respire".
      const lfo = ctx.createOscillator();
      const lfoGain = ctx.createGain();
      lfo.frequency.value = 0.07;
      lfoGain.gain.value = 120;
      lfo.connect(lfoGain).connect(filter.frequency);
      lfo.start();
      this.pad = { out, filter };
    }

    /** Capa de "pavor": dron grave con un tritono (el "intervalo del diablo") y un rumor de fondo.
     *  Arranca en silencio; setThreat() la va subiendo. */
    _buildDread() {
      const ctx = this.ctx;
      const out = ctx.createGain();
      out.gain.value = 0;
      const lp = ctx.createBiquadFilter();
      lp.type = "lowpass";
      lp.frequency.value = 220;
      lp.Q.value = 6;
      lp.connect(out);
      out.connect(this.dry);
      out.connect(this.reverb);
      // A1 + D#2 (tritono) + sub-grave, ligeramente desafinados para que "batan"
      [[55, "sawtooth", 0.35, -8], [77.78, "sawtooth", 0.25, 7], [41.2, "sine", 0.6, 0], [110.4, "triangle", 0.12, 0]]
        .forEach(([f, type, g, det]) => {
          const o = ctx.createOscillator();
          o.type = type; o.frequency.value = f; o.detune.value = det;
          const gn = ctx.createGain(); gn.gain.value = g;
          o.connect(gn).connect(lp); o.start();
        });
      // Respiración lenta e irregular del filtro
      const lfo = ctx.createOscillator(), lfoG = ctx.createGain();
      lfo.frequency.value = 0.11; lfoG.gain.value = 90;
      lfo.connect(lfoG).connect(lp.frequency); lfo.start();
      // Rumor: ruido filtrado muy grave
      const len = ctx.sampleRate * 2, buf = ctx.createBuffer(1, len, ctx.sampleRate), d = buf.getChannelData(0);
      for (let i = 0; i < len; i++) d[i] = Math.random() * 2 - 1;
      const noise = ctx.createBufferSource(); noise.buffer = buf; noise.loop = true;
      const nlp = ctx.createBiquadFilter(); nlp.type = "lowpass"; nlp.frequency.value = 95;
      const ng = ctx.createGain(); ng.gain.value = 0;
      noise.connect(nlp).connect(ng); ng.connect(this.dry); ng.connect(this.reverb); noise.start();
      this.dread = { out, lp, noise: ng };
    }

    /** Ajusta el pad según eventos por minuto (0 → calma, 60+ → tensión). */
    setIntensity(perMinute) {
      if (!this.ctx || !this.pad) return;
      this.intensity = Math.min(1, perMinute / 60);
      this._applyMood();
    }

    /** Nivel de amenaza 0..1 (lo calcula app.js con lo que está pasando ahora). Más alto = más tenebroso. */
    setThreat(level) {
      this.threat = Math.max(0, Math.min(1, level));
      this._applyMood();
    }

    _applyMood() {
      if (!this.ctx || !this.pad) return;
      const t = this.ctx.currentTime, x = this.intensity, k = this.threat;
      // El pad luminoso se apaga y se oscurece conforme sube la amenaza.
      this.pad.out.gain.setTargetAtTime((0.015 + x * 0.09) * (1 - 0.55 * k), t, 2.5);
      this.pad.filter.frequency.setTargetAtTime((380 + x * 1800) * (1 - 0.65 * k), t, 2.5);
      // Entra el dron con tritono y el rumor; más reverb = más "cueva".
      if (this.dread) {
        this.dread.out.gain.setTargetAtTime(k * k * 0.16, t, 3);
        this.dread.noise.gain.setTargetAtTime(k * 0.05, t, 3);
        this.dread.lp.frequency.setTargetAtTime(160 + k * 260, t, 3);
      }
      this.wet.gain.setTargetAtTime(0.45 + k * 0.4, t, 3);
    }

    _allow() {
      const now = performance.now();
      this.tokens = Math.min(MAX_PER_SEC, this.tokens + ((now - this.lastRefill) / 1000) * MAX_PER_SEC);
      this.lastRefill = now;
      if (this.tokens < 1) return false;
      this.tokens -= 1;
      return true;
    }

    static noteIndex(cc) {
      const s = String(cc || "XX");
      let h = 0;
      for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
      return h % SCALE.length;
    }

    /** ev: { type, cc, data, historical } */
    play(ev) {
      if (!this.enabled || !this.ctx || ev.historical) return;
      if (ev.type === "output" || ev.type === "ping") return;
      if (!this._allow()) return;
      const scale = this._scale();
      const idx = Sonifier.noteIndex(ev.cc) % scale.length;
      const f = scale[idx];
      const t = this.ctx.currentTime + 0.01;
      switch (ev.type) {
        case "connect": return this._pluck(f * 2, t);
        case "auth":
          return ev.data && ev.data.success ? this._pluck(f * 2, t) : this._tri(f * 2, t);
        case "login": return this._chord(idx, t);
        case "command": return this._blip(f * 2, t);
        case "download": return this._alarm(f / 2, t);
        case "bait": return this._bell(f * 4, t);            // cayó en el cebo: campanita aguda
        case "session_end":
          if (ev.data && ev.data.tipo === "humano") return this._bell(f * 2, t);
          return;
      }
    }

    _voice(type, freq, t, { attack = 0.005, decay = 0.6, gain = 0.2, wet = 0.5, filter = null } = {}) {
      const ctx = this.ctx;
      const o = ctx.createOscillator();
      o.type = type;
      o.frequency.value = freq;
      const g = ctx.createGain();
      g.gain.setValueAtTime(0.0001, t);
      g.gain.exponentialRampToValueAtTime(gain, t + attack);
      g.gain.exponentialRampToValueAtTime(0.0001, t + attack + decay);
      let node = o;
      if (filter) { node.connect(filter); node = filter; }
      node.connect(g);
      g.connect(this.dry);
      if (wet > 0) {
        const s = ctx.createGain();
        s.gain.value = wet;
        g.connect(s).connect(this.reverb);
      }
      o.start(t);
      o.stop(t + attack + decay + 0.05);
      return o;
    }

    // connect → pluck suave senoidal
    _pluck(f, t) { this._voice("sine", f, t, { decay: 0.7, gain: 0.12, wet: 0.6 }); }

    // auth fallido → triangular corta
    _tri(f, t) { this._voice("triangle", f, t, { decay: 0.14, gain: 0.1, wet: 0.3 }); }

    // login exitoso → acorde de 3 notas de la escala
    _chord(idx, t) {
      const scale = this._scale();
      [0, 2, 4].forEach((step, i) => {
        const f = scale[(idx + step) % scale.length] * (idx + step >= scale.length ? 2 : 1);
        this._voice("triangle", f, t + i * 0.03, { attack: 0.02, decay: 1.6, gain: 0.1, wet: 0.7 });
      });
    }

    // comando → cuadrada muy corta con pasa-bajas
    _blip(f, t) {
      const lp = this.ctx.createBiquadFilter();
      lp.type = "lowpass";
      lp.frequency.value = 1400;
      this._voice("square", f, t, { decay: 0.06, gain: 0.07, wet: 0.25, filter: lp });
    }

    // descarga → bajo de sierra con barrido de filtro (alarma)
    _alarm(f, t) {
      const lp = this.ctx.createBiquadFilter();
      lp.type = "lowpass";
      lp.Q.value = 12;
      lp.frequency.setValueAtTime(180, t);
      lp.frequency.exponentialRampToValueAtTime(3200, t + 0.35);
      lp.frequency.exponentialRampToValueAtTime(160, t + 0.9);
      this._voice("sawtooth", f, t, { attack: 0.01, decay: 1.0, gain: 0.22, wet: 0.35, filter: lp });
      this._voice("sawtooth", f * 1.01, t + 0.12, { attack: 0.01, decay: 0.8, gain: 0.08, wet: 0.2 });
    }

    // sesión humana → campana (parciales inarmónicos)
    _bell(f, t) {
      [[1, 0.14, 2.8], [2.76, 0.06, 1.8], [5.4, 0.035, 1.1], [8.93, 0.02, 0.7]].forEach(([r, g, d]) =>
        this._voice("sine", f * r, t, { attack: 0.002, decay: d, gain: g, wet: 0.8 })
      );
    }
  }

  window.Sonifier = Sonifier;
})();
