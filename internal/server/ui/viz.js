// Visual building blocks: sparklines, the risk gauge, the service donut,
// the scan trend and the sonar.
"use strict";

window.Viz = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const TAU = Math.PI * 2;
  const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const SEV = { critical: "#ff4d6d", high: "#ff8c42", medium: "#ffd166", low: "#60a5fa", info: "#64748b" };
  let gid = 0;

  function svg(tag, attrs = {}, parent) {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (parent) parent.appendChild(el);
    return el;
  }

  function gradient(defs, stops) {
    const id = "g" + (++gid);
    const g = svg("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 }, defs);
    for (const [off, color, op = 1] of stops) svg("stop", { offset: off, "stop-color": color, "stop-opacity": op }, g);
    return `url(#${id})`;
  }

  function sparkline(el, values, color, bars) {
    el.replaceChildren();
    const w = 120, h = 40;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    el.setAttribute("preserveAspectRatio", "none");
    if (!values.length) return;
    const max = Math.max(1, ...values);
    if (bars) {
      const bw = w / Math.max(values.length, 8);
      values.forEach((v, i) => {
        const bh = Math.max(2, (v / max) * (h - 6));
        svg("rect", { x: i * bw + bw * 0.2, y: h - bh, width: bw * 0.6, height: bh, rx: 1.5, fill: color, opacity: 0.35 + 0.65 * (v / max) }, el);
      });
      return;
    }
    const defs = svg("defs", {}, el);
    const step = values.length > 1 ? w / (values.length - 1) : w;
    const pts = values.map((v, i) => [i * step, h - 3 - (v / max) * (h - 8)]);
    const line = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join("");
    svg("path", { d: `${line}L${w} ${h}L0 ${h}Z`, fill: gradient(defs, [[0, color, 0.32], [1, color, 0]]) }, el);
    svg("path", { d: line, fill: "none", stroke: color, "stroke-width": 1.5, "vector-effect": "non-scaling-stroke" }, el);
  }

  function gauge(el, value) {
    el.replaceChildren();
    el.setAttribute("viewBox", "0 0 150 150");
    const c = 75, r = 60;
    const color = value >= 60 ? SEV.critical : value >= 35 ? SEV.high : value >= 15 ? SEV.medium : "#22d3ee";
    for (let i = 0; i < 48; i++) {
      const a = (i / 48) * TAU - Math.PI / 2, on = i / 48 < value / 100;
      svg("line", { x1: c + (r - 6) * Math.cos(a), y1: c + (r - 6) * Math.sin(a), x2: c + (r + 6) * Math.cos(a), y2: c + (r + 6) * Math.sin(a),
        stroke: on ? color : "rgba(125,211,252,.12)", "stroke-width": 3.2, "stroke-linecap": "round", opacity: on ? 0.5 + 0.5 * (i / 48) : 1 }, el);
    }
    svg("text", { x: c, y: c + 10, "text-anchor": "middle", class: "num" }, el).textContent = value;
    svg("text", { x: c, y: c + 28, "text-anchor": "middle", class: "cap" }, el).textContent = "RISK";
    return color;
  }

  function donut(el, parts) {
    el.replaceChildren();
    el.setAttribute("viewBox", "0 0 140 140");
    const total = parts.reduce((a, p) => a + p.value, 0) || 1;
    const c = 70, r = 52;
    let a0 = -Math.PI / 2;
    for (const p of parts) {
      const a1 = a0 + (p.value / total) * TAU;
      const large = a1 - a0 > Math.PI ? 1 : 0;
      svg("path", { d: `M${c + r * Math.cos(a0)} ${c + r * Math.sin(a0)}A${r} ${r} 0 ${large} 1 ${c + r * Math.cos(a1 - 0.02)} ${c + r * Math.sin(a1 - 0.02)}`, fill: "none", stroke: p.color, "stroke-width": 15 }, el);
      a0 = a1;
    }
    svg("text", { x: c, y: c + 4, "text-anchor": "middle", fill: "#e2f3f8", "font-size": 22, "font-weight": 700, "font-family": "Consolas, monospace" }, el).textContent = total;
    svg("text", { x: c, y: c + 20, "text-anchor": "middle", fill: "#6a8792", "font-size": 9, "letter-spacing": 2 }, el).textContent = "OPEN";
  }

  // trend draws open ports as bars and the risk score as a line.
  function trend(el, points, tip) {
    el.replaceChildren();
    const w = el.clientWidth || 800, h = el.clientHeight || 210;
    el.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const pad = { l: 34, r: 34, t: 12, b: 24 };
    if (!points.length) return;
    const iw = w - pad.l - pad.r, ih = h - pad.t - pad.b;
    const omax = Math.max(4, ...points.map(p => p.open));
    const bw = iw / points.length;
    const yScore = v => pad.t + ih - (v / 100) * ih;
    for (let k = 0; k <= 4; k++) {
      const y = pad.t + (k / 4) * ih;
      svg("line", { x1: pad.l, x2: w - pad.r, y1: y, y2: y, class: "gridline" }, el);
      svg("text", { x: w - pad.r + 6, y: y + 3, class: "axis" }, el).textContent = 100 - k * 25;
      svg("text", { x: pad.l - 6, y: y + 3, "text-anchor": "end", class: "axis" }, el).textContent = Math.round(omax * (1 - k / 4));
    }
    points.forEach((p, i) => {
      const bh = (p.open / omax) * ih;
      const g = svg("g", {}, el);
      svg("rect", { x: pad.l + i * bw + bw * 0.18, y: pad.t + ih - bh, width: bw * 0.64, height: bh, rx: 3, fill: "#22d3ee", opacity: 0.32 }, g);
      const hit = svg("rect", { x: pad.l + i * bw, y: pad.t, width: bw, height: ih, fill: "transparent" }, g);
      hit.addEventListener("mousemove", ev => tip?.show(ev, `<b>scan #${p.id}</b><br><span class="muted">open</span> ${p.open} &nbsp;<span class="muted">risk</span> ${p.score} &nbsp;<span class="muted">changes</span> ${p.changes}`));
      hit.addEventListener("mouseleave", () => tip?.hide());
    });
    const pts = points.map((p, i) => [pad.l + i * bw + bw / 2, yScore(p.score)]);
    svg("path", { d: pts.map((p, i) => (i ? "L" : "M") + p.join(" ")).join(""), fill: "none", stroke: "#ff8c42", "stroke-width": 2 }, el);
    pts.forEach(p => svg("circle", { cx: p[0], cy: p[1], r: 3, fill: "#ff8c42" }, el));
    const step = Math.ceil(points.length / 8);
    points.forEach((p, i) => {
      if (i % step === 0) svg("text", { x: pad.l + i * bw + bw / 2, y: h - 6, "text-anchor": "middle", class: "axis" }, el).textContent = "#" + p.id;
    });
  }

  // ---------- sonar ----------
  // Ports are spokes around the dial, hosts are rings. The sweep follows
  // scan progress while a scan runs and idles round otherwise; blips glow
  // as it passes and fade like a phosphor screen.
  class Sonar {
    constructor(canvas, { tip, onSelect, labels = true } = {}) {
      this.cv = canvas;
      this.g = canvas.getContext("2d");
      this.tip = tip;
      this.onSelect = onSelect;
      this.labels = labels;
      this.blips = [];
      this.hosts = [];
      this.sweep = -Math.PI / 2;
      this.live = { running: false, done: 0, total: 1 };
      this.hover = null;
      this.raf = 0;
      this.last = performance.now();
      this.ro = new ResizeObserver(() => this.resize());
      this.ro.observe(canvas);
      canvas.addEventListener("mousemove", e => this.move(e));
      canvas.addEventListener("mouseleave", () => { this.hover = null; tip?.hide(); if (reduced()) this.paint(); });
      canvas.addEventListener("click", () => this.hover && this.onSelect?.(this.hover));
    }

    // set takes the open ports to show; each is {host, port, label, sev}.
    set(ports) {
      const hosts = [...new Set(ports.map(p => p.host))].sort();
      const spokes = [...new Set(ports.map(p => p.port))].sort((a, b) => a - b);
      this.hosts = hosts;
      const old = new Map(this.blips.map(b => [b.host + ":" + b.port, b]));
      this.blips = ports.map(p => {
        const prev = old.get(p.host + ":" + p.port);
        return { ...p, spoke: spokes.indexOf(p.port), n: spokes.length, ring: hosts.indexOf(p.host), glow: prev ? prev.glow : 1, flash: prev ? prev.flash : 0 };
      });
      this.paintIfStatic();
    }

    add(p) {
      const exists = this.blips.find(b => b.host === p.host && b.port === p.port);
      if (exists) { exists.flash = 1; Object.assign(exists, p); return; }
      this.set([...this.blips, p]);
      const b = this.blips.find(x => x.host === p.host && x.port === p.port);
      if (b) b.flash = 1;
    }

    progress(live) { this.live = live; this.paintIfStatic(); }

    resize() {
      const dpr = window.devicePixelRatio || 1;
      const r = this.cv.getBoundingClientRect();
      this.w = r.width; this.h = r.height;
      this.cv.width = Math.round(r.width * dpr);
      this.cv.height = Math.round(r.height * dpr);
      this.g.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.paint();
    }

    pos(b) {
      const cx = this.w / 2, cy = this.h / 2, R = Math.min(this.w, this.h) / 2 - 30;
      const a = (b.spoke / Math.max(1, b.n)) * TAU - Math.PI / 2;
      const nh = Math.max(1, this.hosts.length);
      const rr = R * (nh === 1 ? 0.7 : 0.34 + (0.6 * (b.ring + 1)) / nh);
      return { x: cx + rr * Math.cos(a), y: cy + rr * Math.sin(a), a, rr };
    }

    start() {
      if (reduced()) { this.paint(); return; }
      const frame = now => {
        const dt = Math.min(0.05, (now - this.last) / 1000);
        this.last = now;
        if (this.live.running && this.live.total) {
          const target = (this.live.done / this.live.total) * TAU - Math.PI / 2;
          this.sweep += (target - this.sweep) * Math.min(1, dt * 6);
        } else {
          this.sweep += dt * (TAU / 6);
          if (this.sweep > 1.5 * Math.PI) this.sweep -= TAU;
        }
        for (const b of this.blips) {
          const behind = ((((this.sweep - this.pos(b).a) % TAU) + TAU) % TAU);
          if (behind < 0.12) b.glow = 1;
          b.glow = Math.max(0.35, b.glow - dt * 0.35);
          if (b.flash) b.flash = Math.max(0, b.flash - dt * 0.8);
        }
        this.paint();
        this.raf = requestAnimationFrame(frame);
      };
      this.raf = requestAnimationFrame(frame);
    }

    stop() { cancelAnimationFrame(this.raf); this.ro.disconnect(); }

    paintIfStatic() {
      if (!reduced()) return;
      if (this.live.running && this.live.total) this.sweep = (this.live.done / this.live.total) * TAU - Math.PI / 2;
      for (const b of this.blips) b.glow = 1;
      this.paint();
    }

    paint() {
      const g = this.g, w = this.w, h = this.h;
      if (!w) return;
      const cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 30;
      g.clearRect(0, 0, w, h);
      const bg = g.createRadialGradient(cx, cy, 0, cx, cy, R);
      bg.addColorStop(0, "rgba(34,211,238,.10)");
      bg.addColorStop(1, "rgba(34,211,238,.01)");
      g.fillStyle = bg;
      g.beginPath(); g.arc(cx, cy, R, 0, TAU); g.fill();

      g.strokeStyle = "rgba(125,211,252,.14)";
      g.lineWidth = 1;
      for (let k = 1; k <= 4; k++) { g.beginPath(); g.arc(cx, cy, (R * k) / 4, 0, TAU); g.stroke(); }
      g.beginPath(); g.moveTo(cx - R, cy); g.lineTo(cx + R, cy); g.moveTo(cx, cy - R); g.lineTo(cx, cy + R); g.stroke();
      for (let d = 0; d < 360; d += 5) {
        const a = (d / 360) * TAU, l = d % 30 ? 5 : 10;
        g.beginPath(); g.moveTo(cx + R * Math.cos(a), cy + R * Math.sin(a)); g.lineTo(cx + (R + l) * Math.cos(a), cy + (R + l) * Math.sin(a)); g.stroke();
      }
      g.font = "10px Consolas, monospace";
      g.fillStyle = "rgba(125,211,252,.45)";
      g.textAlign = "center";
      this.hosts.forEach((hst, i) => {
        const nh = this.hosts.length;
        const rr = R * (nh === 1 ? 0.7 : 0.34 + (0.6 * (i + 1)) / nh);
        g.setLineDash([2, 5]);
        g.strokeStyle = "rgba(34,211,238,.28)";
        g.beginPath(); g.arc(cx, cy, rr, 0, TAU); g.stroke();
        g.setLineDash([]);
        g.fillText(hst, cx, cy - rr + 16);
      });

      // sweep wedge
      const wedge = 0.9;
      const grad = g.createConicGradient ? g.createConicGradient(this.sweep - wedge, cx, cy) : null;
      if (grad) {
        grad.addColorStop(0, "rgba(34,211,238,0)");
        grad.addColorStop(wedge / TAU, "rgba(34,211,238,.32)");
        grad.addColorStop(wedge / TAU + 0.0001, "rgba(34,211,238,0)");
        g.fillStyle = grad;
        g.beginPath(); g.moveTo(cx, cy); g.arc(cx, cy, R, this.sweep - wedge, this.sweep); g.closePath(); g.fill();
      }
      g.strokeStyle = this.live.running ? "rgba(255,140,66,.95)" : "rgba(165,243,252,.9)";
      g.lineWidth = 2;
      g.beginPath(); g.moveTo(cx, cy); g.lineTo(cx + R * Math.cos(this.sweep), cy + R * Math.sin(this.sweep)); g.stroke();

      if (this.live.running && this.live.total) {
        g.fillStyle = "#ff8c42";
        g.font = "600 12px Consolas, monospace";
        g.fillText(`${Math.round((this.live.done / this.live.total) * 100)}%`, cx, cy + 4);
      } else {
        g.fillStyle = "rgba(165,243,252,.8)";
        g.beginPath(); g.arc(cx, cy, 3, 0, TAU); g.fill();
      }

      for (const b of this.blips) {
        const p = this.pos(b);
        const col = SEV[b.sev] || "#22d3ee";
        const hot = b === this.hover;
        g.strokeStyle = "rgba(125,211,252,.10)";
        g.lineWidth = 1;
        g.beginPath(); g.moveTo(cx, cy); g.lineTo(p.x, p.y); g.stroke();
        if (b.flash) {
          g.strokeStyle = hexA(col, b.flash);
          g.beginPath(); g.arc(p.x, p.y, 8 + 26 * (1 - b.flash), 0, TAU); g.stroke();
        }
        g.shadowColor = col;
        g.shadowBlur = 18 * b.glow;
        g.fillStyle = hexA(col, 0.35 + 0.65 * b.glow);
        g.beginPath(); g.arc(p.x, p.y, hot ? 8 : 6, 0, TAU); g.fill();
        g.shadowBlur = 0;
        if (this.labels) {
          const out = p.rr + 16;
          const lx = cx + out * Math.cos(p.a), ly = cy + out * Math.sin(p.a);
          g.textAlign = Math.cos(p.a) > 0.2 ? "left" : Math.cos(p.a) < -0.2 ? "right" : "center";
          g.font = "600 11px Consolas, monospace";
          g.fillStyle = hot ? "#ffffff" : hexA("#e2f3f8", 0.55 + 0.45 * b.glow);
          g.fillText(String(b.port), lx, ly);
          g.font = "10px Consolas, monospace";
          g.fillStyle = hexA("#a7c3cc", 0.5 + 0.5 * b.glow);
          g.fillText(b.label, lx, ly + 12);
        }
      }
      if (!this.blips.length) {
        g.fillStyle = "#6a8792";
        g.font = "13px system-ui";
        g.textAlign = "center";
        g.fillText(this.live.running ? "listening…" : "no open ports yet", cx, cy + 36);
      }
    }

    move(e) {
      const r = this.cv.getBoundingClientRect();
      const x = e.clientX - r.left, y = e.clientY - r.top;
      let best = null, bd = 16;
      for (const b of this.blips) {
        const p = this.pos(b), d = Math.hypot(p.x - x, p.y - y);
        if (d < bd) { best = b; bd = d; }
      }
      this.hover = best;
      this.cv.style.cursor = best ? "pointer" : "default";
      if (best) this.tip?.show(e, `<b>${best.host}:${best.port}</b><br>${best.label}${best.sev ? `<br><span class="muted">worst finding</span> ${best.sev}` : ""}`);
      else this.tip?.hide();
      if (reduced()) this.paint();
    }
  }

  function hexA(hex, a) {
    const n = parseInt(hex.slice(1), 16);
    return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${Math.max(0, Math.min(1, a)).toFixed(3)})`;
  }

  return { SEV, sparkline, gauge, donut, trend, Sonar };
})();
