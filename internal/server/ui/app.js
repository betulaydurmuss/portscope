// Panel controller: data loading, live stream, hash routing and pages.
"use strict";

(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const SEV = Viz.SEV;
  const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
  const SVC_COLORS = ["#22d3ee", "#ff8c42", "#a5f3fc", "#ffd166", "#60a5fa", "#ff4d6d", "#34d399", "#c084fc", "#64748b"];

  const token = (() => {
    const q = new URLSearchParams(location.search).get("token");
    try {
      if (q) sessionStorage.setItem("portscope.token", q);
      return q || sessionStorage.getItem("portscope.token") || "";
    } catch {
      return q || "";
    }
  })();

  const state = { meta: null, summary: null, scans: [], live: null, rules: null, feed: [] };

  // ---------- helpers ----------
  async function api(path, init = {}) {
    const u = new URL(path, location.origin);
    if (token) u.searchParams.set("token", token);
    const r = await fetch(u, { ...init, headers: { Accept: "application/json", ...(init.headers || {}) } });
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    return r.json();
  }

  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const n = v => Number(v || 0).toLocaleString("en-US");
  const when = t => new Date(t).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const clock = t => new Date(t).toLocaleTimeString("en-GB");
  const dur = (a, b) => `${((new Date(b) - new Date(a)) / 1000).toFixed(1)}s`;
  const label = m => (m.product && m.version ? `${m.product} ${m.version}` : m.product || m.service);
  const sev = s => `<span class="sev" data-c="${SEV[s] || SEV.info}">${esc(s)}</span>`;
  const portLink = (h, p) => `#/port/${encodeURIComponent(h)}/${p}`;

  function hydrate(root) {
    $$("[data-c]", root).forEach(el => el.style.setProperty("--c", el.dataset.c));
    $$("[data-w]", root).forEach(el => { el.style.width = el.dataset.w; });
    return root;
  }

  function empty(title, text) {
    return `<div class="empty">
      <svg viewBox="0 0 90 90" fill="none"><circle cx="45" cy="45" r="40" stroke="#22d3ee" stroke-opacity=".3"/><circle cx="45" cy="45" r="24" stroke="#22d3ee" stroke-opacity=".2"/>
      <path d="M45 45L74 26" stroke="#a5f3fc" stroke-opacity=".7" stroke-width="2" stroke-linecap="round"/><circle cx="45" cy="45" r="3" fill="#a5f3fc"/></svg>
      <b>${esc(title)}</b><span>${esc(text)}</span></div>`;
  }

  // worst finding per host:port in the latest scan
  function worstMap() {
    const m = new Map();
    for (const f of state.summary?.last?.findings || []) {
      const k = `${f.host}:${f.port}`;
      if (!m.has(k) || SEV_ORDER.indexOf(f.severity) < SEV_ORDER.indexOf(m.get(k))) m.set(k, f.severity);
    }
    return m;
  }

  function sonarPorts() {
    const worst = worstMap();
    return (state.summary?.last?.open || []).map(r => ({ host: r.host, port: r.port, label: label(r.match), sev: worst.get(`${r.host}:${r.port}`) || "" }));
  }

  // ---------- tooltip & toasts ----------
  const tip = {
    el: $("#tip"),
    show(ev, html) {
      this.el.innerHTML = html;
      this.el.classList.add("on");
      const r = this.el.getBoundingClientRect();
      let x = ev.clientX + 14, y = ev.clientY + 14;
      if (x + r.width > innerWidth - 8) x = ev.clientX - r.width - 14;
      if (y + r.height > innerHeight - 8) y = ev.clientY - r.height - 14;
      this.el.style.left = x + "px";
      this.el.style.top = y + "px";
    },
    hide() { this.el.classList.remove("on"); },
  };

  function toast(title, text, color, href) {
    const stack = $("#toasts");
    const a = document.createElement("a");
    a.className = "toast";
    a.href = href || "#/changes";
    a.innerHTML = `<i class="stripe" data-c="${color}"></i><div><b>${esc(title)}</b><p>${esc(text)}</p></div>`;
    hydrate(a);
    stack.prepend(a);
    while (stack.children.length > 3) stack.lastChild.remove();
    setTimeout(() => { a.classList.add("out"); setTimeout(() => a.remove(), 400); }, 6500);
  }

  // ---------- chrome ----------
  function chrome() {
    const s = state.summary, l = state.live, m = state.meta;
    if (m) {
      $("#target-chip").textContent = `${m.targets.join(" ")} · ${m.mode === "demo" ? "demo lab" : "ports " + m.ports}`;
      $("#mode").textContent = `${m.mode} · every ${Math.round(m.interval / 1e9)}s · ${m.rate ? m.rate + "/s" : "no rate cap"}`;
    }
    if (s) {
      const urgent = (s.by_severity?.critical || 0) + (s.by_severity?.high || 0);
      $("#nav-findings").textContent = urgent;
      $("#nav-findings").hidden = !urgent;
    }
    if (l) {
      const pct = l.total ? Math.round((l.done / l.total) * 100) : 0;
      $("#prog-bar").style.width = (l.running ? pct : 100) + "%";
      $("#prog-text").textContent = l.running ? `scan #${l.id} · ${n(l.done)}/${n(l.total)} · ${l.open} open` : `last scan #${l.id || "-"} · ${l.open} open`;
      const live = $("#live");
      if (!live.classList.contains("off")) {
        live.className = l.running ? "live scan" : "live on";
        live.lastElementChild.textContent = l.running ? "scanning" : "idle";
      }
      $("#scan-now").disabled = l.running;
    }
  }

  // ---------- pages ----------
  const pages = {};
  let current = null;

  pages.overview = {
    title: "Overview",
    sub: "What answers on the network, what it says about itself, and what that exposes",
    render(view) {
      const s = state.summary, last = s.last;
      const by = s.by_severity || {};
      const smax = Math.max(1, ...SEV_ORDER.map(k => by[k] || 0));
      const top = (last?.findings || []).filter(f => f.severity !== "info").slice(0, 6);
      view.innerHTML = `
        <div class="grid g-hero">
          <div class="card"><div class="card-head"><h2>Sonar</h2><a class="hint" href="#/sonar">full view</a></div><div class="sonar-wrap"><canvas id="sonar"></canvas></div></div>
          <div class="grid">
            <div class="card"><div class="card-head"><h2>Exposure</h2><span class="hint">${last ? `scan #${last.id}, ${when(last.finished)}` : "no scan yet"}</span></div>
              <div class="gauge"><svg id="gauge"></svg><div class="sev-list">${SEV_ORDER.map(k => `
                <div class="sev-row"><span>${k}</span><div class="bar"><span data-c="${SEV[k]}" data-w="${((by[k] || 0) / smax) * 100}%"></span></div><b>${by[k] || 0}</b></div>`).join("")}</div></div>
            </div>
            <div class="card"><div class="card-head"><h2>Services</h2></div>
              <div class="donut-wrap"><svg id="svc"></svg><div class="legend">${(s.services || []).slice(0, 8).map((c, i) => `
                <div class="legend-item"><i data-c="${SVC_COLORS[i % SVC_COLORS.length]}"></i>${esc(c.name)}<b>${c.count}</b></div>`).join("")}</div></div>
            </div>
          </div>
        </div>
        <div class="grid g-kpi mt">
          ${kpi("Open ports", s.open, "#22d3ee", "k-open", last ? `${n(last.probed)} probed` : "-")}
          ${kpi("Findings", (last?.findings || []).length, "#ff8c42", "k-find", `${by.critical || 0} critical, ${by.high || 0} high`)}
          ${kpi("Hosts answering", s.hosts, "#a5f3fc", "", last ? `${last.targets.join(" ")}` : "-")}
          ${kpi("Scans", s.scans, "#60a5fa", "k-scans", last ? `last took ${dur(last.started, last.finished)}` : "-")}
        </div>
        <div class="grid g-2e mt">
          <div class="card"><div class="card-head"><h2>Worst findings</h2><a class="hint" href="#/findings">all findings</a></div>
            ${top.length ? top.map(f => fmini(f)).join("") : empty("Nothing exposed", "No finding above info level.")}</div>
          <div class="card"><div class="card-head"><h2>Live</h2><span class="hint">open ports as they are found</span></div><div class="feed" id="feed"></div></div>
        </div>`;
      hydrate(view);
      Viz.gauge($("#gauge"), s.score);
      Viz.donut($("#svc"), (s.services || []).map((c, i) => ({ value: c.count, color: SVC_COLORS[Math.min(i, 8) % SVC_COLORS.length] })));
      Viz.sparkline($("#k-open"), (s.trend || []).map(p => p.open), "#22d3ee");
      Viz.sparkline($("#k-find"), (s.trend || []).map(p => p.findings), "#ff8c42");
      Viz.sparkline($("#k-scans"), (s.trend || []).map(p => p.seconds), "#60a5fa", true);
      this.feed();
      return mountSonar($("#sonar"), this, false);
    },
    feed() {
      const el = $("#feed");
      if (!el) return;
      el.innerHTML = state.feed.length ? state.feed.slice(0, 12).map(feedRow).join("") : empty("Waiting for the next scan", "Open ports stream in here while a scan runs.");
      hydrate(el);
    },
    live(e) { if (e.type === "found" || e.type === "start") this.feed(); },
  };

  function kpi(lbl, value, c, id, delta) {
    return `<div class="card kpi"><div class="label"><i data-c="${c}"></i>${lbl}</div><div class="value">${n(value)}</div><div class="delta">${esc(delta)}</div>${id ? `<svg class="spark" id="${id}"></svg>` : ""}</div>`;
  }

  function fmini(f) {
    return `<a class="fmini" href="${portLink(f.host, f.port)}" data-c="${SEV[f.severity]}"><i class="stripe"></i>
      <div><div class="ttl">${esc(f.title)}</div><div class="meta">${esc(f.detail || f.service)}</div></div><span class="at">${esc(f.host)}:${f.port}</span></a>`;
  }

  function feedRow(r) {
    return `<div class="feed-row"><span class="t">${clock(r.at)}</span><span><b>${esc(r.host)}:${r.port}</b> ${esc(label(r.match))}</span><span class="svc">${esc(r.match.service)}</span></div>`;
  }

  // mountSonar wires a sonar to a page so live events reach it.
  function mountSonar(canvas, page, labels = true) {
    if (!canvas) return () => {};
    const s = new Viz.Sonar(canvas, { tip, labels, onSelect: b => { location.hash = portLink(b.host, b.port); } });
    s.resize();
    s.set(sonarPorts());
    if (state.live) s.progress(state.live);
    s.start();
    page.sonar = s;
    return () => { s.stop(); page.sonar = null; };
  }

  function sonarLive(page, e) {
    const s = page.sonar;
    if (!s) return;
    if (e.live) s.progress(e.live);
    if (e.type === "found") {
      const r = e.result;
      s.add({ host: r.host, port: r.port, label: label(r.match), sev: "" });
    }
  }

  pages.sonar = {
    title: "Sonar",
    sub: "Every open port as a blip: spokes are ports, rings are hosts, the sweep follows the scan",
    render(view) {
      const last = state.summary.last, l = state.live;
      view.innerHTML = `
        <div class="grid g-side">
          <div class="card"><div class="sonar-wrap sonar-big"><canvas id="sonar"></canvas></div></div>
          <div class="grid">
            <div class="card"><div class="card-head"><h2>Scan</h2><span class="hint" id="sstate"></span></div>
              <dl class="kv" id="skv"></dl></div>
            <div class="card"><div class="card-head"><h2>Found this scan</h2></div><div class="feed" id="feed"></div></div>
          </div>
        </div>`;
      this.panel();
      pages.overview.feed.call(this);
      return mountSonar($("#sonar"), this, true);
    },
    panel() {
      const l = state.live, last = state.summary.last, el = $("#skv");
      if (!el) return;
      $("#sstate").textContent = l?.running ? "running" : "idle";
      el.innerHTML = `
        <dt>scan</dt><dd>#${l?.id || "-"}</dd>
        <dt>progress</dt><dd>${l ? `${n(l.done)} / ${n(l.total)}` : "-"}</dd>
        <dt>open</dt><dd>${l?.open ?? "-"}</dd><dt>closed</dt><dd>${l?.closed ?? "-"}</dd><dt>filtered</dt><dd>${l?.filtered ?? "-"}</dd>
        <dt>targets</dt><dd>${esc(state.meta.targets.join(" "))}</dd>
        <dt>last finished</dt><dd>${last ? when(last.finished) : "-"}</dd>
        <dt>next scan</dt><dd>every ${Math.round(state.meta.interval / 1e9)}s</dd>`;
    },
    feed: pages.overview.feed,
    live(e) { sonarLive(this, e); this.panel(); if (e.type === "found" || e.type === "start") this.feed(); },
  };
  pages.overview.live = function (e) { sonarLive(this, e); if (e.type === "found" || e.type === "start") this.feed(); };

  pages.ports = {
    title: "Open ports",
    sub: "Everything that answered in the latest scan, with what it said",
    render(view) {
      const last = state.summary.last, worst = worstMap();
      const rows = last?.open || [];
      view.innerHTML = `<div class="card flush"><div class="scroll">${rows.length ? `<table class="tbl"><thead><tr><th>Address</th><th>Service</th><th>Software</th><th>Worst</th><th>Banner</th><th class="num">RTT</th></tr></thead><tbody>
        ${rows.map(r => {
          const w = worst.get(`${r.host}:${r.port}`);
          return `<tr class="click" data-href="${portLink(r.host, r.port)}"><td class="mono">${esc(r.host)}:<b>${r.port}</b></td><td><span class="svc">${esc(r.match.service)}</span></td>
            <td>${esc(label(r.match))}${r.match.auth ? ` <span class="dim">auth ${esc(r.match.auth)}</span>` : ""}</td><td>${w ? sev(w) : `<span class="dim">-</span>`}</td>
            <td class="banner" title="${esc(r.banner)}">${esc(r.banner || (r.probe ? "" : "(silent)"))}</td><td class="num">${r.rtt_ms.toFixed(1)} ms</td></tr>`;
        }).join("")}</tbody></table>` : empty("No open ports", "The latest scan found nothing listening.")}</div></div>`;
      hydrate(view);
      $$("tr.click", view).forEach(tr => tr.addEventListener("click", () => { location.hash = tr.dataset.href; }));
    },
    refresh() { if (current === this) render(); },
  };

  function bannerHTML(b) {
    return esc(b || "(nothing sent)").replace(/\\x[0-9a-f]{2}|\\r|\\n/g, m => `<span class="esc">${m}</span>${m === "\\n" ? "\n" : ""}`);
  }

  pages.port = {
    title: "Port",
    sub: "What the service said, what that means, and how it looked across scans",
    nav: "ports",
    async render(view, arg) {
      const [host, port] = arg.split("/").map(decodeURIComponent);
      let d;
      try {
        d = await api(`/api/port?host=${encodeURIComponent(host)}&port=${encodeURIComponent(port)}`);
      } catch {
        view.innerHTML = `<a class="back" href="#/ports">&larr; open ports</a><div class="card">${empty("Never seen open", "This port has not answered in any recorded scan.")}</div>`;
        return;
      }
      const r = d.result, m = r.match;
      view.innerHTML = `
        <a class="back" href="#/ports">&larr; open ports</a>
        <div class="card detail-head">
          <div><span class="svc">${esc(m.service)}</span> ${d.findings[0] ? sev(d.findings[0].severity) : ""}</div>
          <h2>${esc(r.host)}:${r.port}</h2><p>${esc(label(m))}${m.info ? ` · ${esc(m.info)}` : ""}</p>
          <div class="stats4">
            <div class="stat"><span>service</span><b>${esc(m.service)}</b></div>
            <div class="stat"><span>software</span><b>${esc(m.product || "-")} ${esc(m.version || "")}</b></div>
            <div class="stat"><span>auth</span><b>${esc(m.auth || "n/a")}</b></div>
            <div class="stat"><span>round trip</span><b>${r.rtt_ms.toFixed(2)} ms</b></div>
          </div>
        </div>
        <div class="grid g-2 mt">
          <div class="card"><div class="card-head"><h2>${r.probe ? `Reply to the ${esc(r.probe)} probe` : "Banner"}</h2><span class="hint">${r.probe ? "the port was silent until probed" : "sent unprompted on connect"}</span></div>
            <pre class="banner-box">${bannerHTML(r.banner)}</pre></div>
          <div class="card"><div class="card-head"><h2>Seen across scans</h2><span class="hint">${d.seen.filter(x => x.state === "open").length} of ${d.seen.length} open</span></div>
            <div class="strip">${d.seen.map(x => `<i class="${x.state === "open" ? "open" : ""}" title="scan #${x.scan}: ${x.state}"></i>`).join("")}</div>
            ${d.changes.length ? `<dl class="kv mt">${d.changes.map(c => `<dt>${esc(c.kind)}</dt><dd>${c.before ? esc(label(c.before.match)) : "-"} &rarr; ${c.after ? esc(label(c.after.match)) : "closed"}</dd>`).join("")}</dl>` : ""}
          </div>
        </div>
        <div class="card mt"><div class="card-head"><h2>Findings</h2></div>
          ${d.findings.length ? d.findings.map(f => `<div class="finding">${sev(f.severity)} ${f.technique ? `<a class="tag" href="${esc(f.technique.id ? "https://attack.mitre.org/techniques/" + f.technique.id.replace(".", "/") + "/" : "#")}" target="_blank" rel="noopener noreferrer">${esc(f.technique.id)}</a>` : ""}
            <h3>${esc(f.title)}</h3><p>${esc((state.rules.rules.find(x => x.name === f.rule) || {}).describe || "")}</p><div class="fix">Fix: ${esc(f.fix)}</div></div>`).join("") : empty("No findings", "Nothing about this port stands out.")}
        </div>`;
      hydrate(view);
    },
  };

  pages.findings = {
    title: "Findings",
    sub: "Exposure in the latest scan, worst first, each with a fix",
    floor: "low",
    render(view) {
      view.innerHTML = `<div class="toolbar"><div class="seg" id="floor">${["info", "low", "medium", "high", "critical"].map(k => `<button data-v="${k}" class="${k === this.floor ? "on" : ""}">${k === "info" ? "all" : k + "+"}</button>`).join("")}</div></div>
        <div class="card flush"><div class="scroll" id="flist"></div></div>`;
      $("#floor").addEventListener("click", e => {
        const b = e.target.closest("button");
        if (!b) return;
        this.floor = b.dataset.v;
        $$("#floor button").forEach(x => x.classList.toggle("on", x === b));
        this.list();
      });
      this.list();
    },
    list() {
      const el = $("#flist");
      if (!el) return;
      const floor = SEV_ORDER.indexOf(this.floor);
      const fs = (state.summary.last?.findings || []).filter(f => SEV_ORDER.indexOf(f.severity) <= floor);
      el.innerHTML = fs.length ? `<table class="tbl"><thead><tr><th>Severity</th><th>Finding</th><th>Address</th><th>Technique</th><th>Fix</th></tr></thead><tbody>
        ${fs.map(f => `<tr class="click" data-href="${portLink(f.host, f.port)}"><td>${sev(f.severity)}</td><td><b>${esc(f.title)}</b><div class="dim">${esc(f.detail)}</div></td>
          <td class="mono">${esc(f.host)}:${f.port}</td><td>${f.technique ? `<span class="tag">${esc(f.technique.id)}</span>` : `<span class="dim">-</span>`}</td><td class="dim">${esc(f.fix)}</td></tr>`).join("")}</tbody></table>`
        : empty("No findings at this level", "Lower the floor to see more.");
      hydrate(el);
      $$("tr.click", el).forEach(tr => tr.addEventListener("click", () => { location.hash = tr.dataset.href; }));
    },
    refresh() { this.list(); },
  };

  pages.changes = {
    title: "Changes",
    sub: "What opened, closed or changed its story between consecutive scans",
    async render(view) {
      const scans = state.scans.filter(s => s.changes > 0).slice(0, 12);
      const full = await Promise.all(scans.map(s => api(`/api/scans/${s.id}`)));
      const colors = { opened: "#ff8c42", closed: "#64748b", changed: "#ffd166" };
      const desc = c => c.kind === "opened" ? `now answers as ${esc(label(c.after.match))}` : c.kind === "closed" ? `was ${esc(label(c.before.match))}` : `${esc(label(c.before.match))} &rarr; ${esc(label(c.after.match))}${c.before.match.auth !== c.after.match.auth ? ` (auth ${esc(c.before.match.auth || "-")} &rarr; ${esc(c.after.match.auth || "-")})` : ""}`;
      view.innerHTML = `<div class="card flush"><div class="scroll">${full.length ? full.map(sc => `<div class="scan-sep">scan #${sc.id} · ${when(sc.finished)} · ${sc.changes.length} change${sc.changes.length === 1 ? "" : "s"}</div>
        ${sc.changes.map(c => `<div class="change" data-c="${colors[c.kind]}"><span class="k">${esc(c.kind)}</span><a class="addr" href="${portLink(c.host, c.port)}">${esc(c.host)}:${c.port}</a><span class="what">${desc(c)}</span><span class="when">${clock(sc.finished)}</span></div>`).join("")}`).join("")
        : empty("No changes yet", "Changes appear once a scan differs from the one before it.")}</div></div>`;
      hydrate(view);
    },
    refresh() { if (current === this) render(); },
  };

  pages.scans = {
    title: "Scan history",
    sub: "Open ports and risk over time, one point per scan",
    render(view) {
      view.innerHTML = `
        <div class="card"><div class="card-head"><h2>Trend</h2><span class="hint"><span class="svc">open ports</span> <span class="tag">risk score</span></span></div><svg class="chart" id="trend"></svg></div>
        <div class="card flush mt"><div class="scroll"><table class="tbl"><thead><tr><th>#</th><th>Finished</th><th class="num">Took</th><th class="num">Probed</th><th class="num">Open</th><th class="num">Closed</th><th class="num">Filtered</th><th class="num">Findings</th><th class="num">Risk</th><th class="num">Changes</th></tr></thead><tbody>
        ${state.scans.map(s => `<tr><td class="mono">#${s.id}</td><td class="dim">${when(s.finished)}</td><td class="num">${dur(s.started, s.finished)}</td><td class="num">${n(s.probed)}</td>
          <td class="num">${s.open}</td><td class="num">${n(s.closed)}</td><td class="num">${n(s.filtered)}</td><td class="num">${s.findings}</td><td class="num">${s.score}</td><td class="num">${s.changes}</td></tr>`).join("")}
        </tbody></table></div></div>`;
      Viz.trend($("#trend"), state.summary.trend || [], tip);
    },
    refresh() { if (current === this) render(); },
  };

  pages.attack = {
    title: "ATT&CK",
    sub: "Techniques an attacker could use against what is exposed",
    render(view) {
      const hits = new Map((state.summary.techniques || []).map(t => [t.id, t]));
      view.innerHTML = `<div class="card"><div class="card-head"><h2>What the exposure invites</h2><span class="hint">tinted cells have at least one finding</span></div>
        <div class="matrix">${state.rules.tactics.map(tac => {
          const ts = state.rules.techniques.filter(t => t.tactic === tac);
          const hot = ts.some(t => hits.get(t.id)?.count);
          return `<div class="tactic"><h3 class="${hot ? "hot" : ""}">${esc(tac)}</h3>${ts.map(t => {
            const h = hits.get(t.id);
            return `<a class="tcell ${h?.count ? "hit" : ""}" ${h?.count ? `data-c="${SEV[h.severity]}"` : ""} href="#/findings">
              <span class="id">${esc(t.id)}</span><span class="nm">${esc(t.name.replace(/^[^:]+: /, ""))}</span>
              <span class="ct">${h?.count ? `${h.count} finding${h.count > 1 ? "s" : ""}, worst ${h.severity}` : "no evidence"}</span></a>`;
          }).join("")}</div>`;
        }).join("")}</div></div>`;
      hydrate(view);
    },
    refresh() { if (current === this) render(); },
  };

  pages.about = {
    title: "About",
    sub: "How portscope scans, and the limits it keeps",
    render(view) {
      const m = state.meta;
      view.innerHTML = `
        <div class="grid g-2">
          <div class="card prose">
            <h2>How a scan works</h2>
            <p>portscope opens a full TCP connection to each port, so it needs no special privileges and shows up in the target's logs like any client. A port that accepts is open; a refusal is closed; silence until the timeout is filtered.</p>
            <p>On an open port it waits briefly for the service to speak first, which SSH, FTP, SMTP, MySQL and telnet do. If nothing comes, it opens fresh connections and sends three harmless probes in turn: an HTTP <code>HEAD</code>, a Redis <code>PING</code> and a memcached <code>version</code>. The reply names the service, and for Redis also tells whether it demands a password.</p>
            <h2>Scope</h2>
            <p>Targets are loopback-only unless <code>-allow-remote</code> is given, and scans are rate-limited (${m.rate ? m.rate + " connections a second" : "no cap set"}). ${m.mode === "demo" ? "This instance scans only the fake services of its own demo lab, never anything else on this machine." : ""} Only scan systems you own or have written permission to test.</p>
          </div>
          <div class="card"><div class="card-head"><h2>This instance</h2></div>
            <dl class="kv">
              <dt>version</dt><dd>${esc(m.version)}</dd><dt>mode</dt><dd>${esc(m.mode)}</dd><dt>targets</dt><dd>${esc(m.targets.join(" "))}</dd>
              <dt>ports</dt><dd>${esc(m.ports.length > 40 ? m.ports.slice(0, 40) + "…" : m.ports)}</dd><dt>interval</dt><dd>${Math.round(m.interval / 1e9)}s</dd>
              <dt>remote targets</dt><dd>${m.allow_remote ? "allowed" : "refused"}</dd><dt>started</dt><dd>${when(m.started)}</dd>
            </dl>
          </div>
        </div>
        ${m.lab ? `<div class="card flush mt"><div class="card-head"><h2>Demo lab</h2><span class="hint">fake services on 127.0.0.1; some switch off and on between scans</span></div>
          <table class="tbl"><thead><tr><th class="num">Port</th><th>Service</th><th>Pretends to be</th></tr></thead><tbody>
          ${m.lab.map(e => `<tr><td class="num">${e.Port}</td><td class="mono">${esc(e.Name)}</td><td>${esc(e.Describe)}</td></tr>`).join("")}</tbody></table></div>` : ""}
        <div class="card flush mt"><div class="card-head"><h2>Checks</h2></div>
          <table class="tbl"><thead><tr><th>Rule</th><th>Severity</th><th>Technique</th><th>Why</th><th>Fix</th></tr></thead><tbody>
          ${state.rules.rules.map(r => `<tr><td><b>${esc(r.title)}</b><div class="dim mono">${esc(r.name)}</div></td><td>${sev(r.severity)}</td><td>${r.technique ? `<span class="tag">${esc(r.technique)}</span>` : `<span class="dim">-</span>`}</td><td class="dim">${esc(r.describe)}</td><td>${esc(r.fix)}</td></tr>`).join("")}
          </tbody></table></div>`;
      hydrate(view);
    },
  };

  // ---------- routing ----------
  let cleanup = null;

  async function render() {
    const [, name = "overview", ...rest] = location.hash.replace(/^#/, "").split("/");
    const page = pages[name] || pages.overview;
    if (cleanup) { cleanup(); cleanup = null; }
    tip.hide();
    current = page;
    const navName = page.nav || (pages[name] ? name : "overview");
    $$(".nav a").forEach(a => a.classList.toggle("active", a.dataset.page === navName));
    $("#page-title").textContent = page.title;
    $("#page-sub").textContent = page.sub;
    document.title = `${page.title} · portscope`;
    const view = $("#view");
    view.style.animation = "none";
    view.offsetHeight;
    view.style.animation = "";
    const out = await page.render(view, rest.join("/"));
    if (typeof out === "function") cleanup = out;
  }

  // ---------- data & live stream ----------
  async function reload() {
    [state.summary, state.scans, state.live] = await Promise.all([api("/api/summary"), api("/api/scans"), api("/api/live")]);
    chrome();
    if (current?.sonar) current.sonar.set(sonarPorts());
    current?.refresh?.();
  }

  function connect() {
    const live = $("#live");
    const url = new URL("/api/stream", location.origin);
    if (token) url.searchParams.set("token", token);
    const es = new EventSource(url);
    es.addEventListener("hello", ev => { live.className = "live on"; state.live = JSON.parse(ev.data); chrome(); });
    const handle = ev => {
      const e = JSON.parse(ev.data);
      if (e.live) state.live = { ...state.live, ...e.live };
      if (e.type === "start") state.feed = [];
      if (e.type === "found") state.feed.unshift(e.result);
      if (e.type === "done") {
        state.live = { ...state.live, running: false };
        for (const c of e.scan.changes || []) {
          if (c.kind === "opened") toast("Port opened", `${c.host}:${c.port} ${label(c.after.match)}`, "#ff8c42", portLink(c.host, c.port));
          else if (c.kind === "changed") toast("Service changed", `${c.host}:${c.port} ${label(c.before.match)} → ${label(c.after.match)}`, "#ffd166", portLink(c.host, c.port));
        }
        reload();
      }
      chrome();
      current?.live?.(e);
    };
    for (const t of ["start", "found", "progress", "done"]) es.addEventListener(t, handle);
    es.onerror = () => { live.className = "live off"; live.lastElementChild.textContent = "reconnecting"; };
  }

  $("#scan-now").addEventListener("click", async () => {
    $("#scan-now").disabled = true;
    try {
      await api("/api/scan", { method: "POST", headers: { "X-Portscope": "1" } });
    } catch {
      $("#scan-now").disabled = false;
    }
  });

  async function boot() {
    try {
      [state.meta, state.summary, state.scans, state.live, state.rules] = await Promise.all([
        api("/api/meta"), api("/api/summary"), api("/api/scans"), api("/api/live"), api("/api/rules"),
      ]);
    } catch (err) {
      $("#view").innerHTML = `<div class="card">${empty("Cannot reach the API", String(err.message).includes("401") ? "This panel needs its token: open the URL printed by portscope serve." : String(err.message))}</div>`;
      return;
    }
    state.feed = (state.live.found || []).slice().reverse();
    if (!state.feed.length && state.summary.last) state.feed = state.summary.last.open.slice();
    chrome();
    window.addEventListener("hashchange", render);
    await render();
    connect();
  }

  boot();
})();
