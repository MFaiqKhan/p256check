(function () {
  "use strict";
  var CFG = window.P256CHECK || {};
  var PKG = CFG.pkg || "p256check";
  var CUTOFF = Date.UTC(2027, 2, 15);
  var LABEL = {
    "blocked": ["Blocked from 15 March", "red"],
    "renewal-at-risk": ["Renewal at risk", "amber"],
    "alt-path": ["Depends on path", "amber"],
    "ok": ["Not affected", "green"],
    "no-chrome-root": ["Not a Chrome chain", "grey"],
    "no-root": ["No Microsoft root", "grey"],
    "error": ["Could not check", "grey"]
  };
  var WIN_LABEL = { "blocked": "Blocked from 23 Feb" };
  var LETTER = { B: "blocked", R: "renewal-at-risk", A: "alt-path", O: "ok", N: "no-chrome-root", X: "error" };
  var data = null, filter = "all";

  function el(tag, attrs, kids) {
    var n = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      if (k === "text") n.textContent = attrs[k];
      else if (k === "class") n.className = attrs[k];
      else n.setAttribute(k, attrs[k]);
    }
    (kids || []).forEach(function (c) { if (c != null) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return n;
  }
  function badge(status, win) {
    var l = LABEL[status] || [status, "grey"];
    return el("span", { "class": "badge b-" + l[1], text: (win && WIN_LABEL[status]) || l[0] });
  }
  function short(name) { return (name || "").replace(/ \((.*)\)$/, " · $1"); }

  // ---------- countdown
  function tick() {
    var d = Math.ceil((CUTOFF - Date.now()) / 86400000);
    document.getElementById("days").textContent = d > 0 ? d : "0";
  }
  tick(); setInterval(tick, 60000);

  // ---------- one result (checker)
  function copyLine(text) {
    var b = el("button", { type: "button", text: "Copy" });
    b.addEventListener("click", function () {
      navigator.clipboard && navigator.clipboard.writeText(text).then(function () { b.textContent = "Copied"; });
    });
    return el("div", { "class": "copy" }, [el("code", { text: text }), b]);
  }

  function renderResult(r, asof) {
    var box = document.getElementById("result");
    box.textContent = "";
    if (r.error) {
      box.appendChild(el("div", { "class": "row grey" }, [el("div", { "class": "k", text: "Could not check" }), el("div", { text: r.error })]));
      return;
    }
    var l = LABEL[r.status] || [r.status, "grey"];
    var chain = el("ol", { "class": "chain" });
    (r.path || []).forEach(function (c, i) {
      var txt = (i ? "← " : "") + short(c.name) + "  [" + c.key + (c.role === "root" ? ", Chrome root" : "") +
        (c.source === "aia" ? ", fetched: server leaves it out" : "") + "]";
      var li = el("li", { "class": c.p256 && c.role !== "leaf" ? "bad" : "" , text: txt + (c.p256 && c.role !== "leaf" ? "  ← P-256 CA key" : "")});
      chain.appendChild(li);
    });
    var rows = el("div", { "class": "rows" });
    rows.appendChild(el("div", { "class": "row " + l[1] }, [
      el("div", { "class": "k", text: "Chrome · 15 March 2027" }),
      el("div", null, [el("div", { "class": "verdict", text: l[0] }), el("div", { text: r.headline }), chain])
    ]));
    [["edge", "Edge · 15 March 2027"], ["windows", "Windows · 23 February 2027"]].forEach(function (x) {
      var v = r[x[0]];
      if (!v) return;
      var lv = LABEL[v.status] || [v.status, "grey"];
      rows.appendChild(el("div", { "class": "row " + lv[1] }, [
        el("div", { "class": "k", text: x[1] }),
        el("div", null, [el("div", { "class": "verdict", text: (x[0] === "windows" && WIN_LABEL[v.status]) || lv[0] }),
          v.headline && v.headline.indexOf(":") > 0 ? el("div", { text: v.headline.replace(/^(Edge|Windows): /, "") }) : null])
      ]));
    });
    if (r.site_key || r.site_key_p256 != null) rows.appendChild(el("div", { "class": "row " + (r.site_key_p256 ? "amber" : "green") }, [
      el("div", { "class": "k", text: "Site key" }),
      el("div", { text: r.site_key_p256
        ? (r.site_key || "ECDSA P-256") + ": not part of the 15 March rule, but a 256-bit curve the 2 Dec 2026 NSA advisory flags. Worth moving to P-384 at the same renewal."
        : (r.site_key || "?") + ": not P-256." })
    ]));
    rows.appendChild(el("div", { "class": "row " + (r.pq ? "green" : "amber") }, [
      el("div", { "class": "k", text: "Key exchange" }),
      el("div", { text: r.pq ? r.pq_group + ": post-quantum hybrid. Recorded traffic is protected against a future quantum computer."
        : (r.pq === false ? "No ML-KEM group accepted: recorded traffic could be decrypted by a future quantum computer." : "Not checked.") })
    ]));
    box.appendChild(rows);
    (r.notes || []).forEach(function (n) { box.appendChild(el("p", { "class": "asof", text: "Note: " + n })); });
    if (asof) box.appendChild(el("p", { "class": "asof", text: asof }));
    if (l[1] === "red" || l[1] === "amber" || r.site_key_p256 || r.pq === false) {
      var host = r.host || "example.com";
      var f = el("div", { "class": "funnel" }, [
        el("p", null, [el("b", { text: "Audit the rest of the stack" }), " (SSH host keys, login token keys, DNSSEC, code, binaries):"]),
        copyLine("uvx " + PKG + " scan --domain " + host + " --ssh " + host + " ."),
        el("p", null, [el("b", { text: "Or let your coding agent fix it" }), " (MCP server for Claude Code, Cursor, Windsurf, VS Code):"]),
        copyLine("claude mcp add " + PKG + " -- uvx " + PKG + " mcp"),
        el("p", { "class": "small", text: "Then ask: “Check " + host + " and this repo for Chrome's 15 March P-256 rule and draft the fixes.”" })
      ]);
      box.appendChild(f);
    }
  }

  function findInBoard(host) {
    if (!data) return null;
    for (var g of data.groups) for (var s of g.sites) if (s.host === host) return s;
    return findInTop(host);
  }

  // ---------- the top-10,000 survey (compact rows: rank, domain, host_if_www, chrome, edge, windows, ca, expires, pq)
  var top = null;
  function findInTop(host) {
    if (!top) return null;
    var bare = host.replace(/^www\./, "");
    for (var r of top.rows) {
      if (r[1] !== bare && r[1] !== host) continue;
      if (r[3] === "X") return { host: host, error: "#" + r[0] + " in the top-sites list, but it did not answer on " + bare + " or www." + bare + " in the last survey." };
      var st = LETTER[r[3]];
      var hl = { "blocked": "Blocked in Chrome from 15 March 2027: P-256 CA key in the chain", "renewal-at-risk": "P-256 CA key in the chain; this certificate expires " + r[7] + ", before 15 March 2027: its replacement must come from a CA without a P-256 key", "alt-path": "The served chain has a P-256 CA key, but another path avoids it", "ok": "Not affected: no CA key in the chain is P-256", "no-chrome-root": "No path to a Chrome root" }[st];
      var ms = function (c, which) { var s2 = LETTER[c]; if (s2 === "no-chrome-root") s2 = "no-root"; return { status: s2, headline: (LABEL[s2] || [s2])[0] + (which === "windows" && s2 === "blocked" ? " (P-256 root)" : "") }; };
      return { host: r[2] || r[1], status: st, headline: hl + (r[6] ? " (" + short(r[6]) + ")" : "") + ". #" + r[0] + " in the top-sites survey; for the full chain run the command below.",
        p256_ca: r[6] ? [r[6]] : [], leaf_expires: r[7], pq: r[8], pq_group: r[8] ? "ML-KEM accepted" : null,
        edge: ms(r[4], "edge"), windows: ms(r[5], "windows"), checked_at: top.generated, path: [] };
    }
    return null;
  }

  function drawTop(t, hist) {
    var s = t.summary, box = document.getElementById("top");
    if (!box) return;
    document.getElementById("share-top").textContent = s.p256_ca.toLocaleString("en") + " of " + s.answered.toLocaleString("en");
    var pct = function (a, b) { return b ? (100 * a / b).toFixed(1) + "%" : "–"; };
    box.appendChild(el("p", { "class": "small", text: "Checked " + t.generated.replace("T", " ").replace("Z", " UTC") + " · " + t.list }));
    var st = el("div", { "class": "stats" });
    st.appendChild(stat(s.p256_ca.toLocaleString("en") + " of " + s.answered.toLocaleString("en"), "top sites that answered chain through a P-256 CA (" + pct(s.p256_ca, s.answered) + ")"));
    st.appendChild(stat((s.chrome.blocked || 0), "already hold a certificate valid past 15 March"));
    st.appendChild(stat(s.windows_p256_root, "chain to a P-256 root: Windows stops trusting them on 23 February"));
    st.appendChild(stat(pct(s.pq, s.answered), "accept ML-KEM (post-quantum) key exchange"));
    box.appendChild(st);
    var bands = Object.keys(s.by_rank || {});
    if (bands.length > 1) {
      var ul = el("ul", { "class": "changes" });
      bands.forEach(function (b) { var x = s.by_rank[b]; ul.appendChild(el("li", { text: "Rank " + b.replace("-", "–") + ": " + x.p256_ca.toLocaleString("en") + " of " + x.answered.toLocaleString("en") + " (" + pct(x.p256_ca, x.answered) + ")" })); });
      box.appendChild(ul);
    }
    var cas = Object.keys(s.by_p256_ca || {}).slice(0, 8);
    if (cas.length) {
      var tb = el("tbody");
      cas.forEach(function (c) { tb.appendChild(el("tr", null, [el("td", { text: short(c) }), el("td", { text: String(s.by_p256_ca[c]) })])); });
      box.appendChild(el("div", { "class": "tablewrap" }, [el("table", null, [el("thead", null, [el("tr", null, [el("th", { text: "P-256 issuing CA" }), el("th", { text: "Top sites" })])]), tb])]));
    }
    if (t.changes && t.changes.length) {
      var cl = el("ul", { "class": "changes" });
      t.changes.slice(0, 40).forEach(function (c) {
        cl.appendChild(el("li", null, ["#" + c.rank + " ", el("code", { text: c.domain }), " (" + c["for"] + "): ", badge(c.from, c["for"] === "windows"), " → ", badge(c.to, c["for"] === "windows")]));
      });
      box.appendChild(el("div", null, [el("h3", { text: t.changes.length + " changed since " + t.changes_since }), cl]));
    }
    if (hist && hist.length > 1) {
      var sp = sparkline(hist.map(function (h) { return { date: h.date, p256_ca: h.p256_ca, checked: h.answered }; }), "Top sites with a P-256 CA in the chain, per day");
      if (sp) box.appendChild(sp);
    }
  }

  function normal(h) {
    h = (h || "").trim().toLowerCase().replace(/^[a-z]+:\/\//, "").split("/")[0].replace(/\.$/, "");
    return h;
  }

  document.getElementById("check-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var host = normal(document.getElementById("host").value);
    if (!host) return;
    var btn = document.getElementById("check-btn");
    var box = document.getElementById("result");
    if (location.hash !== "#" + host) history.replaceState(null, "", "#" + host);
    var known = findInBoard(host);
    if (!CFG.api) {
      if (known) return renderResult(known, "From the daily scoreboard, checked " + (known.checked_at || "").replace("T", " ").replace("Z", " UTC") + ".");
      box.textContent = "";
      box.appendChild(el("p", { text: host + " is not on the scoreboard. Run the same check on your machine:" }));
      box.appendChild(copyLine("uvx " + PKG + " " + host));
      return;
    }
    btn.disabled = true; btn.textContent = "Checking…";
    box.textContent = "";
    fetch(CFG.api + "?host=" + encodeURIComponent(host)).then(function (res) {
      return res.json().then(function (j) { return { ok: res.ok, j: j }; });
    }).then(function (x) {
      renderResult(x.j, x.j.checked_at ? "Checked live " + x.j.checked_at.replace("T", " ").replace("Z", " UTC") + "." : null);
    }).catch(function () {
      if (known) renderResult(known, "Live check unavailable; result from the daily scoreboard.");
      else { box.appendChild(el("p", { text: "Live check unavailable. Run it locally:" })); box.appendChild(copyLine("uvx " + PKG + " " + host)); }
    }).finally(function () { btn.disabled = false; btn.textContent = "Check"; });
  });

  // ---------- scoreboard
  function stat(n, label) { return el("div", { "class": "stat" }, [el("b", { text: String(n) }), el("span", { text: label })]); }

  function sparkline(hist, title) {
    if (!hist || hist.length < 2) return null;
    var w = 320, h = 60, max = Math.max.apply(null, hist.map(function (x) { return x.checked; })) || 1;
    var pts = hist.map(function (x, i) {
      return [(i / (hist.length - 1)) * (w - 8) + 4, h - 6 - (x.p256_ca / max) * (h - 12)];
    });
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + w + " " + h); svg.setAttribute("width", w); svg.setAttribute("height", h);
    svg.setAttribute("class", "spark"); svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Sites with a P-256 CA, from " + hist[0].p256_ca + " on " + hist[0].date + " to " + hist[hist.length - 1].p256_ca + " on " + hist[hist.length - 1].date);
    var p = document.createElementNS(ns, "polyline");
    p.setAttribute("points", pts.map(function (q) { return q.join(","); }).join(" "));
    p.setAttribute("fill", "none"); p.setAttribute("stroke", "#b3261e"); p.setAttribute("stroke-width", "2.5");
    svg.appendChild(p);
    return el("div", null, [el("p", { "class": "small", text: title || "Sites with a P-256 CA in the chain, per day" }), svg]);
  }

  function draw() {
    var tb = document.querySelector("#board tbody");
    tb.textContent = "";
    data.groups.forEach(function (g) {
      var sites = g.sites.filter(function (s) {
        if (filter === "p256") return s.status === "blocked" || s.status === "renewal-at-risk" || s.status === "alt-path";
        if (filter === "ok") return s.status === "ok";
        if (filter === "pq") return s.pq === false;
        return true;
      });
      if (!sites.length) return;
      tb.appendChild(el("tr", { "class": "group" }, [el("th", { colspan: "7", text: g.name + " · " + sites.length })]));
      sites.forEach(function (s) {
        var a = el("a", { href: "#" + s.host, text: s.host });
        a.addEventListener("click", function () { document.getElementById("host").value = s.host; renderResult(s, "From the daily scoreboard, checked " + (s.checked_at || "").replace("T", " ").replace("Z", " UTC") + "."); document.getElementById("check-h").scrollIntoView({ behavior: "smooth" }); });
        tb.appendChild(el("tr", null, [
          el("td", { "class": "host" }, [a]),
          el("td", null, [badge(s.status)]),
          el("td", { "class": "opt" }, [s.edge ? badge(s.edge.status) : "–"]),
          el("td", { "class": "opt" }, [s.windows ? badge(s.windows.status, true) : "–"]),
          el("td", { text: s.status === "error" ? (s.error || "") : (s.p256_ca || []).map(short).join(", ") || "–" }),
          el("td", { "class": "opt", text: s.leaf_expires || "" }),
          el("td", { "class": "nowrap", text: s.pq ? "Yes" : (s.pq === false ? "No" : "–") })
        ]));
      });
    });
  }

  document.querySelectorAll(".filters button").forEach(function (b) {
    b.addEventListener("click", function () {
      filter = b.getAttribute("data-f");
      document.querySelectorAll(".filters button").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
      draw();
    });
  });

  Promise.all([
    fetch("data/latest.json").then(function (r) { return r.json(); }),
    fetch("data/history.json").then(function (r) { return r.ok ? r.json() : []; }).catch(function () { return []; })
  ]).then(function (res) {
    data = res[0];
    var s = data.summary;
    document.getElementById("share").textContent = s.p256_ca + " of " + s.checked;
    document.getElementById("generated").textContent = "Checked " + data.generated.replace("T", " ").replace("Z", " UTC") +
      " against Chrome Root Store version " + data.store_version + ".";
    document.getElementById("store-version").textContent = "version " + data.store_version;
    var topCa = Object.keys(s.by_p256_ca || {});
    var st = document.getElementById("stats");
    st.appendChild(stat(s.p256_ca, "chain through a P-256 CA key"));
    st.appendChild(stat(s.blocked, "hold a certificate valid past 15 March: blocked unless replaced"));
    if (s.windows_p256_root != null) st.appendChild(stat(s.windows_p256_root, "chain to a P-256 root: Windows stops trusting them on 23 February"));
    st.appendChild(stat(s.pq + " of " + s.checked, "accept ML-KEM (post-quantum) key exchange"));
    if (topCa.length) st.appendChild(stat(s.by_p256_ca[topCa[0]], "of the P-256 chains run through " + short(topCa[0])));
    if (data.changes && data.changes.length) {
      var ul = el("ul", { "class": "changes" });
      data.changes.forEach(function (c) {
        var w = c["for"] === "windows";
        ul.appendChild(el("li", null, [el("code", { text: c.host }), w ? " (Windows): " : ": ", badge(c.from, w), " → ", badge(c.to, w)]));
      });
      document.getElementById("changes").appendChild(el("div", null, [el("h3", { text: "Changed since " + data.changes_since }), ul]));
    }
    var sp = sparkline(res[1]);
    if (sp) document.getElementById("spark").appendChild(sp);
    draw();
    Promise.all([
      fetch("data/top.json").then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }),
      fetch("data/top_history.json").then(function (r) { return r.ok ? r.json() : []; }).catch(function () { return []; })
    ]).then(function (t) {
      if (t[0]) { top = t[0]; drawTop(t[0], t[1]); }
      var h = normal(decodeURIComponent(location.hash.slice(1)));
      if (h) { document.getElementById("host").value = h; document.getElementById("check-form").requestSubmit(); }
    });
  }).catch(function () {
    document.getElementById("generated").textContent = "Scoreboard data could not be loaded.";
  });

  if (CFG.alertUrl) {
    document.getElementById("alert-box").hidden = false;
    document.getElementById("alert-link").href = CFG.alertUrl;
  }
  if (CFG.repo) {
    var f = document.getElementById("foot-repo");
    f.appendChild(document.createTextNode("Open source, no dependencies: "));
    f.appendChild(el("a", { href: CFG.repo, text: CFG.repo.replace(/^https:\/\//, "") }));
  }
})();
