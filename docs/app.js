(function () {
  "use strict";
  var CFG = window.P256CHECK || {};
  var PKG = CFG.pkg || "p256check";
  var CUTOFF = Date.UTC(2027, 2, 15);
  var WORD = {
    "blocked": "blocked", "renewal-at-risk": "renewal at risk", "alt-path": "depends on path", "ok": "not affected",
    "no-chrome-root": "no Chrome root", "no-root": "no Microsoft root", "error": "could not check"
  };
  var LETTER = { B: "blocked", R: "renewal-at-risk", A: "alt-path", O: "ok", N: "no-chrome-root", X: "error" };
  var MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  var board = null, top = null;

  // ---------- small helpers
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
  function $(id) { return document.getElementById(id); }
  function num(n) { return Number(n).toLocaleString("en"); }
  function pct(a, b) { return b ? (100 * a / b).toFixed(1) + "%" : "–"; }
  function b(text) { return el("b", { "class": "num", text: String(text) }); }
  function when(iso) {               // "5 December 2026, 21:43 UTC"
    if (!iso) return "";
    var d = new Date(iso);
    return d.getUTCDate() + " " + MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear() + ", " +
      ("0" + d.getUTCHours()).slice(-2) + ":" + ("0" + d.getUTCMinutes()).slice(-2) + " UTC";
  }
  function daysLeft() { return Math.max(0, Math.ceil((CUTOFF - Date.now()) / 86400000)); }
  function caName(name) { return (name || "").replace(/ \(([^)]*)\)$/, ", $1"); }
  function caShort(name) {           // "Sectigo Public Server Authentication CA OV E36 (Sectigo Limited)" -> "Sectigo OV E36"
    var m = (name || "").match(/^(.*) \(([^)]*)\)$/), n = m ? m[1] : (name || ""), org = m ? m[2] : "";
    n = n.replace("Public Server Authentication CA ", "").replace("Public Server Authentication Root ", "Root ");
    if (/^Google Trust/.test(org)) return "Google " + n;
    if (!org || n.toLowerCase().indexOf(org.split(" ")[0].toLowerCase()) === 0) return n;
    return n + ", " + org;
  }
  function para(kids, cls) { return el("p", cls ? { "class": cls } : null, kids); }
  function status(st, win) {
    var w = WORD[st] || st;
    if (st === "blocked") w = win ? "blocked from 23 February" : "blocked from 15 March";
    return el("span", { "class": "st-" + (st === "blocked" ? "blocked" : st === "ok" ? "ok" : "other"), text: w });
  }

  // ---------- checker
  function pad(s, n) { s = String(s); while (s.length < n) s += " "; return s; }

  function renderResult(r, source) {
    var box = $("result");
    box.textContent = "";
    if (r.error) { box.appendChild(para([r.host ? r.host + ": " : "", r.error])); return; }

    var pre = el("pre");
    pre.appendChild(el("b", { text: r.host + "\n" }));
    [["Chrome", "15 March", r.status, false], ["Edge", "15 March", r.edge && r.edge.status, false],
     ["Windows", "23 February", r.windows && r.windows.status, true]].forEach(function (x) {
      if (!x[2]) return;
      pre.appendChild(document.createTextNode(pad(x[0], 9) + pad(x[1], 13)));
      var w = WORD[x[2]] || x[2];
      pre.appendChild(el("span", { "class": x[2] === "blocked" ? "bad" : "", text: w }));
      pre.appendChild(document.createTextNode("\n"));
    });
    if (r.path && r.path.length) {
      pre.appendChild(document.createTextNode("\n"));
      r.path.forEach(function (c, i) {
        var caBad = c.p256 && c.role !== "leaf";
        var tag = c.role === "root" ? ", Chrome root" : (c.role === "leaf" ? ", site key" : "");
        pre.appendChild(el("span", { "class": caBad ? "bad" : "", text: (i ? "← " : "  ") + caName(c.name) + "\n   " +
          c.key + tag + (c.source === "aia" ? ", not sent by the server" : "") + (caBad ? ": P-256 CA key" : "") + "\n" }));
      });
    }
    var oc = r.other_cert;
    if (oc) {
      var kind = oc.kind === "rsa" ? "RSA" : "ECDSA";
      pre.appendChild(document.createTextNode("\n"));
      if (oc.present && oc.worst) {
        pre.appendChild(document.createTextNode(pad(kind + " too", 22)));
        pre.appendChild(el("span", { "class": oc.worst === "blocked" ? "bad" : "", text: caName(oc.issuer) + ": " + (WORD[oc.worst] || oc.worst) }));
      } else if (oc.present === false) pre.appendChild(document.createTextNode(pad(kind + " certificate", 22) + "none"));
      else pre.appendChild(document.createTextNode(pad(kind + " certificate", 22) + "not determined"));
    }
    pre.appendChild(document.createTextNode("\nPost-quantum key exchange: " +
      (r.pq ? "yes (" + r.pq_group + ")" : r.pq === false ? "no" : "not checked")));
    if (r.p384_key_exchange != null) pre.appendChild(document.createTextNode("\nP-384 key exchange:       " + (r.p384_key_exchange ? "yes" : "no")));
    if (r.hsts !== undefined) pre.appendChild(document.createTextNode("\nHSTS:                     " +
      (r.hsts && r.hsts.max_age ? "on" + (r.hsts.preload ? ", preload" : "") : r.hsts && r.hsts.error ? "not read" : "not sent")));
    if (r.caa) pre.appendChild(document.createTextNode("\nCAA:                      " + caaText(r.caa)));
    box.appendChild(pre);

    if (r.headline) box.appendChild(para([r.headline.replace(/^Not affected: /, "Not affected: ") + "."]));
    if (r.advice && r.advice.length) {
      box.appendChild(el("h3", { text: "What to do" }));
      box.appendChild(el("ul", null, r.advice.map(function (a) {
        return el("li", null, [a.text].concat(a.source ? [" (", el("a", { href: a.source, text: "source" }), ")"] : []));
      })));
    }
    if (r.site_key_p256) box.appendChild(para(["The site key is ECDSA P-256. The 15 March rule does not cover it, but it is a 256-bit curve, which the NSA advisory of 2 December 2026 flags; consider P-384 at the same renewal."], "note"));
    (r.notes || []).forEach(function (n) { box.appendChild(para([n.replace(/([^.])$/, "$1.")], "note")); });
    if (!r.path || !r.path.length) {
      box.appendChild(para(["For the full chain, run ", el("code", { text: "uvx " + PKG + " " + r.host }), "."], "note"));
    }
    if (source) box.appendChild(para([source], "note"));
  }

  function caaText(c) {
    if (c.error) return "not read";
    if (!c.at) return "none, any CA may issue";
    if (!c.issuers) return "no issue record, any CA may issue";
    var n = c.issuers.filter(function (x) { return x; });
    return n.length ? "only " + n.join(", ") : "no CA may issue";
  }

  function fromTop(host) {
    if (!top) return null;
    var bare = host.replace(/^www\./, "");
    for (var i = 0; i < top.rows.length; i++) {
      var r = top.rows[i];
      if (r[1] !== bare && r[1] !== host) continue;
      if (r[3] === "X") return { host: host, error: "number " + r[0] + " in the top 10,000, but neither " + bare + " nor www." + bare + " answered in the last scan." };
      var st = LETTER[r[3]];
      var ms = function (c) { var s = LETTER[c]; return { status: s === "no-chrome-root" ? "no-root" : s }; };
      var head = {
        "blocked": "Blocked in Chrome from 15 March 2027: the issuing CA, " + caName(r[6]) + ", has a P-256 key and this certificate is valid until " + r[7],
        "renewal-at-risk": "The issuing CA, " + caName(r[6]) + ", has a P-256 key. This certificate expires " + r[7] + ", before 15 March 2027, so its replacement must come from a CA without a P-256 key",
        "alt-path": "The chain the server sends has a P-256 CA key, but another path avoids it",
        "ok": "Not affected: no CA key in the chain is P-256",
        "no-chrome-root": "No path to a Chrome root"
      }[st];
      var out = { host: r[2] || r[1], status: st, headline: head + " (number " + r[0] + " in the top 10,000)",
        pq: r[8], pq_group: "ML-KEM", edge: ms(r[4]), windows: ms(r[5]), checked_at: top.generated, path: [], advice: [] };
      var bad = /[BRA]/.test(r[3] + r[4] + r[5]);
      if (r[11] === "cf" && bad) out.advice.push({ text: "This is a Cloudflare Universal certificate: Cloudflare chooses its CA. Free zones get only ECDSA, Cloudflare serves ECDSA first, and choosing the CA needs Advanced Certificate Manager (a paid add-on). Cloudflare had said nothing about this rule as of 6 December 2026.", source: "https://developers.cloudflare.com/ssl/edge-certificates/troubleshooting/ca-faq/" });
      else if (r[10] === "S" && bad) out.advice.push({ text: "The server also has an RSA certificate that no rule affects. Clients that accept ECDSA, Chrome included, get the ECDSA one: stop serving it, or replace it with one from a CA key that is not P-256." });
      else if (r[10] === "-" && bad) out.advice.push({ text: "The server has no RSA certificate. The replacement must come from a CA key that is not P-256." });
      return out;
    }
    return null;
  }
  function known(host) {
    if (board) for (var g of board.groups) for (var s of g.sites) if (s.host === host) return s;
    return fromTop(host);
  }
  function normal(h) { return (h || "").trim().toLowerCase().replace(/^[a-z]+:\/\//, "").split("/")[0].replace(/\.$/, ""); }

  function check(host) {
    var box = $("result"), btn = $("check-btn"), k = known(host);
    var q = "?domain=" + encodeURIComponent(host);
    if (location.search !== q) history.replaceState(null, "", q);
    var cached = k ? "From today's scan, " + when(k.checked_at) + "." : null;
    if (!CFG.api) {
      if (k) return renderResult(k, cached);
      box.textContent = "";
      box.appendChild(para([host + " is not in today's data. Run the check yourself:"]));
      box.appendChild(el("pre", { text: "uvx " + PKG + " " + host }));
      return;
    }
    btn.disabled = true; btn.textContent = "Checking…"; box.textContent = "";
    fetch(CFG.api + "?host=" + encodeURIComponent(host)).then(function (res) { return res.json(); }).then(function (j) {
      renderResult(j, j.checked_at ? "Checked live, " + when(j.checked_at) + "." : null);
    }).catch(function () {
      if (k) renderResult(k, "The live check is unavailable. " + cached);
      else { box.appendChild(para(["The live check is unavailable. Run it yourself:"])); box.appendChild(el("pre", { text: "uvx " + PKG + " " + host })); }
    }).finally(function () { btn.disabled = false; btn.textContent = "Check"; });
  }
  $("check-form").addEventListener("submit", function (e) {
    e.preventDefault();
    var host = normal($("host").value);
    if (host) check(host);
  });
  function showHost(host) {
    $("host").value = host;
    check(host);
    $("check-h").scrollIntoView({ behavior: "smooth" });
  }

  // ---------- trend line (2+ days)
  function trend(hist) {
    var pts = hist.filter(function (h) { return h.answered; });
    if (pts.length < 2) return null;
    var w = 300, h = 54, vals = pts.map(function (p) { return p.p256_ca / p.answered; });
    var lo = Math.min.apply(null, vals), hi = Math.max.apply(null, vals), span = Math.max(hi - lo, 0.01);
    var ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + w + " " + h); svg.setAttribute("width", w); svg.setAttribute("height", h);
    svg.setAttribute("class", "spark"); svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Share with a P-256 CA: " + pct(pts[0].p256_ca, pts[0].answered) + " on " + pts[0].date +
      ", " + pct(pts[pts.length - 1].p256_ca, pts[pts.length - 1].answered) + " on " + pts[pts.length - 1].date);
    var line = document.createElementNS(ns, "polyline");
    line.setAttribute("points", vals.map(function (v, i) { return (4 + (w - 8) * i / (vals.length - 1)) + "," + (h - 4 - (h - 8) * (v - lo) / span); }).join(" "));
    line.setAttribute("fill", "none"); line.setAttribute("stroke", "#a3161a"); line.setAttribute("stroke-width", "2");
    svg.appendChild(line);
    return el("div", null, [svg, para(["Share of answering sites with a P-256 CA, daily since " + pts[0].date + "."], "note")]);
  }

  // ---------- the top 10,000
  function drawTop(t, hist) {
    var s = t.summary, box = $("top"), bands = s.by_rank || {};
    var b1 = bands["1-1000"], b2 = bands["1001-10000"];
    var listId = (t.list.match(/list (\w+)/) || [])[1] || "";
    box.textContent = "";
    box.appendChild(para(["Every domain in the ", el("a", { href: "https://tranco-list.eu/list/" + listId, text: "Tranco top 10,000" }),
      " (list " + listId + ", pinned, so that changes come from certificates and not from the ranking) is checked every day: the domain, else www. ",
      b(num(s.answered)), " answered. The others are mostly infrastructure names with no website."]));
    var kids = [b(num(s.p256_ca)), " of them (" + pct(s.p256_ca, s.answered) + ") chain through a P-256 CA"];
    if (b1 && b2) kids.push(": " + num(b1.p256_ca) + " of the top 1,000 (" + pct(b1.p256_ca, b1.answered) + ") and " +
      num(b2.p256_ca) + " of the rest (" + pct(b2.p256_ca, b2.answered) + ")");
    kids.push(". ", b(num(s.chrome.blocked || 0)), " already hold a certificate that is still valid on 15 March, so Chrome will block them unless they replace it. ",
      b(num(s.windows_p256_root)), " chain to a P-256 root, which Windows stops trusting on 23 February. " +
      pct(s.pq, s.answered).replace(/\.\d%/, "%") + " accept a post-quantum key exchange.");
    box.appendChild(para(kids));
    var tr = trend(hist || []);
    if (tr) box.appendChild(tr);

    var sc = s.second_cert;
    if (sc && sc.at_risk) {
      box.appendChild(el("h3", { text: "Will they be fixed by themselves?" }));
      box.appendChild(para([b(num(s.cloudflare_universal || 0)), " of the " + num(sc.at_risk) + " sites at risk use a Cloudflare Universal certificate. Cloudflare picks the CA for those, and Google Trust Services, which issued most of them, ",
        el("a", { href: "https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults", text: "paused ECDSA issuance" }),
        " on 3 December until it has P-384 intermediates. Their next renewal decides, and Cloudflare has not said which chain it will use. This page will show it as it happens."]));
      box.appendChild(para(["Of the others, ", b(num(sc.safe_operator_fixable != null ? sc.safe_operator_fixable : sc.safe)),
        " already serve a second, RSA certificate that no rule affects, to clients that do not accept ECDSA. Their operators can fix Chrome today by no longer serving the ECDSA certificate (or by replacing it with one from a CA key that is not P-256)."]));
    }
    var since = s.blocked_issued_since_rule;
    if (since) {
      var fresh = t.rows.filter(function (r) { return r[3] === "B" && r[9] && r[9] >= since.since; });
      var kids2 = since.total ? [b(num(since.total)), " blocked certificate" + (since.total === 1 ? " was" : "s were") +
        " issued on or after 3 December, the day Chrome announced the rule: "] :
        ["No certificate issued since Chrome announced the rule on 3 December is blocked yet."];
      fresh.slice(0, 12).forEach(function (r, i) {
        kids2.push(i ? ", " : "", link(r[2] || r[1], r[1]), " (" + caShort(r[6]) + ", issued " + r[9] + ")");
      });
      if (fresh.length > 12) kids2.push(" and " + (fresh.length - 12) + " more");
      if (since.total) kids2.push(".");
      box.appendChild(para(kids2));
    }

    var cas = Object.keys(s.by_p256_ca || {});
    if (cas.length) {
      box.appendChild(el("h3", { text: "Who issued them" }));
      var tb = el("tbody"), shown = 0, st = s.by_p256_ca_status || {};
      var days = (hist || []).filter(function (h) { return h.by_ca; });
      cas.slice(0, 8).forEach(function (c) {
        shown += s.by_p256_ca[c];
        var series = days.map(function (h) { return h.by_ca[c] || 0; });
        tb.appendChild(el("tr", null, [el("td", { text: caShort(c) }), el("td", { "class": "n", text: num(s.by_p256_ca[c]) }),
          el("td", { "class": "n" + ((st[c] || {}).B ? " bad" : " mute"), text: s.by_p256_ca_status ? num((st[c] || {}).B || 0) : "" }),
          el("td", { "class": "opt" }, series.length > 1 ? [mini(series)] : [])]));
      });
      if (cas.length > 8) tb.appendChild(el("tr", null, [el("td", { "class": "mute", text: (cas.length - 8) + " other CAs" }), el("td", { "class": "n mute", text: num(s.p256_ca - shown) }), el("td"), el("td", { "class": "opt" })]));
      box.appendChild(el("table", null, [el("thead", null, [el("tr", null, [el("th", { text: "P-256 issuing CA" }), el("th", { "class": "n", text: "Sites" }),
        el("th", { "class": "n", text: "Blocked" }), el("th", { "class": "opt", text: "Daily" })])]), tb]));
    }

    var blocked = t.rows.filter(function (r) { return r[3] === "B"; });
    if (blocked.length) {
      box.appendChild(el("h3", { text: "Already blocked from 15 March" }));
      box.appendChild(para(["These sites hold a certificate from a P-256 CA that is still valid on 15 March. Chrome and Edge will reject it unless it is replaced first."], "mute"));
      var bt = el("tbody");
      blocked.forEach(function (r) {
        var a = link(r[2] || r[1], r[1]);
        bt.appendChild(el("tr", null, [el("td", { "class": "n rank", text: String(r[0]) }), el("td", { "class": "host" }, [a]),
          el("td", { "class": "opt", text: caShort(r[6]) }), el("td", { "class": "mono", text: r[7] }),
          el("td", { "class": "opt", text: r[11] === "cf" ? "Cloudflare" : r[10] === "S" ? "yes" : r[10] === "-" ? "no" : "" })]));
      });
      box.appendChild(el("table", null, [el("thead", null, [el("tr", null, [el("th", { "class": "n", text: "Rank" }), el("th", { text: "Site" }),
        el("th", { "class": "opt", text: "Issuing CA" }), el("th", { text: "Valid until" }), el("th", { "class": "opt", text: "Safe RSA too" })])]), bt]));
    }

    if (t.changes && t.changes.length) {
      box.appendChild(el("h3", { text: "Changed since " + t.changes_since }));
      var ul = el("ul");
      t.changes.slice(0, 40).forEach(function (c) {
        ul.appendChild(el("li", null, [c.domain + " (" + (c["for"] === "windows" ? "Windows" : "Chrome") + "): " + (WORD[c.from] || c.from) + " → " + (WORD[c.to] || c.to)]));
      });
      box.appendChild(ul);
    }
    box.appendChild(para(["Data, free to reuse: ", el("a", { href: "data/top.csv", text: "top.csv" }), " (one line per domain), ",
      el("a", { href: "data/summary.json", text: "summary.json" }), " (today's numbers), ", el("a", { href: "data/top.json", text: "top.json" }), ", ",
      el("a", { href: "data/top_history.json", text: "daily history" }), ". Link to one site with ", el("code", { text: "?domain=example.com" }), "."], "note"));
  }

  function mini(vals) {             // a small daily line for one CA
    var w = 90, h = 18, hi = Math.max.apply(null, vals), lo = Math.min.apply(null, vals), span = Math.max(hi - lo, 1);
    var ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 " + w + " " + h); svg.setAttribute("width", w); svg.setAttribute("height", h);
    svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "from " + vals[0] + " to " + vals[vals.length - 1]);
    var line = document.createElementNS(ns, "polyline");
    line.setAttribute("points", vals.map(function (v, i) { return (2 + (w - 4) * i / (vals.length - 1)) + "," + (h - 2 - (h - 4) * (v - lo) / span); }).join(" "));
    line.setAttribute("fill", "none"); line.setAttribute("stroke", "#a3161a"); line.setAttribute("stroke-width", "1.5");
    svg.appendChild(line);
    return svg;
  }
  function link(host, text) {
    var a = el("a", { href: "?domain=" + encodeURIComponent(host), text: text || host });
    a.addEventListener("click", function (e) { e.preventDefault(); showHost(host); });
    return a;
  }

  // ---------- 106 well-known sites
  function drawBoard(d) {
    var s = d.summary, box = $("board");
    box.textContent = "";
    var blockedHosts = [];
    d.groups.forEach(function (g) { g.sites.forEach(function (x) { if (x.status === "blocked") blockedHosts.push(x.host); }); });
    box.appendChild(para(["AI labs, developer platforms, clouds, big consumer sites, payments and governments. ",
      b(s.p256_ca), " of " + s.checked + " chain through a P-256 CA" +
      (blockedHosts.length ? "; " + blockedHosts.length + " " + (blockedHosts.length === 1 ? "is" : "are") + " already blocked (" + blockedHosts.join(", ") + ")" : "") +
      ". " + s.pq + " accept a post-quantum key exchange. Click a site for its chain."]));
    var tb = el("tbody");
    d.groups.forEach(function (g) {
      tb.appendChild(el("tr", { "class": "group" }, [el("th", { colspan: "4", text: g.name })]));
      g.sites.forEach(function (x) {
        var a = link(x.host);
        var st = [status(x.status)];
        if (x.windows && x.windows.status !== "ok" && x.windows.status !== x.status) st.push("; Windows: ", status(x.windows.status, true));
        var ca = x.status === "error" ? (x.error || "") : (x.p256_ca && x.p256_ca.length ? x.p256_ca.map(caShort).join(", ") : "");
        tb.appendChild(el("tr", null, [el("td", { "class": "host" }, [a]), el("td", { "class": "status" }, st),
          el("td", { "class": "opt", text: ca }), el("td", { "class": "mono opt", text: x.leaf_expires || "" })]));
      });
    });
    box.appendChild(el("table", null, [el("thead", null, [el("tr", null, [el("th", { text: "Site" }), el("th", { text: "Chrome" }),
      el("th", { "class": "opt", text: "P-256 CA" }), el("th", { "class": "opt", text: "Cert expires" })])]), tb]));
    box.appendChild(para(["Checked " + when(d.generated) + "."], "note"));
    $("store-version").textContent = "version " + d.store_version;
  }

  // ---------- top of the page
  function drawAnswer() {
    var days = daysLeft(), ans = $("answer"), t = top && top.summary;
    ans.textContent = "";
    if (t) {
      ans.appendChild(document.createTextNode("Today, "));
      ans.appendChild(b(num(t.p256_ca)));
      ans.appendChild(document.createTextNode(" of the " + num(t.answered) + " most popular sites that answered get their certificates from a CA that Chrome will distrust. "));
      ans.appendChild(b(num(t.chrome.blocked || 0)));
      ans.appendChild(document.createTextNode(" already hold a certificate it will block. "));
    } else if (board) {
      ans.appendChild(document.createTextNode("Today, " + board.summary.p256_ca + " of " + board.summary.checked + " well-known sites get their certificates from a CA that Chrome will distrust. "));
    }
    ans.appendChild(b(num(days)));
    ans.appendChild(document.createTextNode(days === 1 ? " day left." : " days left."));
    var latest = top ? top.generated : board && board.generated;
    var dl = $("dateline");
    dl.textContent = "";
    if (latest) dl.appendChild(document.createTextNode("Updated " + when(latest) + ", daily. "));
    dl.appendChild(el("a", { href: "#method", text: "How this is measured" }));
    dl.appendChild(document.createTextNode("."));
  }

  function getJSON(url, fallback) {
    return fetch(url).then(function (r) { return r.ok ? r.json() : fallback; }).catch(function () { return fallback; });
  }
  Promise.all([getJSON("data/latest.json", null), getJSON("data/top.json", null), getJSON("data/top_history.json", [])]).then(function (res) {
    board = res[0]; top = res[1];
    if (board) drawBoard(board); else $("board").textContent = "The data could not be loaded.";
    if (top) drawTop(top, res[2]); else $("top").textContent = "The data could not be loaded.";
    drawAnswer();
    var m = location.search.match(/[?&](?:domain|host)=([^&]+)/);
    var h = normal(decodeURIComponent(m ? m[1] : location.hash.slice(1)));
    if (h && h !== "method") { $("host").value = h; check(h); }
  });
  setInterval(function () { if (board || top) drawAnswer(); }, 3600000);

  if (CFG.alertUrl) { $("alert").hidden = false; $("alert-link").href = CFG.alertUrl; }
  if (CFG.repo) {
    $("footer").appendChild(para(["Open source, no dependencies: ", el("a", { href: CFG.repo, text: CFG.repo.replace(/^https:\/\//, "") }),
      ". By ", el("a", { href: CFG.repo.replace(/\/[^/]+$/, ""), text: CFG.repo.split("/")[3] }), "."]));
  }
})();
