(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var all = [];
  var rows = [];
  function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]; }); }
  function uniq(values) { return Array.from(new Set(values.filter(function (v) { return v != null && v !== ""; }))).sort(); }
  function fillSelect(el, values) {
    values.forEach(function (v) {
      var o = document.createElement("option");
      o.value = v; o.textContent = v;
      el.appendChild(o);
    });
  }
  function apply() {
    var q = $("q").value.trim().toLowerCase();
    var proto = $("protocol").value;
    var anon = $("anonymity").value;
    var country = $("country").value;
    rows = all.filter(function (p) {
      if (proto && String(p.protocol) !== proto) return false;
      if (anon && String(p.anonymity || "unknown") !== anon) return false;
      if (country && String(p.country || "unknown") !== country) return false;
      if (q) {
        var hay = [p.address, p.exit_ip, p.country, p.asn, p.protocol, p.anonymity].join(" ").toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    }).sort(function (a, b) { return (Number(a.latency_ms) || 0) - (Number(b.latency_ms) || 0); });
    render();
  }
  function render() {
    $("meta").textContent = "Showing " + rows.length + " of " + all.length + " validated proxies";
    var empty = $("empty");
    if (rows.length === 0) {
      $("rows").textContent = "";
      empty.hidden = false;
      empty.textContent = all.length === 0 ? "No validated proxies published yet. The weekly workflow runs Mondays 05:23 UTC; trigger it manually with workflow_dispatch or run proxy_scraper.py locally." : "No proxies match these filters.";
      return;
    }
    empty.hidden = true;
    $("rows").innerHTML = rows.map(function (p) {
      return "<tr><td>" + esc(p.address) + "</td><td>" + esc(p.protocol) + "</td><td class=\"num\">" +
        (p.latency_ms != null ? Math.round(Number(p.latency_ms)) + " ms" : "-") + "</td><td class=\"ip\">" + esc(p.exit_ip || "-") +
        "</td><td class=\"country\">" + esc(p.country || "-") + "</td><td><span class=\"asn\" title=\"" + esc(p.asn || "-") + "\">" + esc(p.asn || "-") + "</span></td><td>" + esc(p.anonymity || "-") + "</td></tr>";
    }).join("");
  }
  function downloadCsv() {
    var header = ["address", "protocol", "latency_ms", "exit_ip", "country", "asn", "anonymity"];
    var lines = [header.join(",")].concat(rows.map(function (p) {
      return header.map(function (k) {
        var v = p[k] == null ? "" : String(p[k]);
        return /[",\r\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
      }).join(",");
    }));
    var blob = new Blob([lines.join("\n")], { type: "text/csv" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "validated-proxies.csv";
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }
  fetch("proxies.json", { cache: "no-store" }).then(function (r) {
    if (!r.ok) throw new Error("HTTP " + r.status);
    return r.json();
  }).then(function (data) {
    all = Array.isArray(data.proxies) ? data.proxies : [];
    var gen = data.generated_at ? new Date(data.generated_at).toLocaleString() : "unknown";
    var fastest = all.length ? Math.round(Math.min.apply(null, all.map(function (p) { return Number(p.latency_ms) || 1e9; }))) : null;
    $("stats").textContent = all.length + " validated proxies" + (fastest != null ? " · fastest " + fastest + " ms" : "") + " · generated " + gen;
    fillSelect($("protocol"), uniq(all.map(function (p) { return p.protocol; })));
    fillSelect($("anonymity"), uniq(all.map(function (p) { return p.anonymity || "unknown"; })));
    fillSelect($("country"), uniq(all.map(function (p) { return p.country || "unknown"; })));
    apply();
  }).catch(function (e) {
    $("stats").textContent = "Could not load proxies.json (" + e.message + ")";
    all = [];
    apply();
  });
  ["q", "protocol", "anonymity", "country"].forEach(function (id) { $(id).addEventListener("input", apply); $(id).addEventListener("change", apply); });
  $("clear").addEventListener("click", function () { $("q").value = ""; $("protocol").value = ""; $("anonymity").value = ""; $("country").value = ""; apply(); });
  $("csv").addEventListener("click", downloadCsv);
})();
