// Everything from the API that came from the scanned site (evidence, headers,
// URLs) is untrusted, so the DOM is built with textContent, never innerHTML.

const SEV = { critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)", info: "var(--info)" };
const GRADE = { "A+": "#34d399", A: "#34d399", B: "#a3e635", C: "#f5b100", D: "#fb6514", F: "#f04438" };
const STEPS = ["Connecting and fetching the page", "Checking TLS certificate and protocols", "Reading security headers and cookies",
  "Probing for exposed .git, .env and backups", "Testing CORS policy", "Fingerprinting JavaScript libraries", "Scoring and writing the report"];

const $ = (id) => document.getElementById(id);
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "style") n.style.cssText = v; else if (k === "class") n.className = v; else n.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) n.append(k);
  return n;
}

let reportHtml = "";
let stepTimer = null;

function startProgress() {
  $("progress").hidden = false; $("error").hidden = true; $("result").hidden = true;
  const ul = $("steps"); ul.replaceChildren();
  let i = 0;
  const tick = () => {
    [...ul.children].forEach((li) => (li.className = "done"));
    if (i < STEPS.length) { ul.append(el("li", { class: "now" }, STEPS[i++])); }
  };
  tick();
  stepTimer = setInterval(tick, 2200);
}
function stopProgress() { clearInterval(stepTimer); $("progress").hidden = true; }

function showError(msg) { const e = $("error"); e.textContent = msg; e.hidden = false; }

function fixBlock(fixes) {
  const names = Object.keys(fixes || {});
  if (!names.length) return null;
  const pre = el("pre");
  const tabs = el("div", { class: "tabs" });
  names.forEach((name, i) => {
    const b = el("button", { type: "button" }, name);
    b.addEventListener("click", () => {
      [...tabs.children].forEach((x) => x.classList.remove("on"));
      b.classList.add("on"); pre.textContent = fixes[name];
    });
    if (i === 0) { b.classList.add("on"); pre.textContent = fixes[name]; }
    tabs.append(b);
  });
  return el("div", {}, el("h4", {}, "How to fix"), tabs, pre);
}

function renderReport(r) {
  const g = $("grade"); g.textContent = r.grade; g.style.setProperty("--g", GRADE[r.grade] || "#8a97b1");
  $("r-target").textContent = r.final_url;
  $("r-meta").textContent = `Score ${r.score}/100 · ${r.requests} requests in ${r.duration_s}s · ${new Date(r.started).toLocaleString()}`;
  const counts = $("r-counts"); counts.replaceChildren();
  for (const s of ["critical", "high", "medium", "low", "info"]) {
    counts.append(el("span", { class: "cnt", style: `--c:${SEV[s]}` }, el("b", {}, String(r.counts[s])), ` ${s}`));
  }
  const list = $("findings"); list.replaceChildren();
  if (!r.findings.length) list.append(el("div", { class: "card" }, "No issues found. Nicely configured."));
  r.findings.forEach((f, i) => {
    const body = el("div", { class: "fbody" },
      el("h4", {}, "Why it matters"), el("p", {}, f.description),
      f.evidence ? el("h4", {}, "Evidence") : null, f.evidence ? el("pre", {}, f.evidence) : null,
      el("h4", {}, "Recommendation"), el("p", {}, f.recommendation),
      fixBlock(f.fixes));
    const d = el("details", { class: "finding", style: `--c:${SEV[f.severity]}` },
      el("summary", {}, el("span", { class: "pill", style: `--c:${SEV[f.severity]}` }, f.severity),
        el("span", {}, f.title), el("span", { class: "fcat" }, f.category)), body);
    if (i < 2 && ["critical", "high", "medium"].includes(f.severity)) d.open = true;
    list.append(d);
  });
  const passed = $("passed"); passed.replaceChildren(...r.passed.map((p) => el("li", {}, p.title)));
  if (r.errors.length) list.append(el("div", { class: "card" }, "Some checks could not complete: " + r.errors.join("; ")));

  const host = new URL(r.final_url).hostname.replace(/[^a-z0-9.-]/gi, "");
  $("dl-html").href = URL.createObjectURL(new Blob([reportHtml], { type: "text/html" }));
  $("dl-html").download = `security-report-${host}.html`;
  $("dl-json").href = URL.createObjectURL(new Blob([JSON.stringify(r, null, 2)], { type: "application/json" }));
  $("dl-json").download = `security-report-${host}.json`;
  $("result").hidden = false;
  $("result").scrollIntoView({ behavior: "smooth", block: "start" });
}

async function runScan(url) {
  $("go").disabled = true;
  startProgress();
  try {
    const res = await fetch("/api/scan", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, consent: $("consent").checked }),
    });
    let data = {};
    try { data = await res.json(); } catch { /* non-JSON error page */ }
    stopProgress();
    if (!res.ok) return showError(data.error || `The scan failed (HTTP ${res.status}).`);
    reportHtml = data.report_html;
    renderReport(data.report);
  } catch (e) {
    stopProgress(); showError("Network error. Check your connection and try again.");
  } finally {
    $("go").disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  $("scan-form").addEventListener("submit", (e) => {
    e.preventDefault();
    if (!$("consent").checked) return showError("Please confirm you own the site or have permission to test it.");
    runScan($("url").value);
  });
  document.querySelectorAll(".chip").forEach((c) => c.addEventListener("click", () => {
    $("url").value = c.dataset.url; $("consent").checked = true; runScan(c.dataset.url);
  }));
  $("print").addEventListener("click", () => {
    const w = window.open(URL.createObjectURL(new Blob([reportHtml], { type: "text/html" })), "_blank");
    if (w) w.addEventListener("load", () => setTimeout(() => w.print(), 300));
  });
});
