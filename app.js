// Connects each input to its tool. An empty input clears the result.
function live(id, out, render) {
  $(id).addEventListener("input", () => {
    const v = $(id).value;
    $(out).replaceChildren(...(v.trim() ? [].concat(render(v)) : []));
  });
}
const list = items => { const ul = el("ul"); items.forEach(i => ul.append(el("li", i))); return ul; };
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
const digest = async (algo, text) => hex(await crypto.subtle.digest(algo, new TextEncoder().encode(text)));

live("pw", "pwOut", v => { const r = checkPassword(v); return [el("div", `${r.level}: about ${r.bits} bits (rough estimate)`, { Weak: "high", Fair: "medium", Strong: "ok" }[r.level]), list(r.notes)]; });
$("pw").addEventListener("input", () => $("pwnOut").replaceChildren());
$("pwned").onclick = async () => {
  const pw = $("pw").value, out = $("pwnOut");
  if (!pw) return out.replaceChildren(el("div", "Type a password first."));
  out.replaceChildren(el("div", "Checking..."));
  try {
    const h = (await digest("SHA-1", pw)).toUpperCase();
    const r = await fetch("https://api.pwnedpasswords.com/range/" + h.slice(0, 5));
    if (!r.ok) throw new Error();
    const row = (await r.text()).split(/\r?\n/).find(l => l.startsWith(h.slice(5) + ":"));
    if ($("pw").value !== pw) return; // the password changed while waiting
    out.replaceChildren(row ? el("div", `Found ${Number(row.split(":")[1]).toLocaleString()} times in known breaches. Do not use it.`, "high") : el("div", "Not found in known breaches.", "ok"));
  } catch { out.replaceChildren(el("div", "The breach service could not be reached. Try again later.", "medium")); }
};
live("url", "urlOut", v => {
  const r = checkUrl(v);
  if (!r) return el("div", "That is not a web link.");
  return [el("div", `${r.level} (${r.score}/100)`, r.score >= 50 ? "high" : r.score >= 20 ? "medium" : "ok"), el("div", `Real domain: ${r.domain}`), list(r.reasons.map(x => x.why))];
});
live("h", "hOut", v => { const r = identifyHash(v); return el("div", r.length ? "Could be: " + r.join(", ") : "Not a known hash format."); });
$("ht").addEventListener("input", async () => {
  const v = $("ht").value;
  const rows = v ? await Promise.all(["SHA-1", "SHA-256", "SHA-512"].map(async a => [a, [await digest(a, v), "mono"]])) : [];
  if ($("ht").value === v) $("htOut").replaceChildren(...(v ? [table(["Algorithm", "Hash"], rows)] : []));
});
live("j", "jOut", v => {
  try { const r = inspectJwt(v); return [el("pre", JSON.stringify(r.header, null, 2)), el("pre", JSON.stringify(r.payload, null, 2)), r.issues.length ? list(r.issues) : el("div", "No weak settings found.", "ok")]; }
  catch (e) { return el("div", e.message, "high"); }
});
live("hd", "hdOut", v => {
  const r = gradeHeaders(v);
  if (!r) return el("div", "No headers found. Use the form Name: value.");
  return [el("div", `Grade ${r.grade} (${r.score}/100)`, r.score >= 70 ? "ok" : r.score >= 50 ? "medium" : "high"), table(["Header", "Status", "Why it matters"], r.checks.map(c => [c.name, c.present ? ["Present", "ok"] : ["Missing", "high"], c.why])), list(r.leaks)];
});
live("sn", "snOut", v => { const r = subnet(v); return r ? table(["Field", "Value"], [["Network", r.network], ["Mask", r.mask], ["Broadcast", r.broadcast], ["Usable range", `${r.first} to ${r.last}`], ["Usable hosts", r.hosts.toLocaleString()], ["Private (RFC 1918)", r.private ? "Yes" : "No"]]) : el("div", "Use the form 192.168.1.0/24."); });
live("io", "ioOut", v => { const e = Object.entries(extractIocs(v)).filter(([, x]) => x.length); return e.length ? table(["Type", "Found"], e.map(([k, x]) => [k, x.join("\n")])) : el("div", "No indicators found."); });

const METRICS = { AV: ["Attack vector", { N: "Network", A: "Adjacent", L: "Local", P: "Physical" }], AC: ["Attack complexity", { L: "Low", H: "High" }], PR: ["Privileges required", { N: "None", L: "Low", H: "High" }], UI: ["User interaction", { N: "None", R: "Required" }], S: ["Scope", { U: "Unchanged", C: "Changed" }], C: ["Confidentiality", { N: "None", L: "Low", H: "High" }], I: ["Integrity", { N: "None", L: "Low", H: "High" }], A: ["Availability", { N: "None", L: "Low", H: "High" }] };
for (const [k, [label, options]] of Object.entries(METRICS)) {
  const box = el("div"), l = el("label", label), s = el("select");
  s.id = "cv" + k; l.htmlFor = s.id;
  for (const [v, t] of Object.entries(options)) { const o = el("option", t); o.value = v; s.append(o); }
  s.onchange = score; box.append(l, s); $("cv").append(box);
}
function score() {
  const r = cvss(Object.fromEntries(Object.keys(METRICS).map(k => [k, $("cv" + k).value])));
  $("cvOut").replaceChildren(el("div", `${r.score.toFixed(1)} ${r.level}`, r.score >= 7 ? "high" : r.score >= 4 ? "medium" : "low"), el("div", r.vector, "mono"));
}
score();
