// Pure functions only, so every tool can be tested without a browser.

// 1. Password strength: a rough estimate from length, variety and common patterns.
const COMMON = ["password", "123456", "qwerty", "admin", "welcome", "letmein", "iloveyou", "india", "abc123", "monkey"];
const ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];
// True when a character is easy to guess from the one before it: aa, ab, 21, qw.
function predictable(a, b) {
  if (Math.abs(a.charCodeAt(0) - b.charCodeAt(0)) <= 1) return true;
  return ROWS.some(row => row.includes(a) && row.includes(b) && Math.abs(row.indexOf(a) - row.indexOf(b)) === 1);
}
function checkPassword(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^a-zA-Z\d]/.test(pw)) pool += 33;
  const lower = [...pw.toLowerCase()], easy = lower.filter((c, i) => i && predictable(lower[i - 1], c)).length;
  let bits = (lower.length - easy) * Math.log2(pool || 1) + easy; // easy characters add about 1 bit
  const notes = [], plain = pw.toLowerCase().replace(/[@4]/g, "a").replace(/[$5]/g, "s").replace(/0/g, "o").replace(/[1!]/g, "i").replace(/3/g, "e");
  const hit = COMMON.find(w => pw.toLowerCase().includes(w) || plain.includes(w));
  if (hit) { bits -= hit.length * Math.log2(pool); notes.push(`Contains the common pattern "${hit}"`); }
  if (easy >= 4 && easy >= pw.length / 3) notes.push("Uses repeated characters or a sequence such as abc or qwerty");
  if (/(19|20)\d\d/.test(pw)) { bits -= 10; notes.push("Contains a year"); }
  if (pw.length < 12) notes.push("Shorter than 12 characters");
  bits = Math.max(0, Math.round(bits));
  return { bits, level: bits < 40 ? "Weak" : bits < 65 ? "Fair" : "Strong", notes };
}

// 2. Phishing link checker: rules on the text of the link. It never opens the link.
const BRANDS = ["paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook", "instagram", "whatsapp", "paytm", "phonepe", "flipkart", "hdfc", "hdfcbank", "icici", "icicibank"];
const BAIT = /^-?(login|secure|security|verify|support|account|help|update|online|kyc|pay|wallet|refund)/;
// Undo common swaps such as paypa1 or micr0soft.
const unswap = s => s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/rn/g, "m");
const SHORT = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"];
const TWO_PART = ["co.in", "co.uk", "com.au", "org.in", "net.in", "gov.in", "ac.in", "org.uk"];
function registeredDomain(host) {
  const p = host.split(".");
  return p.slice(TWO_PART.includes(p.slice(-2).join(".")) ? -3 : -2).join(".");
}
function checkUrl(text) {
  let u;
  text = text.trim();
  try { u = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(text) ? text : "http://" + text); } catch { return null; }
  if (!/^https?:$/.test(u.protocol) || !u.hostname) return null;
  const host = u.hostname, isIp = /^[\d.]+$/.test(host) || host.startsWith("["), domain = isIp ? host : registeredDomain(host);
  const reasons = [], add = (points, why) => reasons.push({ points, why });
  if (isIp) add(35, "Uses a number address instead of a name");
  if (u.username) add(35, `Text before @ hides the real site, which is ${host}`);
  if (host.includes("xn--")) add(30, "Contains special letters that can imitate normal ones");
  const main = domain.split(".")[0];
  if (!isIp && !BRANDS.includes(main)) {
    const parts = host.split(/[.-]/);
    // Whole words only, so pineapple.com does not match apple.
    const brand = BRANDS.find(b => parts.some(p => p === b || (p.startsWith(b) && BAIT.test(p.slice(b.length)))));
    const fake = BRANDS.find(b => parts.some(p => p !== b && unswap(p) === b));
    if (brand) add(35, `Mentions ${brand}, but the real domain is ${domain}`);
    else if (fake) add(50, `Imitates ${fake} with swapped characters`);
  }
  if (SHORT.includes(domain)) add(20, "Short link that hides the destination");
  if (!isIp && host.split(".").length > 4) add(15, "Unusually many subdomains");
  if (/\.(zip|top|xyz|tk|ml|gq|cf|click|icu)$/.test(host)) add(15, "Uses a domain ending often seen in abuse");
  if (u.protocol === "http:") add(10, "Not encrypted (http)");
  if (/login|verify|secure|update|account|kyc|otp/i.test(host + u.pathname)) add(10, "Uses account or urgency words");
  if (u.port) add(10, `Uses the unusual port ${u.port}`);
  const score = Math.min(100, reasons.reduce((s, r) => s + r.points, 0));
  return { host, domain, score, level: score >= 50 ? "High risk" : score >= 20 ? "Be careful" : "No warning signs found", reasons };
}

// 3. Hash identifier: guesses from length and prefix.
function identifyHash(h) {
  h = h.trim();
  if (/^\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}$/.test(h)) return ["bcrypt"];
  if (/^\$argon2(id|i|d)\$/.test(h)) return ["Argon2"];
  if (/^\$6\$/.test(h)) return ["SHA-512 crypt (Linux)"];
  if (/^\$5\$/.test(h)) return ["SHA-256 crypt (Linux)"];
  if (/^\$y\$/.test(h)) return ["yescrypt (Linux)"];
  if (/^\$1\$/.test(h)) return ["MD5 crypt (old Linux)"];
  if (!/^[a-f\d]+$/i.test(h)) return [];
  return { 32: ["MD5", "NTLM", "MD4"], 40: ["SHA-1", "RIPEMD-160"], 56: ["SHA-224", "SHA3-224"], 64: ["SHA-256", "SHA3-256"], 96: ["SHA-384", "SHA3-384"], 128: ["SHA-512", "SHA3-512", "BLAKE2b"] }[h.length] || [];
}

// 4. JWT inspector: decodes the token and points out weak settings. It does not verify the signature.
function inspectJwt(token, now = Date.now() / 1000) {
  const parts = token.trim().split(".");
  if (parts.length !== 3) throw new Error("A JWT has three parts separated by dots");
  const decode = p => {
    const raw = atob(p.replace(/-/g, "+").replace(/_/g, "/"));
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(raw, c => c.charCodeAt(0))));
  };
  let header, payload;
  try { header = decode(parts[0]); payload = decode(parts[1]); } catch { throw new Error("This token could not be decoded"); }
  if (!header || !payload || typeof header !== "object" || typeof payload !== "object") throw new Error("This token could not be decoded");
  const issues = [];
  if (String(header.alg).toLowerCase() === "none") issues.push("Algorithm is none, so anyone can forge this token");
  if (payload.exp === undefined) issues.push("No expiry time (exp)");
  else if (!Number.isFinite(payload.exp)) issues.push("The expiry time (exp) is not a number, so servers may ignore it");
  else if (payload.exp < now) issues.push("Expired on " + new Date(payload.exp * 1000).toUTCString());
  else if (payload.exp - now > 86400 * 30) issues.push("Stays valid for more than 30 days");
  if (Object.keys(payload).some(k => /pass|secret|card|ssn|aadhaar/i.test(k))) issues.push("May contain sensitive data. A JWT payload is readable by anyone");
  return { header, payload, issues };
}

// 5. Security header grader: works on pasted response headers.
const HEADERS = [["strict-transport-security", 25, "Forces encrypted connections"], ["content-security-policy", 30, "Limits which scripts can run"],
  ["x-content-type-options", 15, "Stops the browser from guessing file types"], ["x-frame-options", 15, "Stops other sites from framing the page"],
  ["referrer-policy", 10, "Limits what is shared with other sites"], ["permissions-policy", 5, "Limits camera, location and similar features"]];
function gradeHeaders(text) {
  const found = {};
  text.split(/\r?\n/).forEach(l => { const m = l.match(/^\s*([\w-]+)\s*:\s*(.+)$/); if (m) found[m[1].toLowerCase()] = m[2].trim(); });
  if (!Object.keys(found).length) return null;
  const checks = HEADERS.map(([name, points, why]) => ({ name, points, why, present: name in found || (name === "x-frame-options" && /frame-ancestors/i.test(found["content-security-policy"] || "")) }));
  const score = checks.reduce((s, c) => s + (c.present ? c.points : 0), 0), leaks = [];
  if (/\d/.test(found.server || "")) leaks.push("Server header shows a version: " + found.server);
  if (found["x-powered-by"]) leaks.push("X-Powered-By reveals: " + found["x-powered-by"]);
  return { checks, leaks, score, grade: score >= 90 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : score >= 25 ? "D" : "F" };
}

// 6. IPv4 subnet calculator.
function subnet(text) {
  const m = text.trim().match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
  if (!m || m.slice(1, 5).some(o => +o > 255) || +m[5] > 32) return null;
  const size = 2 ** (32 - m[5]), ip = m.slice(1, 5).reduce((n, o) => n * 256 + +o, 0), net = Math.floor(ip / size) * size;
  const show = n => [24, 16, 8, 0].map(s => Math.floor(n / 2 ** s) % 256).join(".");
  const small = m[5] >= 31, last = net + size - 1;
  return { network: show(net), mask: show(2 ** 32 - size), broadcast: small ? "none" : show(last), first: show(small ? net : net + 1), last: show(small ? last : last - 1), hosts: small ? size : size - 2,
    private: (net >= 167772160 && last <= 184549375) || (net >= 2886729728 && last <= 2887778303) || (net >= 3232235520 && last <= 3232301055) };
}

// 7. Indicator extractor: pulls indicators out of a report and makes them safe to share.
function extractIocs(text) {
  const t = text.replace(/\[\.\]|\(\.\)/g, ".").replace(/hxxp/gi, "http"), all = re => [...new Set(t.match(re) || [])];
  const urls = all(/https?:\/\/[^\s"'<>)\],]+/gi), emails = all(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g);
  const ips = all(/(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.]*\d)/g);
  const hashes = all(/\b(?:[a-f\d]{64}|[a-f\d]{40}|[a-f\d]{32})\b/gi), cves = all(/CVE-\d{4}-\d{4,}/gi);
  const safe = s => s.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
  return { "IP addresses": ips.map(safe), Links: urls.map(safe), Emails: emails.map(safe), Hashes: hashes, CVEs: cves };
}

// 8. CVSS 3.1 base score, following the formula in the FIRST specification.
function cvss(v) {
  const changed = v.S === "C", cia = { H: 0.56, L: 0.22, N: 0 };
  const iss = 1 - (1 - cia[v.C]) * (1 - cia[v.I]) * (1 - cia[v.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const pr = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[v.PR];
  const exploit = 8.22 * { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[v.AV] * { L: 0.77, H: 0.44 }[v.AC] * pr * { N: 0.85, R: 0.62 }[v.UI];
  const up = x => { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };
  const score = impact <= 0 ? 0 : up(Math.min((changed ? 1.08 : 1) * (impact + exploit), 10));
  const level = score === 0 ? "None" : score < 4 ? "Low" : score < 7 ? "Medium" : score < 9 ? "High" : "Critical";
  return { score, level, vector: "CVSS:3.1/" + ["AV", "AC", "PR", "UI", "S", "C", "I", "A"].map(k => k + ":" + v[k]).join("/") };
}
if (typeof module !== "undefined") module.exports = { checkPassword, checkUrl, identifyHash, inspectJwt, gradeHeaders, subnet, extractIocs, cvss };
