const test = require("node:test"), assert = require("node:assert"), T = require("./tools.js");
const vec = s => Object.fromEntries(s.split("/").map(p => p.split(":")));
const jwt = (h, p) => [h, p].map(o => Buffer.from(JSON.stringify(o)).toString("base64url")).join(".") + ".x";

test("password", () => {
  assert.equal(T.checkPassword("P@ssw0rd1").level, "Weak");
  assert.equal(T.checkPassword("violet-Tram7-cactus-Orbit").level, "Strong");
  assert.equal(T.checkPassword("").bits, 0);
});
test("phishing links", () => {
  assert.equal(T.checkUrl("https://www.google.com/search?q=x").score, 0);
  assert.equal(T.checkUrl("https://www.amazon.co.in/").score, 0);
  assert.equal(T.checkUrl("http://paypal.com.verify-login.example.top/").level, "High risk");
  assert.equal(T.checkUrl("https://google.com@203.0.113.5/").host, "203.0.113.5");
  assert.equal(T.checkUrl("javascript:alert(1)"), null);
});
test("hashes", () => {
  assert.ok(T.identifyHash("5d41402abc4b2a76b9719d911017c592").includes("MD5"));
  assert.deepEqual(T.identifyHash("not a hash"), []);
});
test("jwt", () => {
  assert.ok(T.inspectJwt(jwt({ alg: "none" }, { sub: "1" })).issues.length === 2);
  assert.deepEqual(T.inspectJwt(jwt({ alg: "RS256" }, { exp: 2000 }), 1000).issues, []);
  assert.throws(() => T.inspectJwt("abc"));
});
test("headers", () => {
  assert.equal(T.gradeHeaders("Server: nginx/1.18.0").grade, "F");
  assert.equal(T.gradeHeaders("strict-transport-security: a\ncontent-security-policy: frame-ancestors 'none'\nx-content-type-options: nosniff\nreferrer-policy: no-referrer\npermissions-policy: x=()").grade, "A");
});
test("subnet", () => {
  assert.deepEqual(T.subnet("192.168.1.77/26"), { network: "192.168.1.64", mask: "255.255.255.192", broadcast: "192.168.1.127", first: "192.168.1.65", last: "192.168.1.126", hosts: 62, private: true });
  assert.equal(T.subnet("10.0.0.0/31").hosts, 2);
  assert.equal(T.subnet("0.0.0.0/0").mask, "0.0.0.0");
  assert.equal(T.subnet("300.1.1.1/24"), null);
});
test("indicators", () => {
  const r = T.extractIocs("Seen 203.0.113[.]9 and hxxp://bad.example/a.exe, CVE-2021-44228, version 1.2.3.4.5");
  assert.deepEqual(r["IP addresses"], ["203[.]0[.]113[.]9"]);
  assert.deepEqual(r.Links, ["hxxp://bad[.]example/a[.]exe"]);
  assert.deepEqual(r.CVEs, ["CVE-2021-44228"]);
});
test("cvss", () => {
  for (const [v, s] of [["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8], ["AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10], ["AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1], ["AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8], ["AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0]])
    assert.equal(T.cvss(vec(v)).score, s, v);
});

// Regression tests for bugs found in the December 2026 audit
test("real sites are not called impostors", () => {
  for (const u of ["https://pineapple.com/", "https://www.appleby.edu/", "https://www.hdfcbank.com/", "https://www.icicibank.com/"])
    assert.equal(T.checkUrl(u).score, 0, u);
});
test("imitated names are caught", () => {
  for (const u of ["https://paypa1.com/", "https://micr0soft.com/", "https://paypal-login.com/", "https://paypalsecure.com/"])
    assert.ok(T.checkUrl(u).score >= 35, u);
});
test("long but predictable passwords are weak", () => {
  for (const p of ["aaaaaaaaaaaaaaaaaaaa", "abcdefghijklmnop", "qwertyuiopasdfghjkl"]) assert.equal(T.checkPassword(p).level, "Weak", p);
});
test("a JWT expiry that is not a number is reported", () => {
  assert.match(T.inspectJwt(jwt({ alg: "RS256" }, { exp: "soon" })).issues[0], /not a number/);
});
