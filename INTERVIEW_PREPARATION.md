# Interview preparation: Security Mini Tools

A study guide for explaining this project. Keep the code open next to it and find every part that is mentioned.

## 1. What problem does it solve?

Many online security tools ask people to paste passwords or tokens into an unknown server. These eight tools run in the browser instead.

## 2. Why did I build it?

Write this answer in your own words, because an interviewer will notice a memorized one. Two honest starting points: which of the eight tools have you needed yourself, and which one can you explain best?

## 3. How does the architecture work?

`tools.js` contains one pure function per tool: text goes in, a result comes out. `app.js` connects each function to its input field. `test.js` checks the functions without a browser.

## 4. Important components

- **`tools.js`** All the logic.
- **`app.js`** Reads inputs and shows results.
- **`dom.js`** Safe helpers for page content.
- **`index.html`** One section per tool.

## 5. Important functions

- **`checkPassword()`** Estimates strength in bits. Predictable characters, such as repeats, abc and qwerty, add almost nothing.
- **`checkUrl()`** Adds points for warning signs in a link, without opening it.
- **`inspectJwt()`** Decodes a token and lists weak settings. It does not verify the signature.
- **`subnet()`** Calculates range and mask with plain arithmetic.
- **`cvss()`** Follows the CVSS 3.1 formula published by FIRST.

## 6. Detection logic

The link checker looks for number addresses, text before an @, brand names on foreign domains, swapped characters such as paypa1, many subdomains and missing encryption. Each sign adds points, and every point is explained.

## 7. Technologies and reasons

- **Web Crypto:** The browser's own hash functions, so no self-written cryptography.
- **Have I Been Pwned range API:** Checks leaked passwords without sending the password.
- **Node.js test runner:** Built in.

## 8. Which security problems does it address?

It teaches about weak and leaked passwords, phishing links, badly configured tokens and missing security headers.

## 9. Limitations

- The password estimate does not know dictionary words
- The link checker knows few brands and never sees the real page
- The JWT inspector does not verify signatures
- The header score uses this project's own weights

## 10. What would I improve next?

Replace the password estimate with an established library such as zxcvbn, and test the link checker on a public phishing list.

## 11. Ten interview questions

**1. How does k-anonymity protect the password?**

Only the first 5 characters of its SHA-1 hash are sent. The server returns hundreds of possible matches, and the browser compares the rest.

**2. Is SHA-1 acceptable there?**

SHA-1 is broken for signatures. Here it is only the lookup format of the service. It must not be used to store passwords.

**3. How should passwords be stored?**

With a slow, salted algorithm such as Argon2id or bcrypt.

**4. Is a JWT encrypted?**

Normally not. It is encoded and signed, so anyone can read it, but changes are detected.

**5. What is the `none` algorithm problem?**

Some servers accepted tokens that claim to need no signature, so anyone could write their own token.

**6. Why can `https://google.com@203.0.113.5` fool people?**

Everything before the @ is a user name. The real host is 203.0.113.5.

**7. What does Content-Security-Policy do?**

It tells the browser which sources may load scripts, which limits the damage of XSS.

**8. How many usable hosts are in a /26?**

64 addresses minus network and broadcast address, so 62.

**9. How do you know that the CVSS calculator is right?**

It was compared with an independent library for all 2,592 base combinations, without a difference.

**10. Tell me about a bug you fixed.**

The link checker called the real hdfcbank.com an impostor, because it searched for brand names anywhere in the text. It now compares whole words, and tests cover real banks.

## 12. Five changes to make yourself

1. Add your own bank to the brand list, with a test for the real site and a fake one.
2. Add an IPv6 mode to the subnet calculator.
3. Add a copy button to the hash results.
4. Teach the password checker 100 common words.
5. Add the Cross-Origin-Opener-Policy header to the grader and justify its weight.

Commit each change yourself, with a message that says what you changed and why.
