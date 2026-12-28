# Security Mini Tools

![CI](https://github.com/harsh-bhadriraju/security-mini-tools/actions/workflows/ci.yml/badge.svg)

Eight small security tools that run in the browser.

**[Open the live tools](https://harsh-bhadriraju.github.io/security-mini-tools/)**

| Tool | What it does |
|---|---|
| Password checker | Estimates strength and can check known breaches |
| Phishing link checker | Scores warning signs in a link without opening it |
| Hash identifier and generator | Suggests hash types, creates SHA-1, SHA-256 and SHA-512 |
| JWT inspector | Decodes a token and points out weak settings |
| Security header grader | Grades pasted HTTP response headers |
| Subnet calculator | Shows range, mask and host count for an IPv4 network |
| Indicator extractor | Pulls addresses, links, hashes and CVEs out of a report and defangs them |
| CVSS 3.1 calculator | Calculates the base score and vector |

**Category:** Security Automation

## Problem

Many online security tools ask people to upload passwords, tokens or headers to an unknown server.

## Key features

- Everything except the optional breach check runs locally
- Input is always shown as text, so pasted code cannot run
- CVSS results are tested against known scores

## Technologies

JavaScript, HTML and CSS without libraries. Tested with the Node.js test runner.

## Architecture

```mermaid
flowchart LR
  A[Input] --> B[tools.js: pure functions]
  B --> C[app.js: shows the result]
  T[test.js] --> B
```

## Installation

Nothing to install. Use the live tools, or run them locally:

```
git clone https://github.com/harsh-bhadriraju/security-mini-tools.git
cd security-mini-tools
python -m http.server 8000
```

Then open http://localhost:8000.

## Screenshot

![Phishing link checker](screenshots/tools.png)

## Privacy

Nothing you type is uploaded, with one exception. The optional breach check sends
the first 5 characters of the password's SHA-1 hash to Have I Been Pwned. The
password is never sent. This method is called k-anonymity.

## Limitations

- Password strength is a rough estimate. It does not know dictionary words, so it rates phrases made of common words too highly.
- The link checker knows only a short list of brands.
- The link checker uses simple rules, so it can miss phishing and flag safe links.
- The JWT inspector does not verify signatures.
- Header scores use this project's own weights.

## Tests

Needs Node.js 18 or newer: `node --test`

## Interview preparation

A beginner-friendly explanation of the code is in [INTERVIEW_PREPARATION.md](INTERVIEW_PREPARATION.md).

## Ethical and legal notice

For education and defense only. Analyze only logs, links and data that you own or have permission to use.

## License

[MIT](LICENSE)
