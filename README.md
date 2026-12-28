# Security Mini Tools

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

## Privacy

Nothing you type is uploaded, with one exception. The optional breach check sends
the first 5 characters of the password's SHA-1 hash to Have I Been Pwned. The
password is never sent. This method is called k-anonymity.

## Limitations

- Password strength is a rough estimate.
- The link checker uses simple rules, so it can miss phishing and flag safe links.
- The JWT inspector does not verify signatures.
- Header scores use this project's own weights.

## Tests

Needs Node.js 18 or newer: `node --test`
