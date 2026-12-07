# CORS Misconfiguration Checker

A zero-dependency Python tool that probes a URL with a battery of
hostile Origin headers and tells you, in plain language, whether the
CORS policy can be abused.

CORS mistakes are one of the most common findings in web and API
assessments. The dangerous pattern is simple: the server reflects any
Origin it receives and also sends
`Access-Control-Allow-Credentials: true`. At that point every website
a logged-in user visits can read that user's authenticated API
responses.

## What it tests

- Arbitrary origin reflection, with and without credentials
- Wildcard `Access-Control-Allow-Origin: *` combined with credentials
- Trusting the `null` origin (sent by sandboxed iframes, redirects and
  local files, so fully attacker controllable)
- Trusting subdomains of the target
- Prefix and suffix lookalike hosts, for example
  `api.example.com.evil.com` or `evilapi.example.com`
- A preflight request carrying custom headers from an attacker origin
- Multi-value `Access-Control-Allow-Origin` headers: every listed
  origin is checked, so an attacker origin hiding in a list is still
  flagged

## Installation

There is nothing to install. Clone the repository and run the script
with Python 3.9 or newer:

```bash
git clone https://github.com/RahilSahu/cors-misconfiguration-checker.git
cd cors-misconfiguration-checker
```

The tool uses only the Python standard library, so there are no
third-party packages to add and no virtual environment to manage.

## Usage

```bash
python3 cors_check.py https://api.example.com/me
python3 cors_check.py https://api.example.com/me --json
```

Example output:

```text
[CRITICAL] Arbitrary origin reflection
  Origin sent: https://evil-attacker.example
  ACAO: https://evil-attacker.example  ACAC: true
  Server reflects an arbitrary Origin AND allows credentials. Any
  website can read this user's authenticated responses from this API.
```

Exit code is 1 when a critical or high finding is present.

## How to fix a finding

- Allowlist exact origins, never reflect the Origin header back
- Never combine a reflected or wildcard origin with credentials
- Do not trust `null`, subdomains, or string suffix matches
- Keep the allowlist in configuration, reviewed like firewall rules

## Requirements

Python 3.9 or newer. No packages to install.

## Tests

The classification logic is unit tested offline:

```bash
python3 -m unittest discover -s tests
```

## Responsible use

Only test applications you own or are authorised to test.

## Output

Plain text by default: one block per finding with a severity label
(for example [CRITICAL]), the Origin that was sent, the response
headers the server returned, and what the result means, as in the
example above. With `--json`, the report is printed as a JSON object
with the URL, the worst severity and the findings.

## Project structure

```text
cors_check.py                the tool itself, one self-contained file
tests/test_cors_check.py     offline unit tests, run in CI on every push
CONTRIBUTING.md              how to propose a change
SECURITY.md                  how to report a security issue in this tool
LICENSE                      MIT license
```

## Development

The ground rules live in CONTRIBUTING.md: Python 3.9 or newer,
standard library only (pull requests must not add dependencies), all
tests passing, and new behaviour covered by new tests. The same test
command runs in GitHub Actions on every push and pull request through
`.github/workflows/tests.yml`, on Python 3.12. To report a security
issue in the tool itself, follow SECURITY.md instead of opening a
public issue.

## Author

Rahil Sahu, Penetration Tester and Application Security Engineer.

- GitHub: [@RahilSahu](https://github.com/RahilSahu)
- Portfolio: https://rahilsahu-portfolio.netlify.app

## License

MIT, see LICENSE.
