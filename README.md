# SNIHunter
No server needed. GitHub Actions scans daily and hosts the data.
- scan.yml (01:00 UTC daily, on push to server/ or approvals): discovers subdomains of zero-rated seed sites (server/seeds.json), tests every host, writes data/hosts.json and data/pending.json.
- Non-ZW hosts publish automatically while working. ZW hosts publish only after approval (data/approved.json).
- app/ = user app. admin/ = separate admin app (needs a GitHub token with repo + workflow scopes).
- Both apps can test hosts over the SIM (TLS+SNI on cellular). Use No balance mode with the control host to detect zero-rating.
- Keep the repo public so the user app can read data/hosts.json, or enter a token in app Settings.
