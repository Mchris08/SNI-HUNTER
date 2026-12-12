# SNIHunter
No server needed: GitHub Actions scans daily and stores results in data/.
- scan.yml: seeds + zero-rated page discovery + verified-sibling expansion, tests every host, writes data/hosts.json and data/pending.json.
- ZW hosts publish only after admin approval. Other countries publish automatically while working.
- app/ = user app, admin/ = admin app (GitHub token with repo + workflow scopes).
- Both apps test hosts on the SIM (TLS 443, HTTP 80, or DNS only) with a control host to detect zero-rating.
- Admin: 'Save SIM-passed as verified zero-rated' writes data/zero_rated.json; the next scan searches sibling subdomains of those domains.
- Edit server/seeds.json and data/discovery_pages.json to add seed sites and pages that list zero-rated sites.
