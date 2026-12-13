# SNIHunter
No server needed: GitHub Actions scans daily and stores results in data/.
- scan.yml: seeds + zero-rated page discovery + verified-sibling expansion, tests every host, writes data/hosts.json and data/pending.json.
- ZW hosts publish only after admin approval. Other countries publish automatically while working.
- app/ = user app, admin/ = admin app (GitHub token with repo + workflow scopes).
- Both apps test hosts on the SIM (TLS 443, HTTP 80, or DNS only) with a control host to detect zero-rating.
- Admin: 'Save SIM-passed as verified zero-rated' writes data/zero_rated.json; the next scan searches sibling subdomains of those domains.
- Edit server/seeds.json and data/discovery_pages.json to add seed sites and pages that list zero-rated sites.

## Community setup (chat + user host submissions)
1. Create a free Firebase project, add a Realtime Database, copy its URL (https://xxxx-default-rtdb.firebaseio.com).
2. In Realtime Database > Rules paste:
{"rules":{"chat":{".read":true,"$id":{".write":"!data.exists()",".validate":"newData.child('t').isString() && newData.child('t').val().length<=500 && newData.child('n').isString() && newData.child('n').val().length<=24"}},"subs":{".read":true,"$id":{".write":"!data.exists()",".validate":"newData.child('host').isString() && newData.child('host').val().length<=100"}}}}
3. Admin app > Setup: paste the URL, tap Generate admin key, then Save settings.
## App logos
Put app/resources/icon.png and admin/resources/icon.png (1024x1024 PNG) in the repo. The workflow generates the launcher icons from them.
