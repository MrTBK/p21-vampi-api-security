# OWASP ZAP - Validation des entrees (Active Scan + Manual Request Editor)

## 1. Requetes manuelles ZAP (cas non couverts automatiquement par Active Scan)

### JSON malforme sur POST /users/v1/register
- Statut HTTP : `HTTP/1.1 400 BAD REQUEST` (duree : `0.012s`)
- Classification : `ATTACK REJECTED`
- Reponse : `{
  "message": "Request body is not valid JSON",
  "status": "fail"
}`

### Corps JSON null sur POST /users/v1/register
- Statut HTTP : `HTTP/1.1 400 BAD REQUEST` (duree : `0.011s`)
- Classification : `ATTACK REJECTED`
- Reponse : `{
  "message": "Request body is not valid JSON",
  "status": "fail"
}`

### Champs requis manquants ({}) sur POST /users/v1/register
- Statut HTTP : `HTTP/1.1 400 BAD REQUEST` (duree : `0.02s`)
- Classification : `ATTACK REJECTED`
- Reponse : `{ "status": "fail", "message": "'username' is a required property"}`

### Types invalides sur POST /users/v1/register
- Statut HTTP : `HTTP/1.1 400 BAD REQUEST` (duree : `0.012s`)
- Classification : `ATTACK REJECTED`
- Reponse : `{
  "message": "123 is not of type 'string' - 'username'",
  "status": "fail"
}`

### Format email invalide sur PUT /users/v1/alice_zap/email
- Statut HTTP : `HTTP/1.1 400 BAD REQUEST` (duree : `0.016s`)
- Classification : `ATTACK REJECTED`
- Reponse : `{ "status": "fail", "message": "Please Provide a valid email address."}`

### Champ secret manquant sur POST /books/v1
- Statut HTTP : `HTTP/1.1 400 BAD REQUEST` (duree : `0.017s`)
- Classification : `ATTACK REJECTED`
- Reponse : `{ "status": "fail", "message": "Please provide a proper JSON body."}`

### Type password invalide (entier) sur PUT /users/v1/alice_zap/password
- Statut HTTP : `HTTP/1.1 400 BAD REQUEST` (duree : `0.015s`)
- Classification : `ATTACK REJECTED`
- Reponse : `{
  "message": "12345 is not of type 'string' - 'password'",
  "status": "fail"
}`

### Test borne ReDoS sur PUT /users/v1/alice_zap/email (22 chars)
- Statut HTTP : `HTTP/1.1 400 BAD REQUEST` (duree : `0.106s`)
- Classification : `INCONCLUSIVE`
- Reponse : `{ "status": "fail", "message": "Please Provide a valid email address."}`

## 2. Couverture reelle de l'Active Scan ZAP

- Scan ID : `0`
- Exclusions explicites de l'Active Scan : `.*/createdb.*` (eviter reset DB en cours de scan) et `.*/email.*` (eviter blocage complet du serveur mono-thread Flask par ReDoS; teste manuellement ci-dessus).
- URLs testees (22) :
  - `http://localhost:5000`
  - `http://localhost:5000/`
  - `http://localhost:5000/books`
  - `http://localhost:5000/books/v1`
  - `http://localhost:5000/books/v1/bobZapBook`
  - `http://localhost:5000/books/v1/bookTitle77`
  - `http://localhost:5000/createdb`
  - `http://localhost:5000/me`
  - `http://localhost:5000/users`
  - `http://localhost:5000/users/v1`
  - `http://localhost:5000/users/v1/_debug`
  - `http://localhost:5000/users/v1/alice_zap`
  - `http://localhost:5000/users/v1/alice_zap/email`
  - `http://localhost:5000/users/v1/alice_zap/password`
  - `http://localhost:5000/users/v1/bob_zap`
  - `http://localhost:5000/users/v1/bob_zap/email`
  - `http://localhost:5000/users/v1/bob_zap/password`
  - `http://localhost:5000/users/v1/login`
  - `http://localhost:5000/users/v1/name1`
  - `http://localhost:5000/users/v1/name1/email`
  - `http://localhost:5000/users/v1/name1/password`
  - `http://localhost:5000/users/v1/register`

### Regles executees (Active Scan)

- `6` `Path Traversal` : statut=`Complete` requetes=`282`
- `7` `Remote File Inclusion` : statut=`Complete` requetes=`180`
- `10045` `Source Code Disclosure - /WEB-INF Folder` : statut=`Complete` requetes=`2`
- `10048` `Remote Code Execution - Shell Shock` : statut=`Complete` requetes=`36`
- `20015` `Heartbleed OpenSSL Vulnerability` : statut=`Complete` requetes=`3`
- `20017` `Source Code Disclosure - CVE-2012-1823` : statut=`Complete` requetes=`15`
- `20018` `Remote Code Execution - CVE-2012-1823` : statut=`Complete` requetes=`54`
- `20019` `External Redirect` : statut=`Complete` requetes=`162`
- `40009` `Server Side Include` : statut=`Complete` requetes=`72`
- `40012` `Cross Site Scripting (Reflected)` : statut=`Complete` requetes=`90`
- `40016` `Cross Site Scripting (Persistent) - Prime` : statut=`Complete` requetes=`18`
- `40017` `Cross Site Scripting (Persistent) - Spider` : statut=`Complete` requetes=`27`
- `40014` `Cross Site Scripting (Persistent)` : statut=`Complete` requetes=`31`
- `40018` `SQL Injection` : statut=`Complete` requetes=`408`
- `40019` `SQL Injection - MySQL (Time Based)` : statut=`Complete` requetes=`180`
- `40020` `SQL Injection - Hypersonic SQL (Time Based)` : statut=`Complete` requetes=`180`
- `40021` `SQL Injection - Oracle (Time Based)` : statut=`Complete` requetes=`90`
- `40022` `SQL Injection - PostgreSQL (Time Based)` : statut=`Complete` requetes=`90`
- `40026` `Cross Site Scripting (DOM Based)` : statut=`Skipped, failed to start or connect to the browser.` requetes=`0`
- `40027` `SQL Injection - MsSQL (Time Based)` : statut=`Complete` requetes=`180`
- `40043` `Log4Shell` : statut=`Skipped, no Active Scan OAST service is selected.` requetes=`0`
- `40045` `Spring4Shell` : statut=`Complete` requetes=`44`
- `40048` `Remote Code Execution (React2Shell)` : statut=`Complete` requetes=`1`
- `90019` `Server Side Code Injection` : statut=`Complete` requetes=`144`
- `90020` `Remote OS Command Injection` : statut=`Complete` requetes=`342`
- `90021` `XPath Injection` : statut=`Complete` requetes=`54`
- `90023` `XML External Entity Attack` : statut=`Complete` requetes=`0`
- `90024` `Generic Padding Oracle` : statut=`Complete` requetes=`0`
- `90034` `Cloud Metadata Potentially Exposed` : statut=`Complete` requetes=`13`
- `90035` `Server Side Template Injection` : statut=`Complete` requetes=`252`
- `90036` `Server Side Template Injection (Blind)` : statut=`Complete` requetes=`216`
- `90037` `Remote OS Command Injection (Time Based)` : statut=`Complete` requetes=`288`
- `0` `Directory Browsing` : statut=`Complete` requetes=`27`
- `10106` `HTTP Only Site` : statut=`Complete` requetes=`0`
- `30001` `Buffer Overflow` : statut=`Complete` requetes=`18`
- `30002` `Format String Error` : statut=`Complete` requetes=`52`
- `40003` `CRLF Injection` : statut=`Complete` requetes=`126`
- `40008` `Parameter Tampering` : statut=`Complete` requetes=`90`
- `40028` `ELMAH Information Leak` : statut=`Complete` requetes=`1`
- `40029` `Trace.axd Information Leak` : statut=`Complete` requetes=`8`
- `40032` `.htaccess Information Leak` : statut=`Complete` requetes=`8`
- `40034` `.env Information Leak` : statut=`Complete` requetes=`8`
- `40042` `Spring Actuator Information Leak` : statut=`Complete` requetes=`2`
- `40035` `Hidden File Finder` : statut=`Complete` requetes=`52`
- `40044` `Exponential Entity Expansion (Billion Laughs Attack)` : statut=`Complete` requetes=`0`
- `90017` `XSLT Injection` : statut=`Complete` requetes=`104`
- `10047` `HTTPS Content Available via HTTP` : statut=`Complete` requetes=`0`
- `10058` `GET for POST` : statut=`Complete` requetes=`0`
- `10104` `User Agent Fuzzer` : statut=`Complete` requetes=`324`
- `50000` `Script Active Scan Rules` : statut=`Skipped, no scripts enabled.` requetes=`0`
- `90026` `SOAP Action Spoofing` : statut=`Complete` requetes=`0`
- `90029` `SOAP XML Injection` : statut=`Complete` requetes=`0`

### Alertes ZAP brutes remontees (171)

- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/me` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/books/v1` (POST) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/login` (POST) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/register` (POST) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/createdb` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/me` (GET) - evidence=``
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/createdb` (GET) - evidence=``
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/books/v1/bobZapBook` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Informational] `Authentication Request Identified` (pluginId=10111) sur `http://localhost:5000/users/v1/login` (POST) - evidence=`password`
- [Informational] `Authentication Request Identified` (pluginId=10111) sur `http://localhost:5000/users/v1/login` (POST) - evidence=`password`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/bob_zap` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Informational] `Session Management Response Identified` (pluginId=10112) sur `http://localhost:5000/users/v1/login` (POST) - evidence=`auth_token`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/bob_zap/email` (PUT) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/bob_zap/password` (PUT) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/users/v1/bob_zap` (GET) - evidence=``
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/books/v1/bobZapBook` (GET) - evidence=``
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/bob_zap` (DELETE) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/register` (POST) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/register` (POST) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/register` (POST) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/alice_zap/email` (PUT) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/books/v1` (POST) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/alice_zap/password` (PUT) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/books/v1` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/books/v1/bookTitle77` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Application Error Disclosure` (pluginId=90022) sur `http://localhost:5000/me` (GET) - evidence=`HTTP/1.1 500 INTERNAL SERVER ERROR`
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/` (GET) - evidence=``
- [Medium] `Content Security Policy (CSP) Header Not Set` (pluginId=10038) sur `http://localhost:5000/me` (GET) - evidence=``
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/login` (POST) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/register` (POST) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/name1` (GET) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Low] `Application Error Disclosure` (pluginId=90022) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=`HTTP/1.1 500 INTERNAL SERVER ERROR`
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/name1/password` (PUT) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Medium] `Content Security Policy (CSP) Header Not Set` (pluginId=10038) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Low] `Application Error Disclosure` (pluginId=90022) sur `http://localhost:5000/users/v1/name1/email` (PUT) - evidence=`HTTP/1.1 500 INTERNAL SERVER ERROR`
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Low] `X-Content-Type-Options Header Missing` (pluginId=10021) sur `http://localhost:5000/users/v1/name1` (GET) - evidence=``
- [Informational] `Authentication Request Identified` (pluginId=10111) sur `http://localhost:5000/users/v1/login` (POST) - evidence=`password`
- [Medium] `Content Security Policy (CSP) Header Not Set` (pluginId=10038) sur `http://localhost:5000/users/v1/name1/email` (PUT) - evidence=``
- [Informational] `Information Disclosure - Suspicious Comments` (pluginId=10027) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=`te_user
    if user.admin:
       ^^^^^^^^^^^`
- [Informational] `Modern Web Application` (pluginId=10109) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=`<script src="?__debugger__=yes&amp;cmd=resource&amp;f=debugger.js"></script>`
- [Informational] `Information Disclosure - Suspicious Comments` (pluginId=10027) sur `http://localhost:5000/users/v1/name1/email` (PUT) - evidence=`in update_email
    user.email = request_dat`
- [Informational] `Modern Web Application` (pluginId=10109) sur `http://localhost:5000/users/v1/name1/email` (PUT) - evidence=`<script src="?__debugger__=yes&amp;cmd=resource&amp;f=debugger.js"></script>`
- [Informational] `Information Disclosure - Suspicious Comments` (pluginId=10027) sur `http://localhost:5000/me` (GET) - evidence=` me
    'username': user.username,
         `
- [Informational] `Modern Web Application` (pluginId=10109) sur `http://localhost:5000/me` (GET) - evidence=`<script src="?__debugger__=yes&amp;cmd=resource&amp;f=debugger.js"></script>`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/name1/email` (PUT) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [Low] `Server Leaks Version Information via "Server" HTTP Response Header Field` (pluginId=10036) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=`Werkzeug/2.2.3 Python/3.11.15`
- [High] `Cross Site Scripting (Reflected)` (pluginId=40012) sur `http://localhost:5000/books/v1` (POST) - evidence=`<scrIpt>alert(1);</scRipt>`
- [Low] `Cross Site Scripting Weakness (Persistent in JSON Response)` (pluginId=40014) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Low] `Cross Site Scripting Weakness (Persistent in JSON Response)` (pluginId=40014) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Medium] `HTTP Only Site` (pluginId=10106) sur `http://localhost:5000/` (GET) - evidence=``
- [Medium] `Buffer Overflow` (pluginId=30001) sur `http://localhost:5000/books/v1` (POST) - evidence=`Connection: close`
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/login` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/register` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/name1` (DELETE) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/alice_zap` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (POST) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/books/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1/_debug` (GET) - evidence=``
- [Informational] `User Agent Fuzzer` (pluginId=10104) sur `http://localhost:5000/users/v1` (GET) - evidence=``