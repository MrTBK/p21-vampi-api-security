# Triage OWASP ZAP 2.17.1 (T018)

Sources : [zap-report.json](file:///home/tbk/Projects/sec/artifacts/zap/zap-report.json), [zap-report.html](file:///home/tbk/Projects/sec/artifacts/zap/zap-report.html), [zap-auth-tests.md](file:///home/tbk/Projects/sec/artifacts/zap/zap-auth-tests.md), [zap-bola-tests.md](file:///home/tbk/Projects/sec/artifacts/zap/zap-bola-tests.md), [zap-input-tests.md](file:///home/tbk/Projects/sec/artifacts/zap/zap-input-tests.md).

## 1. Alertes Active/Passive Scan (171 instances, 13 types)

| Alerte ZAP (Plugin ID) | Severite ZAP | Instances | Verdict de triage | Cause reelle dans VAmPI |
|---|---|---|---|---|
| `Application Error Disclosure` (`90022`) | Low | 3 | Confirme (Information Disclosure / Debug) | `app.py:17` (`debug=True`) + absence de garde `if not user:` (`users.py:33`, `users.py:211`, `books.py:27`) causant des HTTP 500 Werkzeug. |
| `Information Disclosure - Suspicious Comments` (`10027`) | Informational | 3 | Confirme (Code Source Leak via Werkzeug) | Le debogueur HTML Werkzeug expose des fragments de code Python (`if user.admin:`, `user.email = ...`). |
| `Modern Web Application` (`10109`) | Informational | 3 | Confirme (Werkzeug Debugger Actif) | Presence de `<script src="?__debugger__=yes&cmd=resource&f=debugger.js"></script>` dans les reponses 500. |
| `Cross Site Scripting (Reflected)` (`40012`) | High | 1 | Lie au debogueur HTML (pas de XSS API JSON) | `POST /books/v1` a renvoye une page HTML d'erreur Werkzeug 500 refletant `<scrIpt>alert(1);</scRipt>` dans la pile d'erreur. |
| `Buffer Overflow` (`30001`) | Medium | 1 | Faux positif (crash Python HTTP 500) | `POST /books/v1` a leve une exception Python 500 (connexion fermee), non un debordement memoire C. |
| `Cross Site Scripting Weakness (Persistent in JSON Response)` (`40014`) | Low | 2 | Informatif / faible impact API pure | Stockage sans echappement HTML dans du JSON (`application/json`). Dangereux uniquement si un client web rend ces chaines en HTML brut. |
| `Server Leaks Version Information via "Server"` (`10036`) | Low | 4 | Confirme (Durcissement HTTP) | En-tete `Server: Werkzeug/2.2.3 Python/3.11.15` expose. |
| `X-Content-Type-Options Header Missing` (`10021`) | Low | 5 | Confirme (Durcissement HTTP) | En-tete `X-Content-Type-Options: nosniff` absent. |
| `Content Security Policy (CSP) Header Not Set` (`10038`) | Medium | 3 | Informatif sur API JSON / applicable aux pages HTML Werkzeug | En-tete CSP absent sur les reponses 500 HTML. |
| `HTTP Only Site` (`10106`) | Medium | 1 | Confirme (Lab HTTP local) | Service expose en HTTP sans TLS (`localhost:5000`). |
| `Authentication Request Identified` (`10111`) | Informational | 2 | Informatif | Identification automatique de `/users/v1/login`. |
| `Session Management Response Identified` (`10112`) | Informational | 1 | Informatif | Identification du champ `auth_token`. |
| `User Agent Fuzzer` (`10104`) | Informational | 5 | Informatif / bruit | Fuzzing de l'en-tete `User-Agent` sans impact fonctionnel. |

## 2. Ecarts constates entre Active Scan automatique et tests cibles

- `SQL Injection` (`40018`, 408 requetes envoyees) n'a leve aucune alerte automatique sur `GET /users/v1/{username}`, alors que l'injection `' OR 1=1 --` est confirmee manuellement dans Postman, Newman et ZAP Request Editor (`models/user_model.py:72`). Raison : l'API renvoie HTTP 200 avec le meme schema JSON qu'un utilisateur valide.
- Les tests BOLA/IDOR (`GET /books/v1/{book}`, `PUT /users/v1/{user}/password`) et BOPLA (`admin: true`) n'ont pas ete detectes par l'Active Scan generique ; ils ont necessite les scenarios ZAP a deux utilisateurs (`zap-bola-tests.md`) et Postman/Newman.
- Le fuzzing ZAP sur `PUT /users/v1/{user}/email` a provoque un blocage CPU a 104,46 % sur le conteneur Docker (ReDoS sur l'expression reguliere `api_views/users.py:144-146`), justifiant l'exclusion de `/email` de l'Active Scan automatise et son test borne dans `zap-input-tests.md`.
