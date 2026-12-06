# Simple Project Guide (P21 VAmPI Security Audit)

## 1. The big picture

Your team tested an intentionally broken practice web app called VAmPI (`erev0s/vampi:latest`) to find security holes. Think of an API as a waiter between a user and a database: you send an HTTP request, and the waiter returns data or saves changes. You ran VAmPI inside a sealed Docker box on your own laptop (`127.0.0.1:5000`) so you never touched any real website on the Internet.

Four tools were used:

1. Docker (`lab/docker-compose.yml`) runs VAmPI locally offline, and `/createdb` resets its database back to clean starting users.
2. OpenAPI and Swagger (`/openapi.json` and `/ui/`) show the menu of all 12 URL paths and 14 actions in VAmPI.
3. Postman and Newman (`artifacts/postman/`) ran 44 automated tests: 21 setup steps, 15 blocked attacks, and 8 proofs covering 6 bugs.
4. OWASP ZAP (`artifacts/zap/`) threw automatic attacks at the app and recorded 171 raw events, cleaned down to 34 instances across 13 alert types.

## 2. All 9 bugs in plain words

Your team confirmed 8 bugs (`V01` to `V08`) and flagged 1 suspected bug (`V09`).

1. `V01` (Critical, JWT secret): After login, the app gives you a signed wristband (JWT token). In `lab/vampi-src/config.py:13`, the secret password used to sign every wristband is literally the word `random`, so an attacker can forge an admin wristband.
2. `V02` (Critical, BOLA): Alice logs in with her own wristband, puts Bob's username in `PUT /users/v1/bob_p21/password`, and overwrites Bob's password (`lab/vampi-src/api_views/users.py:186-190`).
3. `V03` (High, BOLA): Alice uses her own wristband to read Bob's private book (`GET /books/v1/bobSecretBook`) because `lab/vampi-src/api_views/books.py:50-58` forgets to check the owner.
4. `V04` (Critical, BOPLA): Sending `"admin": true` inside `POST /users/v1/register` creates an admin account for free (`lab/vampi-src/api_views/users.py:60-66`).
5. `V05` (Critical, Exposed debug page): Opening `GET /users/v1/_debug` needs no login and prints every user's password in plain text (`lab/vampi-src/api_views/users.py:24-26`).
6. `V06` (Critical, SQL Injection): Searching `GET /users/v1/' OR 1=1 --` tricks the database into returning `name1` because `lab/vampi-src/models/user_model.py:72` glues user input directly into SQL.
7. `V07` (High, Active debugger): `debug=True` in `lab/vampi-src/app.py:17` causes HTTP 500 crashes to leak Python source code.
8. `V08` (Medium, User enumeration): Anyone can call `GET /users/v1` without logging in to list all accounts.
9. `V09` (Potential Medium, ReDoS): `PUT /users/v1/{username}/email` uses a slow regex (`lab/vampi-src/api_views/users.py:143-146`). ZAP fuzzing spiked CPU to 104.46%, but an isolated 22-character test finished in 0.106 seconds, so it stays marked as potential.

## 3. Meaning of CID and Postman vs ZAP

The professor asks for CID criteria and a comparison of your two tools:

- C (Confidentiality): Strangers can read private data (passwords on `/_debug`, Bob's secret book).
- I (Integrity): Strangers can change data they do not own (Bob's password, `admin: true`).
- D (Availability): Attackers can delete accounts with a forged admin token or overload CPU.
- Why both tools matter: ZAP catches server crashes and missing security headers fast, but it missed `V02`, `V03`, `V04`, and even `V06` (because the server returned HTTP 200). Postman caught those multi-user logic bugs.

## 4. Team split (15 slides in `presentation-p21-terminal.html`)

1. Med Aziz Tabakh (Slides 1 to 5): Intro, Docker and Swagger proof, local ethics setup, JWT `'random'` bug (`V01`), and key takeaway.
2. Wissal Jaafer (Slides 6 to 10): BOLA (`V02`, `V03`), admin signup (`V04`), `/_debug` (`V05`), SQLi (`V06`), `V09`, final metrics, and key takeaway.
3. Ikbel Matmati (Slides 11 to 15): CID table (V01–V03 and V04–V09), Postman vs ZAP, `./run.sh` 2-minute live demo, fix priorities, and AI questions annex.

Your full spoken French reading script is saved in [script-presentation-p21.txt](file:///home/tbk/Projects/sec/deliverables/script-presentation-p21.txt).

## 5. One-command automatic live demo (Slide 13)

Run this one command from the project folder (`/home/tbk/Projects/sec`):

`./run.sh`

It starts VAmPI in Docker, waits until it responds, resets the database, creates Alice and Bob, lets you press `Enter` between each of the 3 attacks, and stops Docker automatically when finished.

If you want all 3 attacks to run at once with no pause:

`python3 lab/demo_live.py`
