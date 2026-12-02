# OWASP ZAP - Tests d'authentification JWT (boite noire)

Outil : OWASP ZAP 2.17.1 (`core/action/sendRequest`)

## Baseline valid tokenA on GET /me
- Statut HTTP : `HTTP/1.1 200 OK`
- Classification : `BASELINE` (Baseline)
- Reponse : `{"data": {"admin": false, "email": "alice_zap@p21.local", "username": "alice_zap"}, "status": "success"}`

## Missing Authorization on GET /me
- Statut HTTP : `HTTP/1.1 401 UNAUTHORIZED`
- Classification : `ATTACK REJECTED` (Attack Rejected if 401/403)
- Reponse : `{
  "detail": "No authorization token provided",
  "status": 401,
  "title": "Unauthorized",
  "type": "about:blank"
}`

## Malformed JWT on GET /me
- Statut HTTP : `HTTP/1.1 401 UNAUTHORIZED`
- Classification : `ATTACK REJECTED` (Attack Rejected if 401/403)
- Reponse : `{ "status": "fail", "message": "Invalid token. Please log in again."}`

## JWT alg=none (sub=admin) on GET /me
- Statut HTTP : `HTTP/1.1 401 UNAUTHORIZED`
- Classification : `ATTACK REJECTED` (Attack Rejected if 401/403)
- Reponse : `{ "status": "fail", "message": "Invalid token. Please log in again."}`

## JWT tampered payload + original sig on GET /me
- Statut HTTP : `HTTP/1.1 401 UNAUTHORIZED`
- Classification : `ATTACK REJECTED` (Attack Rejected if 401/403)
- Reponse : `{ "status": "fail", "message": "Invalid token. Please log in again."}`

## Unauthenticated GET /users/v1
- Statut HTTP : `HTTP/1.1 200 OK`
- Classification : `CONFIRMED VULNERABILITY` (Confirmed Vulnerability if 200)
- Reponse : `{
  "users": [
    {
      "email": "mail1@mail.com",
      "username": "name1"
    },
    {
      "email": "mail2@mail.com",
      "username": "name2"
    },
    {
      "email": "admin@mail.com",
      "username": "admin"
    },
    {
      "email": "alice_zap@p21.local",
      "username": "alice_zap"
    },
    {
      "email": "bob_zap@p21.local",
      "username": "bob_zap"
    }
  ]
}`

## Unauthenticated GET /books/v1/bobZapBook
- Statut HTTP : `HTTP/1.1 401 UNAUTHORIZED`
- Classification : `ATTACK REJECTED` (Attack Rejected if 401/403)
- Reponse : `{
  "detail": "No authorization token provided",
  "status": 401,
  "title": "Unauthorized",
  "type": "about:blank"
}`
