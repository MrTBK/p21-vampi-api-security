# Projet P21 : Audit de sécurité d'une API vulnérable (VAmPI)

Audit de sécurité applicative réalisé sur l'API REST volontairement vulnérable **VAmPI** (`erev0s/vampi:latest`) en laboratoire Docker local (`127.0.0.1:5000`), selon le référentiel **OWASP API Security Top 10 (2023)**.

**Groupe P21 :** Med Aziz Tabakh, Wissal Jaafer, Ikbel Matmati

## Livrables principaux

- **Présentation web interactive (15 diapositives, Terminal Green)** : `deliverables/presentation-p21-terminal.html` (+ `deliverables/presentation-p21-final-assets/`)
- **Présentation exportée en PDF (15 pages, 16:9)** : `deliverables/presentation-p21-terminal.pdf`
- **Script oral et guide** : `deliverables/script-presentation-p21.txt`, `deliverables/guide-complet-p21.md`
- **Démo automatique en direct** : `./run.sh` (`lab/demo_live.py`)
- **Rapport technique LaTeX (30 pages)** : `deliverables/rapport-securite-p21-final.pdf` (sources dans `deliverables/rapport-securite-p21-final.tex` et `deliverables/latex-final/`)

## Synthèse des résultats vérifiés

- **Surface OpenAPI 3.0.1** : `12` chemins et `14` opérations HTTP extraits sur `GET /openapi.json`.
- **Postman GUI 12.39.2 & Newman 6.1.3** : `44` requêtes / `44` assertions (`21` `[TEST EXEC]`, `15` `[ATTACK REJECTED]`, `8` `[CONFIRMED VULNERABILITY]` prouvant `6` failles distinctes).
- **OWASP ZAP 2.17.1** : `171` événements bruts consolidés en `34` instances dédupliquées et `13` types d'alertes (`1` High, `3` Medium, `4` Low, `5` Informational).
- **Bilan des failles** : `8` vulnérabilités distinctes confirmées (`V01` à `V08`) et `1` faiblesse potentielle/suspectée (`V09` ReDoS sur `PUT /users/v1/{username}/email`).

| ID | Faille | Classification | Sévérité | Critère CID | Preuve principale |
|---|---|---|---|---|---|
| V01 | Secret JWT codé en dur (`random`) | API2:2023 Broken Auth | Critique | C, I, D | `lab/vampi-src/config.py:13` + forge HS256 |
| V02 | Modification mot de passe tiers | API1:2023 BOLA | Critique | C, I | Newman `#19`–`#20` |
| V03 | Lecture secret livre tiers | API1:2023 BOLA | Élevée | C | Newman `#15` |
| V04 | Élévation `admin: true` à l'inscription | API3:2023 BOPLA | Critique | C, I, D | Newman `#29`–`#31` |
| V05 | Endpoint public `/users/v1/_debug` | API8:2023 Misconfig | Critique | C | Newman `#35` |
| V06 | Injection SQL sur `{username}` | CWE-89 SQL Injection | Critique | C | Newman `#37` |
| V07 | Débogueur Werkzeug actif (`500`) | API8:2023 Misconfig | Élevée | C | ZAP (`90022`, `10027`, `10109`) |
| V08 | Énumération comptes et secrets | API2:2023 Broken Auth | Moyenne | C | Newman `#13`, `#16`, `#36` |
| V09 | Regex ReDoS sur `/email` *(potentielle)* | API4:2023 Resource | Moyenne* | D* | `api_views/users.py:143-146`, scan ZAP `104,46%` CPU |

## Structure du dépôt

```text
.
├── artifacts/
│   ├── docker/        Captures de l'API déployée (terminal + Swagger UI)
│   ├── openapi/       Spécifications OpenAPI (openapi.json, openapi3.yml)
│   ├── postman/       Collection (44 requêtes), environnement, résultats Newman et captures
│   └── zap/           Rapports HTML/JSON OWASP ZAP et notes de triage
├── deliverables/      Livrables finaux (.pptx, .html, .pdf, sources LaTeX)
└── lab/               Configuration Docker Compose et code source VAmPI inspecté
```

## Démarrage du laboratoire local

Toutes les manipulations s'exécutent uniquement sur l'instance Docker locale (`127.0.0.1:5000`).

```bash
docker compose -f lab/docker-compose.yml up -d
curl -i http://127.0.0.1:5000/
```

Exécuter la batterie Newman en local :

```bash
docker run --rm --network host -v "$(pwd)/artifacts/postman:/etc/newman" \
  postman/newman:alpine run /etc/newman/vampi-p21.postman_collection.json \
  -e /etc/newman/vampi-local.postman_environment.json
```
