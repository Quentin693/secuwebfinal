# ShopFlow — Version VULNÉRABLE

> ⚠️ Application **volontairement vulnérable** à des fins pédagogiques.
> Ne jamais déployer en production ni exposer sur Internet.

Mini e-commerce (produits, commandes, commentaires) avec authentification et
deux rôles (`user`, `admin`). Backend Node/Express + SQLite, frontend Vue 3 (CDN).

## Installation

```bash
cd vulnerable
npm install
npm start
```

Application : http://localhost:3001

La base SQLite (`shopflow.db`) est créée et seedée automatiquement au démarrage.

## Comptes de test

| Utilisateur | Mot de passe | Rôle  |
|-------------|--------------|-------|
| admin       | admin123     | admin |
| alice       | alice123     | user  |
| bob         | bob123       | user  |

## Vulnérabilités intégrées

Voir le rapport complet `../SECURITY_AUDIT.md`. Résumé :

1. **VULN-01** — Broken Access Control / IDOR (`GET /api/orders/:id`, `/api/admin/users`, `DELETE /api/products/:id`)
2. **VULN-02** — Injection SQL (`POST /api/login`, `GET /api/products?q=`)
3. **VULN-03** — Stored XSS (commentaires produits)
4. **VULN-04** — Authentification faible (secret JWT faible, token 30j, backdoor, énumération)
5. **VULN-05** — Mass Assignment (`/api/register`, `/api/users/me`, `/api/orders`)
6. **VULN-06** — Security Misconfiguration / Information Disclosure (`/api/debug`, stack traces, mdp exposés)
7. **VULN-07** — CORS permissif (`origin: *` + credentials)
8. **VULN-08** — Logs de données sensibles
9. **VULN-09** — Absence de rate limiting (brute force login)
10. **VULN-10** — Token stocké dans `localStorage`

> Note : le fichier `.env` est committé **volontairement** ici pour illustrer
> l'exposition de secrets (faille de démonstration locale).
