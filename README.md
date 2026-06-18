# ShopFlow — Projet Sécurité Web Avancée

Mini application e-commerce développée en **deux versions** dans le même dépôt :

| Dossier      | Description                                              | Port  |
|--------------|----------------------------------------------------------|-------|
| `vulnerable/`| Application **volontairement vulnérable** (≥ 10 failles) | 3001  |
| `secure/`    | Application **corrigée et sécurisée** + pipeline DevSecOps| 3002  |

> Le sujet demande des branches `vulnerable` et `secure`. Les deux versions
> coexistent dans **deux dossiers** sur `main`, et les branches Git sont
> également disponibles sur le dépôt distant :
> - `vulnerable` → version vulnérable seule
> - `secure` → version complète (sécurisée + pipeline + rapport)

## Stack technique

- **Backend** : Node.js + Express + SQLite (`better-sqlite3`)
- **Frontend** : Vue 3 (via CDN, sans étape de build)
- **Auth** : JWT + (bcrypt côté sécurisé)
- **CI/CD** : GitHub Actions (Semgrep, npm audit, Gitleaks, OWASP ZAP, tests)

## Démarrage rapide

### Version vulnérable

```bash
cd vulnerable
npm install
npm start          # http://localhost:3001
```

### Version sécurisée

```bash
cd secure
cp .env.example .env      # puis renseigner JWT_SECRET (>= 32 caractères)
npm install
npm start          # http://localhost:3002
npm test           # lance les tests applicatifs + sécurité
```

## Comptes de test (communs aux deux versions)

| Utilisateur | Mot de passe | Rôle  |
|-------------|--------------|-------|
| admin       | admin123     | admin |
| alice       | alice123     | user  |
| bob         | bob123       | user  |

## Documentation sécurité

L'audit complet (description, cause, exploitation, preuve, impact, criticité,
correction, validation) se trouve dans **[`SECURITY_AUDIT.md`](./SECURITY_AUDIT.md)**.

## Avertissement

Le dossier `vulnerable/` contient des failles **intentionnelles**. Il ne doit
**jamais** être déployé ni exposé sur un réseau. Usage strictement pédagogique et local.
