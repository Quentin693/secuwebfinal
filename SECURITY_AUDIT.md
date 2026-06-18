# Rapport d'audit sécurité — ShopFlow

> Projet **Sécurité Web Avancée** — Application vulnérable, sécurisation et pipeline DevSecOps.
> Travail individuel.

---

## 1. Présentation du projet

**ShopFlow** est un mini e-commerce (catalogue de produits, panier/commandes,
commentaires) avec authentification et deux rôles : `user` et `admin`.

Le projet existe en deux versions dans le même dépôt :

- `vulnerable/` : version **volontairement vulnérable** (≥ 10 failles exploitables).
- `secure/` : version **corrigée** + **pipeline CI/CD DevSecOps**.

L'objectif est de démontrer la compréhension **offensive** (intégration et
exploitation des failles) et **défensive** (correction des causes profondes,
automatisation des contrôles de sécurité).

---

## 2. Architecture de l'application

```
secuwebfinal/
├── vulnerable/                 # Version vulnérable (port 3001)
│   ├── server.js               # API Express (failles annotées VULN-XX)
│   ├── db.js                   # SQLite + seed (mots de passe en clair)
│   ├── .env                    # secrets exposés VOLONTAIREMENT (démo)
│   └── public/index.html       # Front Vue 3 (v-html, localStorage)
├── secure/                     # Version sécurisée (port 3002)
│   ├── server.js               # API durcie (corrections annotées FIX VULN-XX)
│   ├── db.js                   # SQLite + seed (bcrypt)
│   ├── middleware/auth.js      # JWT strict + requireRole
│   ├── validation/sanitize.js  # escapeHtml + publicUser
│   ├── tests/app.test.js       # tests applicatifs + non-régression sécurité
│   ├── .env.example            # modèle de config (vrai .env gitignoré)
│   └── public/index.html       # Front Vue 3 (interpolation texte, sessionStorage)
├── .github/workflows/security.yml   # Pipeline DevSecOps
├── .gitleaks.toml              # Config secret scanning
├── .gitignore
├── README.md
└── SECURITY_AUDIT.md           # (ce fichier)
```

**Composants :**

- **API REST** : Express. Ressources métier : `users`, `products`, `orders`, `comments`.
- **Base de données** : SQLite via `better-sqlite3` (synchrone, fichier local).
- **Auth** : JWT (Bearer token). Côté sécurisé : bcrypt + secret fort + expiration courte.
- **Frontend** : Vue 3 servi en statique par Express (client minimal pour tester l'API).

**Schéma logique :**

```
users (id, username, password, email, role, credit)
products (id, name, description, price, stock)
orders (id, user_id, product_id, quantity, total, status, created_at)
comments (id, product_id, user_id, author, content, created_at)
```

---

## 3. Installation et lancement

### Prérequis
- Node.js ≥ 18, npm.

### Version vulnérable
```bash
cd vulnerable
npm install
npm start            # http://localhost:3001
```

### Version sécurisée
```bash
cd secure
cp .env.example .env
# Générer un secret : node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
npm install
npm start            # http://localhost:3002
npm test             # tests applicatifs + sécurité
```

### Comptes de test
| Utilisateur | Mot de passe | Rôle  |
|-------------|--------------|-------|
| admin       | admin123     | admin |
| alice       | alice123     | user  |
| bob         | bob123       | user  |

---

## 4. Organisation Git

Le sujet demande deux branches `vulnerable` et `secure`. Le dépôt utilise
**deux dossiers** sur `main` pour faciliter la comparaison, et les branches
sont créées sur GitHub :

| Branche | Contenu |
|---------|---------|
| `vulnerable` | Application vulnérable (`vulnerable/`) |
| `secure` | Projet complet : version sécurisée + pipeline + rapport |
| `main` | Identique à `secure` (branche principale) |

```bash
git checkout vulnerable   # version vulnérable uniquement
git checkout secure       # version complète sécurisée
```

**Convention de commits (exemples) :**
```
feat(app): add vulnerable order API
feat(vuln): add intentional IDOR on order endpoint
fix(authz): enforce ownership on order endpoint
fix(xss): escape comments before rendering
fix(api): prevent mass assignment on user update
chore(ci): add security pipeline
```

---

## 5. Liste des vulnérabilités intégrées

| ID       | Vulnérabilité                          | OWASP                         | Criticité |
|----------|----------------------------------------|-------------------------------|-----------|
| VULN-01  | Broken Access Control / IDOR / BOLA    | A01:2021 / API1 / API5        | Élevée    |
| VULN-02  | Injection SQL                          | A03:2021 / API8               | Critique  |
| VULN-03  | Stored XSS                             | A03:2021                      | Élevée    |
| VULN-04  | Authentification faible                | A07:2021 / API2               | Élevée    |
| VULN-05  | Mass Assignment                        | A08:2021 / API6               | Élevée    |
| VULN-06  | Security Misconfiguration / Info Disclosure | A05:2021 / A01           | Élevée    |
| VULN-07  | Mauvaise configuration CORS            | A05:2021                      | Moyenne   |
| VULN-08  | Logs de données sensibles              | A09:2021                      | Moyenne   |
| VULN-09  | Absence de rate limiting (brute force) | A07:2021 / API4               | Moyenne   |
| VULN-10  | Token stocké dans localStorage         | A05:2021                      | Faible    |

---

## 6. Audit détaillé des vulnérabilités

---

### VULN-01 — Broken Access Control / IDOR / BOLA

**Type :** Broken Access Control / IDOR / BOLA — OWASP A01:2021, API1/API5.

**Endpoints concernés :**
- `GET /api/orders/:id`
- `GET /api/admin/users`
- `DELETE /api/products/:id`

**Description :**
Un utilisateur authentifié peut consulter **n'importe quelle commande** en
changeant l'ID dans l'URL (IDOR). De plus, l'endpoint « admin »
`/api/admin/users` et la suppression de produit ne vérifient **pas le rôle**.

**Cause technique :**
La commande est récupérée uniquement par son ID, sans contrôle d'ownership ; les
routes admin n'ont aucun contrôle de rôle.

```js
app.get('/api/orders/:id', authenticate, (req, res) => {
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id);
  if (!order) return res.status(404).json({ error: 'Commande introuvable' });
  res.json(order); // pas de contrôle d'ownership !
});
```

**Exploitation :**
```bash
# 1) Login alice (propriétaire de la commande 1)
TOKEN=$(curl -s localhost:3001/api/login -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"alice123"}' | jq -r .token)

# 2) Alice lit la commande 2 qui appartient à BOB
curl -s localhost:3001/api/orders/2 -H "Authorization: Bearer $TOKEN"
# -> renvoie la commande de bob (fuite)

# 3) Alice (user) liste TOUS les comptes (avec mots de passe)
curl -s localhost:3001/api/admin/users -H "Authorization: Bearer $TOKEN"
```

**Preuve (exploitation) :**

![VULN-01 — Alice consulte la commande 2 de Bob (IDOR)](docs/captures/vuln-01-idor-exploit.png)

**Impact :** fuite de données personnelles (commandes d'autrui), exposition de
tous les comptes et mots de passe, suppression de produits par un simple
utilisateur. Risque RGPD, perte de confiance.

**Criticité : Élevée.**

**Correction appliquée :** contrôle d'ownership + middleware `requireRole('admin')`.

```js
app.get('/api/orders/:id', authenticate, param('id').isInt(), (req, res) => {
  if (!checkValidation(req, res)) return;
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id);
  if (!order) return res.status(404).json({ error: 'Commande introuvable' });
  if (order.user_id !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Accès interdit' });
  }
  res.json(order);
});
```

**Validation après correction :**

![VULN-01 — Accès refusé (403) sur la version sécurisée](docs/captures/vuln-01-idor-fix.png)

Tests automatiques : `IDOR ... alice ne peut pas lire la commande de bob` ✅, `/api/admin/users interdit aux non-admins` ✅.

---

### VULN-02 — Injection SQL

**Type :** Injection — OWASP A03:2021, API8.

**Endpoints concernés :** `POST /api/login`, `GET /api/products?q=`.

**Description :**
La requête de login est construite par **concaténation de chaînes**, permettant
un contournement complet de l'authentification, et la recherche produit est
également injectable.

**Cause technique :**
```js
  const { username, password } = req.body;
  // VULN-09 (No rate limiting) : aucune limite de tentatives -> brute force possible.
  const sql = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
  console.log('[login] SQL =', sql); // VULN-08 : log de données sensibles
  try {
```

**Exploitation :**
```bash
# Bypass d'authentification : se connecter en tant que admin sans mot de passe
curl -s localhost:3001/api/login -H 'Content-Type: application/json' \
  -d '{"username":"admin'"'"' -- ","password":"x"}'
# La requête devient :
# SELECT * FROM users WHERE username = 'admin' -- ' AND password = 'x'
# -> renvoie l'admin + un token admin valide
```

**Preuve (exploitation) :**

![VULN-02 — Bypass login SQLi avec admin' --](docs/captures/vuln-02-sqli-exploit.png)

**Impact :** prise de contrôle de n'importe quel compte (dont admin), extraction
de données. **Critique.**

**Criticité : Critique.**

**Correction appliquée :** requêtes **paramétrées** (placeholders `?`).

```js
    if (!checkValidation(req, res)) return;
    const { username, password } = req.body;

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    // Message identique que l'utilisateur existe ou non (pas d'énumération).
    const ok = user && bcrypt.compareSync(password, user.password);
    if (!ok) {
      return res.status(401).json({ error: 'Identifiants invalides' });
    }
    const token = signToken(user);
    res.json({ token, user: publicUser(user) });
  }
);
```

**Validation après correction :**

![VULN-02 — SQLi bloquée (401 Identifiants invalides)](docs/captures/vuln-02-sqli-fix.png)

Test automatique : `SQLi ... le bypass ' OR '1'='1 échoue` ✅.

---

### VULN-03 — Stored XSS

**Type :** Cross-Site Scripting (stocké) — OWASP A03:2021.

**Endpoint concerné :** `POST /api/products/:id/comments` puis rendu dans la page produit.

**Description :**
Le contenu d'un commentaire est stocké sans nettoyage et **rendu via `v-html`**
côté front, permettant l'exécution de JavaScript arbitraire pour tous les
visiteurs de la page.

**Cause technique :** aucun échappement en sortie + `v-html` côté Vue.
```html
        <span class="tag">{{ c.author }}</span>
        <!-- VULN-03 (Stored XSS) : rendu du contenu brut via v-html -->
        <div v-html="c.content"></div>
      </div>
```

**Exploitation :**
```bash
TOKEN=$(curl -s localhost:3001/api/login -H 'Content-Type: application/json' \
  -d '{"username":"bob","password":"bob123"}' | jq -r .token)

curl -s localhost:3001/api/products/1/comments -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"content":"<img src=x onerror=alert(document.cookie)>"}'
```
Puis ouvrir la fiche produit 1 dans le navigateur → le script s'exécute.

**Preuve (exploitation) :**

![VULN-03 — Stored XSS : popup alert('XSS!')](docs/captures/vuln-03-xss-exploit.png)

**Impact :** vol de session/token, défiguration, actions à l'insu de l'utilisateur. **Élevée.**

**Criticité : Élevée.**

**Correction appliquée :** échappement HTML en sortie **+** interpolation texte
côté front (plus de `v-html`) **+** CSP via Helmet.
```js
  // FIX VULN-03 (XSS) : le contenu est échappé AVANT d'être renvoyé.
  const safeComments = comments.map((c) => ({ ...c, content: escapeHtml(c.content) }));
  res.json({ ...product, comments: safeComments });
});
```
```html
        <span class="tag">{{ c.author }}</span>
        <!-- FIX VULN-03 : interpolation texte (échappée par Vue), JAMAIS v-html -->
        <div>{{ c.content }}</div>
      </div>
```

**Validation après correction :**

![VULN-03 — Payload affiché en texte, pas exécuté](docs/captures/vuln-03-xss-fix.png)

Test automatique : `XSS ... contenu échappé en sortie` ✅.

---

### VULN-04 — Authentification faible

**Type :** Identification and Authentication Failures — OWASP A07:2021, API2.

**Endpoint concerné :** `POST /api/login`, gestion JWT globale.

**Description :** plusieurs faiblesses cumulées :
- secret JWT **faible et codé en dur** (`secret123`) ;
- token à durée de vie très longue (**30 jours**) ;
- **backdoor** : token statique `letmein` donnant un accès admin ;
- mots de passe stockés **en clair** ;
- message d'erreur **différencié** (énumération d'utilisateurs).

**Cause technique :**
```js
// VULN-04 (Auth faible) : secret JWT faible et codé en dur dans le code.
const JWT_SECRET = process.env.JWT_SECRET || 'secret123';
```
```js
  // VULN-04 : backdoor admin via token statique lu dans .env
  if (token && token === (process.env.ADMIN_BACKDOOR_TOKEN || 'letmein')) {
    req.user = { id: 0, username: 'backdoor', role: 'admin' };
    return next();
  }
```

**Exploitation :**
```bash
# Accès admin direct via la backdoor, sans aucun compte
curl -s localhost:3001/api/admin/users -H "Authorization: Bearer letmein"

# Forge d'un token admin (secret connu = secret123)
node -e "console.log(require('jsonwebtoken').sign({id:1,username:'x',role:'admin'},'secret123'))"
```

**Preuve (exploitation) :**

![VULN-04 — Accès admin via backdoor Bearer letmein](docs/captures/vuln-04-backdoor.png)

**Impact :** usurpation d'identité, élévation de privilèges, contournement total
de l'authentification. **Élevée.**

**Criticité : Élevée.**

**Correction appliquée :**
- secret obligatoire (≥ 32 caractères) issu de l'environnement, sinon refus de démarrer ;
- vérification stricte de l'algorithme `HS256` ;
- token court (**15 min**) ;
- suppression de la backdoor ;
- mots de passe **bcrypt** ;
- message d'erreur **générique**.

```js
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error(
    'JWT_SECRET manquant ou trop faible (>= 32 caractères requis). Voir .env.example.'
  );
}

function signToken(user) {
  return jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: '15m', algorithm: 'HS256' }
  );
}
```

**Validation après correction :** `Bearer letmein` → 401 ; message d'erreur
unique `Identifiants invalides`. Tests : `message d'erreur générique` ✅.

---

### VULN-05 — Mass Assignment

**Type :** Mass Assignment — OWASP A08:2021, API6.

**Endpoints concernés :** `POST /api/register`, `PUT /api/users/me`, `POST /api/orders`.

**Description :** les endpoints insèrent/mettent à jour **tous les champs reçus**
du client, y compris des champs sensibles : `role`, `credit`, `total`, `status`.

**Cause technique :**
```js
  const setClause = fields.map((f) => `${f} = @${f}`).join(', ');
  const sql = `UPDATE users SET ${setClause} WHERE id = @id`;
  db.prepare(sql).run({ ...req.body, id: req.user.id });
```

**Exploitation :**
```bash
# S'auto-promouvoir admin à l'inscription
curl -s localhost:3001/api/register -H 'Content-Type: application/json' \
  -d '{"username":"eve","password":"x","role":"admin","credit":99999}'

# Acheter un produit à 0,01 € (prix imposé par le client)
curl -s localhost:3001/api/orders -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"product_id":3,"quantity":1,"total":0.01,"status":"paid"}'
```

**Preuve (exploitation) :**

![VULN-05 — Inscription avec role:admin et credit:99999 acceptés](docs/captures/vuln-05-massassign-exploit.png)

**Impact :** élévation de privilèges, fraude commerciale (prix arbitraire),
manipulation du crédit. **Élevée.**

**Criticité : Élevée.**

**Correction appliquée :** **whitelist** stricte des champs ; rôle/crédit forcés
côté serveur ; total recalculé serveur.
```js
    const hashed = bcrypt.hashSync(password, 10);
    const info = db
      .prepare('INSERT INTO users (username, password, email, role, credit) VALUES (?, ?, ?, ?, ?)')
      .run(username, hashed, email || null, 'user', 0); // rôle/crédit non contrôlables par le client
```
```js
    const total = Number((product.price * quantity).toFixed(2)); // serveur fait foi
    const info = db
      .prepare('INSERT INTO orders (user_id, product_id, quantity, total, status) VALUES (?, ?, ?, ?, ?)')
      .run(req.user.id, product_id, quantity, total, 'pending');
```

**Validation après correction :**

![VULN-05 — Rôle forcé à user, crédit à 0](docs/captures/vuln-05-massassign-fix.png)

Tests : `register ne permet pas de devenir admin` ✅, `prix serveur` ✅.

---

### VULN-06 — Security Misconfiguration / Information Disclosure

**Type :** Security Misconfiguration — OWASP A05:2021 / A01.

**Endpoints concernés :** `GET /api/debug`, handler d'erreur global, en-têtes HTTP, `/api/admin/users`.

**Description :**
- endpoint `/api/debug` exposant **toutes les variables d'environnement** et le secret JWT ;
- handler d'erreur renvoyant la **stack trace** complète au client ;
- **aucun en-tête de sécurité** (pas de Helmet/CSP/HSTS/X-Frame-Options) ;
- mots de passe renvoyés par l'API.

**Cause technique :**
```js
app.get('/api/debug', (req, res) => {
  res.json({
    message: 'debug mode',
    env: process.env,
    jwtSecret: JWT_SECRET,
    node: process.version,
    cwd: process.cwd(),
  });
});
```

**Exploitation :**
```bash
curl -s localhost:3001/api/debug          # secrets + env exposés
curl -s localhost:3001/api/products/x     # déclenche une stack trace
```

**Preuve (exploitation) :**

![VULN-06 — /api/debug expose JWT_SECRET et variables d'environnement](docs/captures/vuln-06-debug-exploit.png)

**Impact :** fuite de secrets (→ forge de tokens), reconnaissance facilitée. **Élevée.**

**Criticité : Élevée.**

**Correction appliquée :** suppression de `/api/debug`, handler d'erreur
**générique**, **Helmet** (CSP, HSTS, X-Frame-Options…), `publicUser()`.
```js
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", 'https://unpkg.com'],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  })
);
```
```js
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (!isProd) console.error(err);
  res.status(err.status || 500).json({ error: 'Erreur interne du serveur' });
});
```

**Validation après correction :**

![VULN-06 — /api/debug retourne 404 sur la version sécurisée](docs/captures/vuln-06-debug-fix.png)

Tests : `/api/debug n'existe plus` ✅, `Helmet pose des en-têtes` ✅.

---

### VULN-07 — Mauvaise configuration CORS

**Type :** Security Misconfiguration (CORS) — OWASP A05:2021.

**Endpoint concerné :** middleware global.

**Description :** `origin: '*'` combiné à `credentials: true`, autorisant
n'importe quel site à appeler l'API avec les identifiants.

**Cause technique :**
```js
app.use(
  cors({
    origin: '*',
    credentials: true,
  })
);
```

**Exploitation :** une page malveillante sur un autre domaine peut émettre des
requêtes authentifiées vers l'API et lire les réponses.

**Impact :** vol de données cross-origin. **Moyenne.**

**Criticité : Moyenne.**

**Correction appliquée :** origine **whitelistée** explicitement.
```js
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || `http://localhost:${PORT}`)
  .split(',')
  .map((o) => o.trim());
app.use(
  cors({
    origin(origin, cb) {
      // Autorise les requêtes same-origin (pas d'en-tête Origin) et les origines whitelistées.
      if (!origin || ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
      return cb(new Error('Origine non autorisée par CORS'));
    },
    credentials: true,
  })
);
```

**Validation après correction :** une requête avec `Origin: http://evil.com` est rejetée par CORS.

---

### VULN-08 — Logs de données sensibles

**Type :** Security Logging Failures — OWASP A09:2021.

**Description :** la requête de login (avec mot de passe en clair) est écrite dans les logs serveur.

**Cause technique :** `console.log('[login] SQL =', sql)` (voir VULN-02).

**Impact :** fuite de mots de passe via les logs. **Moyenne.**

**Criticité : Moyenne.**

**Correction appliquée :** aucun log de credentials côté sécurisé ; en
développement seul l'objet d'erreur (sans secret) est journalisé.

**Validation :** aucune requête SQL ni mot de passe n'apparaît dans la sortie du serveur sécurisé.

---

### VULN-09 — Absence de rate limiting (brute force)

**Type :** Identification and Authentication Failures — OWASP A07:2021, API4.

**Endpoint concerné :** `POST /api/login`.

**Description :** aucune limite de tentatives → attaque par force brute possible.

**Exploitation :**
```bash
for i in $(seq 1 1000); do
  curl -s localhost:3001/api/login -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"try$i\"}" > /dev/null
done
```

**Impact :** compromission de comptes à mots de passe faibles. **Moyenne.**

**Criticité : Moyenne.**

**Correction appliquée :** `express-rate-limit` (5 tentatives / 15 min sur le login, 300 req / 15 min global).
```js
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Trop de tentatives, réessayez plus tard.' },
});
```

**Validation :** au-delà de 5 tentatives, l'API renvoie `429 Too Many Requests`.

---

### VULN-10 — Token stocké dans localStorage

**Type :** Security Misconfiguration (gestion de session côté client) — OWASP A05:2021.

**Description :** côté vulnérable, le JWT est stocké dans `localStorage`,
accessible au JavaScript — donc exfiltrable en cas de XSS (VULN-03).

**Cause technique :**
```html
      // VULN-10 : token stocké dans localStorage (accessible au JS / XSS)
      token: localStorage.getItem('token') || null,
      user: JSON.parse(localStorage.getItem('user') || 'null'),
```

**Impact :** vol de session si XSS. **Faible** (dépend de VULN-03).

**Criticité : Faible.**

**Correction appliquée :** côté sécurisé, le token est en `sessionStorage`
(durée de vie réduite à l'onglet) et surtout le XSS est neutralisé (VULN-03) +
CSP active. _(Une amélioration future serait un cookie `HttpOnly` + `SameSite`.)_

**Validation :** plus de persistance longue durée du token ; XSS impossible donc exfiltration bloquée.

---

## 7. Pipeline sécurité

Fichier : `.github/workflows/security.yml` (GitHub Actions).

La pipeline s'exécute **automatiquement** sur `push` et `pull_request`, installe
les dépendances et lance les contrôles suivants :

| Contrôle          | Outil               | Job                  | Bloquant |
|-------------------|---------------------|----------------------|----------|
| Tests applicatifs | `node --test`       | `tests`              | Oui      |
| SCA (dépendances) | `npm audit`         | `dependency-audit`   | Oui (critique) |
| SAST (code)       | Semgrep             | `sast`               | Oui (`--error`) |
| Secret scanning   | Gitleaks            | `secret-scan`        | Oui      |
| DAST (runtime)    | OWASP ZAP baseline  | `dast`               | Rapport (artefact) |

Points clés :
- **SAST** scanne le dossier `secure` (le dossier `vulnerable` est exclu car ses
  failles sont intentionnelles et documentées).
- **Secret scanning** reste actif sur tout le dépôt ; `.gitleaks.toml` autorise
  uniquement les secrets pédagogiques **intentionnels** de `vulnerable/`.
- La pipeline **échoue** en cas de faille critique (SAST/SCA) ou de secret détecté.

---

## 8. Résultats des scans

### Captures d'exploitation

Toutes les preuves visuelles sont disponibles dans `docs/captures/` :

| Fichier | Description |
|---------|-------------|
| `vuln-01-idor-exploit.png` | Alice lit la commande de Bob |
| `vuln-01-idor-fix.png` | 403 Forbidden sur la version sécurisée |
| `vuln-02-sqli-exploit.png` | Bypass login `admin' --` |
| `vuln-02-sqli-fix.png` | SQLi bloquée (401) |
| `vuln-03-xss-exploit.png` | Popup XSS sur commentaire |
| `vuln-03-xss-fix.png` | Payload affiché en texte |
| `vuln-04-backdoor.png` | Accès admin via `Bearer letmein` |
| `vuln-05-massassign-exploit.png` | Inscription en `role: admin` |
| `vuln-05-massassign-fix.png` | Rôle forcé à `user` |
| `vuln-06-debug-exploit.png` | `/api/debug` expose les secrets |
| `vuln-06-debug-fix.png` | `/api/debug` → 404 |

### Résultats automatisés (local)

- **Tests applicatifs** : 15/15 passants (`npm test` dans `secure/`)
- **npm audit** : 0 vulnérabilité critique/haute
- **Semgrep / Gitleaks / ZAP** : à compléter après le premier run CI sur GitHub Actions

---

## 9. Limites du projet

- Base SQLite locale (pas de gestion multi-instances / scalabilité).
- Frontend volontairement minimal (client de test, pas une UI complète).
- Le DAST (ZAP baseline) reste superficiel : il ne teste pas les parcours
  authentifiés en profondeur.
- Token toujours côté client (sessionStorage) ; une version production
  utiliserait un cookie `HttpOnly` + `SameSite=Strict` + CSRF token.
- Pas de rotation/refresh token implémentée (token court à la place).

---

## 10. Conclusion

Le projet illustre un **cycle complet de sécurité applicative** : développement
d'une application vulnérable, audit personnel, exploitation contrôlée,
documentation, correction des **causes profondes**, durcissement et
automatisation des contrôles via une **pipeline DevSecOps**.

Les 10 vulnérabilités (dont les 6 obligatoires) sont **réellement exploitables**
dans `vulnerable/` et **corrigées en profondeur** dans `secure/`, avec des tests
de non-régression et une pipeline CI/CD qui échoue en cas de risque critique ou
de secret exposé.
