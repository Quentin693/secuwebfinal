/**
 * ShopFlow API — VERSION VOLONTAIREMENT VULNÉRABLE
 * =================================================
 * Ce serveur contient des failles INTENTIONNELLES à des fins pédagogiques.
 * Chaque faille est annotée par un bloc "VULN-XX".
 *
 * NE PAS DÉPLOYER. Usage local uniquement.
 */
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const path = require('path');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3001;

// VULN-04 (Auth faible) : secret JWT faible et codé en dur dans le code.
const JWT_SECRET = process.env.JWT_SECRET || 'secret123';

app.use(express.json());

// VULN-06 / VULN-07 (Security Misconfiguration / CORS) :
// CORS totalement ouvert + credentials autorisés, aucun header de sécurité (pas de Helmet).
app.use(
  cors({
    origin: '*',
    credentials: true,
  })
);

app.use(express.static(path.join(__dirname, 'public')));

// ---------------------------------------------------------------------------
// Auth middleware (volontairement permissif)
// ---------------------------------------------------------------------------
function authenticate(req, res, next) {
  const auth = req.headers['authorization'] || '';
  const token = auth.replace('Bearer ', '');

  // VULN-04 : backdoor admin via token statique lu dans .env
  if (token && token === (process.env.ADMIN_BACKDOOR_TOKEN || 'letmein')) {
    req.user = { id: 0, username: 'backdoor', role: 'admin' };
    return next();
  }

  if (!token) {
    return res.status(401).json({ error: 'Token manquant' });
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Token invalide', details: e.message });
  }
}

// ---------------------------------------------------------------------------
// AUTH
// ---------------------------------------------------------------------------

// VULN-02 (Injection SQL) : la requête de login est construite par concaténation
// de chaînes -> bypass d'authentification possible avec ' OR '1'='1' --
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  // VULN-09 (No rate limiting) : aucune limite de tentatives -> brute force possible.
  const sql = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
  console.log('[login] SQL =', sql); // VULN-08 : log de données sensibles
  try {
    const user = db.prepare(sql).get();
    if (!user) {
      // VULN-04 : message d'erreur qui distingue les cas (énumération possible)
      return res.status(401).json({ error: `Identifiants invalides pour ${username}` });
    }
    // VULN-04 : token longue durée (30 jours), pas d'expiration courte
    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role },
      JWT_SECRET,
      { expiresIn: '30d' }
    );
    res.json({ token, user });
  } catch (e) {
    // VULN-06 : stack trace renvoyée au client
    res.status(500).json({ error: e.message, stack: e.stack });
  }
});

// VULN-05 (Mass Assignment) : à l'inscription, on insère tous les champs reçus,
// y compris `role` et `credit` -> un utilisateur peut se créer en admin.
app.post('/api/register', (req, res) => {
  const { username, password, email, role, credit } = req.body;
  try {
    const stmt = db.prepare(
      'INSERT INTO users (username, password, email, role, credit) VALUES (?, ?, ?, ?, ?)'
    );
    const info = stmt.run(
      username,
      password,
      email || null,
      role || 'user',       // <-- champ sensible accepté tel quel
      credit != null ? credit : 0 // <-- champ sensible accepté tel quel
    );
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
    res.status(201).json({ user });
  } catch (e) {
    res.status(500).json({ error: e.message, stack: e.stack });
  }
});

// ---------------------------------------------------------------------------
// PRODUITS
// ---------------------------------------------------------------------------
app.get('/api/products', (req, res) => {
  // VULN-02 (Injection SQL) : recherche par concaténation.
  const q = req.query.q;
  let sql = 'SELECT * FROM products';
  if (q) {
    sql += ` WHERE name LIKE '%${q}%' OR description LIKE '%${q}%'`;
  }
  try {
    const products = db.prepare(sql).all();
    res.json(products);
  } catch (e) {
    res.status(500).json({ error: e.message, stack: e.stack });
  }
});

app.get('/api/products/:id', (req, res) => {
  const product = db.prepare('SELECT * FROM products WHERE id = ?').get(req.params.id);
  if (!product) return res.status(404).json({ error: 'Produit introuvable' });
  const comments = db
    .prepare('SELECT * FROM comments WHERE product_id = ? ORDER BY id DESC')
    .all(req.params.id);
  res.json({ ...product, comments });
});

// VULN-03 (Stored XSS) : aucun nettoyage du contenu du commentaire ; il sera
// rendu via v-html côté front -> exécution de script possible.
app.post('/api/products/:id/comments', authenticate, (req, res) => {
  const { content } = req.body;
  const stmt = db.prepare(
    'INSERT INTO comments (product_id, user_id, author, content) VALUES (?, ?, ?, ?)'
  );
  const info = stmt.run(req.params.id, req.user.id, req.user.username, content);
  const comment = db.prepare('SELECT * FROM comments WHERE id = ?').get(info.lastInsertRowid);
  res.status(201).json(comment);
});

// ---------------------------------------------------------------------------
// COMMANDES
// ---------------------------------------------------------------------------

// VULN-01 (IDOR / BOLA) : on récupère la commande uniquement par son id,
// sans vérifier qu'elle appartient à l'utilisateur connecté.
app.get('/api/orders/:id', authenticate, (req, res) => {
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id);
  if (!order) return res.status(404).json({ error: 'Commande introuvable' });
  res.json(order); // pas de contrôle d'ownership !
});

app.get('/api/orders', authenticate, (req, res) => {
  const orders = db.prepare('SELECT * FROM orders WHERE user_id = ?').all(req.user.id);
  res.json(orders);
});

// VULN-05 (Mass Assignment) : le client peut fixer `total` et `status`
// au lieu de laisser le serveur les calculer -> achat à prix arbitraire.
app.post('/api/orders', authenticate, (req, res) => {
  const { product_id, quantity, total, status } = req.body;
  const product = db.prepare('SELECT * FROM products WHERE id = ?').get(product_id);
  if (!product) return res.status(404).json({ error: 'Produit introuvable' });

  const finalTotal = total != null ? total : product.price * (quantity || 1);
  const finalStatus = status || 'pending';

  const stmt = db.prepare(
    'INSERT INTO orders (user_id, product_id, quantity, total, status) VALUES (?, ?, ?, ?, ?)'
  );
  const info = stmt.run(req.user.id, product_id, quantity || 1, finalTotal, finalStatus);
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(info.lastInsertRowid);
  res.status(201).json(order);
});

// ---------------------------------------------------------------------------
// PROFIL UTILISATEUR
// ---------------------------------------------------------------------------

// VULN-05 (Mass Assignment) : mise à jour du profil qui accepte n'importe quel
// champ, y compris `role` et `credit`.
app.put('/api/users/me', authenticate, (req, res) => {
  const fields = Object.keys(req.body);
  if (fields.length === 0) return res.status(400).json({ error: 'Rien à mettre à jour' });

  const setClause = fields.map((f) => `${f} = @${f}`).join(', ');
  const sql = `UPDATE users SET ${setClause} WHERE id = @id`;
  db.prepare(sql).run({ ...req.body, id: req.user.id });

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  res.json(user);
});

// ---------------------------------------------------------------------------
// ADMIN
// ---------------------------------------------------------------------------

// VULN-01 (Broken Access Control) : endpoint "admin" qui ne vérifie PAS le rôle.
// N'importe quel utilisateur authentifié peut lister tous les comptes (avec mdp).
app.get('/api/admin/users', authenticate, (req, res) => {
  const users = db.prepare('SELECT * FROM users').all(); // VULN-06 : mdp exposés
  res.json(users);
});

// VULN-01 : suppression de produit accessible à tout utilisateur authentifié.
app.delete('/api/products/:id', authenticate, (req, res) => {
  db.prepare('DELETE FROM products WHERE id = ?').run(req.params.id);
  res.json({ deleted: true });
});

// ---------------------------------------------------------------------------
// DEBUG (Information Disclosure)
// ---------------------------------------------------------------------------

// VULN-06 : endpoint de debug exposant la configuration et les variables d'env.
app.get('/api/debug', (req, res) => {
  res.json({
    message: 'debug mode',
    env: process.env,
    jwtSecret: JWT_SECRET,
    node: process.version,
    cwd: process.cwd(),
  });
});

app.get('/api/health', (req, res) => res.json({ status: 'ok' }));

// VULN-06 : handler d'erreur global qui renvoie la stack trace complète.
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(PORT, () => {
  console.log(`[VULNÉRABLE] ShopFlow API sur http://localhost:${PORT}`);
});
