/**
 * ShopFlow API — VERSION SÉCURISÉE
 * ================================
 * Cette version corrige les failles de la branche/dossier `vulnerable`.
 * Les corrections sont annotées par "FIX VULN-XX".
 */
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const { body, query, param, validationResult } = require('express-validator');
const path = require('path');

const db = require('./db');
const { signToken, authenticate, requireRole } = require('./middleware/auth');
const { escapeHtml, publicUser } = require('./validation/sanitize');

const app = express();
const PORT = process.env.PORT || 3002;
const isProd = process.env.NODE_ENV === 'production';

app.use(express.json({ limit: '100kb' }));

// FIX VULN-06/07 (Security headers + CSP) : Helmet active CSP, HSTS,
// X-Frame-Options, etc. La CSP empêche aussi l'exécution de scripts inline (XSS).
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        // Vue est servi en local (/vue.global.prod.js) donc uniquement 'self'.
        // Le compilateur de templates Vue (runtime) nécessite 'unsafe-eval' car il
        // utilise new Function() pour compiler les templates HTML.
        scriptSrc: ["'self'", "'unsafe-eval'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  })
);

// FIX VULN-07 (CORS) : origine autorisée explicitement, pas de wildcard.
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

app.use(express.static(path.join(__dirname, 'public')));

// FIX VULN-09 (Rate limiting) : limite globale + limite stricte sur le login.
const apiLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 300 });
app.use('/api/', apiLimiter);

const loginLimiter =
  process.env.NODE_ENV === 'test'
    ? (req, res, next) => next() // désactivé en test (les tests enchaînent les logins)
    : rateLimit({
        windowMs: 15 * 60 * 1000,
        max: 5,
        standardHeaders: true,
        legacyHeaders: false,
        message: { error: 'Trop de tentatives, réessayez plus tard.' },
      });

// Helper : renvoie les erreurs de validation de façon générique.
function checkValidation(req, res) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    res.status(400).json({ error: 'Entrée invalide', details: errors.array() });
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// AUTH
// ---------------------------------------------------------------------------

// FIX VULN-02 (SQLi) : requête paramétrée.
// FIX VULN-04 (Auth faible) : bcrypt.compare, message générique, token court (15m).
// FIX VULN-09 : loginLimiter (anti brute force).
app.post(
  '/api/login',
  loginLimiter,
  body('username').isString().trim().notEmpty(),
  body('password').isString().notEmpty(),
  (req, res) => {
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

// FIX VULN-05 (Mass Assignment) : seuls username/password/email sont acceptés.
// Le rôle est forcé à 'user' et le crédit à 0 côté serveur.
app.post(
  '/api/register',
  body('username').isString().trim().isLength({ min: 3, max: 32 }),
  body('password').isString().isLength({ min: 8, max: 128 }),
  body('email').optional().isEmail().normalizeEmail(),
  (req, res) => {
    if (!checkValidation(req, res)) return;
    const { username, password, email } = req.body;

    const exists = db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
    if (exists) return res.status(409).json({ error: 'Nom d\'utilisateur déjà pris' });

    const hashed = bcrypt.hashSync(password, 10);
    const info = db
      .prepare('INSERT INTO users (username, password, email, role, credit) VALUES (?, ?, ?, ?, ?)')
      .run(username, hashed, email || null, 'user', 0); // rôle/crédit non contrôlables par le client
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
    res.status(201).json({ user: publicUser(user) });
  }
);

// ---------------------------------------------------------------------------
// PRODUITS
// ---------------------------------------------------------------------------

// FIX VULN-02 (SQLi) : recherche paramétrée avec LIKE.
app.get('/api/products', query('q').optional().isString().trim(), (req, res) => {
  if (!checkValidation(req, res)) return;
  const q = req.query.q;
  let products;
  if (q) {
    const like = `%${q}%`;
    products = db
      .prepare('SELECT * FROM products WHERE name LIKE ? OR description LIKE ?')
      .all(like, like);
  } else {
    products = db.prepare('SELECT * FROM products').all();
  }
  res.json(products);
});

app.get('/api/products/:id', param('id').isInt(), (req, res) => {
  if (!checkValidation(req, res)) return;
  const product = db.prepare('SELECT * FROM products WHERE id = ?').get(req.params.id);
  if (!product) return res.status(404).json({ error: 'Produit introuvable' });
  const comments = db
    .prepare('SELECT * FROM comments WHERE product_id = ? ORDER BY id DESC')
    .all(req.params.id);
  // FIX VULN-03 (XSS) : le contenu est échappé AVANT d'être renvoyé.
  const safeComments = comments.map((c) => ({ ...c, content: escapeHtml(c.content) }));
  res.json({ ...product, comments: safeComments });
});

// FIX VULN-03 (XSS) : validation + échappement. Le front utilise du texte (pas v-html).
app.post(
  '/api/products/:id/comments',
  authenticate,
  param('id').isInt(),
  body('content').isString().trim().isLength({ min: 1, max: 1000 }),
  (req, res) => {
    if (!checkValidation(req, res)) return;
    const product = db.prepare('SELECT 1 FROM products WHERE id = ?').get(req.params.id);
    if (!product) return res.status(404).json({ error: 'Produit introuvable' });

    const info = db
      .prepare('INSERT INTO comments (product_id, user_id, author, content) VALUES (?, ?, ?, ?)')
      .run(req.params.id, req.user.id, req.user.username, req.body.content);
    const comment = db.prepare('SELECT * FROM comments WHERE id = ?').get(info.lastInsertRowid);
    res.status(201).json({ ...comment, content: escapeHtml(comment.content) });
  }
);

// ---------------------------------------------------------------------------
// COMMANDES
// ---------------------------------------------------------------------------

// FIX VULN-01 (IDOR / BOLA) : contrôle d'ownership. Un admin peut tout voir,
// un utilisateur ne voit que ses propres commandes.
app.get('/api/orders/:id', authenticate, param('id').isInt(), (req, res) => {
  if (!checkValidation(req, res)) return;
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id);
  if (!order) return res.status(404).json({ error: 'Commande introuvable' });
  if (order.user_id !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Accès interdit' });
  }
  res.json(order);
});

app.get('/api/orders', authenticate, (req, res) => {
  const orders = db.prepare('SELECT * FROM orders WHERE user_id = ?').all(req.user.id);
  res.json(orders);
});

// FIX VULN-05 (Mass Assignment) : le client ne fournit QUE product_id et quantity.
// Le total et le statut sont calculés/forcés côté serveur.
app.post(
  '/api/orders',
  authenticate,
  body('product_id').isInt(),
  body('quantity').isInt({ min: 1, max: 100 }),
  (req, res) => {
    if (!checkValidation(req, res)) return;
    const { product_id, quantity } = req.body;
    const product = db.prepare('SELECT * FROM products WHERE id = ?').get(product_id);
    if (!product) return res.status(404).json({ error: 'Produit introuvable' });

    const total = Number((product.price * quantity).toFixed(2)); // serveur fait foi
    const info = db
      .prepare('INSERT INTO orders (user_id, product_id, quantity, total, status) VALUES (?, ?, ?, ?, ?)')
      .run(req.user.id, product_id, quantity, total, 'pending');
    const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(info.lastInsertRowid);
    res.status(201).json(order);
  }
);

// ---------------------------------------------------------------------------
// PROFIL UTILISATEUR
// ---------------------------------------------------------------------------

// FIX VULN-05 (Mass Assignment) : whitelist stricte des champs modifiables.
// Impossible de changer son rôle ou son crédit via cet endpoint.
app.put(
  '/api/users/me',
  authenticate,
  body('email').optional().isEmail().normalizeEmail(),
  body('password').optional().isString().isLength({ min: 8, max: 128 }),
  (req, res) => {
    if (!checkValidation(req, res)) return;
    const updates = {};
    if (req.body.email !== undefined) updates.email = req.body.email;
    if (req.body.password !== undefined) updates.password = bcrypt.hashSync(req.body.password, 10);

    if (Object.keys(updates).length === 0) {
      return res.status(400).json({ error: 'Aucun champ autorisé à mettre à jour' });
    }
    const setClause = Object.keys(updates).map((f) => `${f} = @${f}`).join(', ');
    db.prepare(`UPDATE users SET ${setClause} WHERE id = @id`).run({ ...updates, id: req.user.id });
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    res.json(publicUser(user));
  }
);

// ---------------------------------------------------------------------------
// ADMIN
// ---------------------------------------------------------------------------

// FIX VULN-01 (Broken Access Control) : réservé au rôle admin.
// FIX VULN-06 : les mots de passe ne sont jamais renvoyés (publicUser).
app.get('/api/admin/users', authenticate, requireRole('admin'), (req, res) => {
  const users = db.prepare('SELECT * FROM users').all().map(publicUser);
  res.json(users);
});

// FIX VULN-01 : suppression de produit réservée au rôle admin.
app.delete(
  '/api/products/:id',
  authenticate,
  requireRole('admin'),
  param('id').isInt(),
  (req, res) => {
    if (!checkValidation(req, res)) return;
    db.prepare('DELETE FROM products WHERE id = ?').run(req.params.id);
    res.json({ deleted: true });
  }
);

app.get('/api/health', (req, res) => res.json({ status: 'ok' }));

// FIX VULN-06 : endpoint /api/debug supprimé. Aucune info de config exposée.

// 404 générique.
app.use('/api', (req, res) => res.status(404).json({ error: 'Ressource introuvable' }));

// FIX VULN-06 : handler d'erreur générique, AUCUNE stack trace en production.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (!isProd) console.error(err);
  res.status(err.status || 500).json({ error: 'Erreur interne du serveur' });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`[SÉCURISÉ] ShopFlow API sur http://localhost:${PORT}`);
  });
}

module.exports = app; // exporté pour les tests
