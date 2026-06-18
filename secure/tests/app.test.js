/**
 * Tests applicatifs + tests de non-régression sécurité (version sécurisée).
 * Lancés via `npm test` (node --test) et dans la pipeline CI.
 */
const test = require('node:test');
const assert = require('node:assert');
const os = require('os');
const path = require('path');
const fs = require('fs');

// Isolation : base temporaire + secret de test AVANT de charger l'app.
process.env.DB_PATH = path.join(os.tmpdir(), `shopflow-test-${Date.now()}.db`);
process.env.JWT_SECRET = 'test_secret_at_least_32_chars_long_000000';
process.env.NODE_ENV = 'test';

const request = require('supertest');
const app = require('../server');

async function login(username, password) {
  const res = await request(app).post('/api/login').send({ username, password });
  return res.body.token;
}

test.after(() => {
  try { fs.rmSync(process.env.DB_PATH, { force: true }); } catch (_) {}
  try { fs.rmSync(process.env.DB_PATH + '-wal', { force: true }); } catch (_) {}
  try { fs.rmSync(process.env.DB_PATH + '-shm', { force: true }); } catch (_) {}
});

test('santé : GET /api/health répond ok', async () => {
  const res = await request(app).get('/api/health');
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.status, 'ok');
});

test('produits : la liste est accessible publiquement', async () => {
  const res = await request(app).get('/api/products');
  assert.strictEqual(res.status, 200);
  assert.ok(res.body.length >= 4);
});

test('login : identifiants valides renvoient un token', async () => {
  const res = await request(app).post('/api/login').send({ username: 'alice', password: 'alice123' });
  assert.strictEqual(res.status, 200);
  assert.ok(res.body.token);
  assert.strictEqual(res.body.user.password, undefined); // mdp jamais renvoyé
});

test('SQLi (VULN-02) : le bypass \' OR \'1\'=\'1 échoue', async () => {
  const res = await request(app)
    .post('/api/login')
    .send({ username: "admin' --", password: "x' OR '1'='1" });
  assert.strictEqual(res.status, 401);
});

test('Auth faible (VULN-04) : message d\'erreur générique', async () => {
  const res = await request(app).post('/api/login').send({ username: 'inconnu', password: 'x' });
  assert.strictEqual(res.status, 401);
  assert.strictEqual(res.body.error, 'Identifiants invalides');
});

test('IDOR (VULN-01) : alice ne peut pas lire la commande de bob', async () => {
  const aliceToken = await login('alice', 'alice123');
  // commande 2 appartient à bob
  const res = await request(app)
    .get('/api/orders/2')
    .set('Authorization', 'Bearer ' + aliceToken);
  assert.strictEqual(res.status, 403);
});

test('IDOR : alice accède bien à sa propre commande (1)', async () => {
  const aliceToken = await login('alice', 'alice123');
  const res = await request(app)
    .get('/api/orders/1')
    .set('Authorization', 'Bearer ' + aliceToken);
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.body.user_id, 2);
});

test('Broken Access Control (VULN-01) : /api/admin/users interdit aux non-admins', async () => {
  const aliceToken = await login('alice', 'alice123');
  const res = await request(app)
    .get('/api/admin/users')
    .set('Authorization', 'Bearer ' + aliceToken);
  assert.strictEqual(res.status, 403);
});

test('Broken Access Control : admin peut lister les users (sans mdp)', async () => {
  const adminToken = await login('admin', 'admin123');
  const res = await request(app)
    .get('/api/admin/users')
    .set('Authorization', 'Bearer ' + adminToken);
  assert.strictEqual(res.status, 200);
  assert.ok(res.body.every((u) => u.password === undefined));
});

test('Mass Assignment (VULN-05) : register ne permet pas de devenir admin', async () => {
  const res = await request(app)
    .post('/api/register')
    .send({ username: 'eve', password: 'password123', role: 'admin', credit: 99999 });
  assert.strictEqual(res.status, 201);
  assert.strictEqual(res.body.user.role, 'user');
  assert.strictEqual(res.body.user.credit, 0);
});

test('Mass Assignment : la commande utilise le prix serveur, pas celui du client', async () => {
  const aliceToken = await login('alice', 'alice123');
  const res = await request(app)
    .post('/api/orders')
    .set('Authorization', 'Bearer ' + aliceToken)
    .send({ product_id: 1, quantity: 1, total: 0.01, status: 'paid' });
  assert.strictEqual(res.status, 201);
  assert.strictEqual(res.body.total, 79.9); // prix réel du produit 1
  assert.strictEqual(res.body.status, 'pending'); // statut forcé
});

test('XSS (VULN-03) : le contenu d\'un commentaire est échappé en sortie', async () => {
  const aliceToken = await login('alice', 'alice123');
  await request(app)
    .post('/api/products/1/comments')
    .set('Authorization', 'Bearer ' + aliceToken)
    .send({ content: '<script>alert(1)</script>' });
  const res = await request(app).get('/api/products/1');
  const last = res.body.comments[0];
  assert.ok(!last.content.includes('<script>'));
  assert.ok(last.content.includes('&lt;script&gt;'));
});

test('Info Disclosure (VULN-06) : /api/debug n\'existe plus', async () => {
  const res = await request(app).get('/api/debug');
  assert.strictEqual(res.status, 404);
});

test('Security headers (VULN-06) : Helmet pose des en-têtes de sécurité', async () => {
  const res = await request(app).get('/api/health');
  assert.ok(res.headers['content-security-policy']);
  assert.strictEqual(res.headers['x-frame-options'], 'SAMEORIGIN');
});

test('Auth : accès sans token refusé', async () => {
  const res = await request(app).get('/api/orders/1');
  assert.strictEqual(res.status, 401);
});
