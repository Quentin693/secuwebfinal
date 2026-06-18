/**
 * Initialisation + seed de la base SQLite de ShopFlow (version sécurisée).
 *
 * CORRECTION (vs version vulnérable) :
 * - les mots de passe sont hachés avec bcrypt avant stockage.
 */
const path = require('path');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'shopflow.db');
const db = new Database(DB_PATH);

db.pragma('journal_mode = WAL');

function init() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      email TEXT,
      role TEXT NOT NULL DEFAULT 'user',
      credit INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS products (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT,
      price REAL NOT NULL,
      stock INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      product_id INTEGER NOT NULL,
      quantity INTEGER NOT NULL,
      total REAL NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS comments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      product_id INTEGER NOT NULL,
      user_id INTEGER NOT NULL,
      author TEXT NOT NULL,
      content TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);
}

function seed() {
  const userCount = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (userCount > 0) return;

  const hash = (pwd) => bcrypt.hashSync(pwd, 10);

  const insertUser = db.prepare(
    'INSERT INTO users (username, password, email, role, credit) VALUES (?, ?, ?, ?, ?)'
  );
  insertUser.run('admin', hash('admin123'), 'admin@shopflow.test', 'admin', 99999);
  insertUser.run('alice', hash('alice123'), 'alice@shopflow.test', 'user', 500);
  insertUser.run('bob', hash('bob123'), 'bob@shopflow.test', 'user', 300);

  const insertProduct = db.prepare(
    'INSERT INTO products (name, description, price, stock) VALUES (?, ?, ?, ?)'
  );
  insertProduct.run('Clavier mécanique', 'Clavier RGB switches bleus', 79.9, 25);
  insertProduct.run('Souris gaming', 'Capteur 16000 DPI', 49.9, 40);
  insertProduct.run('Casque audio', 'Réduction de bruit active', 129.0, 15);
  insertProduct.run('Webcam HD', 'Webcam 1080p 60fps', 59.0, 30);

  const insertOrder = db.prepare(
    'INSERT INTO orders (user_id, product_id, quantity, total, status) VALUES (?, ?, ?, ?, ?)'
  );
  insertOrder.run(2, 1, 1, 79.9, 'paid');   // commande 1 -> alice
  insertOrder.run(3, 3, 2, 258.0, 'paid');  // commande 2 -> bob
  insertOrder.run(2, 2, 1, 49.9, 'pending');// commande 3 -> alice

  const insertComment = db.prepare(
    'INSERT INTO comments (product_id, user_id, author, content) VALUES (?, ?, ?, ?)'
  );
  insertComment.run(1, 2, 'alice', 'Super clavier, je recommande !');
  insertComment.run(3, 3, 'bob', 'Le son est excellent.');

  console.log('[db] Base initialisée et seedée (mots de passe hachés).');
}

init();
seed();

module.exports = db;
