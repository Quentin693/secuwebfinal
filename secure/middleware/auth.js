/**
 * Middlewares d'authentification et d'autorisation (version sécurisée).
 *
 * CORRECTIONS :
 * - secret JWT lu dans l'environnement (obligatoire), pas de valeur par défaut faible ;
 * - vérification stricte de l'algorithme (HS256) ;
 * - middleware `requireRole` pour le contrôle d'accès basé sur les rôles.
 */
const jwt = require('jsonwebtoken');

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

function authenticate(req, res, next) {
  const auth = req.headers['authorization'] || '';
  if (!auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentification requise' });
  }
  const token = auth.slice('Bearer '.length).trim();
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    req.user = { id: payload.id, username: payload.username, role: payload.role };
    next();
  } catch (e) {
    // Message générique : pas de détail technique exposé.
    return res.status(401).json({ error: 'Token invalide ou expiré' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Accès interdit' });
    }
    next();
  };
}

module.exports = { signToken, authenticate, requireRole, JWT_SECRET };
