/**
 * Utilitaires de nettoyage / présentation sûre des données.
 */

/** Échappe les caractères HTML pour neutraliser le XSS stocké. */
function escapeHtml(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Ne renvoie que les champs publics d'un utilisateur.
 * CORRECTION : on ne retourne JAMAIS le mot de passe (même haché).
 */
function publicUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
    credit: user.credit,
  };
}

module.exports = { escapeHtml, publicUser };
