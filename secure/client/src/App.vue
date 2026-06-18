<template>
  <!-- Topbar -->
  <header class="topbar">
    <div class="logo">🛒 Shop<span>Flow</span></div>
    <span class="badge-sec">✅ Sécurisé</span>
    <div class="topbar-right">
      <template v-if="user">
        <div class="user-chip">
          <div class="avatar">{{ initial(user.username) }}</div>
          <span>{{ user.username }}</span>
          <span class="role-tag">{{ user.role }}</span>
        </div>
        <button class="btn btn-ghost btn-sm" @click="logout">Déconnexion</button>
      </template>
      <button v-else class="btn btn-primary btn-sm" @click="showAuth = true">Connexion</button>
    </div>
  </header>

  <!-- Layout -->
  <div class="page">
    <!-- Sidebar -->
    <nav class="sidebar">
      <p class="nav-label">Catalogue</p>
      <div class="nav-item" :class="{ active: view === 'shop' }" @click="view = 'shop'">
        <span>🏪</span> Boutique
      </div>
      <template v-if="user">
        <p class="nav-label">Mon compte</p>
        <div class="nav-item" :class="{ active: view === 'orders' }" @click="view = 'orders'">
          <span>📦</span> Mes commandes
        </div>
        <div v-if="user.role === 'admin'" class="nav-item" :class="{ active: view === 'admin' }" @click="loadAdmin">
          <span>⚙️</span> Admin
        </div>
      </template>
      <div class="sec-badge">
        🔒 <strong>Corrections actives</strong><br>
        JWT 15 min · bcrypt · Helmet · Rate limit · Ownership · Whitelist
      </div>
    </nav>

    <!-- Main -->
    <main class="main">

      <!-- SHOP -->
      <template v-if="view === 'shop'">
        <div class="section-header">
          <div>
            <h1 class="page-title">Catalogue produits</h1>
            <p class="page-sub">{{ products.length }} produits disponibles</p>
          </div>
        </div>
        <div class="search-bar">
          <input v-model="search" placeholder="🔍 Rechercher un produit…" @keyup.enter="loadProducts" />
          <button class="btn btn-primary" @click="loadProducts">Rechercher</button>
        </div>
        <div class="products-grid">
          <div class="product-card" v-for="p in products" :key="p.id" @click="openProduct(p)">
            <div class="product-img">{{ emoji(p.name) }}</div>
            <div class="product-body">
              <h3 class="product-name">{{ p.name }}</h3>
              <p class="product-desc">{{ p.description }}</p>
              <div class="product-footer">
                <span class="product-price">{{ p.price }} €</span>
                <button class="btn btn-primary btn-sm" @click.stop="buy(p)">Acheter</button>
              </div>
            </div>
          </div>
        </div>

        <!-- Commentaires (texte pur, jamais v-html) -->
        <div class="panel" v-if="selected">
          <h3>💬 {{ selected.name }} — commentaires</h3>
          <div class="comment-item" v-for="c in selected.comments" :key="c.id">
            <div class="comment-avatar">{{ initial(c.author) }}</div>
            <div>
              <div class="comment-author">{{ c.author }}</div>
              <!-- FIX VULN-03 : interpolation texte, JAMAIS v-html -->
              <div class="comment-text">{{ c.content }}</div>
            </div>
          </div>
          <p v-if="!selected.comments.length" class="muted">Aucun commentaire.</p>
          <div class="comment-form" v-if="user">
            <textarea v-model="newComment" placeholder="Votre commentaire…"></textarea>
            <div style="display:flex;align-items:center;gap:10px">
              <button class="btn btn-primary" @click="postComment">Publier</button>
              <span v-if="commentErr" class="err">{{ commentErr }}</span>
            </div>
          </div>
          <p v-else class="muted" style="margin-top:12px">
            <button class="btn-link" @click="showAuth = true">Connectez-vous</button> pour commenter.
          </p>
        </div>
      </template>

      <!-- ORDERS -->
      <template v-else-if="view === 'orders'">
        <h1 class="page-title">Mes commandes</h1>
        <p class="page-sub">Ownership vérifié côté serveur — IDOR bloqué (403 si autre utilisateur)</p>
        <div class="panel" style="margin-top:0">
          <h3>📦 Consulter une commande par ID</h3>
          <div class="input-row">
            <input v-model="orderId" placeholder="ID commande" />
            <button class="btn btn-primary" @click="loadOrder">Voir</button>
          </div>
          <pre class="result-box" v-if="orderResult">{{ JSON.stringify(orderResult, null, 2) }}</pre>
        </div>
        <div class="panel">
          <h3>📋 Toutes mes commandes</h3>
          <pre class="result-box" v-if="myOrders && myOrders.length">{{ JSON.stringify(myOrders, null, 2) }}</pre>
          <p v-else class="muted">Aucune commande.</p>
        </div>
      </template>

      <!-- ADMIN -->
      <template v-else-if="view === 'admin'">
        <h1 class="page-title">Panneau Admin</h1>
        <p class="page-sub">Accès réservé au rôle admin — mots de passe non renvoyés</p>
        <div class="panel" style="margin-top:0">
          <h3>👥 Comptes (sans mots de passe)</h3>
          <pre class="result-box" v-if="adminData">{{ JSON.stringify(adminData, null, 2) }}</pre>
        </div>
      </template>

    </main>
  </div>

  <!-- Modal Auth -->
  <div class="modal-overlay" v-if="showAuth && !user" @click.self="showAuth = false">
    <div class="modal">
      <h2>👋 Bienvenue</h2>
      <p class="modal-sub">Connexion ou création de compte</p>
      <div class="tabs">
        <div class="tab" :class="{ active: authTab === 'login' }" @click="authTab = 'login'">Connexion</div>
        <div class="tab" :class="{ active: authTab === 'register' }" @click="authTab = 'register'">Inscription</div>
      </div>
      <div class="alert alert-error" v-if="authError">⚠ {{ authError }}</div>
      <div class="field">
        <label>Nom d'utilisateur</label>
        <input v-model="form.username" placeholder="ex : alice" autocomplete="username" />
      </div>
      <div class="field">
        <label>Mot de passe</label>
        <input v-model="form.password" type="password" placeholder="••••••••" autocomplete="current-password" />
      </div>
      <button class="btn btn-primary btn-full" @click="authTab === 'login' ? login() : register()">
        {{ authTab === 'login' ? 'Se connecter' : 'Créer le compte' }}
      </button>
      <div class="accounts">
        <p>Comptes de test :</p>
        <div class="chips">
          <span class="chip chip-admin" @click="fill('admin','admin123')">admin / admin123</span>
          <span class="chip" @click="fill('alice','alice123')">alice / alice123</span>
          <span class="chip" @click="fill('bob','bob123')">bob / bob123</span>
        </div>
      </div>
    </div>
  </div>

  <!-- Toast -->
  <div class="toast" v-if="toast">{{ toast }}</div>
</template>

<script setup>
import { ref, onMounted } from 'vue'

const API = ''

// ── état ──────────────────────────────────────────────────────────────────
// FIX VULN-10 : sessionStorage (effacé à la fermeture de l'onglet)
const token  = ref(sessionStorage.getItem('token') || null)
const user   = ref(JSON.parse(sessionStorage.getItem('user') || 'null'))
const showAuth = ref(false)
const authTab  = ref('login')
const form     = ref({ username: '', password: '' })
const authError  = ref('')
const commentErr = ref('')

const products   = ref([])
const search     = ref('')
const selected   = ref(null)
const newComment = ref('')

const orderId     = ref('')
const orderResult = ref(null)
const myOrders    = ref(null)
const adminData   = ref(null)

const view  = ref('shop')
const toast = ref(null)

// ── helpers ───────────────────────────────────────────────────────────────
const initial = (s) => (s || '?')[0].toUpperCase()
const emoji   = (name) => {
  if (/clavier/i.test(name)) return '⌨️'
  if (/souris/i.test(name))  return '🖱️'
  if (/casque/i.test(name))  return '🎧'
  if (/webcam/i.test(name))  return '📷'
  return '📦'
}

function headers() {
  const h = { 'Content-Type': 'application/json' }
  if (token.value) h['Authorization'] = 'Bearer ' + token.value
  return h
}
function showToast(msg) { toast.value = msg; setTimeout(() => (toast.value = null), 2500) }
function fill(u, p) { form.value.username = u; form.value.password = p }

// ── auth ──────────────────────────────────────────────────────────────────
async function login() {
  authError.value = ''
  const res  = await fetch(API + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(form.value) })
  const data = await res.json()
  if (!res.ok) { authError.value = data.error; return }
  token.value = data.token
  user.value  = data.user
  sessionStorage.setItem('token', data.token)
  sessionStorage.setItem('user',  JSON.stringify(data.user))
  showAuth.value = false
  loadMyOrders()
  showToast('Connecté en tant que ' + data.user.username)
}

async function register() {
  authError.value = ''
  const res  = await fetch(API + '/api/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(form.value) })
  const data = await res.json()
  if (!res.ok) { authError.value = data.error || 'Erreur'; return }
  showToast('Compte créé : ' + data.user.username + ' (rôle : ' + data.user.role + ')')
}

function logout() {
  token.value = null; user.value = null
  sessionStorage.clear()
  view.value = 'shop'; myOrders.value = null
}

// ── produits ──────────────────────────────────────────────────────────────
async function loadProducts() {
  const url = search.value ? API + '/api/products?q=' + encodeURIComponent(search.value) : API + '/api/products'
  products.value = await (await fetch(url)).json()
}

async function openProduct(p) {
  selected.value = await (await fetch(API + '/api/products/' + p.id)).json()
  view.value = 'shop'
}

async function postComment() {
  commentErr.value = ''
  if (!newComment.value.trim()) return
  const res = await fetch(API + '/api/products/' + selected.value.id + '/comments', {
    method: 'POST', headers: headers(), body: JSON.stringify({ content: newComment.value })
  })
  if (!res.ok) { const d = await res.json(); commentErr.value = d.error; return }
  newComment.value = ''
  openProduct(selected.value)
}

async function buy(p) {
  if (!user.value) { showAuth.value = true; return }
  const res = await fetch(API + '/api/orders', { method: 'POST', headers: headers(), body: JSON.stringify({ product_id: p.id, quantity: 1 }) })
  if (res.ok) { showToast('Commande créée pour ' + p.name + ' !'); loadMyOrders() }
}

// ── commandes ─────────────────────────────────────────────────────────────
async function loadOrder() {
  const res = await fetch(API + '/api/orders/' + orderId.value, { headers: headers() })
  orderResult.value = await res.json()
}

async function loadMyOrders() {
  const res = await fetch(API + '/api/orders', { headers: headers() })
  if (res.ok) myOrders.value = await res.json()
}

// ── admin ─────────────────────────────────────────────────────────────────
async function loadAdmin() {
  view.value = 'admin'
  adminData.value = await (await fetch(API + '/api/admin/users', { headers: headers() })).json()
}

onMounted(() => {
  loadProducts()
  if (user.value) loadMyOrders()
})
</script>

<style>
:root {
  --bg: #0b0f19; --surface: #111827; --card: #1a2235; --border: #243044;
  --accent: #22c55e; --accent-dark: #16a34a; --accent-soft: rgba(34,197,94,.12);
  --text: #e8ecf5; --muted: #8896b3; --gold: #f59e0b; --radius: 14px;
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); min-height: 100vh; }

.topbar { position: sticky; top: 0; z-index: 100; background: rgba(11,15,25,.88); backdrop-filter: blur(12px); border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 14px; padding: 0 24px; height: 60px; }
.logo { font-size: 20px; font-weight: 700; } .logo span { color: var(--accent); }
.badge-sec { background: var(--accent); color: #052e16; font-size: 10px; font-weight: 700; padding: 2px 9px; border-radius: 20px; text-transform: uppercase; }
.topbar-right { margin-left: auto; display: flex; align-items: center; gap: 10px; }
.user-chip { display: flex; align-items: center; gap: 6px; background: var(--card); border: 1px solid var(--border); border-radius: 20px; padding: 4px 12px 4px 4px; font-size: 13px; }
.avatar { width: 28px; height: 28px; border-radius: 50%; background: var(--accent); display: flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 700; color: #052e16; }
.role-tag { font-size: 10px; background: var(--accent-soft); color: var(--accent); border-radius: 20px; padding: 1px 6px; font-weight: 600; }

.page { display: grid; grid-template-columns: 250px 1fr; min-height: calc(100vh - 60px); }
@media (max-width: 768px) { .page { grid-template-columns: 1fr; } .sidebar { display: none; } }

.sidebar { border-right: 1px solid var(--border); padding: 20px 14px; display: flex; flex-direction: column; gap: 2px; background: var(--surface); }
.nav-label { font-size: 10px; font-weight: 700; color: var(--muted); text-transform: uppercase; letter-spacing: 1px; padding: 14px 12px 5px; }
.nav-item { display: flex; align-items: center; gap: 10px; padding: 9px 12px; border-radius: 9px; cursor: pointer; font-size: 13px; color: var(--muted); transition: all .15s; }
.nav-item:hover, .nav-item.active { background: var(--accent-soft); color: var(--accent); }
.sec-badge { margin-top: auto; background: var(--accent-soft); border: 1px solid rgba(34,197,94,.25); border-radius: 9px; padding: 12px; font-size: 11px; color: var(--accent); line-height: 1.7; }
.sec-badge strong { display: block; margin-bottom: 3px; }

.main { padding: 28px; }
.page-title { font-size: 22px; font-weight: 700; margin-bottom: 4px; }
.page-sub { color: var(--muted); font-size: 14px; margin-bottom: 24px; }
.section-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }

.search-bar { display: flex; gap: 10px; margin-bottom: 24px; }
.search-bar input { flex: 1; padding: 10px 16px; border-radius: 9px; border: 1px solid var(--border); background: var(--card); color: var(--text); font-size: 14px; outline: none; }
.search-bar input:focus { border-color: var(--accent); }

.products-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 18px; }
.product-card { background: var(--card); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; transition: transform .15s, border-color .15s; cursor: pointer; }
.product-card:hover { transform: translateY(-3px); border-color: var(--accent); }
.product-img { height: 130px; background: linear-gradient(135deg, var(--surface), var(--border)); display: flex; align-items: center; justify-content: center; font-size: 52px; }
.product-body { padding: 14px; }
.product-name { font-size: 15px; font-weight: 600; margin-bottom: 4px; }
.product-desc { font-size: 12px; color: var(--muted); margin-bottom: 12px; line-height: 1.5; }
.product-footer { display: flex; align-items: center; justify-content: space-between; }
.product-price { font-size: 18px; font-weight: 700; color: var(--gold); }

.panel { background: var(--card); border: 1px solid var(--border); border-radius: var(--radius); padding: 22px; margin-top: 24px; }
.panel h3 { font-size: 16px; font-weight: 700; margin-bottom: 16px; }
.comment-item { display: flex; gap: 10px; padding: 12px 0; border-bottom: 1px solid var(--border); }
.comment-item:last-of-type { border-bottom: none; }
.comment-avatar { width: 32px; height: 32px; border-radius: 50%; background: var(--accent-soft); border: 1px solid var(--accent); display: flex; align-items: center; justify-content: center; font-size: 13px; font-weight: 700; color: var(--accent); flex-shrink: 0; }
.comment-author { font-size: 13px; font-weight: 600; margin-bottom: 2px; }
.comment-text { font-size: 13px; color: var(--muted); line-height: 1.5; }
.comment-form { margin-top: 16px; display: flex; flex-direction: column; gap: 10px; }
.comment-form textarea { width: 100%; padding: 10px 14px; border-radius: 9px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font-size: 14px; resize: vertical; min-height: 70px; outline: none; }
.comment-form textarea:focus { border-color: var(--accent); }

.input-row { display: flex; gap: 10px; }
.input-row input { flex: 1; padding: 10px 14px; border-radius: 9px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font-size: 14px; outline: none; }
.input-row input:focus { border-color: var(--accent); }
.result-box { background: var(--surface); border: 1px solid var(--border); border-radius: 9px; padding: 14px; font-size: 12px; font-family: monospace; white-space: pre-wrap; word-break: break-all; margin-top: 12px; color: var(--accent); }

.btn { display: inline-flex; align-items: center; gap: 6px; padding: 9px 18px; border-radius: 9px; font-size: 14px; font-weight: 600; cursor: pointer; border: none; transition: all .15s; }
.btn-primary { background: var(--accent); color: #052e16; }
.btn-primary:hover { background: var(--accent-dark); }
.btn-ghost { background: var(--card); color: var(--text); border: 1px solid var(--border); }
.btn-ghost:hover { border-color: var(--accent); color: var(--accent); }
.btn-sm { padding: 6px 12px; font-size: 12px; }
.btn-full { width: 100%; justify-content: center; }
.btn-link { background: none; border: none; color: var(--accent); cursor: pointer; font-size: 13px; padding: 0; }
.muted { color: var(--muted); font-size: 13px; }
.err { color: #fca5a5; font-size: 13px; }

.modal-overlay { position: fixed; inset: 0; background: rgba(0,0,0,.7); backdrop-filter: blur(5px); display: flex; align-items: center; justify-content: center; z-index: 200; }
.modal { background: var(--card); border: 1px solid var(--border); border-radius: var(--radius); padding: 32px; width: 100%; max-width: 400px; }
.modal h2 { font-size: 20px; font-weight: 700; margin-bottom: 4px; }
.modal-sub { color: var(--muted); font-size: 13px; margin-bottom: 22px; }
.tabs { display: flex; border-bottom: 1px solid var(--border); margin-bottom: 22px; }
.tab { padding: 8px 20px; cursor: pointer; font-size: 14px; font-weight: 600; color: var(--muted); border-bottom: 2px solid transparent; transition: all .15s; }
.tab.active { color: var(--accent); border-bottom-color: var(--accent); }
.field { margin-bottom: 14px; }
.field label { display: block; font-size: 11px; font-weight: 700; color: var(--muted); text-transform: uppercase; letter-spacing: .5px; margin-bottom: 5px; }
.field input { width: 100%; padding: 10px 14px; border-radius: 9px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font-size: 14px; outline: none; transition: border .15s; }
.field input:focus { border-color: var(--accent); }
.alert { padding: 10px 14px; border-radius: 9px; font-size: 13px; margin-bottom: 14px; }
.alert-error { background: rgba(239,68,68,.1); border: 1px solid rgba(239,68,68,.3); color: #fca5a5; }
.accounts { margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--border); }
.accounts p { font-size: 11px; color: var(--muted); margin-bottom: 6px; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chip { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 4px 10px; font-size: 11px; font-family: monospace; cursor: pointer; }
.chip:hover { border-color: var(--accent); }
.chip-admin { border-color: var(--accent); color: var(--accent); }
.toast { position: fixed; bottom: 24px; right: 24px; background: var(--accent); color: #052e16; padding: 12px 20px; border-radius: 10px; font-weight: 600; font-size: 14px; z-index: 300; box-shadow: 0 8px 24px rgba(0,0,0,.4); }
</style>
