export class SessionExpiredError extends Error {
  constructor() {
    super('Session expirée');
    this.name = 'SessionExpiredError';
  }
}

function goToLogin() {
  if (window.location.pathname !== '/') window.location.assign('/');
}

/**
 * fetch + gestion centralisée de la session.
 * - cookies de session toujours envoyés (credentials: 'include'),
 * - pas de cache navigateur (nginx gère son propre cache),
 * - un 401 — ou la redirection 302 vers "/" que nginx renvoie sur les routes
 *   protégées (auth_request) et que fetch suit silencieusement — renvoie
 *   l'utilisateur vers la page de connexion.
 */
export async function apiFetch(url, options = {}) {
  const res = await fetch(url, {
    credentials: 'include',
    cache: 'no-store',
    ...options,
  });

  const redirectedToLogin = res.redirected && new URL(res.url).pathname === '/';
  if (res.status === 401 || redirectedToLogin) {
    goToLogin();
    throw new SessionExpiredError();
  }
  return res;
}

export async function fetchJson(url, options = {}) {
  const res = await apiFetch(url, options);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export async function postJson(url, body) {
  return apiFetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** Lit le message d'erreur renvoyé par FastAPI ({detail}) ou le texte brut. */
export async function readErrorDetail(res) {
  try {
    const data = await res.clone().json();
    if (typeof data?.detail === 'string') return data.detail;
  } catch {
    /* pas du JSON */
  }
  return res.text().catch(() => '');
}
