import { createBucketScanner } from './jsonStream';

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

// ---------------------------------------------------------------------------
// JSON volumineux (plan d'action, couverture) : « en cache tant que rien n'a changé »
//
// - on envoie toujours la requête avec `cache: 'no-cache'` : le navigateur la REVALIDE
//   (If-None-Match) et nginx répond 304 si le fichier n'a pas bougé -> aucun
//   retéléchargement ;
// - si l'ETag est identique à celui de la dernière lecture, on réutilise directement le
//   résultat déjà analysé et transformé (ni JSON.parse, ni transformation) ;
// - dès que le job live / daily réécrit le fichier (nouvelles vulnérabilités), l'ETag
//   change et la nouvelle version est chargée.
// ---------------------------------------------------------------------------
const datasetCache = new Map(); // url -> { etag, value }

export async function fetchDataset(url, transform = (json) => json) {
  const res = await apiFetch(url, { cache: 'no-cache' });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);

  // la date fait partie de la clé : certaines transformations dépendent du jour (ex. jours d'inactivité)
  const stamp = res.headers.get('ETag') || res.headers.get('Last-Modified');
  const etag = stamp && `${stamp}|${new Date().toDateString()}`;
  const hit = datasetCache.get(url);
  if (etag && hit && hit.etag === etag) {
    res.body?.cancel().catch(() => {});
    return hit.value;
  }

  const value = transform(await res.json());
  if (etag) datasetCache.set(url, { etag, value });
  return value;
}

/**
 * Comme fetchDataset, mais pour les JSON de plan d'action : au PREMIER chargement (ou quand le
 * fichier a changé) les données sont lues pendant le téléchargement et `onPartial` est appelé
 * régulièrement avec le résultat transformé des éléments déjà reçus -> l'interface se remplit
 * au lieu d'attendre la fin. Si l'ETag n'a pas changé, le résultat déjà calculé est renvoyé
 * immédiatement (aucun téléchargement ni analyse).
 *
 * transform({ meta, buckets }) -> valeur ; onPartial(valeur, chargés, total|null)
 */
export async function fetchBucketDataset(url, { transform, onPartial, throttleMs = 250 }) {
  const res = await apiFetch(url, { cache: 'no-cache' });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);

  const stamp = res.headers.get('ETag') || res.headers.get('Last-Modified');
  const etag = stamp && `${stamp}|${new Date().toDateString()}`;
  const hit = datasetCache.get(url);
  if (etag && hit && hit.etag === etag) {
    res.body?.cancel().catch(() => {});
    return hit.value;
  }

  let meta = {};
  const buckets = [];
  let lastEmit = 0;

  const emit = (force = false) => {
    const now = Date.now();
    if (!onPartial || (!force && now - lastEmit < throttleMs)) return;
    lastEmit = now;
    onPartial(transform({ meta, buckets }), buckets.length, meta.total_buckets ?? null);
  };

  let result;
  if (res.body?.getReader) {
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const chunks = []; // conservés uniquement pour le repli ci-dessous
    const scanner = createBucketScanner({
      onMeta: (m) => { meta = m; },
      onBuckets: (batch) => {
        for (const b of batch) buckets.push(b);
        emit();
      },
    });
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const text = decoder.decode(value, { stream: true });
      chunks.push(text);
      scanner.push(text);
    }
    const tail = decoder.decode();
    if (tail) { chunks.push(tail); scanner.push(tail); }

    if (scanner.finish().done) {
      result = { meta, buckets };
    } else {
      // Structure inattendue : lecture classique, qui produit la même erreur qu'avant
      result = parseWholeDocument(JSON.parse(chunks.join('')));
    }
  } else {
    result = parseWholeDocument(await res.json());
  }

  const value = transform(result);
  if (etag) datasetCache.set(url, { etag, value });
  return value;
}

function parseWholeDocument(json) {
  const buckets = json?.aggregations?.vulnerabilities_by_agent?.buckets;
  if (!buckets) {
    throw new Error('Structure inattendue : aggregations.vulnerabilities_by_agent.buckets introuvable');
  }
  return { meta: json.meta || {}, buckets };
}
