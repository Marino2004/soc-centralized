/**
 * Lecteur incrémental du tableau `buckets` d'un JSON de plan d'action :
 *   {"meta":{...},"aggregations":{"vulnerabilities_by_agent":{"buckets":[ {...}, {...} ]}}}
 *
 * On lui donne le texte au fur et à mesure du téléchargement ; il rend chaque élément du
 * tableau dès qu'il est complet (parcours caractère par caractère qui tient compte des
 * chaînes et de leurs échappements), sans attendre la fin du fichier.
 *
 * `meta` doit précéder `aggregations` (c'est l'ordre d'écriture du backend) ; sinon meta = {}.
 */
const BUCKETS_MARK = /"buckets"\s*:\s*\[/;

export function createBucketScanner({ onMeta, onBuckets }) {
  let buf = '';
  let state = 'head'; // head -> array -> done
  let pos = 0;
  let depth = 0;
  let inStr = false;
  let esc = false;
  let start = -1;
  let batch = [];

  function extractMeta(head) {
    const idx = head.lastIndexOf('"aggregations"');
    if (idx < 0) return {};
    const prefix = head.slice(0, idx).trim().replace(/,$/, '');
    try {
      return JSON.parse(`${prefix}}`).meta || {};
    } catch {
      return {};
    }
  }

  function scan() {
    while (pos < buf.length) {
      const ch = buf.charCodeAt(pos);
      if (inStr) {
        if (esc) esc = false;
        else if (ch === 92) esc = true; // \
        else if (ch === 34) inStr = false; // "
      } else if (ch === 34) {
        inStr = true;
      } else if (ch === 123) {
        // {
        if (depth === 0) start = pos;
        depth++;
      } else if (ch === 125) {
        // }
        depth--;
        if (depth === 0 && start >= 0) {
          batch.push(JSON.parse(buf.slice(start, pos + 1)));
          start = -1;
        }
      } else if (ch === 91) {
        depth++; // [
      } else if (ch === 93) {
        // ]
        if (depth === 0) {
          state = 'done';
          break;
        }
        depth--;
      }
      pos++;
    }
    // on ne garde que l'élément en cours de réception
    if (state === 'array') {
      if (start >= 0) {
        buf = buf.slice(start);
        pos -= start;
        start = 0;
      } else {
        buf = '';
        pos = 0;
      }
    }
  }

  return {
    push(chunk) {
      if (state === 'done') return;
      buf += chunk;
      if (state === 'head') {
        const m = BUCKETS_MARK.exec(buf);
        if (!m) return;
        onMeta(extractMeta(buf.slice(0, m.index)));
        buf = buf.slice(m.index + m[0].length);
        pos = 0;
        state = 'array';
      }
      scan();
      if (batch.length) {
        const out = batch;
        batch = [];
        onBuckets(out);
      }
    },
    /** found = le tableau `buckets` a été repéré ; done = il a été lu jusqu'au bout. */
    finish() {
      return { found: state !== 'head', done: state === 'done' };
    },
  };
}
