import { SEVERITY_WEIGHT } from '../../lib/constants';

const w = (sev) => SEVERITY_WEIGHT[sev] ?? 0;

/**
 * Agrège les buckets Elasticsearch/Wazuh (clé = {cve, agent}) en deux vues :
 * une par CVE et une par agent.
 */
export function transformBuckets(buckets) {
  const cveMap = new Map();
  const agentMap = new Map();

  for (const b of buckets) {
    const cve = b?.key?.cve;
    const agentId = b?.key?.agent;
    const hit = b?.details?.hits?.hits?.[0]?._source;
    if (!cve || !agentId || !hit) continue;

    const agentName = hit.agent?.name || agentId;
    const vuln = hit.data?.vulnerability || {};
    const severity = vuln.severity || 'None';
    const pkgName = vuln.package?.name || '—';
    const pkgCondition = vuln.package?.condition || '—';
    const title = vuln.title || cve;
    const isLive = b.live === true;
    const cvssRaw = vuln.cvss?.cvss3?.base_score;
    const cvss = cvssRaw != null ? parseFloat(cvssRaw) : null;

    if (!cveMap.has(cve)) {
      cveMap.set(cve, { cve, severity, cvss, title, isNew: false, packages: new Set(), agents: [], agentIdsSeen: new Set() });
    }
    const c = cveMap.get(cve);
    if (w(severity) > w(c.severity)) c.severity = severity;
    if (cvss != null && (c.cvss == null || cvss > c.cvss)) c.cvss = cvss;
    if (isLive) c.isNew = true;
    c.packages.add(pkgName);
    if (!c.agentIdsSeen.has(agentId)) {
      c.agentIdsSeen.add(agentId);
      c.agents.push({ id: agentId, name: agentName, package: pkgName, condition: pkgCondition, isNew: isLive });
    }

    if (!agentMap.has(agentId)) {
      agentMap.set(agentId, { id: agentId, name: agentName, cves: new Map(), maxSeverity: 'None', isNew: false });
    }
    const a = agentMap.get(agentId);
    if (isLive) a.isNew = true;
    const prevSev = a.cves.get(cve);
    if (!prevSev || w(severity) > w(prevSev)) a.cves.set(cve, severity);
    if (w(severity) > w(a.maxSeverity)) a.maxSeverity = severity;
  }

  const cves = Array.from(cveMap.values()).map((c) => ({
    cve: c.cve,
    severity: c.severity,
    cvss: c.cvss,
    title: c.title,
    isNew: c.isNew,
    packages: Array.from(c.packages).sort(),
    agentCount: c.agents.length,
    agents: c.agents,
  }));

  const agents = Array.from(agentMap.values()).map((a) => ({
    id: a.id,
    name: a.name,
    maxSeverity: a.maxSeverity,
    isNew: a.isNew,
    cveCount: a.cves.size,
    cves: Array.from(a.cves.entries())
      .map(([cve, severity]) => ({ cve, severity }))
      .sort((x, y) => w(y.severity) - w(x.severity)),
  }));

  return { cves, agents };
}

/** Remédiations à effet multiple : un même correctif (paquet + condition) qui résout > 1 CVE. */
export function buildRemediations(cves) {
  const map = new Map();
  for (const cve of cves) {
    for (const agent of cve.agents) {
      const key = `${agent.package}|${agent.condition}`;
      if (!map.has(key)) {
        map.set(key, { key, package: agent.package, condition: agent.condition, cves: new Set(), agents: new Set() });
      }
      const r = map.get(key);
      r.cves.add(cve.cve);
      r.agents.add(agent.id);
    }
  }
  return Array.from(map.values())
    .filter((r) => r.cves.size > 1)
    .sort((a, b) => b.cves.size - a.cves.size);
}

/** Commentaires construits depuis les colonnes JSONB treatment_comment / validation_comment. */
export function buildCommentItems(trackingRow) {
  const items = [];
  (trackingRow?.treatment_comment || []).forEach((text) =>
    items.push({ type: 'traitement', author: trackingRow.treated_by, text, date: trackingRow.treated_at })
  );
  (trackingRow?.validation_comment || []).forEach((text) =>
    items.push({ type: 'validation', author: trackingRow.validated_by, text, date: trackingRow.validated_at })
  );
  return items.sort((a, b) => new Date(a.date || 0) - new Date(b.date || 0));
}

/** Tri générique des tableaux (clé, direction, pondération pour les sévérités). */
export function sortRows(rows, { key, dir }, severityKeys = []) {
  return [...rows].sort((a, b) => {
    let av = a[key];
    let bv = b[key];
    if (severityKeys.includes(key)) {
      av = w(av);
      bv = w(bv);
    }
    if (typeof av === 'string') return av.localeCompare(bv) * dir;
    return ((av ?? 0) - (bv ?? 0)) * dir;
  });
}
