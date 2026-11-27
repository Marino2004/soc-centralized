import { useCallback, useDeferredValue, useEffect, useMemo, useState } from 'react';
import Modal from '../components/Modal';
import { ChipList, ErrorBox, Loader, PageHeader, ReloadButton, SearchInput, Select, Stat, Stats } from '../components/ui';
import { fetchDataset } from '../lib/api';
import { COVERAGE_LABEL, COVERAGE_WEIGHT, NEVER_CONNECTED_SENTINEL_YEAR } from '../lib/constants';

// ---------------------------------------------------------------
// Transformation : enregistrements d'agents Wazuh -> lignes enrichies
// ---------------------------------------------------------------
function enrichAgents(agents) {
  const now = new Date();
  return agents.map((a) => {
    const lastKeepAlive = a.lastKeepAlive || null;
    const neverConnected = !lastKeepAlive || new Date(lastKeepAlive).getFullYear() >= NEVER_CONNECTED_SENTINEL_YEAR;
    const daysInactive = neverConnected ? null : Math.floor((now - new Date(lastKeepAlive)) / 86400000);

    let sevKey;
    if (neverConnected) sevKey = 'critical';
    else if (daysInactive >= 90) sevKey = 'high';
    else if (daysInactive >= 60) sevKey = 'medium';
    else if (daysInactive >= 30) sevKey = 'low';
    else sevKey = 'unknown';

    const groups = Array.isArray(a.group) ? a.group : a.group ? [a.group] : [];
    return {
      id: a.id ?? '—',
      name: a.name || '—',
      ip: a.ip || '—',
      os: a.os?.platform || a.os?.name || '—',
      groups,
      dateAdd: a.dateAdd || null,
      lastKeepAlive,
      neverConnected,
      daysInactive,
      sevKey,
      score: (COVERAGE_WEIGHT[sevKey] ?? 0) + Math.min(daysInactive ?? 0, 365) / 10,
    };
  });
}

function actionLabel(a) {
  if (a.neverConnected) return { label: "Vérifier le déploiement de l'agent", muted: false };
  if (a.daysInactive >= 90) return { label: 'Investiguer / envisager la désinscription', muted: false };
  if (a.daysInactive >= 30) return { label: 'Surveiller la reconnexion', muted: true };
  return { label: 'Sous seuil', muted: true };
}

function computeGroupedAgents(list) {
  const byGroup = new Map();
  for (const a of list) {
    const groups = a.groups.length ? a.groups : ['(sans groupe)'];
    groups.forEach((g) => {
      if (!byGroup.has(g)) byGroup.set(g, []);
      byGroup.get(g).push(a);
    });
  }
  return Array.from(byGroup.entries())
    .filter(([, list2]) => list2.length > 1)
    .map(([group, list2]) => ({
      group,
      agents: list2,
      neverConnectedCount: list2.filter((a) => a.neverConnected).length,
    }))
    .sort((a, b) => b.agents.length - a.agents.length);
}

const SORTERS = {
  score: (a, b) => b.score - a.score,
  days: (a, b) => (b.daysInactive ?? 99999) - (a.daysInactive ?? 99999),
  dateAdd: (a, b) => new Date(a.dateAdd || 0) - new Date(b.dateAdd || 0),
  name: (a, b) => a.name.localeCompare(b.name),
};

export default function Coverage() {
  const [agents, setAgents] = useState([]);
  const [meta, setMeta] = useState({});
  const [status, setStatus] = useState('loading'); // loading | ready | error
  const [errorReason, setErrorReason] = useState('');

  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [sev, setSev] = useState('');
  const [os, setOs] = useState('');
  const [sort, setSort] = useState('score');
  const [modalAgentId, setModalAgentId] = useState(null);

  const load = useCallback(async () => {
    setStatus('loading');
    try {
      const dataset = await fetchDataset('/data/coverage/latest.json', (json) => {
        if (!json?.agents) throw new Error('Structure inattendue : agents introuvable');
        return { agents: enrichAgents(json.agents), meta: json.meta || {} };
      });
      setAgents(dataset.agents);
      setMeta(dataset.meta);
      setStatus('ready');
    } catch (err) {
      console.error('Erreur chargement coverage:', err);
      setErrorReason(err.message);
      setStatus('error');
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const groups = useMemo(() => computeGroupedAgents(agents), [agents]);
  const osOptions = useMemo(
    () => Array.from(new Set(agents.map((a) => a.os).filter((o) => o && o !== '—'))).sort(),
    [agents]
  );

  const rows = useMemo(() => {
    const q = deferredSearch.toLowerCase();
    return [...agents]
      .sort(SORTERS[sort])
      .filter((a) => {
        const text = [a.name, a.ip, a.os, ...a.groups].join(' ').toLowerCase();
        return (!q || text.includes(q)) && (!sev || a.sevKey === sev) && (!os || a.os === os);
      });
  }, [agents, deferredSearch, sev, os, sort]);

  const modalAgent = agents.find((a) => String(a.id) === String(modalAgentId));

  // ---- Statistiques ----
  const neverConnected = agents.filter((a) => a.neverConnected).length;
  const over90 = agents.filter((a) => !a.neverConnected && a.daysInactive >= 90).length;
  const lossRate = meta?.loss_rate_percent ?? null;
  const target = meta?.target_loss_rate_percent ?? 1;
  const lossColor =
    lossRate === null ? 'var(--muted)' : lossRate <= target ? 'var(--ok-strong)' : lossRate <= target * 3 ? 'var(--medium-strong)' : 'var(--critical-strong)';
  const fleetLabel =
    meta?.reference_fleet_source === 'manual'
      ? `parc déclaré : ${meta.reference_fleet}`
      : `total Wazuh : ${meta?.reference_fleet ?? '—'}`;

  const subtitle =
    status === 'loading' ? 'Chargement des données…'
    : status === 'error' ? 'Impossible de charger les données'
    : `${agents.length} agents inactifs sur ${meta?.reference_fleet ?? '?'} (${fleetLabel})`;

  return (
    <>
      <PageHeader title="Couverture — Agents inactifs" subtitle={subtitle} />

      {status === 'loading' && agents.length === 0 && <Loader label="Chargement des données…" />}

      {status === 'error' && (
        <div className="empty-state clay-card">
          Impossible de charger <code>latest.json</code> de la couverture.
          <div className="empty-reason">{errorReason}</div>
          <ReloadButton onClick={load} />
        </div>
      )}

      {status !== 'error' && agents.length > 0 && (
        <>
          <Stats>
            <Stat
              color={lossColor}
              value={lossRate !== null ? `${lossRate.toLocaleString('fr-FR')} %` : '—'}
              label={`Taux de perte (obj. ${target.toLocaleString('fr-FR')} %)`}
            />
            <Stat tone="critical" value={agents.length} label="Agents inactifs" />
            <Stat tone="critical" value={neverConnected} label="Jamais connectés" />
            <Stat value={over90} label="Inactifs > 90j" />
            <Stat tone="accent" value={groups.length} label="Groupes concernés" />
          </Stats>

          <h2 className="section-title">
            Répartition par groupe Wazuh <small>— concentration des agents inactifs</small>
          </h2>
          {groups.length === 0 ? (
            <div className="grouped-empty">Aucun groupe Wazuh renseigné sur ces agents.</div>
          ) : (
            <div className="grouped">
              {groups.map((g) => (
                <div className="gcard clay-card" key={g.group}>
                  <span className="pkg">{g.group}</span>
                  <span className="count">{g.agents.length} agents</span>
                  <p>
                    {g.neverConnectedCount > 0 && (
                      <>
                        <strong>{g.neverConnectedCount}</strong> jamais connecté{g.neverConnectedCount > 1 ? 's' : ''} ·{' '}
                      </>
                    )}
                    concentration à surveiller.
                  </p>
                </div>
              ))}
            </div>
          )}

          <div className="toolbar clay-card">
            <SearchInput value={search} onChange={setSearch} placeholder="Rechercher (nom, IP, groupe)..." />
            <Select value={sev} onChange={setSev} label="Filtrer par criticité">
              <option value="">Toutes criticités</option>
              <option value="critical">Jamais connecté</option>
              <option value="high">Inactif &gt; 90j</option>
              <option value="medium">Inactif 60–90j</option>
              <option value="low">Inactif 30–60j</option>
            </Select>
            <Select value={os} onChange={setOs} label="Filtrer par OS">
              <option value="">Tous les OS</option>
              {osOptions.map((o) => <option key={o} value={o}>{o}</option>)}
            </Select>
            <Select value={sort} onChange={setSort} label="Trier">
              <option value="score">Trier par priorité</option>
              <option value="days">Trier par jours d'inactivité</option>
              <option value="dateAdd">Trier par date d'ajout</option>
              <option value="name">Trier par nom</option>
            </Select>
            <ReloadButton onClick={load} busy={status === 'loading'} />
          </div>

          <div className="table-card clay-card">
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Statut</th><th>Agent</th><th>IP</th><th>OS</th>
                    <th>Groupe(s)</th><th>Dernière connexion</th><th>Action recommandée</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((a) => {
                    const action = actionLabel(a);
                    const lastSeen = a.neverConnected ? 'Jamais'
                      : a.lastKeepAlive ? `${a.lastKeepAlive.slice(0, 10)} (${a.daysInactive}j)` : '—';
                    return (
                      <tr key={a.id}>
                        <td><span className={`badge sev-${a.sevKey}`}>{COVERAGE_LABEL[a.sevKey]}</span></td>
                        <td>{a.name}<span className="sub">{String(a.id)}</span></td>
                        <td>{a.ip}</td>
                        <td>{a.os}</td>
                        <td><ChipList items={a.groups} max={2} onOpenMore={() => setModalAgentId(a.id)} /></td>
                        <td>{lastSeen}</td>
                        <td className={`fix${action.muted ? ' muted' : ''}`}>{action.label}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {rows.length === 0 && <div className="load-msg">Aucun agent ne correspond aux filtres.</div>}
            </div>
          </div>
        </>
      )}

      {modalAgent && (
        <Modal title={`${modalAgent.name} — ${modalAgent.groups.length} groupes`} onClose={() => setModalAgentId(null)}>
          {modalAgent.groups.map((g) => (
            <div className="modal-row" key={g}><span className="h">{g}</span></div>
          ))}
        </Modal>
      )}
    </>
  );
}
