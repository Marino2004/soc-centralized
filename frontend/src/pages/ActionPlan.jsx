import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import DatePicker from '../components/Calendar';
import Modal from '../components/Modal';
import {
  ChipList, ErrorBox, Loader, PageHeader, ReloadButton, SearchInput, Select, Stat, Stats,
} from '../components/ui';
import { fetchBucketDataset, fetchJson } from '../lib/api';
import { SEVERITY_ORDER, sevClass } from '../lib/constants';
import CveModal from './actionPlan/CveModal';
import { usePaging } from '../lib/usePaging';
import PackageModal from './actionPlan/PackageModal';
import RemediationCarousel from './actionPlan/RemediationCarousel';
import { buildPackages, buildRemediations, sortRows, transformBuckets } from './actionPlan/transform';

async function fetchCurrentUser() {
  try {
    return await fetchJson('/api/me');
  } catch (err) {
    console.error("Impossible de récupérer l'utilisateur connecté", err);
    return null;
  }
}

function SortableTh({ label, sortKey, sort, onSort }) {
  if (!sortKey) return <th>{label}</th>;
  const active = sort.key === sortKey;
  return (
    <th
      className="sortable"
      aria-sort={active ? (sort.dir === 1 ? 'ascending' : 'descending') : 'none'}
    >
      <button type="button" onClick={() => onSort(sortKey)}>
        {label}
        <span className="sort-arrow" aria-hidden="true">{active ? (sort.dir === 1 ? '▲' : '▼') : ''}</span>
      </button>
    </th>
  );
}

export default function ActionPlan() {
  const [day, setDay] = useState(null); // null = latest.json
  const [data, setData] = useState({ cves: [], agents: [], meta: {} });
  const [status, setStatus] = useState('loading'); // loading | streaming | ready | error
  const [errorReason, setErrorReason] = useState('');
  const [user, setUser] = useState(null);
  const [progress, setProgress] = useState({ loaded: 0, total: null });

  const [tab, setTab] = useState('package');
  const [packageSort, setPackageSort] = useState({ key: 'cveCount', dir: -1 });
  const [cveSort, setCveSort] = useState({ key: 'cvss', dir: -1 });
  const [agentSort, setAgentSort] = useState({ key: 'cveCount', dir: -1 });
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [sevFilter, setSevFilter] = useState('');
  const [pkgFilter, setPkgFilter] = useState('');
  const [onlyNew, setOnlyNew] = useState(false);
  const [modal, setModal] = useState(null); // { type: 'package' | 'cve' | 'agent', id, from? }

  const requestId = useRef(0);

  const loadData = useCallback(async (targetDay) => {
    const myRequest = ++requestId.current;
    setStatus('loading');
    try {
      const url = targetDay
        ? `/data/daily_action_plan/data_${targetDay}.json`
        : '/data/daily_action_plan/latest.json';

      // L'utilisateur est chargé à part : ses droits servent aux modales, pas à l'affichage
      fetchCurrentUser().then((me) => myRequest === requestId.current && setUser(me));

      // Premier chargement : les données s'affichent au fil du téléchargement.
      // Fichier inchangé (même ETag) : résultat déjà calculé, affiché immédiatement.
      const dataset = await fetchBucketDataset(url, {
        transform: ({ meta, buckets }) => ({ ...transformBuckets(buckets), meta }),
        onPartial: (partial, loaded, total) => {
          if (myRequest !== requestId.current) return;
          setData(partial);
          setProgress({ loaded, total });
          setStatus('streaming');
        },
      });
      if (myRequest !== requestId.current) return; // une requête plus récente a pris le relais

      setData(dataset);
      setStatus('ready');
    } catch (err) {
      if (myRequest !== requestId.current) return;
      setErrorReason(err.message);
      setStatus('error');
    }
  }, []);

  useEffect(() => { loadData(day); }, [day, loadData]);

  // « Recharger » recharge le jour affiché (et non plus un événement de clic)
  const reload = () => loadData(day);

  const { cves, agents, meta } = data;

  const remediations = useMemo(() => buildRemediations(cves), [cves]);
  const pkgOptions = useMemo(() => {
    const set = new Set();
    cves.forEach((c) => c.packages.forEach((p) => set.add(p)));
    return Array.from(set).sort();
  }, [cves]);
  const activePkg = pkgOptions.includes(pkgFilter) ? pkgFilter : '';

  const newCount = useMemo(() => cves.filter((c) => c.isNew).length, [cves]);
  const lastSync = meta.live?.last_sync_at
    ? new Date(meta.live.last_sync_at).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' })
    : null;

  const packages = useMemo(() => buildPackages(cves), [cves]);

  const sevCounts = useMemo(() => {
    const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    cves.forEach((c) => { if (counts[c.severity] !== undefined) counts[c.severity]++; });
    return counts;
  }, [cves]);

  const cveRows = useMemo(() => {
    const q = deferredSearch.toLowerCase();
    return sortRows(cves, cveSort, ['severity']).filter((c) => {
      const text = [c.cve, c.title, ...c.packages, ...c.agents.map((a) => a.name)].join(' ').toLowerCase();
      return (!q || text.includes(q)) && (!sevFilter || c.severity === sevFilter) && (!activePkg || c.packages.includes(activePkg)) && (!onlyNew || c.isNew);
    });
  }, [cves, cveSort, deferredSearch, sevFilter, activePkg, onlyNew]);

  const packageRows = useMemo(() => {
    const q = deferredSearch.toLowerCase();
    return sortRows(packages, packageSort, ['severity']).filter((p) => {
      const text = [p.package, ...p.agents, ...p.cves.map((c) => c.cve)].join(' ').toLowerCase();
      return (
        (!q || text.includes(q)) &&
        (!sevFilter || p.cves.some((c) => c.severity === sevFilter)) &&
        (!activePkg || p.package === activePkg) &&
        (!onlyNew || p.isNew)
      );
    });
  }, [packages, packageSort, deferredSearch, sevFilter, activePkg, onlyNew]);

  const agentRows = useMemo(() => {
    const q = deferredSearch.toLowerCase();
    return sortRows(agents, agentSort, ['maxSeverity']).filter((a) => {
      const text = [a.name, a.id, ...a.cves.map((c) => c.cve)].join(' ').toLowerCase();
      return (!q || text.includes(q)) && (!sevFilter || a.maxSeverity === sevFilter) && (!onlyNew || a.isNew);
    });
  }, [agents, agentSort, deferredSearch, sevFilter, onlyNew]);

  const toggleSort = (setter) => (key) =>
    setter((s) => ({ key, dir: s.key === key ? -s.dir : -1 }));

  const activeRows = tab === 'package' ? packageRows : tab === 'cve' ? cveRows : agentRows;
  const sortState = tab === 'package' ? packageSort : tab === 'cve' ? cveSort : agentSort;
  const paging = usePaging(
    activeRows.length,
    `${tab}|${deferredSearch}|${sevFilter}|${activePkg}|${onlyNew}|${sortState.key}|${sortState.dir}`
  );

  const modalPackage = modal?.type === 'package' ? packages.find((p) => p.package === modal.id) : null;
  const modalCve = modal?.type === 'cve' ? cves.find((c) => c.cve === modal.id) : null;
  const modalAgent = modal?.type === 'agent' ? agents.find((a) => a.id === modal.id) : null;
  const closeModal = useCallback(() => setModal(null), []);

  const period = meta.collection_date
    ? meta.collection_date
    : meta.date_from && meta.date_to
      ? `${meta.date_from.slice(0, 10)} → ${meta.date_to.slice(0, 10)}`
      : '';

  const subtitle =
    status === 'ready' ? (
      <>
        {meta.new_only
          ? `${cves.length} nouvelle${cves.length > 1 ? 's' : ''} CVE détectée${cves.length > 1 ? 's' : ''} ce jour sur ${agents.length} agents (${meta.total_buckets ?? '?'} occurrences)`
          : `${cves.length} CVE distinctes détectées sur ${agents.length} agents (${meta.total_buckets ?? '?'} occurrences)`}
        {meta.new_only && meta.inventory_total != null && (
          <span className="period-pill">{meta.inventory_total} ouvertes au total</span>
        )}
        {period && <span className="period-pill">{period}</span>}
        {lastSync && <span className="period-pill">dernière détection {lastSync}</span>}
      </>
    ) : status === 'streaming' ? (
      `Chargement progressif… ${cves.length} CVE déjà affichées`
    ) : status === 'loading' ? 'Chargement des vulnérabilités…' : 'Impossible de charger les données';

  return (
    <>
      <PageHeader title="Vulnérabilités détectées" subtitle={subtitle}>
        <DatePicker selectedDate={day} onSelect={setDay} />
      </PageHeader>

      {status === 'loading' && <Loader label="Chargement des vulnérabilités…" />}

      {status === 'error' && (
        <div className="empty-state clay-card">
          Impossible de charger les données du plan d'action{day ? ` du ${day}` : ''}.
          <div className="empty-reason">{errorReason}</div>
          <ReloadButton onClick={reload} />
        </div>
      )}

      {status === 'ready' && cves.length === 0 && (
        <div className="empty-state clay-card">
          Aucune nouvelle vulnérabilité détectée{day ? ` le ${day}` : " aujourd'hui"}.
          {meta.inventory_total != null && (
            <div className="empty-reason">{meta.inventory_total} vulnérabilités restent ouvertes dans l'inventaire.</div>
          )}
        </div>
      )}

      {status === 'streaming' && (
        <div className="stream-progress clay-card" role="status" aria-live="polite">
          <span className="loader sm" />
          <span>
            Chargement en cours… {progress.loaded.toLocaleString('fr-FR')}
            {progress.total ? ` / ${progress.total.toLocaleString('fr-FR')}` : ''} occurrences
          </span>
          {progress.total > 0 && (
            <span className="stream-bar">
              <i style={{ width: `${Math.min(100, (progress.loaded / progress.total) * 100)}%` }} />
            </span>
          )}
        </div>
      )}

      {(status === 'ready' || status === 'streaming') && cves.length > 0 && (
        <>
          <Stats>
            <Stat tone="accent" value={cves.length} label="CVE distinctes" />
            <Stat tone="accent" value={agents.length} label="Agents touchés" />
            <Stat tone="accent" value={packages.length} label="Paquets concernés" />
            {newCount > 0 && <Stat tone="ok" value={newCount} label="Nouvelles aujourd'hui" />}
            <Stat tone="critical" value={sevCounts.Critical} label="Critical" />
            <Stat value={sevCounts.High} label="High" />
            <Stat value={sevCounts.Medium} label="Medium" />
            <Stat value={sevCounts.Low} label="Low" />
          </Stats>

          {status === 'ready' && (
          <section className="remediation-section">
            <h2 className="section-title">
              Remédiations à effet multiple <small>— un correctif, plusieurs CVE résolus</small>
            </h2>
            <RemediationCarousel remediations={remediations} />
          </section>
          )}

          <div className="toolbar clay-card">
            <div className="tabs" role="tablist" aria-label="Mode d'affichage">
              <button type="button" role="tab" aria-selected={tab === 'package'} className={`tab${tab === 'package' ? ' active' : ''}`} onClick={() => setTab('package')}>
                Par paquet
              </button>
              <button type="button" role="tab" aria-selected={tab === 'cve'} className={`tab${tab === 'cve' ? ' active' : ''}`} onClick={() => setTab('cve')}>
                Par CVE
              </button>
              <button type="button" role="tab" aria-selected={tab === 'agent'} className={`tab${tab === 'agent' ? ' active' : ''}`} onClick={() => setTab('agent')}>
                Par agent
              </button>
            </div>
            <SearchInput value={search} onChange={setSearch} placeholder="Rechercher (CVE, agent, paquet...)" />
            <Select value={sevFilter} onChange={setSevFilter} label="Filtrer par sévérité">
              <option value="">Toutes sévérités</option>
              {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
            <Select value={activePkg} onChange={setPkgFilter} label="Filtrer par paquet">
              <option value="">Tous paquets</option>
              {pkgOptions.map((p) => <option key={p} value={p}>{p}</option>)}
            </Select>
            <button type="button" className={`clay-btn clay-btn-secondary${onlyNew ? ' is-active' : ''}`} aria-pressed={onlyNew} onClick={() => setOnlyNew((v) => !v)}>
              Nouvelles uniquement
            </button>
            <ReloadButton onClick={reload} />
          </div>

          <div className="table-card clay-card">
            <div className="table-scroll">
              {tab === 'package' ? (
                <table>
                  <thead>
                    <tr>
                      <SortableTh label="Sévérité max" sortKey="severity" sort={packageSort} onSort={toggleSort(setPackageSort)} />
                      <SortableTh label="Paquet" sortKey="package" sort={packageSort} onSort={toggleSort(setPackageSort)} />
                      <SortableTh label="CVE" sortKey="cveCount" sort={packageSort} onSort={toggleSort(setPackageSort)} />
                      <SortableTh label="CVSS max" sortKey="maxCvss" sort={packageSort} onSort={toggleSort(setPackageSort)} />
                      <SortableTh label="Agents touchés" sortKey="agentCount" sort={packageSort} onSort={toggleSort(setPackageSort)} />
                      <SortableTh label="Correction" />
                    </tr>
                  </thead>
                  <tbody>
                    {packageRows.slice(0, paging.visible).map((p) => (
                      <tr key={p.package} className="row-click" onClick={() => setModal({ type: 'package', id: p.package })}>
                        <td><span className={`badge ${sevClass(p.severity)}`}>{p.severity}</span></td>
                        <td>
                          <button type="button" className="row-link" onClick={(e) => { e.stopPropagation(); setModal({ type: 'package', id: p.package }); }}>
                            {p.package}
                          </button>
                          {p.isNew && <span className="new-badge">Nouveau</span>}
                        </td>
                        <td><span className="count-pill">{p.cveCount} CVE</span></td>
                        <td>{p.maxCvss != null ? p.maxCvss.toFixed(1) : '—'}</td>
                        <td>
                          <ChipList items={p.agents} max={2} onOpenMore={() => setModal({ type: 'package', id: p.package })} />
                        </td>
                        <td className="fix muted">{p.conditions[0] || 'Mettre à jour'}{p.conditions.length > 1 ? ` (+${p.conditions.length - 1})` : ''}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : tab === 'cve' ? (
                <table>
                  <thead>
                    <tr>
                      <SortableTh label="Sévérité" sortKey="severity" sort={cveSort} onSort={toggleSort(setCveSort)} />
                      <SortableTh label="CVE" sortKey="cve" sort={cveSort} onSort={toggleSort(setCveSort)} />
                      <SortableTh label="CVSS" sortKey="cvss" sort={cveSort} onSort={toggleSort(setCveSort)} />
                      <SortableTh label="Paquet(s)" />
                      <SortableTh label="Agents touchés" sortKey="agentCount" sort={cveSort} onSort={toggleSort(setCveSort)} />
                    </tr>
                  </thead>
                  <tbody>
                    {cveRows.slice(0, paging.visible).map((c) => {
                      const pkgPreview =
                        c.packages.slice(0, 2).join(', ') + (c.packages.length > 2 ? `, +${c.packages.length - 2}` : '');
                      return (
                        <tr key={c.cve}>
                          <td><span className={`badge ${sevClass(c.severity)}`}>{c.severity}</span></td>
                          <td>{c.cve}{c.isNew && <span className="new-badge">Nouveau</span>}<span className="sub">{c.title}</span></td>
                          <td>{c.cvss != null ? c.cvss.toFixed(1) : '—'}</td>
                          <td>{pkgPreview || '—'}</td>
                          <td>
                            <ChipList items={c.agents.map((a) => a.name)} max={3} onOpen={() => setModal({ type: 'cve', id: c.cve })} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <SortableTh label="Sévérité max" sortKey="maxSeverity" sort={agentSort} onSort={toggleSort(setAgentSort)} />
                      <SortableTh label="Agent" sortKey="name" sort={agentSort} onSort={toggleSort(setAgentSort)} />
                      <SortableTh label="Nb CVE" sortKey="cveCount" sort={agentSort} onSort={toggleSort(setAgentSort)} />
                      <SortableTh label="CVE principales" />
                    </tr>
                  </thead>
                  <tbody>
                    {agentRows.slice(0, paging.visible).map((a) => (
                      <tr key={a.id}>
                        <td><span className={`badge ${sevClass(a.maxSeverity)}`}>{a.maxSeverity}</span></td>
                        <td>{a.name}{a.isNew && <span className="new-badge">Nouveau</span>}<span className="sub">{a.id}</span></td>
                        <td>{a.cveCount}</td>
                        <td>
                          <ChipList items={a.cves.map((c) => c.cve)} max={3} onOpen={() => setModal({ type: 'agent', id: a.id })} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              {activeRows.length === 0 && <div className="load-msg">Aucun résultat ne correspond aux filtres.</div>}
              {paging.remaining > 0 && (
                <div className="load-more">
                  <button type="button" className="clay-btn clay-btn-secondary" onClick={paging.more}>
                    Afficher {Math.min(paging.step, paging.remaining)} de plus ({paging.remaining} restantes)
                  </button>
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {modalPackage && (
        <PackageModal
          pkg={modalPackage}
          onClose={closeModal}
          onOpenCve={(id) => setModal({ type: 'cve', id, from: modalPackage.package })}
        />
      )}

      {modalCve && (
        <CveModal
          cve={modalCve}
          user={user}
          onClose={closeModal}
          onBack={modal.from ? () => setModal({ type: 'package', id: modal.from }) : undefined}
          backLabel="Paquet"
        />
      )}

      {modalAgent && (
        <Modal title={`${modalAgent.name} — ${modalAgent.cves.length} CVE`} onClose={closeModal}>
          {modalAgent.cves.map((c) => (
            <div className="modal-row" key={c.cve}>
              <span className="h">{c.cve}</span>
              <span className={`badge ${sevClass(c.severity)}`}>{c.severity}</span>
            </div>
          ))}
        </Modal>
      )}
    </>
  );
}
