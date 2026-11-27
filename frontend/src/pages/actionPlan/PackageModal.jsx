import { useDeferredValue, useMemo, useState } from 'react';
import Modal from '../../components/Modal';
import { ChipList, SearchInput, Select } from '../../components/ui';
import { SEVERITY_ORDER, sevClass } from '../../lib/constants';
import { usePaging } from '../../lib/usePaging';

/** Toutes les CVE d'un paquet ; un clic sur une CVE ouvre son détail (agents, ticket, traitement). */
export default function PackageModal({ pkg, onClose, onOpenCve }) {
  const [search, setSearch] = useState('');
  const deferredSearch = useDeferredValue(search);
  const [sev, setSev] = useState('');

  const rows = useMemo(() => {
    const q = deferredSearch.toLowerCase();
    return pkg.cves.filter(
      (c) => (!sev || c.severity === sev) && (!q || `${c.cve} ${c.title}`.toLowerCase().includes(q))
    );
  }, [pkg, deferredSearch, sev]);

  const { visible, remaining, more, step } = usePaging(rows.length, `${deferredSearch}|${sev}`, 40);

  const toolbar = (
    <>
      <SearchInput value={search} onChange={setSearch} placeholder="Rechercher une CVE..." />
      <Select value={sev} onChange={setSev} label="Filtrer par sévérité">
        <option value="">Toutes sévérités</option>
        {SEVERITY_ORDER.map((s) => <option key={s} value={s}>{s}</option>)}
      </Select>
    </>
  );

  return (
    <Modal title={`${pkg.package} — ${pkg.cveCount} CVE`} onClose={onClose} toolbar={toolbar}>
      <div className="pkg-summary">
        <div>
          <span className="pkg-summary-l">Correction</span>
          {pkg.conditions.length ? (
            <ChipList items={pkg.conditions} max={4} />
          ) : (
            <span className="asset">Mettre à jour le paquet</span>
          )}
        </div>
        <div>
          <span className="pkg-summary-l">{pkg.agentCount} agent{pkg.agentCount > 1 ? 's' : ''}</span>
          <ChipList items={pkg.agents} max={5} />
        </div>
      </div>

      {rows.length === 0 && <div className="modal-loading">Aucune CVE ne correspond aux filtres.</div>}

      {rows.slice(0, visible).map((c) => (
        <button type="button" className="pkg-cve" key={c.cve} onClick={() => onOpenCve(c.cve)}>
          <span className={`badge ${sevClass(c.severity)}`}>{c.severity}</span>
          <span className="pkg-cve-main">
            <span className="pkg-cve-id">
              {c.cve}
              {c.isNew && <span className="new-badge">Nouveau</span>}
            </span>
            <span className="sub">{c.title}</span>
          </span>
          <span className="pkg-cve-meta">
            <b>{c.cvss != null ? c.cvss.toFixed(1) : '—'}</b>
            <small>{c.agentCount} agent{c.agentCount > 1 ? 's' : ''}</small>
          </span>
        </button>
      ))}

      {remaining > 0 && (
        <div className="load-more">
          <button type="button" className="clay-btn clay-btn-secondary clay-btn-sm" onClick={more}>
            Afficher {Math.min(step, remaining)} de plus ({remaining} restantes)
          </button>
        </div>
      )}
    </Modal>
  );
}
