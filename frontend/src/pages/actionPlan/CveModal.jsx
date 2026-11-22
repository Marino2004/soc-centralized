import { useCallback, useEffect, useMemo, useState } from 'react';
import Modal from '../../components/Modal';
import { SearchInput, Select } from '../../components/ui';
import { apiFetch, postJson, readErrorDetail } from '../../lib/api';
import { STATUS_LABELS } from '../../lib/constants';
import { useToast } from '../../lib/toast';
import { buildCommentItems } from './transform';

const keyOf = (cve, agentName) => `${cve}|${agentName}`;

function statusOf(row) {
  const status = row?.status?.toLowerCase();
  return STATUS_LABELS[status] ? status : 'nouveau';
}

export default function CveModal({ cve, user, onClose }) {
  const { notify } = useToast();
  const [tracking, setTracking] = useState({});
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const canTreat = user?.role === 'technicien';
  const canValidate = user?.role === 'admin_cyber';

  const fetchStatuses = useCallback(
    async (force = false) => {
      try {
        const res = await apiFetch(`/api/vulnerabilities/by-cve/${encodeURIComponent(cve.cve)}`, {
          headers: force ? { 'X-Force-Refresh': '1' } : {},
        });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const rows = await res.json();
        setTracking((prev) => {
          const next = { ...prev };
          rows.forEach((r) => { next[keyOf(r.cve_id, r.agent_name)] = r; });
          return next;
        });
      } catch (err) {
        console.error('Impossible de récupérer les statuts de suivi pour ' + cve.cve, err);
      }
    },
    [cve.cve]
  );

  useEffect(() => {
    let cancelled = false;
    fetchStatuses().finally(() => !cancelled && setLoading(false));
    return () => { cancelled = true; };
  }, [fetchStatuses]);

  const visibleAgents = useMemo(() => {
    const q = search.toLowerCase();
    return cve.agents.filter((a) => {
      const status = statusOf(tracking[keyOf(cve.cve, a.name)]);
      return (!q || `${a.name} ${a.id}`.toLowerCase().includes(q)) && (!statusFilter || status === statusFilter);
    });
  }, [cve, tracking, search, statusFilter]);

  const toolbar = (
    <>
      <SearchInput value={search} onChange={setSearch} placeholder="Rechercher un agent..." />
      <Select value={statusFilter} onChange={setStatusFilter} label="Filtrer par statut">
        <option value="">Tous statuts</option>
        <option value="nouveau">Nouveau</option>
        <option value="valide">Validé</option>
        <option value="rejete">Rejeté</option>
        <option value="traite">Traité</option>
      </Select>
    </>
  );

  return (
    <Modal title={`${cve.cve} — ${cve.agents.length} agents`} onClose={onClose} toolbar={toolbar}>
      {loading ? (
        <div className="modal-loading">Chargement des statuts…</div>
      ) : visibleAgents.length === 0 ? (
        <div className="modal-loading">Aucun agent ne correspond aux filtres.</div>
      ) : (
        visibleAgents.map((agent) => (
          <AgentRow
            key={agent.id}
            cveId={cve.cve}
            agent={agent}
            row={tracking[keyOf(cve.cve, agent.name)]}
            canTreat={canTreat}
            canValidate={canValidate}
            refresh={() => fetchStatuses(true)}
            notify={notify}
          />
        ))
      )}
    </Modal>
  );
}

function AgentRow({ cveId, agent, row, canTreat, canValidate, refresh, notify }) {
  const [openForm, setOpenForm] = useState(null); // null | 'traite' | 'valide'
  const [text, setText] = useState('');
  const [textError, setTextError] = useState(false);
  const [busy, setBusy] = useState(false);

  const status = statusOf(row);
  const comments = buildCommentItems(row);
  const url = `/api/vulnerabilities/${encodeURIComponent(cveId)}/${encodeURIComponent(agent.name)}`;

  function toggleForm(type) {
    setTextError(false);
    if (openForm !== type) setText('');
    setOpenForm((cur) => (cur === type ? null : type));
  }

  async function submit(action) {
    if (action === 'traite' && !canTreat) return;
    if (action === 'valide' && !canValidate) return;

    const comment = text.trim();
    if (action === 'traite' && !comment) {
      setTextError(true);
      return;
    }
    setTextError(false);
    setBusy(true);

    try {
      const res = await postJson(
        `${url}/${action === 'traite' ? 'treat' : 'validate'}`,
        { comment: action === 'traite' ? comment : comment || null }
      );

      if (!res.ok) {
        const detail = await readErrorDetail(res);
        // La validation est refusée (409) quand Wazuh détecte toujours la CVE
        await refresh();
        if (action === 'valide' && res.status === 409) {
          notify('Wazuh détecte encore cette vulnérabilité', 'error');
        } else {
          notify(`Échec de l'action : HTTP ${res.status}${detail ? ` : ${detail}` : ''}`, 'error');
        }
        return;
      }

      await refresh();
      setText('');
      setOpenForm(null);
    } catch (err) {
      console.error('Échec de l’action :', err);
      notify(`Échec de l'action : ${err.message}`, 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-row-detailed">
      <div className="modal-row-top">
        <span className="h">{agent.name}</span>
        <span className="c">{agent.id} · {agent.condition}</span>
        <span className={`status-badge status-${status}`}>{STATUS_LABELS[status]}</span>
      </div>

      {row && (row.treated_by || row.validated_by) && (
        <div className="modal-row-tracking">
          {row.treated_by && <span>Traité par {row.treated_by}</span>}
          {row.validated_by && <span>Validé par {row.validated_by}</span>}
        </div>
      )}

      {comments.length > 0 && (
        <div className="modal-row-comments">
          {comments.map((it, i) => (
            <div className={`comment-item comment-${it.type}`} key={i}>
              <span className="comment-author">{it.author || '—'}</span>
              <span className="comment-text">{it.text}</span>
              {it.date && <span className="comment-date">{new Date(it.date).toLocaleString('fr-FR')}</span>}
            </div>
          ))}
        </div>
      )}

      <div className="modal-row-actions">
        <button
          type="button"
          className="clay-btn clay-btn-secondary clay-btn-sm"
          onClick={() => toggleForm('traite')}
          disabled={!canTreat}
          title={canTreat ? undefined : 'Réservé au rôle technicien'}
        >
          Marquer traité
        </button>
        <button
          type="button"
          className="clay-btn clay-btn-primary clay-btn-sm"
          onClick={() => toggleForm('valide')}
          disabled={!canValidate}
          title={canValidate ? undefined : 'Réservé au rôle admin_cyber'}
        >
          Valider
        </button>
      </div>

      {openForm && (
        <div className="modal-row-comment-form">
          <textarea
            className={`clay-input${textError ? ' input-error' : ''}`}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={
              openForm === 'traite'
                ? 'Commentaire de traitement (obligatoire)...'
                : 'Réponse de validation (optionnel)...'
            }
            autoFocus
            rows={3}
          />
          <div className="form-actions">
            <button type="button" className="clay-btn clay-btn-secondary clay-btn-sm" onClick={() => setOpenForm(null)}>
              Annuler
            </button>
            <button type="button" className="clay-btn clay-btn-primary clay-btn-sm" onClick={() => submit(openForm)} disabled={busy}>
              {busy ? 'Envoi…' : openForm === 'traite' ? 'Enregistrer' : 'Valider'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
