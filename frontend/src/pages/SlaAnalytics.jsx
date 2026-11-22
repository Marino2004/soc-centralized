import { useEffect, useState } from 'react';
import { ErrorBox, Loader, PageHeader, Stat, Stats } from '../components/ui';
import { fetchJson } from '../lib/api';
import { SEVERITY_ORDER, fmtDateShort, sevClass } from '../lib/constants';

export default function SlaAnalytics() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    fetchJson('/api/sla/dashboard')
      .then((d) => !cancelled && setData(d))
      .catch((err) => !cancelled && setError(err.message));
    return () => { cancelled = true; };
  }, []);

  const subtitle = data
    ? `Batch détecté du ${fmtDateShort(data.batch_week_start)} au ${fmtDateShort(data.batch_week_end)} · ` +
      `${data.total_validated} / ${data.total_cve} CVE validés (${data.pct_validated}%) · traitement en cours cette semaine`
    : error ? 'Impossible de charger les données' : 'Chargement...';

  return (
    <>
      <PageHeader title="Vulnérabilités — Vue d'ensemble" subtitle={subtitle} />

      {error && <ErrorBox>Erreur de chargement : {error}</ErrorBox>}
      {!data && !error && <Loader label="Chargement..." />}

      {data && (
        <>
          <Stats>
            <Stat tone="ok" value={data.total_validated} label="CVE validés" />
            <Stat tone="accent" value={`${data.pct_validated}%`} label="Taux de validation" />
            <Stat value={data.total_cve} label="CVE suivis (total)" />
            <Stat value={`${data.machines_corrected}/${data.machines_total}`} label="Machines corrigées" />
          </Stats>

          <div className="grid2">
            <section className="clay-card panel">
              <h2 className="panel-title">
                CVE validés par criticité <small>— batch de la semaine dernière</small>
              </h2>
              <SeverityChart bySeverity={data.by_severity} />
            </section>

            <section className="clay-card panel">
              <h2 className="panel-title">Machines corrigées</h2>
              <MachinesDonut corrected={data.machines_corrected} total={data.machines_total} />
            </section>
          </div>

          <section className="clay-card panel">
            <h2 className="panel-title">Vulnérabilités validées par jour — cette semaine (lundi → vendredi)</h2>
            <TrendChart days={data.validated_per_day} />
          </section>
        </>
      )}
    </>
  );
}

function SeverityChart({ bySeverity }) {
  const byMap = Object.fromEntries(bySeverity.map((s) => [s.severity, s]));
  const rows = SEVERITY_ORDER.filter((sev) => byMap[sev]);
  const maxTotal = Math.max(1, ...bySeverity.map((s) => s.total));

  if (!rows.length) return <div className="load-msg">Aucune donnée.</div>;

  return (
    <div>
      {rows.map((sev) => {
        const s = byMap[sev];
        const widthPct = (s.total / maxTotal) * 100;
        const validatedPct = s.total ? (s.validated / s.total) * 100 : 0;
        return (
          <div className={`sev-row ${sevClass(sev)}`} key={sev}>
            <div className="sev-label">{sev}</div>
            <div className="sev-bar-track" style={{ width: `${widthPct}%` }}>
              <div className="sev-bar-fill" style={{ width: `${validatedPct}%` }} />
            </div>
            <div className="sev-count"><b>{s.validated}</b> / {s.total}</div>
          </div>
        );
      })}
    </div>
  );
}

function MachinesDonut({ corrected, total }) {
  const pct = total ? Math.round((corrected / total) * 100) : 0;
  const r = 52;
  const circumference = 2 * Math.PI * r;
  const dash = (pct / 100) * circumference;

  return (
    <div className="donut-wrap">
      <svg width="150" height="150" viewBox="0 0 130 130" role="img" aria-label={`${pct}% des machines corrigées`}>
        <defs>
          <linearGradient id="donutGrad" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#34D399" />
            <stop offset="100%" stopColor="#10B981" />
          </linearGradient>
        </defs>
        <circle cx="65" cy="65" r={r} fill="none" className="donut-track" strokeWidth="16" />
        <circle
          cx="65" cy="65" r={r} fill="none" stroke="url(#donutGrad)" strokeWidth="16"
          strokeDasharray={`${dash} ${circumference}`} strokeLinecap="round" transform="rotate(-90 65 65)"
        />
        <text x="65" y="62" textAnchor="middle" className="donut-pct">{pct}%</text>
        <text x="65" y="80" textAnchor="middle" className="donut-sub">corrigées</text>
      </svg>
      <div className="donut-legend">
        <span className="n">{corrected} / {total}</span>
        <span className="l">machines avec au moins un CVE validé</span>
      </div>
    </div>
  );
}

function TrendChart({ days }) {
  const maxCount = Math.max(1, ...days.map((d) => d.count));
  return (
    <div className="trend-bars">
      {days.map((d) => (
        <div className="trend-col" key={d.day}>
          <div className="trend-value">{d.count}</div>
          <div className="trend-bar-track">
            <div className="trend-bar-fill" style={{ height: `${(d.count / maxCount) * 100}%` }} />
          </div>
          <div className="trend-day">
            {new Date(d.day).toLocaleDateString('fr-FR', { weekday: 'short', day: 'numeric' })}
          </div>
        </div>
      ))}
    </div>
  );
}
