import { RefreshIcon, SearchIcon } from './Icons';

export function PageHeader({ title, subtitle, children }) {
  return (
    <div className="page-header">
      <div>
        <h1 className="page-title">{title}</h1>
        {subtitle && <p className="page-subtitle">{subtitle}</p>}
      </div>
      {children && <div className="page-header-actions">{children}</div>}
    </div>
  );
}

/** Tuile de statistique : gros chiffre Nunito + libellé. `tone` colore l'orbe. */
export function Stat({ value, label, tone = 'neutral', color }) {
  return (
    <div className={`stat clay-card stat-${tone}`} style={color ? { '--stat-color': color } : undefined}>
      <div className="stat-n">{value}</div>
      <div className="stat-l">{label}</div>
    </div>
  );
}

export const Stats = ({ children }) => <div className="stats">{children}</div>;

export function SeverityBadge({ cls, children }) {
  return <span className={`badge ${cls}`}>{children}</span>;
}

export function SearchInput({ value, onChange, placeholder }) {
  return (
    <label className="search-field">
      <SearchIcon className="search-icon" />
      <input
        className="clay-input"
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={placeholder}
      />
    </label>
  );
}

export function Select({ value, onChange, label, children }) {
  return (
    <select className="clay-input clay-select" value={value} onChange={(e) => onChange(e.target.value)} aria-label={label}>
      {children}
    </select>
  );
}

export function ReloadButton({ onClick, busy }) {
  return (
    <button type="button" className="clay-btn clay-btn-secondary" onClick={onClick} disabled={busy}>
      <RefreshIcon className={busy ? 'spin' : ''} /> Recharger
    </button>
  );
}

export function Loader({ label }) {
  return (
    <div className="loading-container" role="status">
      <span className="loader" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorBox({ children }) {
  return (
    <div className="error-msg" role="alert">
      {children}
    </div>
  );
}

/**
 * Chips d'aperçu + pastille « +N » (agents, groupes, CVE…).
 * - onOpen     : toutes les chips (et « +N ») sont cliquables
 * - onOpenMore : seule la pastille « +N » est cliquable
 */
export function ChipList({ items, max, onOpen, onOpenMore }) {
  if (!items.length) {
    return (
      <div className="assets">
        <span className="asset">—</span>
      </div>
    );
  }
  const shown = items.slice(0, max);
  const rest = items.length - shown.length;

  return (
    <div className="assets">
      {shown.map((label, i) =>
        onOpen ? (
          <button key={`${label}-${i}`} type="button" className="asset asset-btn" onClick={onOpen}>
            {label}
          </button>
        ) : (
          <span key={`${label}-${i}`} className="asset">
            {label}
          </span>
        )
      )}
      {rest > 0 &&
        (onOpen || onOpenMore ? (
          <button type="button" className="asset more asset-btn" onClick={onOpen || onOpenMore}>
            +{rest}
          </button>
        ) : (
          <span className="asset more">+{rest}</span>
        ))}
    </div>
  );
}
