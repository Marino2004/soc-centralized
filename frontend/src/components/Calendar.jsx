import { useEffect, useRef, useState } from 'react';
import { apiFetch } from '../lib/api';
import { CalendarIcon, ChevronLeft, ChevronRight } from './Icons';

const MONTHS = [
  'Janvier', 'Février', 'Mars', 'Avril', 'Mai', 'Juin',
  'Juillet', 'Août', 'Septembre', 'Octobre', 'Novembre', 'Décembre',
];

/**
 * Sélecteur de date du plan d'action quotidien.
 * Les dates disponibles ne sont chargées qu'au premier clic (comme avant).
 */
export default function DatePicker({ selectedDate, onSelect }) {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [dates, setDates] = useState(null); // null = pas encore chargé
  const [view, setView] = useState({ year: 0, month: 0 });
  const wrapRef = useRef(null);

  // Fermeture au clic extérieur / Échap
  useEffect(() => {
    if (!open) return undefined;
    const onDown = (e) => wrapRef.current && !wrapRef.current.contains(e.target) && setOpen(false);
    const onKey = (e) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  async function toggle() {
    if (open) return setOpen(false);
    if (dates === null) {
      setLoading(true);
      setError(null);
      try {
        const res = await apiFetch('/api/daily-action-plan/dates');
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const { dates: list } = await res.json();
        setDates(list);
        if (list.length) {
          const [y, m] = list[0].split('-').map(Number);
          setView({ year: y, month: m - 1 });
        }
      } catch (err) {
        console.error('Impossible de charger les dates disponibles', err);
        setError('Erreur de chargement des dates.');
      } finally {
        setLoading(false);
      }
    }
    setOpen(true);
  }

  function shift(delta) {
    setView(({ year, month }) => {
      const d = new Date(year, month + delta, 1);
      return { year: d.getFullYear(), month: d.getMonth() };
    });
  }

  const available = new Set(dates || []);
  const first = new Date(view.year, view.month, 1);
  const offset = (first.getDay() + 6) % 7; // semaine commençant le lundi
  const daysInMonth = new Date(view.year, view.month + 1, 0).getDate();

  return (
    <div className="date-picker-wrapper" ref={wrapRef}>
      <button
        type="button"
        className={`clay-btn clay-btn-secondary${open ? ' is-active' : ''}`}
        onClick={toggle}
        disabled={loading}
        aria-expanded={open}
        aria-haspopup="dialog"
      >
        <CalendarIcon /> Changer de date
      </button>

      {open && (
        <div className="date-picker clay-surface" role="dialog" aria-label="Choisir une date">
          {error && <p className="date-picker-msg">{error}</p>}
          {!error && dates?.length === 0 && <p className="date-picker-msg">Aucune donnée disponible pour le moment.</p>}
          {!error && dates?.length > 0 && (
            <>
              <div className="date-picker-header">
                <button type="button" className="clay-btn clay-btn-secondary clay-btn-icon clay-btn-sm" onClick={() => shift(-1)} aria-label="Mois précédent">
                  <ChevronLeft />
                </button>
                <span>{MONTHS[view.month]} {view.year}</span>
                <button type="button" className="clay-btn clay-btn-secondary clay-btn-icon clay-btn-sm" onClick={() => shift(1)} aria-label="Mois suivant">
                  <ChevronRight />
                </button>
              </div>
              <div className="date-picker-weekdays">
                {['L', 'M', 'M', 'J', 'V', 'S', 'D'].map((d, i) => <div key={i}>{d}</div>)}
              </div>
              <div className="date-picker-grid">
                {Array.from({ length: offset }, (_, i) => <div key={`o${i}`} />)}
                {Array.from({ length: daysInMonth }, (_, i) => {
                  const day = i + 1;
                  const iso = `${view.year}-${String(view.month + 1).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
                  const isAvailable = available.has(iso);
                  return (
                    <button
                      key={iso}
                      type="button"
                      className={`date-cell${iso === selectedDate ? ' selected' : ''}${isAvailable ? '' : ' unavailable'}`}
                      disabled={!isAvailable}
                      onClick={() => { setOpen(false); onSelect(iso); }}
                    >
                      {day}
                    </button>
                  );
                })}
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
