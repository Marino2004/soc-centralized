import { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight } from '../../components/Icons';

const AUTO_PLAY_DELAY = 3000;

function getCardsPerView() {
  if (window.innerWidth <= 700) return 1;
  if (window.innerWidth <= 1100) return 2;
  return 3;
}

export default function RemediationCarousel({ remediations }) {
  const [index, setIndex] = useState(0);
  const [perView, setPerView] = useState(getCardsPerView);
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    const onResize = () => setPerView(getCardsPerView());
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  // Nouvelle liste (changement de date, rechargement) : retour à la première carte
  useEffect(() => setIndex(0), [remediations]);

  const maxIndex = Math.max(0, remediations.length - perView);
  const current = Math.min(index, maxIndex);

  // Lecture automatique (désactivée si l'utilisateur survole/focus ou préfère moins d'animations)
  useEffect(() => {
    if (maxIndex === 0 || paused) return undefined;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return undefined;
    const id = setInterval(() => setIndex((i) => (Math.min(i, maxIndex) < maxIndex ? Math.min(i, maxIndex) + 1 : 0)), AUTO_PLAY_DELAY);
    return () => clearInterval(id);
  }, [maxIndex, paused]);

  if (!remediations.length) {
    return <div className="load-msg">Aucune remédiation à effet multiple pour cette date.</div>;
  }

  return (
    <div
      className="remediation-carousel"
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
    >
      <button
        type="button"
        className="clay-btn clay-btn-secondary clay-btn-icon carousel-btn"
        onClick={() => setIndex(Math.max(0, current - 1))}
        disabled={current === 0}
        aria-label="Précédent"
      >
        <ChevronLeft />
      </button>

      <div className="remediation-track-wrapper">
        <div className="remediation-track" style={{ '--i': current, '--pv': perView }}>
          {remediations.map((r) => (
            <article className="remediation-card clay-card" key={r.key}>
              <div className="remediation-card-header">
                <h3>{r.package}</h3>
                <span className="cve-count">{r.cves.size} CVE</span>
              </div>

              <p className="remediation-description">
                Un correctif sur <strong>{r.agents.size} host{r.agents.size > 1 ? 's' : ''}</strong> résout{' '}
                <strong>{r.cves.size} vulnérabilité{r.cves.size > 1 ? 's' : ''}</strong> d'un coup.
              </p>

              <div className="remediation-version">
                Condition détectée : <strong>{r.condition}</strong>
              </div>

              <div className="remediation-cves">
                {Array.from(r.cves).slice(0, 5).map((cve) => (
                  <span className="remediation-cve" key={cve}>{cve}</span>
                ))}
                {r.cves.size > 5 && <span className="remediation-more">+{r.cves.size - 5}</span>}
              </div>
            </article>
          ))}
        </div>
      </div>

      <button
        type="button"
        className="clay-btn clay-btn-secondary clay-btn-icon carousel-btn"
        onClick={() => setIndex(Math.min(maxIndex, current + 1))}
        disabled={current >= maxIndex}
        aria-label="Suivant"
      >
        <ChevronRight />
      </button>
    </div>
  );
}
