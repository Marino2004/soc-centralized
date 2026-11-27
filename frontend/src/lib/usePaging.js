import { useCallback, useEffect, useState } from 'react';

/**
 * Affichage progressif : on ne met dans le DOM que `step` lignes à la fois.
 * Plusieurs centaines de lignes (badges, ombres…) saturent le moteur de rendu et
 * produisent des pages blanches pendant un défilement rapide.
 * `resetKey` : quand il change (filtre, tri, onglet), on repart de la première page.
 */
export function usePaging(total, resetKey, step = 100) {
  const [count, setCount] = useState(step);
  useEffect(() => setCount(step), [resetKey, step]);
  const more = useCallback(() => setCount((c) => c + step), [step]);
  return { visible: Math.min(count, total), remaining: Math.max(0, total - count), more, step };
}
