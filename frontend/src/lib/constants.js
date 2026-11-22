// ---- Sévérités des CVE (Wazuh / Nessus) ----
export const SEVERITY_WEIGHT = { Critical: 4, High: 3, Medium: 2, Low: 1 };
export const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low'];

/** Classe CSS de couleur pour une sévérité de CVE ("Critical", "High"…). */
export function sevClass(severity) {
  return `sev-${String(severity || 'unknown').toLowerCase()}`;
}

// ---- Statuts de suivi d'une vulnérabilité ----
export const STATUS_LABELS = {
  nouveau: 'Nouveau',
  valide: 'Validé',
  rejete: 'Rejeté',
  traite: 'Traité',
};

// ---- Couverture des agents ----
export const COVERAGE_LABEL = {
  critical: 'Jamais connecté',
  high: 'Inactif > 90j',
  medium: 'Inactif 60–90j',
  low: 'Inactif 30–60j',
  unknown: 'Inactif < 30j',
};
export const COVERAGE_WEIGHT = { critical: 100, high: 70, medium: 40, low: 15, unknown: 0 };
export const NEVER_CONNECTED_SENTINEL_YEAR = 9999;

// ---- Navigation ----
export const NAV_LINKS = [
  { to: '/action_plan', label: "Plan d'action" },
  { to: '/coverage', label: 'Couverture' },
  { to: '/sla_analytics', label: "Vue d'ensemble" },
];

export const fmtDateShort = (isoDate) =>
  new Date(isoDate).toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' });
