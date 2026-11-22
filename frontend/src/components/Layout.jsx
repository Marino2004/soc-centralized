import { NavLink, Outlet } from 'react-router-dom';
import logo from '../assets/logo.png';
import { NAV_LINKS } from '../lib/constants';
import { useTheme } from '../lib/theme';
import { LogoutIcon, MoonIcon, SunIcon } from './Icons';

export function Blobs() {
  return (
    <div className="blobs" aria-hidden="true">
      <div className="blob blob-violet" />
      <div className="blob blob-pink" />
      <div className="blob blob-sky" />
      <div className="blob blob-emerald" />
    </div>
  );
}

function ThemeToggle() {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === 'dark';
  return (
    <button
      type="button"
      className="clay-btn clay-btn-secondary clay-btn-icon"
      onClick={toggleTheme}
      aria-label="Changer de thème"
      title={isDark ? 'Passer en thème clair' : 'Passer en thème sombre'}
    >
      {isDark ? <SunIcon /> : <MoonIcon />}
    </button>
  );
}

async function logout() {
  let target = '/';
  try {
    const res = await fetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
    const data = await res.json();
    // Ferme aussi la session SSO côté Keycloak
    if (data.logout_url) target = data.logout_url;
  } catch (err) {
    console.error('Erreur lors de la déconnexion:', err);
  } finally {
    window.location.href = target;
  }
}

/** Coque des pages protégées : blobs d'ambiance + barre de navigation flottante. */
export default function Layout() {
  return (
    <>
      <Blobs />
      <header className="topnav-wrap">
        <nav className="topnav clay-surface" aria-label="Navigation principale">
          <div className="nav-brand">
            <span className="logo-orb">
              <img src={logo} alt="" />
            </span>
            <span className="brand-name">SmartOne.ai</span>
          </div>

          <div className="nav-links">
            {NAV_LINKS.map(({ to, label }) => (
              <NavLink key={to} to={to} className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}>
                {label}
              </NavLink>
            ))}
          </div>

          <div className="nav-side">
            <ThemeToggle />
            <button type="button" className="clay-btn clay-btn-secondary clay-btn-sm" onClick={logout}>
              <LogoutIcon />
              <span className="hide-sm">Log Out</span>
            </button>
          </div>
        </nav>
      </header>

      <main className="page">
        <Outlet />
      </main>
    </>
  );
}
