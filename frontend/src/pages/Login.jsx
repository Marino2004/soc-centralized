import { useSearchParams } from 'react-router-dom';
import logo from '../assets/logo.png';
import { Blobs } from '../components/Layout';
import { ShieldIcon } from '../components/Icons';
import { useTheme } from '../lib/theme';
import { MoonIcon, SunIcon } from '../components/Icons';

const MESSAGES = {
  auth: 'Authentification Keycloak échouée. Veuillez réessayer.',
  forbidden: "Connexion réussie, mais votre compte n'a aucun rôle SOC autorisé.",
};

export default function Login() {
  const [params] = useSearchParams();
  const { theme, toggleTheme } = useTheme();
  const error = params.get('error');

  return (
    <>
      <Blobs />
      <button
        type="button"
        className="clay-btn clay-btn-secondary clay-btn-icon login-theme"
        onClick={toggleTheme}
        aria-label="Changer de thème"
      >
        {theme === 'dark' ? <SunIcon /> : <MoonIcon />}
      </button>

      <div className="login-page">
        <span className="login-shape login-shape-a" aria-hidden="true" />
        <span className="login-shape login-shape-b" aria-hidden="true" />

        <div className="login-card clay-card clay-card-lg">
          <div className="boxLogo">
            <span className="logo-orb logo-orb-lg">
              <img src={logo} alt="SmartOne.ai" />
            </span>
          </div>

          <h1 className="login-title">Suivi des vulnérabilités</h1>
          <p className="login-subtitle">Connectez-vous pour accéder au tableau de bord</p>

          {error && (
            <div className="error-msg" role="alert">
              {MESSAGES[error] || 'Connexion impossible.'}
            </div>
          )}

          <button
            type="button"
            className="clay-btn clay-btn-primary clay-btn-lg login-btn"
            onClick={() => {
              window.location.href = '/api/auth/login';
            }}
          >
            <ShieldIcon /> Se connecter avec Keycloak
          </button>
        </div>
      </div>
    </>
  );
}
