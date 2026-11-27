"""
Client minimal de l'API REST de GLPI (apirest.php) : ouverture de session, création
d'un ticket, fermeture de session.

Configuration (variables d'environnement, à mettre dans le .env) :
  GLPI_URL              https://ninja-glpi.duckdns.org            (obligatoire)
  GLPI_APP_TOKEN        jeton du « client API » (Configuration > Générale > API)
  GLPI_USER_TOKEN       « Clé d'accès distant » du compte GLPI qui crée les tickets
  GLPI_ASSIGN_USER_ID   id GLPI du technicien auquel les tickets sont attribués
  GLPI_ASSIGN_GROUP_ID  id d'un groupe technique (alternative / en plus)
  GLPI_ENTITY_ID        entité (facultatif, sinon l'entité active du compte)
  GLPI_CATEGORY_ID      catégorie ITIL (facultatif)
  GLPI_TICKET_TYPE      1 = Incident (défaut), 2 = Demande
  GLPI_API_PATH         /apirest.php (défaut)
  GLPI_VERIFY_SSL       true (défaut) | false
  GLPI_TIMEOUT          secondes (défaut 15)
"""
import logging
import os
from contextlib import contextmanager
from typing import Iterator, Optional

import requests

logger = logging.getLogger(__name__)


class GlpiError(Exception):
    """Erreur renvoyée par GLPI ou impossibilité de le joindre."""


class GlpiNotConfigured(GlpiError):
    """GLPI_URL / GLPI_APP_TOKEN / GLPI_USER_TOKEN manquants."""


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def _env_int(name: str) -> Optional[int]:
    value = _env(name)
    return int(value) if value.isdigit() else None


def glpi_base_url() -> str:
    return _env("GLPI_URL").rstrip("/")


def ticket_url(ticket_id: Optional[int]) -> Optional[str]:
    """Lien direct vers le ticket dans l'interface GLPI (None si pas de ticket / GLPI non configuré)."""
    base = glpi_base_url()
    if not ticket_id or not base:
        return None
    return f"{base}/front/ticket.form.php?id={int(ticket_id)}"


class GlpiClient:
    def __init__(
        self,
        base_url: str,
        app_token: str,
        user_token: str,
        api_path: str = "/apirest.php",
        verify_ssl: bool = True,
        timeout: float = 15,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_url = self.base_url + "/" + api_path.strip("/")
        self.app_token = app_token
        self.user_token = user_token
        self.timeout = timeout
        self._http = requests.Session()
        self._http.verify = verify_ssl

    @classmethod
    def from_env(cls) -> "GlpiClient":
        base, app, user = glpi_base_url(), _env("GLPI_APP_TOKEN"), _env("GLPI_USER_TOKEN")
        if not (base and app and user):
            raise GlpiNotConfigured(
                "GLPI non configuré : définissez GLPI_URL, GLPI_APP_TOKEN et GLPI_USER_TOKEN."
            )
        return cls(
            base_url=base,
            app_token=app,
            user_token=user,
            api_path=_env("GLPI_API_PATH", "/apirest.php"),
            verify_ssl=_env("GLPI_VERIFY_SSL", "true").lower() not in ("0", "false", "no"),
            timeout=float(_env("GLPI_TIMEOUT", "15") or 15),
        )

    # ---- HTTP ----
    def _headers(self, session_token: Optional[str] = None) -> dict:
        headers = {"Content-Type": "application/json", "App-Token": self.app_token}
        if session_token:
            headers["Session-Token"] = session_token
        return headers

    @staticmethod
    def _error_message(resp: requests.Response) -> str:
        try:
            data = resp.json()
        except ValueError:
            return f"HTTP {resp.status_code} {resp.text[:200]}".strip()
        if isinstance(data, list) and data:  # ["ERROR_APP_TOKEN_PARAMETERS_MISSING", "message"]
            return " — ".join(str(x) for x in data)
        return f"HTTP {resp.status_code} {data}"

    def _call(self, method: str, path: str, session_token: Optional[str] = None, **kwargs):
        try:
            resp = self._http.request(
                method,
                f"{self.api_url}{path}",
                headers={**self._headers(session_token), **kwargs.pop("headers", {})},
                timeout=self.timeout,
                **kwargs,
            )
        except requests.RequestException as exc:
            raise GlpiError(f"GLPI injoignable : {exc}") from exc
        if not resp.ok:
            raise GlpiError(self._error_message(resp))
        return resp.json()

    @contextmanager
    def session(self) -> Iterator[str]:
        data = self._call("GET", "/initSession", headers={"Authorization": f"user_token {self.user_token}"})
        token = data.get("session_token")
        if not token:
            raise GlpiError("initSession : session_token absent de la réponse")
        try:
            yield token
        finally:
            try:
                self._http.get(f"{self.api_url}/killSession", headers=self._headers(token), timeout=5)
            except requests.RequestException:
                logger.warning("GLPI killSession a échoué (la session expirera d'elle-même)")

    # ---- Tickets ----
    def create_ticket(
        self,
        *,
        name: str,
        content: str,
        urgency: int = 3,
        impact: int = 3,
        priority: int = 3,
        ticket_type: int = 1,
        assign_user_id: Optional[int] = None,
        assign_group_id: Optional[int] = None,
        entity_id: Optional[int] = None,
        category_id: Optional[int] = None,
    ) -> int:
        ticket: dict = {
            "name": name[:250],
            "content": content,
            "type": ticket_type,
            "urgency": urgency,
            "impact": impact,
            "priority": priority,
        }
        if assign_user_id:
            ticket["_users_id_assign"] = assign_user_id
        if assign_group_id:
            ticket["_groups_id_assign"] = assign_group_id
        if entity_id is not None:
            ticket["entities_id"] = entity_id
        if category_id:
            ticket["itilcategories_id"] = category_id

        with self.session() as token:
            data = self._call("POST", "/Ticket", session_token=token, json={"input": ticket})

        ticket_id = data.get("id") if isinstance(data, dict) else None
        if not ticket_id:
            raise GlpiError(f"Réponse GLPI inattendue à la création du ticket : {data}")
        return int(ticket_id)


def assignment_from_env() -> dict:
    """Paramètres de création de ticket lus dans l'environnement."""
    return {
        "ticket_type": _env_int("GLPI_TICKET_TYPE") or 1,
        "assign_user_id": _env_int("GLPI_ASSIGN_USER_ID"),
        "assign_group_id": _env_int("GLPI_ASSIGN_GROUP_ID"),
        "entity_id": _env_int("GLPI_ENTITY_ID"),
        "category_id": _env_int("GLPI_CATEGORY_ID"),
    }
