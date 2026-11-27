import html
import logging
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field
from sqlalchemy import select

from src.clients.glpi_client import GlpiClient, assignment_from_env
from src.db.session import get_session
from src.models.db.vulnerability_tracking import VulnerabilityTracking

logger = logging.getLogger(__name__)

# Sévérité Wazuh -> échelle GLPI (1 très basse … 5 très haute)
_LEVEL = {"critical": 5, "high": 4, "medium": 3, "low": 2}


class TicketContext(BaseModel):
    """Données issues du JSON du plan d'action, envoyées par le front (aucune n'est obligatoire)."""

    title: Optional[str] = Field(None, max_length=1000)       # description de la CVE
    agent_id: Optional[str] = Field(None, max_length=64)
    condition: Optional[str] = Field(None, max_length=500)    # ex. « Package less than 3.0.13 »
    package: Optional[str] = Field(None, max_length=255)


class TicketAlreadyExists(Exception):
    def __init__(self, ticket_id: int):
        super().__init__(f"Un ticket GLPI existe déjà (#{ticket_id})")
        self.ticket_id = ticket_id


def severity_level(severity: Optional[str]) -> int:
    return _LEVEL.get((severity or "").lower(), 3)


def _e(value) -> str:
    return html.escape(str(value), quote=False)


def build_ticket(row: VulnerabilityTracking, ctx: TicketContext, admin: str) -> tuple[str, str]:
    """Titre et contenu HTML du ticket de correction."""
    package = ctx.package or row.package
    condition = ctx.condition or row.fix_version
    cvss = f" (CVSS {row.cvss:.1f})" if row.cvss else ""
    agent = f"{row.agent_name} (ID Wazuh {ctx.agent_id})" if ctx.agent_id else row.agent_name

    name = f"[Vulnérabilité {row.severity}] {row.cve_id} — {package} sur {row.agent_name}"

    lines = [
        f"<h3>Correction de la vulnérabilité {_e(row.cve_id)}</h3>",
        f"<p><b>Sévérité :</b> {_e(row.severity)}{_e(cvss)}</p>",
        f"<p><b>Machine concernée :</b> {_e(agent)}</p>",
        f"<p><b>Paquet vulnérable :</b> {_e(package)}</p>",
    ]
    if ctx.title:
        lines.append(f"<p><b>Description :</b> {_e(ctx.title)}</p>")
    if condition:
        lines.append(
            f"<p><b>Correction à appliquer :</b> mettre à jour <code>{_e(package)}</code> vers une version "
            f"corrigée (condition de détection Wazuh : <code>{_e(condition)}</code>), puis redémarrer les "
            f"services concernés si nécessaire.</p>"
        )
    else:
        lines.append(f"<p><b>Correction à appliquer :</b> mettre à jour <code>{_e(package)}</code>.</p>")
    if row.first_detected:
        lines.append(f"<p><b>Première détection :</b> {row.first_detected.strftime('%d/%m/%Y')}</p>")
    lines.append(
        f'<p><b>Référence :</b> <a href="https://nvd.nist.gov/vuln/detail/{_e(row.cve_id)}">'
        f"https://nvd.nist.gov/vuln/detail/{_e(row.cve_id)}</a></p>"
    )
    lines.append(
        "<p><b>Après correction :</b> marquer la vulnérabilité « Traitée » (avec un commentaire) dans le "
        "tableau de bord ; l'administrateur cybersécurité la validera par un nouveau contrôle Wazuh.</p>"
    )
    lines.append(f"<p><i>Ticket créé depuis le tableau de bord de suivi des vulnérabilités par {_e(admin)}.</i></p>")
    return name, "\n".join(lines)


class GlpiTicketService:
    def __init__(self, client: Optional[GlpiClient] = None):
        self._client = client

    def create_ticket(self, cve_id: str, agent_name: str, admin: str, context: Optional[TicketContext] = None) -> int:
        """
        Crée le ticket GLPI de la vulnérabilité et mémorise son numéro. Le suivi est verrouillé
        (SELECT … FOR UPDATE) pendant l'appel à GLPI : un double clic ne crée qu'un seul ticket.
        """
        ctx = context or TicketContext()
        client = self._client or GlpiClient.from_env()

        with get_session() as session:
            row = session.scalar(
                select(VulnerabilityTracking)
                .where(VulnerabilityTracking.cve_id == cve_id, VulnerabilityTracking.agent_name == agent_name)
                .with_for_update()
            )
            if row is None:
                raise ValueError(f"Aucun suivi pour {cve_id} / {agent_name}")
            if row.glpi_ticket_id:
                raise TicketAlreadyExists(row.glpi_ticket_id)

            name, content = build_ticket(row, ctx, admin)
            level = severity_level(row.severity)
            ticket_id = client.create_ticket(
                name=name, content=content, urgency=level, impact=level, priority=level, **assignment_from_env()
            )

            row.glpi_ticket_id = ticket_id
            row.glpi_ticket_created_by = admin
            row.glpi_ticket_created_at = datetime.now(timezone.utc)
            try:
                session.commit()
            except Exception:
                logger.critical("Ticket GLPI #%s créé pour %s/%s mais non enregistré en base", ticket_id, cve_id, agent_name)
                raise
        logger.info("Ticket GLPI #%s créé pour %s / %s par %s", ticket_id, cve_id, agent_name, admin)
        return ticket_id
