"""
Filtrage « nouvelles vulnérabilités du jour » pour la source `states`.

L'index wazuh-states-vulnerabilities-* est un inventaire COMPLET : tant qu'une
vulnérabilité n'est pas corrigée, elle y reste, et le JSON du jour la recontenait
donc chaque matin (doublons d'un jour à l'autre). Ici on ne garde que les couples
(CVE, agent) dont `vulnerability.detected_at` tombe dans la journée de collecte.

La base de suivi, elle, continue de recevoir l'inventaire complet (voir
daily_action_plan_pipeline) : la détection des vulnérabilités disparues (corrigées)
ne change pas.

Variables d'environnement :
  WAZUH_DAILY_NEW_ONLY  true (défaut) | false — repasse en instantané complet
  DAILY_TZ              fuseau qui définit « aujourd'hui » (défaut UTC),
                        ex. Indian/Antananarivo
"""
import logging
import os
from datetime import date, datetime, time, timedelta, timezone, tzinfo
from typing import Optional

logger = logging.getLogger(__name__)


def new_only_enabled() -> bool:
    return os.getenv("WAZUH_DAILY_NEW_ONLY", "true").strip().lower() not in ("0", "false", "no", "off")


def _tz() -> tzinfo:
    name = os.getenv("DAILY_TZ", "UTC").strip() or "UTC"
    if name.upper() == "UTC":
        return timezone.utc
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(name)
    except Exception:
        logger.warning("DAILY_TZ=%r inconnu : repli sur UTC", name)
        return timezone.utc


def day_window(collection_date: date) -> tuple[datetime, datetime]:
    """[début, fin[ de la journée de collecte, en datetimes avec fuseau."""
    tz = _tz()
    start = datetime.combine(collection_date, time.min, tzinfo=tz)
    return start, start + timedelta(days=1)


def describe_window(collection_date: date) -> dict:
    start, end = day_window(collection_date)
    return {
        "from": start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "to": end.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tz": os.getenv("DAILY_TZ", "UTC").strip() or "UTC",
    }


def parse_ts(value) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def bucket_detected_at(bucket: dict) -> Optional[datetime]:
    hits = bucket.get("details", {}).get("hits", {}).get("hits", [])
    if not hits:
        return None
    vuln = hits[0].get("_source", {}).get("data", {}).get("vulnerability", {})
    return parse_ts(vuln.get("detected_at"))


def filter_new_today(buckets: list[dict], collection_date: date) -> tuple[list[dict], int]:
    """
    Retourne (buckets détectés pendant la journée de collecte, nombre de buckets sans
    `detected_at` exploitable). Ces derniers sont écartés : sans date on ne peut pas
    savoir s'ils sont nouveaux, et les garder ramènerait les doublons.
    """
    start, end = day_window(collection_date)
    kept: list[dict] = []
    undated = 0
    for bucket in buckets:
        detected = bucket_detected_at(bucket)
        if detected is None:
            undated += 1
        elif start <= detected < end:
            kept.append(bucket)
    return kept, undated
