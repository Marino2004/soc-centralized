import json
import logging
import os
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Union, Optional
from dotenv import load_dotenv
from src.clients.wazuh_indexer import WazuhIndexerClient
from src.collectors.daily_action_plan import DailyActionPlanCollector, StatesVulnerabilityCollector
from src.utils.new_detection import describe_window, filter_new_today, new_only_enabled
from src.utils.source_utils import states_index_pattern, vuln_source
from src.utils.date_utils import (
    DEFAULT_DAILY_INDEX_PATTERN,
    get_collection_indices,
    get_day_label,
)

load_dotenv()
logger = logging.getLogger(__name__)


class DailyActionPlanService:
    def __init__(self, indexer_client: WazuhIndexerClient, index_pattern: str = None):
        self._source = vuln_source()
        collector_cls = (
            StatesVulnerabilityCollector if self._source == "states" else DailyActionPlanCollector
        )
        self._collector = collector_cls(indexer_client)
        self._index_pattern = index_pattern or os.getenv(
            "WAZUH_INDEXER_INDEX_PATTERN_DAILY", DEFAULT_DAILY_INDEX_PATTERN
        )
    def generate_data_json(
        self,
        collection_date: date,
        output_path: Union[Path, str] = "data.json",
        page_size: int = 1000,
        indices_override: Optional[list[str]] = None,
        full_output_path: Optional[Union[Path, str]] = None,
    ) -> Path:
        """
        Source `states` + WAZUH_DAILY_NEW_ONLY : `output_path` ne contient que les
        vulnérabilités détectées le jour de collecte ; l'inventaire complet est écrit
        dans `full_output_path` (réservé au chargement en base, qui en a besoin pour
        repérer les vulnérabilités corrigées).
        """
        if indices_override:
            indices = indices_override
        elif self._source == "states":
            # Inventaire courant : pas de découpage par jour.
            indices = [states_index_pattern()]
        else:
            indices = get_collection_indices(collection_date, self._index_pattern)
        day_label = get_day_label(collection_date)

        all_buckets = self._collector.get_vulnerabilities_by_agent(
            indices, page_size=page_size
        )
        buckets = all_buckets
        new_only = self._source == "states" and new_only_enabled()
        extra_meta: dict = {}
        if new_only:
            buckets, undated = filter_new_today(all_buckets, collection_date)
            extra_meta = {
                "new_only": True,
                "inventory_total": len(all_buckets),
                "new_window": describe_window(collection_date),
            }
            logger.info(
                "Nouvelles du jour : %d / %d vulnérabilités de l'inventaire (%d sans detected_at)",
                len(buckets), len(all_buckets), undated,
            )

        day_end = datetime.combine(collection_date, datetime.max.time()).replace(microsecond=0)

        payload = {
            "meta": {
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "collection_date": day_label,
                "date_to": day_end.strftime("%Y-%m-%dT%H:%M:%SZ"),  # compat VulnerabilityTrackingLoader
                "source": self._source,
                "source_indices": indices,
                "total_buckets": len(buckets),
                **extra_meta,
            },
            "aggregations": {
                "vulnerabilities_by_agent": {"buckets": buckets}
            },
        }

        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, separators=(",", ":"), default=str)

        if new_only and full_output_path:
            full_payload = {
                "meta": {**payload["meta"], "new_only": False, "total_buckets": len(all_buckets)},
                "aggregations": {"vulnerabilities_by_agent": {"buckets": all_buckets}},
            }
            full_path = Path(full_output_path)
            full_path.parent.mkdir(parents=True, exist_ok=True)
            with open(full_path, "w", encoding="utf-8") as f:
                json.dump(full_payload, f, ensure_ascii=False, indent=2, default=str)

        logger.info(
            "data.json généré : %s (%d buckets, index=%s)",
            output_path, len(buckets), ",".join(indices),
        )
        return output_path