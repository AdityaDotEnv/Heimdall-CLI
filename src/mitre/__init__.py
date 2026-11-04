"""MITRE ATT&CK mapping (issue #120, TG#5).

    detector class  ─┐
    SIEM tags       ─┼─>  MitreMapping (tactics, techniques, basis, reason)
    rule groups     ─┘

Every mapping states how it was reached. The two ways of having nothing to say
-- benign, and detected-but-unmappable -- are distinct, so an analyst reading
"no techniques" knows whether that means "nothing happened" or "we could not
tell".
"""

from src.mitre.mapping import (
    CICIDS2017_MAPPING,
    KNOWN_TECHNIQUES,
    NSLKDD_MAPPING,
    TACTIC_NAMES,
    TACTIC_ORDER,
    WAZUH_GROUP_MAPPING,
    is_known_technique,
    is_well_formed_technique,
    kill_chain_summary,
    map_detector_class,
    map_wazuh_groups,
    sort_tactics,
    technique_name,
    validate_techniques,
)
from src.models.mitre import MappingBasis, MitreMapping

__all__ = [
    "CICIDS2017_MAPPING",
    "KNOWN_TECHNIQUES",
    "MappingBasis",
    "MitreMapping",
    "NSLKDD_MAPPING",
    "TACTIC_NAMES",
    "TACTIC_ORDER",
    "WAZUH_GROUP_MAPPING",
    "is_known_technique",
    "is_well_formed_technique",
    "kill_chain_summary",
    "map_detector_class",
    "map_wazuh_groups",
    "sort_tactics",
    "technique_name",
    "validate_techniques",
]
