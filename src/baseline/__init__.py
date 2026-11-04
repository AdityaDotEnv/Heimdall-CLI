"""Rule-based SOC baseline used as the comparison arm for evaluation (TG#4).

This package exists to be *beaten fairly*. Every claim Heimdall makes about
alert reduction, detection speed or analyst effort is only meaningful against
something, and the honest something is what a competent team actually runs
today: severity thresholds, a handful of static rules, a threat-intel feed,
and a playbook where a human approves every action.

Nothing here imports the detection or reasoning layers. The baseline must not
accidentally benefit from the system it is the control for.
"""

from src.baseline.rules import (
    BASELINE_RULES,
    BaselineConfig,
    BaselineVerdict,
    RuleBaseline,
    RuleDefinition,
)

__all__ = [
    "BASELINE_RULES",
    "BaselineConfig",
    "BaselineVerdict",
    "RuleBaseline",
    "RuleDefinition",
]
