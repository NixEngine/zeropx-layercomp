"""Core composition algebra."""
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Dict, Any


class ThreatModel(Enum):
    ADVERSARIAL = "adversarial"  # attacker chooses weakest link (crypto, security bounds)
    PASSIVE = "passive"          # random noise/leakage, all layers filter (EM shielding, statistical isolation)
    CONSENSUS = "consensus"      # need majority to fail (BFT, multi-sig, honest-majority)


class ScoreUnit(Enum):
    BITS = "bits"        # cryptographic bit-security
    DB = "dB"            # decibels (10*log10 or 20*log10 of ratio)
    LINEAR = "linear"    # linear probability, factor, or dimensionless ratio
    ORDINAL = "ordinal"  # relative rank only, no arithmetic guaranteed


@dataclass
class Layer:
    name: str
    score: float
    unit: ScoreUnit = ScoreUnit.BITS
    threat_model: ThreatModel = ThreatModel.ADVERSARIAL
    independent: bool = True
    notes: Optional[str] = None

    def __post_init__(self):
        if not isinstance(self.unit, ScoreUnit):
            self.unit = ScoreUnit(self.unit)
        if not isinstance(self.threat_model, ThreatModel):
            self.threat_model = ThreatModel(self.threat_model)


@dataclass
class CompositionResult:
    total: float
    unit: ScoreUnit
    operator_used: str
    layer_that_determined: Optional[str]
    per_layer: Dict[str, Dict[str, Any]]
    warnings: List[str] = field(default_factory=list)
    rationale: str = ""


def compose(layers: List[Layer], target_unit: Optional[ScoreUnit] = None) -> CompositionResult:
    """Compose defense layers into a single bound using the correct operator.

    Decision tree:
    - If any threat model is ADVERSARIAL, or mixed models → use min (most conservative)
    - If all layers PASSIVE and all independent → use sum-in-dB (equivalent to product in linear)
    - If all layers CONSENSUS → use max
    - If dependent layers with passive/consensus model → downgrade to min with warning
    """
    if not layers:
        raise ValueError("no layers provided")

    warnings: List[str] = []
    threat_models = set(l.threat_model for l in layers)
    units = set(l.unit for l in layers)

    if len(units) > 1:
        warnings.append(
            f"mixed units {[u.value for u in units]} — composition assumes homogeneous units; "
            "convert layers to a single unit before composition or interpret result cautiously"
        )

    if target_unit is None:
        target_unit = layers[0].unit

    # Determine operator
    if ThreatModel.ADVERSARIAL in threat_models:
        primary = ThreatModel.ADVERSARIAL
        if len(threat_models) > 1:
            warnings.append(
                f"mixed threat models {[t.value for t in threat_models]} — falling back to adversarial (min)"
            )
    elif threat_models == {ThreatModel.CONSENSUS}:
        primary = ThreatModel.CONSENSUS
    elif threat_models == {ThreatModel.PASSIVE}:
        all_indep = all(l.independent for l in layers)
        if not all_indep:
            warnings.append(
                "passive threat model with dependent layers — additive composition unsafe; "
                "falling back to min"
            )
            primary = ThreatModel.ADVERSARIAL
        else:
            primary = ThreatModel.PASSIVE
    else:
        primary = ThreatModel.ADVERSARIAL

    # Apply operator
    if primary == ThreatModel.ADVERSARIAL:
        operator = "min"
        determining = min(layers, key=lambda l: l.score)
        total = determining.score
        det_name = determining.name
        rationale = (
            "adversarial threat model — attacker selects weakest layer. "
            "Composition is the minimum score across layers."
        )
    elif primary == ThreatModel.PASSIVE:
        if target_unit == ScoreUnit.DB:
            operator = "sum-in-dB"
            total = sum(l.score for l in layers)
        else:
            operator = "sum-in-dB (raw)"
            total = sum(l.score for l in layers)
            warnings.append(
                f"passive composition on non-dB unit ({target_unit.value}) is unusual; "
                "consider recasting layers in dB — result reported as raw sum"
            )
        det_name = None
        rationale = (
            "passive threat model with independent layers — attenuations add. "
            "In dB this is sum; in linear it would be product of factors."
        )
    else:  # CONSENSUS
        operator = "max"
        determining = max(layers, key=lambda l: l.score)
        total = determining.score
        det_name = determining.name
        rationale = (
            "consensus / honest-majority model — system fails only when majority fails. "
            "Composition is the maximum score across layers (strongest quorum member)."
        )

    per_layer = {
        l.name: {
            "score": l.score,
            "unit": l.unit.value,
            "threat_model": l.threat_model.value,
            "independent": l.independent,
            "notes": l.notes,
        }
        for l in layers
    }

    return CompositionResult(
        total=total,
        unit=target_unit,
        operator_used=operator,
        layer_that_determined=det_name,
        per_layer=per_layer,
        warnings=warnings,
        rationale=rationale,
    )
