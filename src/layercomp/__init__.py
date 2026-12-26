"""layercomp — algebraic composition of defense-in-depth layers.

Resolves the min-vs-sum-dB tension observed across security frameworks:
- ZK/cryptography → min (weakest-link adversarial model)
- EM shielding → sum-in-dB (passive independent attenuation)
- Consensus systems → max (honest-majority)

The correct operator depends on (threat_model, independence, correlation)
of each layer stack. Default is min (most conservative).
"""

from .composition import (
    Layer,
    ThreatModel,
    ScoreUnit,
    CompositionResult,
    compose,
)

__version__ = "0.1.0"
__all__ = [
    "Layer",
    "ThreatModel",
    "ScoreUnit",
    "CompositionResult",
    "compose",
    "__version__",
]
