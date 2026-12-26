"""Tests for layercomp composition algebra."""
import pytest

from layercomp import Layer, ThreatModel, ScoreUnit, compose


class TestAdversarialMin:
    def test_zk_stack_returns_min(self):
        layers = [
            Layer("alg", 128, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
            Layer("FRI", 100, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
            Layer("hash", 95, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
            Layer("FS", 128, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
            Layer("impl", 120, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
        ]
        r = compose(layers)
        assert r.operator_used == "min"
        assert r.total == 95
        assert r.layer_that_determined == "hash"

    def test_single_layer(self):
        r = compose([Layer("only", 128)])
        assert r.total == 128
        assert r.operator_used == "min"

    def test_mixed_threat_falls_back_to_min(self):
        layers = [
            Layer("crypto", 128, threat_model=ThreatModel.ADVERSARIAL),
            Layer("shield", 40, unit=ScoreUnit.DB, threat_model=ThreatModel.PASSIVE),
        ]
        r = compose(layers)
        assert r.operator_used == "min"
        assert r.total == 40
        assert any("mixed threat models" in w for w in r.warnings)


class TestPassiveSumInDB:
    def test_em_shielding_stack_returns_sum(self):
        layers = [
            Layer("ns", 20, ScoreUnit.DB, ThreatModel.PASSIVE, independent=True),
            Layer("cgroup", 15, ScoreUnit.DB, ThreatModel.PASSIVE, independent=True),
            Layer("seccomp", 25, ScoreUnit.DB, ThreatModel.PASSIVE, independent=True),
            Layer("net", 30, ScoreUnit.DB, ThreatModel.PASSIVE, independent=True),
        ]
        r = compose(layers)
        assert r.operator_used == "sum-in-dB"
        assert r.total == 90  # 20+15+25+30
        assert r.layer_that_determined is None

    def test_passive_dependent_downgrades_to_min(self):
        layers = [
            Layer("l1", 20, ScoreUnit.DB, ThreatModel.PASSIVE, independent=False),
            Layer("l2", 15, ScoreUnit.DB, ThreatModel.PASSIVE, independent=True),
        ]
        r = compose(layers)
        assert r.operator_used == "min"
        assert r.total == 15
        assert any("dependent" in w for w in r.warnings)


class TestConsensusMax:
    def test_bft_stack_returns_max(self):
        layers = [
            Layer("node1", 100, threat_model=ThreatModel.CONSENSUS),
            Layer("node2", 90, threat_model=ThreatModel.CONSENSUS),
            Layer("node3", 110, threat_model=ThreatModel.CONSENSUS),
        ]
        r = compose(layers)
        assert r.operator_used == "max"
        assert r.total == 110
        assert r.layer_that_determined == "node3"


class TestRealWorldContradiction:
    """Test the exact contradiction that motivated layercomp:
    - Junior's PLONK Manifest says min for defense-in-depth
    - Junior's Faraday-Digital Report says sum-in-dB
    Both cannot be right for the same threat model.
    """

    def test_zk_manifest_correct_min(self):
        """PLONK/Poseidon2 λ_efetiva = min{...}"""
        layers = [
            Layer("lambda_alg", 128, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
            Layer("lambda_FRI", 100, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
            Layer("lambda_hash", 95, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
        ]
        r = compose(layers)
        assert r.total == 95
        assert r.operator_used == "min"

    def test_container_adversarial_should_be_min_not_sum(self):
        """Corrects the Faraday-Digital error: container escape is adversarial, not passive."""
        layers = [
            Layer("ns", 20, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
            Layer("seccomp", 15, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
            Layer("cap", 25, ScoreUnit.BITS, ThreatModel.ADVERSARIAL),
        ]
        r = compose(layers)
        # This is 15, NOT 60 as sum-dB would suggest
        assert r.total == 15
        assert r.operator_used == "min"


class TestValidation:
    def test_empty_stack_raises(self):
        with pytest.raises(ValueError):
            compose([])

    def test_mixed_units_warns(self):
        layers = [
            Layer("bits", 128, ScoreUnit.BITS),
            Layer("dB", 40, ScoreUnit.DB),
        ]
        r = compose(layers)
        assert any("mixed units" in w for w in r.warnings)
