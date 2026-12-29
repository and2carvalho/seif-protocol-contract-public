"""Pinned protocol-constants parity (s230 Q3).

Validates ``tests/fixtures/seif-protocol-constants.json`` against the mathematical
definitions of the protocol kernel H(s) = 9 / (s^2 + 3s + 6), so the pin cannot
silently drift from its foundation. Self-contained — does NOT import the engine or
the genesis (per the corpus contract: validators stand alone).
"""

import json
import math
from pathlib import Path

_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "seif-protocol-constants.json"


def _load() -> dict:
    return json.loads(_FIXTURE.read_text(encoding="utf-8"))["constants"]


def test_protocol_and_shape():
    doc = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    assert doc["protocol"] == "SEIF-CONSTANTS-v1"
    assert isinstance(doc["constants"], dict) and doc["constants"]


def test_transfer_function_kernel():
    c = _load()
    # H(s) = 9 / (s^2 + 3s + 6)
    assert c["TF_NUMERATOR"] == 9
    assert c["TF_DAMPING_COEFF"] == 3
    assert c["TF_NATURAL_FREQ_SQ"] == 6
    assert math.isclose(c["TF_OMEGA_N"], math.sqrt(6))
    assert math.isclose(c["TF_ZETA"], 3 / (2 * math.sqrt(6)))  # sqrt(6)/4
    assert math.isclose(c["TF_ZETA_SQUARED"], 3 / 8)
    assert math.isclose(c["TF_DC_GAIN"], 1.5)
    assert math.isclose(c["TF_PEAK_RATIO"], 0.5)  # f_peak = f_n / 2 (exact)


def test_resonance_threshold_is_zeta_not_phi():
    c = _load()
    assert math.isclose(c["RESONANCE_THRESHOLD"], c["TF_ZETA"])
    assert math.isclose(c["RESONANCE_THRESHOLD"], math.sqrt(6) / 4)
    # threshold is grounded in H(s), NOT the (coincidental, ~0.916% off) golden ratio
    assert not math.isclose(c["RESONANCE_THRESHOLD"], c["PHI_INVERSE"], rel_tol=1e-3)


def test_phi_frequencies_and_floor():
    c = _load()
    assert math.isclose(c["PHI"], (1 + math.sqrt(5)) / 2)
    assert math.isclose(c["PHI_INVERSE"], 1 / c["PHI"])
    assert c["FREQ_TESLA"] == 432.0
    assert c["FREQ_GIZA"] == 438.0
    assert math.isclose(c["GIZA_OFFSET"], 6.0)
    assert c["TF_SMIN"] == 6


def test_session_enums_present():
    c = _load()
    assert c["SESSION_PROTOCOL_V2"] == "SEIF-SESSION-v2"
    assert c["ROLE_WRITER"] == "writer"
