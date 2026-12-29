"""Candidate field measures: corpus 058 recomputed by an independent minimal implementation.

The corpus is outside the conformance baseline. This test needs no network and no
NumPy or SciPy: the exact vectors are recomputed in pure Python with algorithms
that differ from the ones that produced them (a gift-wrapping hull, a pairwise
sunflower check, a from-scratch recomputation for every incremental step), and the
statistical vectors are recomputed with a small seeded Monte Carlo of Python's own
generator, compared by standard errors as the profile says.
"""

from __future__ import annotations

import json
import math
import random
import re
from itertools import combinations
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORPUS = json.loads((ROOT / "corpus/058-field-measures.json").read_text(encoding="utf-8"))
VECTORS = CORPUS["vectors"]
BY_ID = {v["id"]: v for v in VECTORS}
SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
MAX_COORDINATE = 1e150
K = 5  # standard errors


class Refused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


# --------------------------------------------------------------------------- independent implementation


def number(x):
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        raise Refused("FIELD_INPUT_INVALID")
    if not math.isfinite(x):
        raise Refused("FIELD_NOT_FINITE")
    if abs(x) > MAX_COORDINATE:
        raise Refused("FIELD_COORDINATE_RANGE")
    return float(x)


def point_set(points):
    if not points:
        raise Refused("FIELD_POINTS_EMPTY")
    dim = len(points[0])
    out = []
    for p in points:
        if len(p) != dim:
            raise Refused("FIELD_DIMENSION_MISMATCH")
        out.append(tuple(number(c) for c in p))
    return dim, sorted(set(out))  # -0.0 == 0.0, so one coordinate


def dist(a, b):
    return math.sqrt(sum((x - y) * (x - y) for x, y in zip(a, b)))


def gift_wrap(points):
    """Hull vertices of distinct planar points by Jarvis march (collinear points dropped)."""
    if len(points) <= 2:
        return list(points)
    start = min(points)
    hull, current = [], start
    while True:
        hull.append(current)
        candidate = None
        for p in points:
            if p == current:
                continue
            if candidate is None:
                candidate = p
                continue
            cross = (candidate[0] - current[0]) * (p[1] - current[1]) - (candidate[1] - current[1]) * (
                p[0] - current[0]
            )
            far = dist(current, p) > dist(current, candidate)
            if cross < 0 or (cross == 0 and far):
                candidate = p
        current = candidate
        if current == start:
            return hull


def planar_width(points):
    """(mean width, hull vertex count) of a list of planar points."""
    _, pts = point_set(points)
    hull = gift_wrap(pts)
    if len(hull) == 1:
        return 0.0, 1
    perimeter = sum(dist(hull[i], hull[(i + 1) % len(hull)]) for i in range(len(hull)))
    return perimeter / 2.0, len(hull)


def ruler(inp):
    if "a" in inp:
        a, b = inp["a"], inp["b"]
        if len(a) != len(b):
            raise Refused("FIELD_DIMENSION_MISMATCH")
        a, b = [number(c) for c in a], [number(c) for c in b]
        return {"distance": dist(a, b), "dimension": len(a)}
    dim, pts = point_set(inp["points"])
    diameter = max((dist(p, q) for p, q in combinations(pts, 2)), default=0.0)
    return {"diameter": diameter, "dimension": dim, "points": len(inp["points"]), "unique_points": len(pts)}


def mean_width_exact(inp):
    dim, pts = point_set(inp["points"])
    if dim == 1:
        # On the line the mean width is exact: max - min.
        return {
            "mean_width": pts[-1][0] - pts[0][0],
            "dimension": 1,
            "points": len(inp["points"]),
            "unique_points": len(pts),
            "exactness": "exact",
        }
    assert dim == 2, "statistical vectors are checked elsewhere"
    width, vertices = planar_width(inp["points"])
    return {
        "mean_width": width,
        "dimension": 2,
        "points": len(inp["points"]),
        "unique_points": len(pts),
        "hull": {"hull_vertices": vertices, "perimeter": 0.0 if vertices == 1 else 2 * width},
    }


def incremental(inp):
    dim, _ = point_set(inp["initial"])
    if dim != 2:
        raise Refused("FIELD_DIMENSION_UNSUPPORTED")
    current = [tuple(p) for p in inp["initial"]]
    initial, _ = planar_width(current)
    steps, before = [], initial
    for i, batch in enumerate(inp["additions"]):
        current = current + [tuple(p) for p in batch]
        after, _ = planar_width(current)  # recomputed from scratch at every step
        steps.append({"index": i, "added": len(batch), "before": before, "after": after, "delta": after - before})
        before = after
    return {"dimension": 2, "initial": initial, "steps": steps, "total": before - initial}


def sunflower(inp):
    family = [frozenset(s) for s in inp["sets"]]
    candidate = inp.get("core")
    if len(family) < 2:
        return {"is_sunflower": False, "core": None, "reason": "FAMILY_TOO_SMALL", "sets": len(family)}
    core = frozenset(candidate) if candidate is not None else frozenset.intersection(*family)
    out = {"core": sorted(core), "sets": len(family)}
    for element in sorted(core):
        for i, s in enumerate(family):
            if element not in s:
                return {**out, "is_sunflower": False, "reason": "CORE_NOT_COMMON",
                        "witness": {"element": element, "sets": [i]}}
    petals = [s - core for s in family]
    clashes = sorted({e for p, q in combinations(petals, 2) for e in p & q})
    if clashes:
        holders = [i for i, s in enumerate(family) if clashes[0] in s]
        return {**out, "is_sunflower": False, "reason": "PETALS_OVERLAP",
                "witness": {"element": clashes[0], "sets": holders[:2]}}
    return {**out, "is_sunflower": True, "reason": "SUNFLOWER", "petal_sizes": [len(p) for p in petals]}


def check_position(p):
    if len(p) != 2 or any(isinstance(c, bool) or not isinstance(c, (int, float)) or not math.isfinite(c)
                          or abs(c) > 100 for c in p):
        raise Refused("FIELD_POSITION_RANGE")


def score(actor, agent, loc, gravity, magnetism):
    for p in (actor, agent, loc):
        check_position(p)
    for w in (gravity, magnetism):
        if w is None or not (0 <= w <= 100):
            raise Refused("FIELD_WEIGHT_RANGE")
    d_actor = math.hypot(loc[0] - actor[0], loc[1] - actor[1])
    d_agent = math.hypot(loc[0] - agent[0], loc[1] - agent[1])
    return round(gravity / (1 + d_actor) + magnetism / (1 + d_agent), 12)


def affinity(inp):
    actor, agent = inp["actor"], inp["agent"]
    if "location" in inp:
        return {"score": score(actor, agent, inp["location"], inp.get("gravity"), inp.get("magnetism"))}
    located, unlocated = [], []
    for i, item in enumerate(inp["items"]):
        if "position" not in item:
            unlocated.append(item["id"])
        else:
            located.append((i, item["id"], score(actor, agent, item["position"], item.get("gravity"),
                                                 item.get("magnetism"))))
    located.sort(key=lambda t: (-t[2], t[0]))
    return {"ranking": {"ranked": [{"id": name, "rank": r + 1, "score": s} for r, (_, name, s) in enumerate(located)],
                        "unlocated": unlocated}}


def compute(vector):
    inp = vector["input"]
    measure = vector["measure"]
    if measure == "ruler":
        return ruler(inp)
    if measure == "mean_width":
        return mean_width_exact(inp)
    if measure == "incremental_cost":
        return incremental(inp)
    if measure == "sunflower":
        return sunflower(inp)
    if measure == "affinity":
        return affinity(inp)
    raise AssertionError(measure)


def assert_subset(want, got, tol, path="expected"):
    if isinstance(want, dict):
        assert isinstance(got, dict), path
        for key, value in want.items():
            assert key in got, f"{path}.{key} missing"
            assert_subset(value, got[key], tol, f"{path}.{key}")
    elif isinstance(want, list):
        assert isinstance(got, list) and len(got) == len(want), f"{path}: {got} vs {want}"
        for i, (w, g) in enumerate(zip(want, got)):
            assert_subset(w, g, tol, f"{path}[{i}]")
    elif isinstance(want, float) or (isinstance(want, int) and not isinstance(want, bool)
                                     and isinstance(got, float)):
        assert isinstance(got, (int, float)) and not isinstance(got, bool), path
        absolute, relative = tol.get("absolute", 0.0), tol.get("relative", 0.0)
        assert abs(got - want) <= absolute + relative * abs(want), f"{path}: {got} vs {want}"
    else:
        assert got == want, f"{path}: {got!r} vs {want!r}"


# --------------------------------------------------------------------------- the corpus itself


def test_header_and_source_are_pinned():
    assert CORPUS["protocol"] == "SEIF-FIELD-MEASURES-v1"
    assert CORPUS["name"] == "058-field-measures"
    assert CORPUS["status"] == "candidate"
    assert CORPUS["outside_conformance_baseline"] is True
    source = CORPUS["source"]
    assert COMMIT.match(source["laboratory_commit"])
    assert COMMIT.match(source["geometry_py_last_change_commit"])
    assert SHA256.match(source["geometry_py_sha256"])
    assert SHA256.match(source["laboratory_vectors"]["sha256"])
    assert source["path"] == "src/legal_lab/research/geometry.py"


def test_every_vector_names_its_source_and_exactness():
    ids = [v["id"] for v in VECTORS]
    assert len(ids) == len(set(ids))
    for vector in VECTORS:
        src = vector["source"]
        assert src["laboratory_commit"] == CORPUS["source"]["laboratory_commit"], vector["id"]
        assert src["geometry_py_sha256"] == CORPUS["source"]["geometry_py_sha256"], vector["id"]
        assert src["exactness"] in ("exact", "statistical"), vector["id"]
        assert vector["lab_function"] and vector["note"], vector["id"]
        assert (src["exactness"] == "statistical") == ("reference" in vector), vector["id"]
        relation = vector.get("relation")
        if relation:
            assert relation["kind"] in ("invariant", "scaled")
            assert relation.get("to", relation.get("of")) in BY_ID


def test_the_corpus_covers_the_request_of_the_laboratory_issue():
    ids = set(BY_ID)
    required = {
        # ruler: singleton, duplicates, collinear
        "ruler-singleton", "ruler-duplicates", "ruler-collinear",
        # planar mean width: segment, singleton, interior points, rotated, translated, scaled
        # mean width on the line is exact: segment, singleton, duplicates
        "mw-1d-segment", "mw-1d-singleton", "mw-1d-all-duplicates", "mw-1d-interior-duplicates",
        "mw-segment", "mw-singleton", "mw-square-interior", "mw-rotated", "mw-translated", "mw-scaled",
        # sunflower: positive, the triangular negative, edge cases (empty core, repeated sets)
        "sf-shared-core", "sf-triangular-negative", "sf-empty-core", "sf-repeated-sets",
        # incremental cost, in order
        "inc-interior-exterior-duplicate-empty", "inc-from-singleton",
        # statistical contract
        "mc-segment-d3", "mc-segment-d8",
    }
    assert required <= ids, sorted(required - ids)
    measures = {v["measure"] for v in VECTORS}
    assert measures == {"ruler", "mean_width", "incremental_cost", "sunflower", "affinity"}
    statistical = [v for v in VECTORS if v["source"]["exactness"] == "statistical"]
    assert len(statistical) >= 8 and len(VECTORS) - len(statistical) >= 60


# --------------------------------------------------------------------------- exact vectors


EXACT = [v for v in VECTORS if v["source"]["exactness"] == "exact"]


@pytest.mark.parametrize("vector", EXACT, ids=[v["id"] for v in EXACT])
def test_exact_vector_is_recomputed_independently(vector):
    expected = vector["expected"]
    if "error" in expected:
        with pytest.raises(Refused) as caught:
            compute(vector)
        assert caught.value.code == expected["error"]
        return
    assert_subset(expected, compute(vector), vector["tolerance"])


def test_relations_between_exact_vectors_hold():
    value = {v["id"]: compute(v)["mean_width"] for v in EXACT if v["measure"] == "mean_width"}
    seen = 0
    for vector in EXACT:
        relation = vector.get("relation")
        if not relation:
            continue
        seen += 1
        tol = vector["tolerance"]
        if relation["kind"] == "invariant":
            want = value[relation["to"]]
        else:
            want = relation["factor"] * value[relation["of"]]
        assert abs(value[vector["id"]] - want) <= tol["absolute"] + tol["relative"] * abs(want), vector["id"]
    assert seen >= 5


def test_mean_width_on_the_line_is_exact_and_never_an_estimate():
    on_the_line = [v for v in VECTORS if v["measure"] == "mean_width" and v["id"].startswith("mw-1d-")]
    assert len(on_the_line) >= 8
    for vector in on_the_line:
        assert vector["source"]["exactness"] == "exact", vector["id"]
        assert "reference" not in vector, vector["id"]
        expected = vector["expected"]
        assert expected["dimension"] == 1 and expected["exactness"] == "exact", vector["id"]
        coords = [p[0] for p in vector["input"]["points"]]
        # max - min, and the largest pairwise distance of the set, two ways to the same number
        assert expected["mean_width"] == max(coords) - min(coords), vector["id"]
        assert expected["mean_width"] == max(abs(a - b) for a in coords for b in coords), vector["id"]
    # a single distinct point, repeated or not, has no width
    for vector in on_the_line:
        if len(set(p[0] for p in vector["input"]["points"])) == 1:
            assert vector["expected"]["mean_width"] == 0.0, vector["id"]
    # no Monte Carlo vector sits below dimension 3
    for vector in VECTORS:
        if vector["source"]["exactness"] == "statistical":
            assert len(vector["input"]["points"][0]) >= 3, vector["id"]


def test_planar_bounds_hold_on_the_mean_width_vectors():
    for vector in EXACT:
        if vector["measure"] != "mean_width" or "error" in vector["expected"]:
            continue
        diameter = ruler({"points": vector["input"]["points"]})["diameter"]
        width = vector["expected"]["mean_width"]
        assert diameter * (1 - 1e-12) <= width <= diameter * math.pi / 2 * (1 + 1e-12), vector["id"]


def test_incremental_steps_are_nonnegative_and_telescope():
    for vector in EXACT:
        if vector["measure"] != "incremental_cost" or "error" in vector["expected"]:
            continue
        exp = vector["expected"]
        previous = exp["initial"]
        for step in exp["steps"]:
            assert step["before"] == previous and step["delta"] >= -1e-12
            previous = step["after"]
        assert abs(exp["total"] - (previous - exp["initial"])) <= 1e-12


def test_ranking_vectors_hold_every_id_once():
    for vector in EXACT:
        inp = vector["input"]
        if vector["measure"] != "affinity" or "items" not in inp:
            continue
        ranking = vector["expected"]["ranking"]
        ids = [r["id"] for r in ranking["ranked"]] + ranking["unlocated"]
        assert sorted(ids) == sorted(item["id"] for item in inp["items"])
        scores = [r["score"] for r in ranking["ranked"]]
        assert scores == sorted(scores, reverse=True)


# --------------------------------------------------------------------------- statistical vectors


STATISTICAL = [v for v in VECTORS if v["source"]["exactness"] == "statistical"]


def mc_estimate(points, samples, seed):
    """sqrt(2π)·E[max <g, x>] with Python's generator: the independent estimator."""
    rng = random.Random(seed)
    dim = len(points[0])
    scale = math.sqrt(2 * math.pi)
    n, mean, m2 = 0, 0.0, 0.0
    for _ in range(samples):
        g = [rng.gauss(0.0, 1.0) for _ in range(dim)]
        value = scale * max(sum(a * b for a, b in zip(g, p)) for p in points)
        n += 1
        delta = value - mean
        mean += delta / n
        m2 += delta * (value - mean)
    return mean, math.sqrt(m2 / (n - 1)) / math.sqrt(n)


@pytest.mark.parametrize("vector", STATISTICAL, ids=[v["id"] for v in STATISTICAL])
def test_statistical_vector_contract(vector):
    ref, tol = vector["reference"], vector["tolerance"]
    assert tol["standard_errors"] == K
    assert vector["input"]["samples"] == ref["samples"] and vector["input"]["seed"] == ref["seed"]
    assert vector["input"]["points"] and ref["samples"] >= 2 and isinstance(ref["seed"], int)
    # the recorded laboratory estimate agrees with the analytic value, within its own standard error
    analytic = ref["analytic_value"]
    if analytic is not None:
        assert vector["expected"]["mean_width"] == analytic
        assert abs(ref["laboratory_estimate"] - analytic) <= K * ref["laboratory_standard_error"]
    # an independent estimator with a small sample agrees by the profile's rule
    points = vector["input"]["points"]
    samples = min(ref["samples"], 20000)
    estimate, se = mc_estimate(points, samples, ref["seed"])
    assert se > 0
    if analytic is not None:
        assert abs(estimate - analytic) <= K * se, (estimate, analytic, se)
    assert abs(estimate - ref["laboratory_estimate"]) <= K * math.hypot(se, ref["laboratory_standard_error"])


def test_closed_forms_of_the_statistical_vectors():
    def cube(d):
        return {tuple(float((k >> j) & 1) for j in range(d)) for k in range(2 ** d)}

    assert BY_ID["mc-unit-cube-d3"]["reference"]["analytic_value"] == 3.0
    assert BY_ID["mc-unit-cube-d5"]["reference"]["analytic_value"] == 5.0
    assert {tuple(p) for p in BY_ID["mc-unit-cube-d3"]["input"]["points"]} == cube(3)
    # a segment: the analytic value is its length, in any dimension
    for vid in ("mc-segment-d3", "mc-segment-d8"):
        a, b = BY_ID[vid]["input"]["points"]
        assert BY_ID[vid]["reference"]["analytic_value"] == pytest.approx(dist(a, b), abs=1e-15)
    # the standard simplex: sqrt(2π) times the mean of the maximum of four standard normals
    assert BY_ID["mc-simplex-d4"]["reference"]["analytic_value"] == pytest.approx(
        math.sqrt(2 * math.pi) * 1.0293753730039641, rel=1e-15)
    # the statistical relations are consistent with the recorded analytic values
    for vector in STATISTICAL:
        relation = vector.get("relation")
        if not relation:
            continue
        mine = vector["reference"]["analytic_value"]
        if relation["kind"] == "invariant":
            assert mine == BY_ID[relation["to"]]["reference"]["analytic_value"]
        else:
            assert mine == relation["factor"] * BY_ID[relation["of"]]["reference"]["analytic_value"]
