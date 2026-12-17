"""Pure-Python traffic anomaly detection (Z-score and Isolation Forest).

The module is deterministic and side-effect free so it can be unit-tested with
synthetic samples. Features are extracted from ``network.sample`` payloads:

* ``bytes_sent_delta`` — bytes sent since the previous sample
* ``bytes_recv_delta`` — bytes received since the previous sample
* ``total_conns`` — number of open ``inet`` connections
* ``listening_ports`` — number of listening TCP/UDP ports

Three methods are supported:

* ``zscore``: maximum absolute per-feature Z-score against the baseline
  (population mean/std; a constant feature uses a standard deviation of 1.0 so
  that the score stays finite).
* ``isolation_forest``: a small pure-Python Isolation Forest trained on the
  baseline (seeded, ``n_estimators`` trees, sub-sampling ``min(64, n)``).
* ``hybrid``: both detectors; its score is expressed on the Z-score scale so a
  single threshold applies (Isolation Forest scores are rescaled so the IF
  threshold maps exactly to the Z-score threshold).
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

FEATURE_NAMES = (
    "bytes_sent_delta",
    "bytes_recv_delta",
    "total_conns",
    "listening_ports",
)
FeatureVector = dict[str, float]

METHODS = ("zscore", "isolation_forest", "hybrid")
IF_SCORE_THRESHOLD = 0.60
IF_SEED = 42
IF_TREES = 50
IF_MAX_SAMPLES = 64
_EULER_GAMMA = 0.5772156649015329
_STD_EPSILON = 1e-9


@dataclass(frozen=True)
class AnomalyResult:
    """Outcome of scoring one sample against a baseline."""

    is_anomaly: bool
    score: float
    method: str
    reasons: list[str] = field(default_factory=list)


def _as_number(value: Any, default: float = 0.0) -> float:
    """Coerce a payload value to a finite non-negative float."""
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return max(0.0, number)


def extract_features(payload: Mapping[str, Any] | None) -> FeatureVector:
    """Extract the numeric feature vector from a ``network.sample`` payload."""
    data = payload or {}
    ports = data.get("listening_ports")
    if isinstance(ports, (list, tuple, set, frozenset)):
        port_count = float(len(ports))
    else:
        port_count = _as_number(ports)
    return {
        "bytes_sent_delta": _as_number(data.get("bytes_sent_delta")),
        "bytes_recv_delta": _as_number(data.get("bytes_recv_delta")),
        "total_conns": _as_number(data.get("total_conns")),
        "listening_ports": port_count,
    }


def _vector(row: Mapping[str, Any]) -> list[float]:
    """Return a row ordered by :data:`FEATURE_NAMES` as a plain list."""
    features = extract_features(row)
    return [float(features[name]) for name in FEATURE_NAMES]


def zscore_detect(
    sample: Mapping[str, Any],
    baseline: Sequence[Mapping[str, Any]],
    *,
    threshold: float = 3.5,
) -> AnomalyResult:
    """Score ``sample`` with the maximum absolute Z-score across features."""
    if not baseline:
        raise ValueError("baseline must contain at least one sample")
    point = extract_features(sample)
    rows = [extract_features(row) for row in baseline]
    count = len(rows)
    reasons: list[str] = []
    max_z = 0.0
    for name in FEATURE_NAMES:
        values = [row[name] for row in rows]
        mean = sum(values) / count
        variance = sum((value - mean) ** 2 for value in values) / count
        std = math.sqrt(variance)
        denominator = std if std > _STD_EPSILON else 1.0
        value = point[name]
        z = abs(value - mean) / denominator
        if z > max_z:
            max_z = z
        if z > threshold:
            direction = "above" if value > mean else "below"
            reasons.append(
                f"{name}: {value:g} vs baseline mean {mean:.2f} (z={z:.2f}, {direction})"
            )
    return AnomalyResult(
        is_anomaly=max_z > threshold,
        score=round(max_z, 6),
        method="zscore",
        reasons=reasons,
    )


def _average_path_length(size: int) -> float:
    """Expected path length of an unsuccessful BST search (``c(n)``)."""
    if size <= 1:
        return 0.0
    if size == 2:
        return 1.0
    harmonic = math.log(size - 1) + _EULER_GAMMA
    return 2.0 * harmonic - 2.0 * (size - 1) / size


class _IFNode:
    """Node of an isolation tree (a leaf when ``feature`` is ``None``)."""

    __slots__ = ("feature", "threshold", "left", "right", "size")

    def __init__(
        self,
        *,
        size: int,
        feature: int | None = None,
        threshold: float = 0.0,
        left: _IFNode | None = None,
        right: _IFNode | None = None,
    ) -> None:
        self.size = size
        self.feature = feature
        self.threshold = threshold
        self.left = left
        self.right = right


def _build_tree(
    rows: list[list[float]],
    depth: int,
    max_depth: int,
    rng: random.Random,
) -> _IFNode:
    node = _IFNode(size=len(rows))
    if depth >= max_depth or len(rows) <= 1:
        return node
    feature_count = len(FEATURE_NAMES)
    splittable: list[tuple[int, float, float]] = []
    for index in range(feature_count):
        column = [row[index] for row in rows]
        low, high = min(column), max(column)
        if high - low > _STD_EPSILON:
            splittable.append((index, low, high))
    if not splittable:
        return node
    feature, low, high = rng.choice(splittable)
    threshold = rng.uniform(low, high)
    left_rows = [row for row in rows if row[feature] < threshold]
    right_rows = [row for row in rows if row[feature] >= threshold]
    if not left_rows or not right_rows:
        return node
    node.feature = feature
    node.threshold = threshold
    node.left = _build_tree(left_rows, depth + 1, max_depth, rng)
    node.right = _build_tree(right_rows, depth + 1, max_depth, rng)
    return node


def _path_length(node: _IFNode, point: list[float]) -> float:
    depth = 0
    current = node
    while current.feature is not None:
        if point[current.feature] < current.threshold:
            assert current.left is not None
            current = current.left
        else:
            assert current.right is not None
            current = current.right
        depth += 1
    return depth + _average_path_length(current.size)


def iforest_detect(
    sample: Mapping[str, Any],
    baseline: Sequence[Mapping[str, Any]],
    *,
    threshold: float = IF_SCORE_THRESHOLD,
    seed: int = IF_SEED,
    n_estimators: int = IF_TREES,
) -> AnomalyResult:
    """Score ``sample`` with a seeded pure-Python Isolation Forest."""
    if not baseline:
        raise ValueError("baseline must contain at least one sample")
    rows = [_vector(row) for row in baseline]
    rng = random.Random(seed)
    sample_size = min(IF_MAX_SAMPLES, len(rows))
    max_depth = max(1, math.ceil(math.log2(sample_size))) if sample_size > 1 else 1
    trees: list[_IFNode] = []
    for _ in range(max(1, n_estimators)):
        subset = rng.sample(rows, sample_size) if sample_size < len(rows) else list(rows)
        trees.append(_build_tree(subset, 0, max_depth, rng))

    point = _vector(extract_features(sample))
    mean_path = sum(_path_length(tree, point) for tree in trees) / len(trees)
    normalization = _average_path_length(sample_size)
    if normalization <= 0.0:
        score = 0.0
    else:
        score = 2.0 ** (-mean_path / normalization)
    score = round(min(1.0, max(0.0, score)), 6)
    reasons: list[str] = []
    if score > threshold:
        reasons.append(f"isolation_forest score {score:.3f} exceeds {threshold:.2f}")
    return AnomalyResult(
        is_anomaly=score > threshold,
        score=score,
        method="isolation_forest",
        reasons=reasons,
    )


def detect_anomaly(
    sample: Mapping[str, Any],
    baseline: Sequence[Mapping[str, Any]],
    *,
    method: str = "hybrid",
    threshold: float = 3.5,
    if_threshold: float = IF_SCORE_THRESHOLD,
    seed: int = IF_SEED,
) -> AnomalyResult:
    """Run the selected detector (``zscore``, ``isolation_forest`` or ``hybrid``)."""
    normalized = method.strip().lower()
    if normalized == "zscore":
        return zscore_detect(sample, baseline, threshold=threshold)
    if normalized == "isolation_forest":
        return iforest_detect(sample, baseline, threshold=if_threshold, seed=seed)
    if normalized == "hybrid":
        z_result = zscore_detect(sample, baseline, threshold=threshold)
        if_result = iforest_detect(sample, baseline, threshold=if_threshold, seed=seed)
        scale = threshold / if_threshold if if_threshold > 0 else 1.0
        if_equivalent = if_result.score * scale
        score = round(max(z_result.score, if_equivalent), 6)
        reasons = list(z_result.reasons)
        if if_result.is_anomaly:
            reasons.extend(if_result.reasons)
        return AnomalyResult(
            is_anomaly=z_result.is_anomaly or if_result.is_anomaly,
            score=score,
            method="hybrid",
            reasons=reasons,
        )
    raise ValueError(f"unknown anomaly method: {method!r}")


__all__ = [
    "AnomalyResult",
    "FEATURE_NAMES",
    "IF_SCORE_THRESHOLD",
    "METHODS",
    "detect_anomaly",
    "extract_features",
    "iforest_detect",
    "zscore_detect",
]
