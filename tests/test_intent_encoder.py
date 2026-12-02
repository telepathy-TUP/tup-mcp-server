"""
Unit tests for the Reference Intent Encoder.
Tests determinism, normalization, cosine similarity, and edge cases.
"""

import pytest
import numpy as np
from tup_mcp_server.intent_encoder import ReferenceIntentEncoder, get_encoder


def test_encoder_singleton():
    enc = get_encoder()
    assert isinstance(enc, ReferenceIntentEncoder)


def test_encode_determinism():
    enc = get_encoder()
    v1 = enc.encode("hello world", dimensions=32)
    v2 = enc.encode("hello world", dimensions=32)
    assert v1 == v2, "Same input must produce same output"


def test_encode_different_inputs():
    enc = get_encoder()
    v1 = enc.encode("ALIGN", dimensions=32)
    v2 = enc.encode("SUMMARIZE", dimensions=32)
    assert v1 != v2, "Different inputs must produce different vectors"


def test_encode_normalization():
    enc = get_encoder()
    vec = enc.encode("test normalization", dimensions=64)
    norm = np.linalg.norm(vec)
    assert abs(norm - 1.0) < 1e-6, f"Vector should be unit length, got norm={norm}"


def test_encode_dimensions():
    enc = get_encoder()
    for dim in [1, 8, 32, 64, 128, 256]:
        vec = enc.encode("test dimensions", dimensions=dim)
        assert len(vec) == dim


def test_encode_empty_raises():
    enc = get_encoder()
    with pytest.raises(ValueError, match="empty"):
        enc.encode("", dimensions=32)
    with pytest.raises(ValueError, match="empty"):
        enc.encode("   ", dimensions=32)


def test_encode_invalid_dimensions():
    enc = get_encoder()
    with pytest.raises(ValueError, match="Dimensions"):
        enc.encode("test", dimensions=0)
    with pytest.raises(ValueError, match="Dimensions"):
        enc.encode("test", dimensions=5000)


def test_cosine_similarity_identical():
    enc = get_encoder()
    vec = enc.encode("identical test", dimensions=32)
    sim = enc.cosine_similarity(vec, vec)
    assert abs(sim - 1.0) < 1e-6


def test_cosine_similarity_different():
    enc = get_encoder()
    v1 = enc.encode("ALIGN", dimensions=32)
    v2 = enc.encode("SUMMARIZE", dimensions=32)
    sim = enc.cosine_similarity(v1, v2)
    assert -1.0 <= sim <= 1.0


def test_cosine_similarity_zero_vector():
    enc = get_encoder()
    vec = enc.encode("test", dimensions=8)
    zero = [0.0] * 8
    sim = enc.cosine_similarity(vec, zero)
    assert sim == 0.0


def test_match_closest_operation():
    enc = get_encoder()
    ops = ["ALIGN", "SUMMARIZE", "TRANSLATE", "REVIEW"]
    best, score = enc.match_closest_operation("ALIGN", ops, dimensions=32)
    assert best == "ALIGN"
    assert abs(score - 1.0) < 1e-6, "Exact match should have similarity ~1.0"


def test_match_closest_operation_empty_raises():
    enc = get_encoder()
    with pytest.raises(ValueError):
        enc.match_closest_operation("test", [], dimensions=32)
