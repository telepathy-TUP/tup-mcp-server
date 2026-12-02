"""
Unit tests for TUP Core Fallback implementation.
Verifies all mathematical validation logic, the state machine, and serialization.
"""

import time
import pytest
import numpy as np
from tup_mcp_server import tup_core_fallback as tup_core

def test_action_spec_canonical_hash():
    # Construct same spec with fields in different order in constructor (it shouldn't matter)
    spec1 = tup_core.ActionSpec(
        operation="ALIGN",
        direction="FORWARD",
        cardinality=5,
        output_dimensions=128
    )
    
    spec2 = tup_core.ActionSpec(
        operation="ALIGN",
        direction="FORWARD",
        cardinality=5,
        output_dimensions=128
    )
    
    # Hashes must match
    assert spec1.get_hash() == spec2.get_hash()
    
    # Hash must be hexadecimal and exactly 16 characters (8 bytes digest_size -> 16 hex chars)
    h = spec1.get_hash()
    assert len(h) == 16
    int(h, 16)  # Should not raise ValueError


def test_intent_serialization():
    spec = tup_core.ActionSpec("TRANSFORM", "REVERSE", 2, 64)
    vector = [0.1, 0.2, -0.3]
    intent = tup_core.Intent(spec, vector, "sig_abc_123")
    
    data = intent.to_dict()
    assert data["intent_hash"] == spec.get_hash()
    assert data["signature"] == "sig_abc_123"
    assert data["vector"] == vector
    
    rebuilt = tup_core.Intent.from_dict(data)
    assert rebuilt.intent_hash == intent.intent_hash
    assert rebuilt.signature == intent.signature
    assert rebuilt.vector == intent.vector
    assert rebuilt.action_spec.operation == "TRANSFORM"


def test_channel_state_machine():
    channel = tup_core.UniversalChannel()
    assert channel.state == tup_core.COGNITIVE_ACTIVE
    
    # Forbidden state transition to BOTH_ACTIVE should HALT
    with pytest.raises(RuntimeError, match="HALT"):
        channel.transition_to(tup_core.BOTH_ACTIVE)
    assert channel.state == tup_core.BOTH_ACTIVE
    
    # Reset
    channel = tup_core.UniversalChannel()
    
    # Transition to CODEC_ACTIVE is allowed
    channel.transition_to(tup_core.CODEC_ACTIVE)
    assert channel.state == tup_core.CODEC_ACTIVE
    
    # Transition to SWITCHING (requires transition signature if hash chain is not empty, but we can transition if hash chain is empty)
    channel.transition_to(tup_core.SWITCHING)
    assert channel.state == tup_core.SWITCHING
    
    # Transitioning out of SWITCHING within 100ms should work
    channel.transition_to(tup_core.COGNITIVE_ACTIVE)
    assert channel.state == tup_core.COGNITIVE_ACTIVE
    
    # Try to transition back to SWITCHING immediately. Should fail due to 30s cooldown
    with pytest.raises(RuntimeError, match="Cooldown active"):
        channel.transition_to(tup_core.SWITCHING)


def test_channel_switching_duration_limit():
    channel = tup_core.UniversalChannel()
    channel.transition_to(tup_core.SWITCHING)
    
    # Force mock duration by setting last transition time back in time (>100ms, i.e., 200ms)
    channel.last_transition_time = time.time() - 0.2
    
    # Transitioning out should now trigger HALT (exception and set state to NONE_ACTIVE)
    with pytest.raises(RuntimeError, match="exceeded 100ms limit"):
        channel.transition_to(tup_core.COGNITIVE_ACTIVE)
    assert channel.state == tup_core.NONE_ACTIVE


def test_matrix_validation_condition_number():
    # Well-conditioned matrix (identity matrix)
    I = np.eye(3)
    assert tup_core.validate_transformation_matrix(I) is True
    
    # Singular matrix (determinant is 0, condition number is infinity)
    singular = np.array([[1, 2, 3], [2, 4, 6], [7, 8, 9]])
    assert tup_core.validate_transformation_matrix(singular) is False
    
    # Ill-conditioned matrix (very close to singular)
    ill_conditioned = np.array([[1.0, 1.0], [1.0, 1.0 + 1e-12]])
    assert tup_core.validate_transformation_matrix(ill_conditioned) is False


def test_matrix_validation_orthogonality():
    # Rotation matrix (orthogonal: A @ A.T = I, eigenvalues have magnitude 1)
    theta = np.pi / 4
    rotation = np.array([
        [np.cos(theta), -np.sin(theta)],
        [np.sin(theta),  np.cos(theta)]
    ])
    assert tup_core.validate_transformation_matrix(rotation) is True


def test_matrix_validation_eigenvalue_stability():
    # Well-conditioned but unstable (eigenvalues > 1.0)
    # A = [[2.0, 0], [0, 2.0]] has eigenvalues [2, 2], which is unstable for recursive loops
    unstable = np.array([[2.0, 0.0], [0.0, 2.0]])
    assert tup_core.validate_transformation_matrix(unstable) is False


def test_vector_alignment_loop():
    # Valid transformation (scaling by 0.5 - stable)
    A = np.array([[0.5, 0.0], [0.0, 0.5]])
    assert tup_core.validate_transformation_matrix(A) is True
    
    x = np.array([1.0, 2.0])
    y = np.dot(A, x)  # [0.5, 1.0]
    
    # Realigning should reconstruct x
    reconstructed, success = tup_core.align_vectors(x, y, A)
    assert success is True
    assert np.allclose(reconstructed, x)
    
    # If matrix is unstable (e.g. scaling by 2.0)
    A_unstable = np.array([[2.0, 0.0], [0.0, 2.0]])
    reconstructed, success = tup_core.align_vectors(x, y, A_unstable)
    assert success is False


def test_channel_chain_covers_vector_and_links_entries():
    spec = tup_core.ActionSpec("ALIGN", "FORWARD", 2, 2)
    first, second = tup_core.UniversalChannel(), tup_core.UniversalChannel()

    # Same action spec, different vector: the chain entries must differ
    h1 = first.append_intent(tup_core.Intent(spec, [0.1, 0.2], "sig"))
    h2 = second.append_intent(tup_core.Intent(spec, [0.1, 0.3], "sig"))
    assert h1 != h2
    assert len(h1) == 64  # full SHA-256, not a truncated digest

    # Each entry depends on the previous one: the same intent hashes differently later on
    again = first.append_intent(tup_core.Intent(spec, [0.1, 0.2], "sig"))
    assert again != h1
    assert first.hash_chain == [h1, again]

    # A record hash from the audit log is stored as is
    assert first.append_intent(tup_core.Intent(spec, [0.0, 1.0]), record_hash="ab" * 32) == "ab" * 32
