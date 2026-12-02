"""
TUP Core Fallback Reference Implementation (open source, Apache-2.0)
Telepathy Universal Protocol (TUP)

Provides pure-Python structures for ActionSpec, Intent, UniversalChannel,
and NumPy-based mathematical stability / reversibility verification.
"""

import hashlib
import json
import time
import numpy as np

# State Machine Constants
COGNITIVE_ACTIVE = 0x01  # Audit & learning mode. Governed semantic transit.
CODEC_ACTIVE = 0x02      # High-speed direct transit. Zero-copy binary. No audits.
SWITCHING = 0xFF         # Cooldown transition state. Cooldown = 30s. Max duration = 100ms.

# Forbidden States
BOTH_ACTIVE = 0x03
NONE_ACTIVE = 0x00

class ActionSpec:
    """
    Represents agent capability limits.
    Canonicalizes its parameters alphabetically to produce a stable Blake2b hash.
    """
    def __init__(self, operation: str, direction: str, cardinality: int, output_dimensions: int):
        self.operation = operation
        self.direction = direction
        self.cardinality = cardinality
        self.output_dimensions = output_dimensions

    def to_dict(self) -> dict:
        return {
            "cardinality": int(self.cardinality),
            "direction": str(self.direction),
            "operation": str(self.operation),
            "output_dimensions": int(self.output_dimensions)
        }

    def get_hash(self) -> str:
        """
        Invariante de ActionSpec: Canonicalize sorting keys alphabetically
        before hashing with Blake2b (digest size of 8 bytes).
        """
        raw_dict = self.to_dict()
        sorted_keys = sorted(raw_dict.keys())
        canonical_dict = {k: raw_dict[k] for k in sorted_keys}
        
        canonical_str = json.dumps(canonical_dict, sort_keys=True, separators=(',', ':'))
        
        # Blake2b with 8-byte digest size
        h = hashlib.blake2b(digest_size=8)
        h.update(canonical_str.encode('utf-8'))
        return h.hexdigest()


class Intent:
    """
    Encapsulates a TUP semantic vector along with its action specification.
    """
    def __init__(self, action_spec: ActionSpec, vector: list[float] | np.ndarray, signature: str = ""):
        self.action_spec = action_spec
        # Ensure vector is list for JSON serializability
        self.vector = list(vector) if isinstance(vector, np.ndarray) else vector
        self.intent_hash = action_spec.get_hash()
        self.signature = signature

    def to_dict(self) -> dict:
        return {
            "action_spec": self.action_spec.to_dict(),
            "vector": self.vector,
            "intent_hash": self.intent_hash,
            "signature": self.signature
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'Intent':
        spec_data = data["action_spec"]
        spec = ActionSpec(
            operation=spec_data["operation"],
            direction=spec_data["direction"],
            cardinality=spec_data["cardinality"],
            output_dimensions=spec_data["output_dimensions"]
        )
        return cls(spec, data["vector"], data.get("signature", ""))


class UniversalChannel:
    """
    The TUP state machine controller enforcing the Zero-Shared-State protocol invariants.
    """
    def __init__(self):
        self.state = COGNITIVE_ACTIVE
        self.last_transition_time = time.time()
        self.cooldown_until = 0.0
        self.hash_chain = []

    def transition_to(self, new_state: int, transition_sig: str = ""):
        """
        Transitions the channel state under strict invariants.
        """
        current_time = time.time()

        # HALT Conditions: Forbidden states
        if new_state in (BOTH_ACTIVE, NONE_ACTIVE):
            self.state = new_state
            raise RuntimeError(f"HALT: Forbidden channel state {hex(new_state)} detected.")

        if new_state == self.state:
            return

        # Transitioning into SWITCHING (0xFF)
        if new_state == SWITCHING:
            # Check 30s cooldown
            if current_time < self.cooldown_until:
                remaining = self.cooldown_until - current_time
                raise RuntimeError(f"State transition denied. Cooldown active for another {remaining:.2f}s.")
            
            # Once intents were exchanged, entering SWITCHING needs an explicit confirmation.
            # It is free text, not a cryptographic signature: nothing verifies its content.
            if self.hash_chain and not transition_sig:
                raise RuntimeError("A transition confirmation (transition_sig) is required to enter SWITCHING state.")
            
            self.state = SWITCHING
            self.last_transition_time = current_time
            # Set cooldown for next transition: current time + 30s
            self.cooldown_until = current_time + 30.0

        # Transitioning out of SWITCHING (0xFF)
        elif self.state == SWITCHING:
            duration_ms = (current_time - self.last_transition_time) * 1000.0
            if duration_ms > 100.0:
                self.state = NONE_ACTIVE
                raise RuntimeError(f"HALT: SWITCHING state duration exceeded 100ms limit (took {duration_ms:.2f}ms).")
            
            self.state = new_state
            self.last_transition_time = current_time
        
        # General active state transitions
        else:
            self.state = new_state
            self.last_transition_time = current_time

    def append_intent(self, intent: Intent, record_hash: str | None = None) -> str:
        """
        Appends an entry to the channel's hash chain and returns it.

        record_hash: hash of the audit-log record that stores the whole signed message
        (see tup_security). Without it, the entry is SHA-256(previous entry + canonical
        JSON of the whole intent: action spec, vector and signature), so the chain
        covers the vector and links each entry to the previous one.
        """
        if record_hash is None:
            prev = self.hash_chain[-1] if self.hash_chain else "GENESIS"
            body = json.dumps(intent.to_dict(), sort_keys=True, separators=(',', ':'),
                              allow_nan=False, default=float)
            record_hash = hashlib.sha256((prev + body).encode('utf-8')).hexdigest()
        self.hash_chain.append(record_hash)
        return record_hash


def validate_transformation_matrix(A: np.ndarray) -> bool:
    """
    Performs 4-fold validation on a transformation matrix A to guarantee numerical reversibility and stability:
    1. Condition number check: cond(A) <= 10^10
    2. Orthogonality check: A @ A.T ≈ I (quick check, norm-preserving optimization)
    3. Explicit round-trip check: A @ A_inv ≈ I with tolerance 1e-8 (if not orthogonal)
    4. Eigenvalue stability: absolute values of eigenvalues |λ| <= 1.0 (prevents feedback loops from diverging)
    """
    try:
        # Check dimensional shape
        if A.ndim != 2 or A.shape[0] != A.shape[1]:
            return False

        # 1. Condition number validation
        cond_num = np.linalg.cond(A)
        if cond_num > 1e10 or np.isnan(cond_num) or np.isinf(cond_num):
            return False

        n = A.shape[0]
        identity = np.eye(n)

        # 2. Check orthogonality/unitary property
        is_orthogonal = np.allclose(np.dot(A, A.T), identity, atol=1e-8)

        if not is_orthogonal:
            # 3. Explicit round-trip check
            A_inv = np.linalg.inv(A)
            round_trip_1 = np.allclose(np.dot(A, A_inv), identity, atol=1e-8)
            round_trip_2 = np.allclose(np.dot(A_inv, A), identity, atol=1e-8)
            if not (round_trip_1 and round_trip_2):
                return False

        # 4. Eigenvalue stability check
        eigenvalues = np.linalg.eigvals(A)
        for val in eigenvalues:
            if np.abs(val) > 1.0 + 1e-8:
                return False

        return True
    except (np.linalg.LinAlgError, ValueError):
        return False


def align_vectors(x: np.ndarray, y: np.ndarray, transition_matrix: np.ndarray, max_iterations: int = 3) -> tuple[np.ndarray, bool]:
    """
    Iterative alignment loop. Reverses transformation y back to x using transition_matrix.
    Enforces the Invariant of Reversibility: max 3 iterations, and no modifications to persistent state.
    """
    if not validate_transformation_matrix(transition_matrix):
        return y, False

    try:
        A_inv = np.linalg.inv(transition_matrix)
        current_vector = y
        for _ in range(max_iterations):
            reconstructed = np.dot(A_inv, current_vector)
            if np.allclose(reconstructed, x, atol=1e-6):
                return reconstructed, True
            current_vector = reconstructed
        return current_vector, False
    except Exception:
        return y, False
