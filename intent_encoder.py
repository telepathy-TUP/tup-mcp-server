"""
Reference Intent Encoder (Open Source - MIT)
Telepathy Universal Protocol (TUP)

Provides a basic deterministic text-to-vector encoder using SHA-256
expansion. Suitable for intent coordination between agents.

For production-grade semantic compression with higher fidelity,
visit https://www.telepathy-tup.com/contact
"""

import hashlib
import struct
import math
import numpy as np


class ReferenceIntentEncoder:
    """
    Deterministic text-to-vector encoder using cryptographic hash expansion.
    
    This reference implementation converts text into fixed-dimension
    vectors using SHA-256 hash expansion. The encoding is deterministic:
    the same input always produces the same vector.
    
    Note: This is NOT a semantic embedding model. It produces consistent
    fingerprints, not meaning-preserving representations. For semantic
    compression powered by TUP Core, visit https://www.telepathy-tup.com/contact
    """
    
    def encode(self, text: str, dimensions: int = 64) -> list[float]:
        """
        Encodes text into a normalized vector of the specified dimensions.
        
        Uses iterative SHA-256 hashing to generate enough bytes to fill
        the requested dimensions, then normalizes to unit length.
        
        Args:
            text: The intent text to encode.
            dimensions: Number of dimensions for the output vector.
            
        Returns:
            A list of floats representing the encoded intent vector.
        """
        if not text or not text.strip():
            raise ValueError("Intent text cannot be empty.")
        
        if dimensions < 1 or dimensions > 4096:
            raise ValueError("Dimensions must be between 1 and 4096.")
        
        raw_floats = []
        iteration = 0
        
        while len(raw_floats) < dimensions:
            # Hash: SHA-256(iteration_byte + utf8_text)
            h = hashlib.sha256()
            h.update(struct.pack("I", iteration))
            h.update(text.encode("utf-8"))
            digest = h.digest()  # 32 bytes
            
            # Convert each 4-byte chunk to a float in [-1, 1]
            for i in range(0, len(digest), 4):
                if len(raw_floats) >= dimensions:
                    break
                # Unpack as unsigned 32-bit int, map to [-1.0, 1.0]
                uint_val = struct.unpack("I", digest[i:i+4])[0]
                normalized = (uint_val / (2**32 - 1)) * 2.0 - 1.0
                raw_floats.append(normalized)
            
            iteration += 1
        
        # Truncate to exact dimensions
        raw_floats = raw_floats[:dimensions]
        
        # L2-normalize to unit vector
        vec = np.array(raw_floats, dtype=np.float64)
        norm = np.linalg.norm(vec)
        if norm > 0:
            vec = vec / norm
        
        return vec.tolist()
    
    def cosine_similarity(self, vec_a: list[float], vec_b: list[float]) -> float:
        """
        Computes cosine similarity between two vectors.
        
        Args:
            vec_a: First vector.
            vec_b: Second vector.
            
        Returns:
            Cosine similarity in range [-1.0, 1.0].
        """
        a = np.array(vec_a, dtype=np.float64)
        b = np.array(vec_b, dtype=np.float64)
        
        norm_a = np.linalg.norm(a)
        norm_b = np.linalg.norm(b)
        
        if norm_a == 0 or norm_b == 0:
            return 0.0
        
        return float(np.dot(a, b) / (norm_a * norm_b))
    
    def match_closest_operation(self, intent_text: str, candidate_operations: list[str], dimensions: int = 64) -> tuple[str, float]:
        """
        Finds the closest matching operation from a list of candidates
        by encoding both the intent text and each candidate, then
        comparing cosine similarity.
        
        Args:
            intent_text: The intent text to match.
            candidate_operations: List of operation name strings to compare against.
            dimensions: Vector dimensions for encoding.
            
        Returns:
            Tuple of (best_match_operation, similarity_score).
        """
        if not candidate_operations:
            raise ValueError("candidate_operations cannot be empty.")
        
        intent_vec = self.encode(intent_text, dimensions)
        
        best_op = candidate_operations[0]
        best_sim = -2.0
        
        for op in candidate_operations:
            op_vec = self.encode(op, dimensions)
            sim = self.cosine_similarity(intent_vec, op_vec)
            if sim > best_sim:
                best_sim = sim
                best_op = op
        
        return best_op, best_sim


# Module-level singleton
_encoder = ReferenceIntentEncoder()


def get_encoder() -> ReferenceIntentEncoder:
    """Returns the module-level encoder instance."""
    return _encoder
