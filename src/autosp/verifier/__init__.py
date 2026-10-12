"""Independent verifier. Deterministic code only; never imported by agent code."""

from autosp.verifier.trigate import GateResult, VerificationResult, verify

__all__ = ["GateResult", "VerificationResult", "verify"]
