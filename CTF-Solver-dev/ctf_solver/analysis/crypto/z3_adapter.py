"""Optional, lazy Z3 integration. No mandatory package dependency."""

from __future__ import annotations

import importlib.util
from typing import Any


def capability_status() -> dict[str, Any]:
    available = importlib.util.find_spec("z3") is not None
    return {"success": True, "engine": "crypto", "capability": "z3_constraints", "available": available, "status": "available" if available else "unsupported", "supported_problems": ["single_byte_xor_crib"] if available else [], "reason": None if available else "z3-solver is not installed; this optional adapter will not install dependencies"}


def solve_xor_crib(ciphertext_hex: str, known_plaintext_hex: str, offset: int = 0, timeout_ms: int = 1000) -> dict[str, Any]:
    if (not isinstance(ciphertext_hex, str) or not isinstance(known_plaintext_hex, str)
            or len(ciphertext_hex) > 8192 or len(known_plaintext_hex) > 8192
            or type(offset) is not int or not 0 <= offset <= 4096
            or type(timeout_ms) is not int or not 1 <= timeout_ms <= 5000):
        return _invalid("ciphertext/crib must be hex, offset <= 4096, timeout 1..5000 ms")
    try:
        ciphertext, crib = bytes.fromhex(ciphertext_hex), bytes.fromhex(known_plaintext_hex)
    except ValueError:
        return _invalid("ciphertext and known plaintext must be valid hexadecimal")
    if not ciphertext or not crib or offset + len(crib) > len(ciphertext) or len(ciphertext) > 4096:
        return _invalid("ciphertext must be <=4096 bytes and contain the crib at the requested offset")
    if importlib.util.find_spec("z3") is None:
        return {"success": False, "status": "unsupported", "capability": "z3_constraints", "findings": [], "error": "z3-solver is not installed"}
    try:
        import z3  # type: ignore[import-not-found]
    except ImportError:
        return {"success": False, "status": "unsupported", "capability": "z3_constraints", "findings": [], "error": "z3-solver could not be imported"}

    key = z3.BitVec("xor_key", 8)
    solver = z3.Solver()
    solver.set(timeout=timeout_ms)
    for index, plain_byte in enumerate(crib):
        solver.add((z3.BitVecVal(ciphertext[offset + index], 8) ^ key) == z3.BitVecVal(plain_byte, 8))
    status = solver.check()
    if status != z3.sat:
        return {"success": False, "status": "unsat" if status == z3.unsat else "timeout", "findings": [], "error": "Z3 did not produce a satisfying XOR key within the bound"}
    value = solver.model()[key].as_long()
    recovered = bytes(byte ^ value for byte in ciphertext)
    verified = all(recovered[offset + index] == byte for index, byte in enumerate(crib))
    return {"success": verified, "status": "analyzed" if verified else "verification_failed", "engine": "crypto", "capability": "z3_constraints", "key": value, "key_hex": f"{value:02x}", "plaintext_hex": recovered.hex(), "verified": verified, "timeout_ms": timeout_ms, "findings": [], "verification_status": "verified_constraints_only" if verified else "unverified"}


def _invalid(message: str) -> dict[str, Any]:
    return {"success": False, "status": "invalid_arguments", "findings": [], "error": message}
