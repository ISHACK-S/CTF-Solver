"""Dispatch specialist CTF analysis requests to explicit engine functions."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .crypto import analyze_crypto, analyze_classical, analyze_crypto_pipeline, analyze_rsa, analyze_repeating_key_xor
from .crypto.classical import apply_known_classical
from .forensics import analyze_forensics, compare_hid_captures
from .crypto.z3_adapter import capability_status, solve_xor_crib
from .crypto.transformations import analyze_transform_chain, search_reverse_add_xor
from .crypto.hashes import analyze_hash
from .crypto.planner import inspect_crypto_workspace
from .crypto.prng import analyze_lcg_xor
from .crypto.modern import inspect_modern_crypto
from .crypto.source import inspect_crypto_source
from .orchestrator import analyze_challenge
from .reverse_engineering import (
    analyze_binary,
    analyze_disassembly_output,
    analyze_readelf_symbols,
    discover_artifacts,
)
from .pwn import analyze_pwn
from .web import analyze_web, analyze_web_evidence
from .misc import analyze_misc
from .investigation import run_investigation
from .models import make_finding


ANALYSIS_OPERATIONS = {
    "crypto.text": "Crypto text reconnaissance",
    "crypto.pipeline": "Automatic bounded cryptanalysis pipeline",
    "crypto.plan": "Evidence-ranked Crypto strategy planning over session artifacts",
    "crypto.classical": "Specific classical-cipher analysis",
    "crypto.classical.apply": "Apply explicitly evidenced classical parameters",
    "crypto.xor.repeating": "Repeating-key XOR analysis",
    "crypto.transform_chain": "Apply an allow-listed transformation chain",
    "crypto.transform_search.reverse_add_xor": "Bounded reverse/add/XOR parameter search",
    "crypto.rsa": "RSA weakness detection",
    "crypto.prng": "Bounded LCG state-trace fitting and XOR stream reproduction",
    "crypto.modern.inspect": "Structural modern-cipher and nonce/IV reuse triage",
    "crypto.source.inspect": "Static custom cryptography source inspection without execution",
    "crypto.hash.identify_verify": "Common digest-length classification and supplied-candidate verification",
    "crypto.z3.status": "Optional Z3 capability status",
    "crypto.z3.solve_xor_crib": "Bounded Z3 single-byte XOR crib constraints",
    "forensics.file": "Forensic artifact inspection",
    "forensics.hid.compare": "Compare paired USBPcap HID keyboard captures",
    "analysis.orchestrate": "Bounded multi-engine challenge analysis",
    "analysis.investigate": "Iterative, budgeted evidence-driven challenge investigation",
    "reverse_engineering.file": "Static ELF/PE header and string analysis; no binary execution",
    "reverse_engineering.inventory": "Recursive bounded artifact inventory and evidence-backed relationships",
    "reverse_engineering.native_tools": "Bounded GNU readelf and strings analysis through the Windows supervisor",
    "reverse_engineering.disassemble": "Optional bounded objdump static disassembly",
    "reverse_engineering.bash_recon": "Fixed-argument GNU readelf and strings workflow through discovered Bash and the Windows supervisor",
    "pwn.file": "Heuristic source and executable pwn triage; no exploit execution",
    "web.file": "Offline web source, HTML, and JWT payload inspection",
    "web.evidence": "Bounded browser or HTTP response evidence triage",
    "misc.file": "Miscellaneous signature, Unicode, and binary text inspection",
}
ANALYSIS_OPERATION_POLICIES = {
    name: {
        "classification": ("external-tool" if name in {"reverse_engineering.disassemble", "reverse_engineering.native_tools", "reverse_engineering.bash_recon"} else
                            "composite" if name in {"analysis.investigate", "forensics.file"} else "internal"),
        "executable": ("objdump" if name == "reverse_engineering.disassemble" else
                       "bash" if name == "reverse_engineering.bash_recon" else None),
        "argument_policy": "registered typed operation" if name in {"reverse_engineering.disassemble", "reverse_engineering.native_tools", "reverse_engineering.bash_recon"} else "typed Python parameters",
        "timeout_seconds": 30 if name == "reverse_engineering.bash_recon" else 20 if name in {"reverse_engineering.disassemble", "reverse_engineering.native_tools"} else None,
        "memory_limit_bytes": 512 * 1024 * 1024 if name in {"reverse_engineering.disassemble", "reverse_engineering.native_tools", "reverse_engineering.bash_recon"} else None,
        "process_limit": 4 if name == "reverse_engineering.bash_recon" else 8 if name in {"reverse_engineering.disassemble", "reverse_engineering.native_tools"} else 0,
        "output_limit_bytes": 512 * 1024 if name == "reverse_engineering.bash_recon" else 256 * 1024 if name in {"reverse_engineering.disassemble", "reverse_engineering.native_tools"} else None,
        "workspace_required": True,
        "network_requirement": "explicitly authorized target scope" if name == "analysis.investigate" else "offline",
        "delegated_classifications": ["internal", "external-tool"] if name in {"analysis.investigate", "forensics.file"} else [],
        "untrusted_code_execution": False,
    }
    for name in ANALYSIS_OPERATIONS
}
UNSUPPORTED_ENGINES = {
    "android": "Full Android decompilation is unavailable; bounded APK/DEX inventory is provided by Reverse Engineering",
}


def run_analysis(operation: str, parameters: dict[str, Any], workspace: Path, *, web_runtime: dict[str, Any] | None = None) -> dict[str, Any]:
    if operation == "reverse_engineering.inventory":
        filenames = parameters.get("filenames")
        if filenames is not None and (not isinstance(filenames, list) or any(not isinstance(item, str) for item in filenames)):
            return {"success": False, "status": "invalid_arguments", "error": "filenames must be a list of relative paths"}
        return discover_artifacts(workspace, filenames)
    if operation == "crypto.plan":
        return inspect_crypto_workspace(workspace, parameters.get("filenames"))
    if operation == "crypto.text":
        return analyze_crypto(parameters.get("text"), str(parameters.get("source_file", "input")))
    if operation == "web.evidence":
        return analyze_web_evidence(parameters.get("text"), str(parameters.get("source_file", "live-response")), parameters.get("jwt_hs256_key"))
    if operation == "crypto.pipeline":
        depth, nodes = parameters.get("max_depth", 4), parameters.get("max_nodes", 96)
        cipher = parameters.get("specific_cipher")
        if type(depth) is not int or type(nodes) is not int or (cipher is not None and not isinstance(cipher, str)):
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "invalid pipeline bounds or cipher selection"}
        return analyze_crypto_pipeline(parameters.get("text"), str(parameters.get("source_file", "input")), depth, nodes, cipher)
    if operation == "crypto.classical":
        max_key = parameters.get("max_key_length", 16)
        if type(max_key) is not int:
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "max_key_length must be an integer"}
        return analyze_classical(parameters.get("text"), parameters.get("cipher", ""), max_key, str(parameters.get("source_file", "input")))
    if operation == "crypto.classical.apply":
        options = parameters.get("options", {})
        if not isinstance(options, dict):
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "options must be an object"}
        return apply_known_classical(parameters.get("text"), parameters.get("cipher", ""), options, str(parameters.get("source_file", "input")))
    if operation == "crypto.xor.repeating":
        try:
            ciphertext = bytes.fromhex(parameters.get("ciphertext_hex", ""))
            known = bytes.fromhex(parameters["known_plaintext_hex"]) if parameters.get("known_plaintext_hex") is not None else None
        except (TypeError, ValueError):
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "ciphertext and known plaintext must be valid hexadecimal"}
        max_key, candidate_lengths, key_length = parameters.get("max_key_length", 40), parameters.get("candidate_key_lengths", 5), parameters.get("key_length")
        if any(type(value) is not int for value in (max_key, candidate_lengths)) or (key_length is not None and type(key_length) is not int):
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "key search bounds must be integers"}
        return analyze_repeating_key_xor(ciphertext, max_key, candidate_lengths, known, parameters.get("mode", "text"), key_length, str(parameters.get("source_file", "input")))
    if operation == "crypto.transform_chain":
        return analyze_transform_chain(parameters.get("text"), parameters.get("steps"), str(parameters.get("source_file", "input")))
    if operation == "crypto.transform_search.reverse_add_xor":
        return search_reverse_add_xor(parameters.get("values"), parameters.get("max_offset", 32), parameters.get("max_candidates", 10))
    if operation == "crypto.rsa":
        return analyze_rsa(parameters, str(parameters.get("source_file", "rsa_parameters")))
    if operation == "crypto.prng":
        filename = parameters.get("ciphertext_filename")
        if not isinstance(filename, str):
            return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "error": "ciphertext_filename is required"}
        try:
            path = _safe_artifact_path(workspace, filename)
            ciphertext = path.read_bytes()
        except (ValueError, FileNotFoundError, OSError) as error:
            return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "error": str(error)}
        try:
            known = bytes.fromhex(parameters["known_plaintext"]) if parameters.get("known_plaintext") is not None else None
        except (ValueError, TypeError):
            return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "error": "known_plaintext must be hexadecimal bytes"}
        return analyze_lcg_xor(parameters.get("trace"), ciphertext, filename, known)
    if operation == "crypto.modern.inspect":
        return inspect_modern_crypto(parameters.get("records"), parameters.get("ciphertext_hex"), str(parameters.get("source_file", "crypto_metadata")))
    if operation == "crypto.source.inspect":
        filename = parameters.get("filename")
        if not isinstance(filename, str):
            return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "error": "filename is required"}
        try: path = _safe_artifact_path(workspace, filename)
        except (ValueError, FileNotFoundError) as error:
            return {"success": False, "status": "invalid_arguments", "engine": "crypto", "findings": [], "error": str(error)}
        return inspect_crypto_source(path, filename)
    if operation == "crypto.hash.identify_verify":
        return analyze_hash(parameters.get("digest"), parameters.get("candidate"), parameters.get("algorithms"))
    if operation == "crypto.z3.status":
        return {**capability_status(), "operations": {name: description for name, description in ANALYSIS_OPERATIONS.items() if name.startswith("crypto.")}}
    if operation == "crypto.z3.solve_xor_crib":
        return solve_xor_crib(parameters.get("ciphertext_hex", ""), parameters.get("known_plaintext_hex", ""), parameters.get("offset", 0), parameters.get("timeout_ms", 1000))
    if operation == "forensics.file":
        filename = parameters.get("filename")
        if not isinstance(filename, str):
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "filename is required"}
        try:
            path = _safe_artifact_path(workspace, filename)
        except (ValueError, FileNotFoundError) as error:
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": str(error)}
        verify_archive = parameters.get("verify_archive", False)
        if type(verify_archive) is not bool:
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "verify_archive must be a boolean"}
        base = analyze_forensics(path, filename)
        from .forensics_tools import analyze_with_native_tools
        native = analyze_with_native_tools(path, filename, workspace, verify_archive=verify_archive,
                                           cancellation_event=parameters.get("_cancellation_event"))
        import hashlib
        artifact_hash = base.get("sha256", "")
        all_findings = base.get("findings", []) + native["findings"]
        for index, finding in enumerate(all_findings):
            finding.setdefault("finding_id", hashlib.sha256(f"{artifact_hash}:{finding.get('analysis_method')}:{index}".encode()).hexdigest()[:20])
            finding.setdefault("artifact_sha256", artifact_hash)
            finding.setdefault("operation_id", "forensics.file")
            finding.setdefault("evidence_location", {"artifact": filename})
            finding.setdefault("completeness", "parser_result_with_documented_scope")
            finding.setdefault("limitations", [])
        return {**base, "findings": base.get("findings", []) + native["findings"],
                "operations_attempted": native["operations_attempted"], "native_integrations": native["integrations"],
                "limitations": ["Python PCAP parser uses best-effort sequence ordering; TShark follow reassembly is used only when TShark is installed.",
                                "External archive tools list/test archives only; file extraction remains with the bounded safe intake path."],
                "verification_status": "unverified"}
    if operation == "forensics.hid.compare":
        player,reference=parameters.get("player_filename"),parameters.get("reference_filename")
        if not isinstance(player,str) or not isinstance(reference,str):
            return {"success":False,"status":"invalid_arguments","findings":[],"error":"player_filename and reference_filename are required"}
        try:
            ppath=_safe_artifact_path(workspace,player);rpath=_safe_artifact_path(workspace,reference)
        except (ValueError,FileNotFoundError) as error:
            return {"success":False,"status":"invalid_arguments","findings":[],"error":str(error)}
        return compare_hid_captures(ppath,rpath,player,reference)
    if operation == "analysis.orchestrate":
        filenames, engines = parameters.get("filenames"), parameters.get("engines")
        if filenames is not None and (not isinstance(filenames, list) or any(not isinstance(x, str) for x in filenames)):
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "filenames must be a list of relative paths"}
        if engines is not None and (not isinstance(engines, list) or any(not isinstance(x, str) for x in engines)):
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "engines must be a list of engine names"}
        return analyze_challenge(workspace, filenames, engines)
    if operation == "analysis.investigate":
        from ..registry import discover_engine
        execution_engine = discover_engine()
        def available(step: str) -> bool:
            if step == "reverse_engineering.native_tools":
                return any(execution_engine.capabilities.get(tool) and execution_engine.capabilities[tool].supported
                           for tool in ("strings", "readelf"))
            if step == "reverse_engineering.bash_recon":
                return (execution_engine.capabilities.get("bash") is not None
                        and execution_engine.capabilities["bash"].supported
                        and all(execution_engine.capabilities.get(tool)
                                and execution_engine.capabilities[tool].supported
                                for tool in ("readelf", "strings"))
                        and execution_engine.supervisor.capabilities["job_objects"])
            if step != "reverse_engineering.disassemble": return step in ANALYSIS_OPERATIONS
            capability = execution_engine.capabilities.get("objdump")
            return bool(capability and capability.supported and capability.executable and execution_engine.supervisor.capabilities["job_objects"])
        def execute(step: str, args: dict[str, Any]) -> dict[str, Any]:
            clean_args = {key: value for key, value in args.items() if not key.startswith("_")}
            if step == "reverse_engineering.disassemble":
                return _analyze_disassembly(clean_args, workspace, execution_engine,
                    args.get("_remaining_seconds"), args.get("_output_limit_bytes"),
                    args.get("_cancellation_event"),
                    args.get("_candidate_verifier_sha256"))
            if step == "reverse_engineering.bash_recon":
                filename = clean_args.get("filename")
                if not isinstance(filename, str):
                    return {"success": False, "status": "invalid_arguments", "findings": [],
                            "error": "filename is required"}
                try:
                    path = _safe_artifact_path(workspace, filename)
                except (ValueError, FileNotFoundError) as error:
                    return {"success": False, "status": "invalid_arguments", "findings": [],
                            "error": str(error)}
                return _analyze_bash_recon(path, filename, workspace, execution_engine,
                    args.get("_remaining_seconds"), args.get("_output_limit_bytes"),
                    args.get("_cancellation_event"))
            if step == "reverse_engineering.file" and args.get("_candidate_verifier_sha256"):
                filename = clean_args.get("filename")
                if not isinstance(filename, str):
                    return {"success": False, "status": "invalid_arguments", "findings": [],
                            "error": "filename is required"}
                try:
                    path = _safe_artifact_path(workspace, filename)
                except (ValueError, FileNotFoundError) as error:
                    return {"success": False, "status": "invalid_arguments", "findings": [],
                            "error": str(error)}
                return analyze_binary(path, filename, args["_candidate_verifier_sha256"])
            return run_analysis(step, clean_args, workspace)
        return run_investigation(workspace, parameters, execute, available, web_runtime=web_runtime)
    if operation in {"reverse_engineering.file", "reverse_engineering.native_tools", "reverse_engineering.bash_recon", "pwn.file", "web.file", "misc.file", "reverse_engineering.disassemble"}:
        filename = parameters.get("filename")
        if not isinstance(filename, str):
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": "filename is required"}
        try:
            path = _safe_artifact_path(workspace, filename)
        except (ValueError, FileNotFoundError) as error:
            return {"success": False, "status": "invalid_arguments", "findings": [], "error": str(error)}
        if operation == "reverse_engineering.disassemble":
            from ..registry import discover_engine
            return _analyze_disassembly(parameters, workspace, discover_engine(),
                                        parameters.get("_remaining_seconds"),
                                        parameters.get("_output_limit_bytes"),
                                        parameters.get("_cancellation_event"),
                                        parameters.get("candidate_verifier_sha256"))
        if operation == "reverse_engineering.native_tools":
            return _analyze_native_binary_tools(path, filename, workspace)
        if operation == "reverse_engineering.bash_recon":
            from ..registry import discover_engine
            return _analyze_bash_recon(path, filename, workspace, discover_engine(),
                                       parameters.get("_remaining_seconds"),
                                       parameters.get("_output_limit_bytes"),
                                       parameters.get("_cancellation_event"))
        analyzer = {"reverse_engineering.file": analyze_binary, "pwn.file": analyze_pwn, "web.file": analyze_web, "misc.file": analyze_misc}[operation]
        if operation == "web.file":
            key=parameters.get("jwt_hs256_key")
            if key is not None and not isinstance(key,str):return {"success":False,"status":"invalid_arguments","findings":[],"error":"jwt_hs256_key must be a string when supplied"}
            return analyze_web(path,filename,key)
        return analyzer(path, filename)
    engine = operation.split(".", 1)[0]
    if engine in UNSUPPORTED_ENGINES:
        return {"success": False, "status": "unsupported", "engine": engine, "findings": [], "error": UNSUPPORTED_ENGINES[engine]}
    return {"success": False, "status": "unsupported", "findings": [], "error": f"Unknown analysis operation: {operation}"}


def _analyze_disassembly(parameters: dict[str, Any], workspace: Path, engine: Any,
                         remaining_seconds: object = None, output_limit_bytes: object = None,
                         cancellation_event: Any = None,
                         candidate_verifier_sha256: str | None = None) -> dict[str, Any]:
    filename = parameters.get("filename")
    if not isinstance(filename, str):
        return {"success": False, "status": "invalid_arguments", "engine": "reverse_engineering", "findings": [], "error": "filename is required"}
    try:
        path = _safe_artifact_path(workspace, filename)
    except (ValueError, FileNotFoundError) as error:
        return {"success": False, "status": "invalid_arguments", "engine": "reverse_engineering", "findings": [], "error": str(error)}
    probe = engine.run("objdump.version", {}, cancellation_event=cancellation_event)
    if probe.get("status") != "completed" or not probe.get("success"):
        return {"success": False, "status": probe.get("status", "unsupported"), "engine": "reverse_engineering", "findings": [], "error": "objdump is unavailable or failed its version probe"}
    kwargs: dict[str, Any] = {"workspace_root": workspace, "cancellation_event": cancellation_event}
    if type(remaining_seconds) in (int, float): kwargs["timeout_seconds"] = max(.1, min(20, float(remaining_seconds)))
    if type(output_limit_bytes) is int: kwargs["output_limit_bytes"] = max(1024, min(256 * 1024, output_limit_bytes))
    result = engine.run("objdump.disassemble", {"path": str(path)}, **kwargs)
    if not result.get("success"):
        return {"success": False, "status": result.get("status", "unsupported"), "engine": "reverse_engineering", "findings": [], "error": "bounded objdump disassembly failed", "tool_result": result}
    from .models import make_finding
    finding = make_finding("Produced bounded disassembly with locally validated GNU objdump",
        {"tool": "objdump", "version": probe.get("stdout", "").splitlines()[0] if probe.get("stdout") else "version probe passed",
         "output": result.get("stdout", "")[:200000], "range": {"start": 0, "stop": 65536}},
        filename, "objdump_static_disassembly", .95, "Use the listing to trace relevant functions; output is not a verified solution").to_dict()
    interpreted = analyze_disassembly_output(str(result.get("stdout", "")), filename,
                                             candidate_verifier_sha256)
    symbol_inventory: dict[str, Any] | None = None
    readelf_capability = engine.capabilities.get("readelf")
    if readelf_capability and readelf_capability.supported:
        readelf_result = engine.run("readelf.inspect", {"path": str(path)}, workspace_root=workspace,
                                    cancellation_event=cancellation_event)
        if readelf_result.get("success"):
            symbol_inventory = analyze_readelf_symbols(
                str(readelf_result.get("stdout", "")), filename)
    findings = [finding, *interpreted.get("findings", [])]
    candidate_flags = interpreted.get("candidate_flags", [])
    if candidate_verifier_sha256:
        for candidate in candidate_flags:
            if candidate.get("verification_status") == "challenge-verified":
                candidate["challenge_verifier_verified"] = True
    return {"success": True, "status": "analyzed", "engine": "reverse_engineering", "findings": findings,
            "function_inventory": interpreted.get("function_inventory", []),
            "symbol_inventory": symbol_inventory,
            "control_flow": interpreted.get("control_flow", {}),
            "validation_hypotheses": interpreted.get("validation_hypotheses", []),
            "transformation_reconstruction": interpreted.get("transformation_reconstruction", {}),
            "data_flow": interpreted.get("data_flow", {}),
            "input_origin_hypotheses": interpreted.get("input_origin_hypotheses", []),
            "backward_slices": interpreted.get("backward_slices", []),
            "constant_propagation": interpreted.get("constant_propagation", {}),
            "candidate_flags": candidate_flags,
            "capabilities": {"disassembly": True, "max_address": 65536,
                             **interpreted.get("capabilities", {})},
            "verification_status": ("challenge-verified" if candidate_flags
                                    and any(candidate.get("verification_status") == "challenge-verified"
                                            for candidate in candidate_flags)
                                    else "unverified"),
            "tool_execution": {key: result.get(key) for key in ("duration_seconds", "resource_limits", "enforcement", "output_truncated")}}


def _analyze_bash_recon(path: Path, filename: str, workspace: Path, engine: Any,
                        remaining_seconds: object = None, output_limit_bytes: object = None,
                        cancellation_event: Any = None) -> dict[str, Any]:
    capability = engine.capabilities.get("bash")
    if not capability or not capability.supported or not capability.executable:
        return {"success": False, "status": "unsupported", "engine": "reverse_engineering",
                "findings": [], "error": capability.reason if capability else "Bash is not registered"}
    kwargs: dict[str, Any] = {"workspace_root": workspace, "cancellation_event": cancellation_event}
    if type(remaining_seconds) in (int, float):
        kwargs["timeout_seconds"] = max(.1, min(30, float(remaining_seconds)))
    if type(output_limit_bytes) is int:
        kwargs["output_limit_bytes"] = max(1024, min(512 * 1024, output_limit_bytes))
    result = engine.run("bash.static_recon", {"path": str(path)}, **kwargs)
    if not result.get("success"):
        return {"success": False, "status": result.get("status", "failed"),
                "engine": "reverse_engineering", "findings": [],
                "error": "fixed Bash static workflow failed", "tool_result": result}
    output = str(result.get("stdout", ""))[:200000]
    finding = make_finding(
        "Ran fixed GNU readelf and strings analysis sequentially under discovered Bash",
        {"tool": "bash", "executable": capability.executable, "output": output,
         "artifact_sha256": __import__("hashlib").sha256(path.read_bytes()).hexdigest(),
         "command_policy": "fixed script; executable paths and artifact path passed as quoted argv values",
         "resource_limits": result.get("resource_limits", {}),
         "output_truncated": result.get("output_truncated", False)},
        filename, "supervised_bash_static_recon", .9,
        "Use captured output as static evidence only; challenge code was not executed").to_dict()
    return {"success": True, "status": "analyzed", "engine": "reverse_engineering",
            "findings": [finding], "verification_status": "unverified",
            "tool_execution": {key: result.get(key) for key in
                               ("duration_seconds", "resource_limits", "enforcement", "output_truncated")}}


def _analyze_native_binary_tools(path: Path, filename: str, workspace: Path) -> dict[str, Any]:
    """Run only registered readelf/strings adapters; captured output remains bounded evidence."""
    from ..registry import discover_engine
    from .models import make_finding
    engine = discover_engine()
    attempts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    with path.open("rb") as source:
        is_elf = source.read(4) == b"\x7fELF"
    selected = (["readelf.inspect"] if is_elf else []) + ["strings.extract"]
    for operation in selected:
        tool = engine.operations[operation].tool
        capability = engine.capabilities.get(tool)
        if not capability or not capability.supported:
            attempts.append({"operation": operation, "status": "unsupported", "reason": capability.reason if capability else "not registered"})
            continue
        result = engine.run(operation, {"path": str(path)}, workspace_root=workspace)
        attempts.append({"operation": operation, "status": result.get("status"), "success": result.get("success"),
                         "return_code": result.get("return_code"), "duration_seconds": result.get("duration_seconds"),
                         "output_truncated": result.get("output_truncated", False)})
        if result.get("success"):
            output = str(result.get("stdout", ""))[:200000]
            findings.append(make_finding(
                f"Collected bounded static output from GNU {tool}",
                {"tool": tool, "operation": operation, "output": output,
                 "artifact_sha256": __import__("hashlib").sha256(path.read_bytes()).hexdigest(),
                 "output_truncated": result.get("output_truncated", False)},
                filename, f"supervised_{tool}_analysis", .9,
                "Use this output as static evidence; it is not decompilation or a proof of behavior").to_dict())
    successes = any(item.get("success") for item in attempts)
    return {"success": successes, "status": "analyzed" if successes else "unsupported",
            "engine": "reverse_engineering", "artifact": filename,
            "operations_attempted": attempts, "findings": findings,
            "limitations": ["Disassembly and string output are bounded static evidence, not decompilation.",
                            "Unavailable tools are reported unsupported; no uploaded code was executed."],
            "suggested_follow_up_operations": ["reverse_engineering.file", "reverse_engineering.disassemble"],
            "candidate_values": [], "verification_status": "unverified"}


def _safe_artifact_path(workspace: Path, filename: str) -> Path:
    normalized = filename.replace("\\", "/")
    if not normalized or normalized.startswith("/") or ":" in normalized or any(part in {"", ".", ".."} for part in normalized.split("/")):
        raise ValueError("filename must be a normalized relative artifact path")
    root = workspace.resolve()
    candidate = (root / Path(*normalized.split("/"))).resolve(strict=True)
    if candidate == root or root not in candidate.parents:
        raise ValueError("artifact path escapes session workspace")
    if not candidate.is_file():
        raise FileNotFoundError(filename)
    return candidate
