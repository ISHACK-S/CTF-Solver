"""Static CTF pwn triage. Heuristics are leads, never proof of exploitability."""
from __future__ import annotations
import re
from pathlib import Path
from typing import Any
from .models import make_finding
from .reverse_engineering import analyze_binary

_PATTERNS = {
 "unbounded_copy": rb"\b(?:gets|strcpy|strcat|sprintf)\s*\(",
 "format_string_candidate": rb"\bprintf\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)",
 "integer_size_risk": rb"\b(?:malloc|memcpy|read)\s*\([^;]{0,160}(?:\*|\+|<<|sizeof)\s*[^;]{0,80}\)",
 "use_after_free_candidate": rb"\bfree\s*\([^)]*\)[\s\S]{0,240}\b(?:printf|puts|memcpy|read)\s*\(",
}
def analyze_pwn(path: str|Path, source_name: str|None=None)->dict[str,Any]:
 p=Path(path).resolve(strict=True)
 if not p.is_file() or p.stat().st_size>32*1024*1024:return {"success":False,"status":"invalid_arguments","findings":[],"error":"source must be a regular file no larger than 32 MiB"}
 d=p.read_bytes(); name=source_name or p.name; findings=[]
 if d.startswith(b"\x7fELF") or d.startswith(b"MZ"):
  r=analyze_binary(p,name)
  for f in r.get("findings",[]):
   ev=f.get("evidence",{}); desc=f.get("description","")
   if ev.get("format") in {"ELF","PE"}:
    findings.append(make_finding("Collected binary metadata for pwn triage",{"binary":ev,"mitigation_details":"Not fully parsed; headers alone do not establish runtime protections"},name,"binary_header_triage",.7,"Use a validated native disassembler and inspect the authorized challenge binary in a sandbox").to_dict())
    break
 else:
  for label,pattern in _PATTERNS.items():
   hits=[m.start() for m in re.finditer(pattern,d,re.I)][:50]
   if hits: findings.append(make_finding("Found source patterns that may merit manual pwn review",{"pattern":label,"occurrences":len(hits),"byte_offsets":hits},name,"source_pattern_heuristic",.45,"Inspect surrounding code, types, bounds, and compiler/runtime mitigations").to_dict())
 return {"success":True,"status":"analyzed","engine":"pwn","findings":findings,"capabilities":{"source_pattern_triage":True,"static_binary_metadata":True,"rop_discovery":False,"exploit_execution":False},"verification_status":"unverified"}
