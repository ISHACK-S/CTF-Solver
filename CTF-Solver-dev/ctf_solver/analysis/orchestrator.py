"""Bounded multi-engine orchestration over the session's extracted artifacts."""
from __future__ import annotations
import hashlib
import re
from pathlib import Path
from typing import Any
from .crypto import analyze_crypto_pipeline
from .forensics import analyze_forensics
from .misc import analyze_misc
from .pwn import analyze_pwn
from .reverse_engineering import (analyze_binary, inspect_format, looks_binary,
                                 _artifact_clues, _artifact_priority,
                                 _embedded_artifacts, _strings,
                                 build_artifact_relationships)
from .web import analyze_web

ENGINES={"crypto","forensics","reverse_engineering","pwn","web","misc"}
MAX_FILES=256; MAX_TOTAL=256*1024*1024; MAX_PER_FILE=32*1024*1024

def classify_file(path:Path, relative:str)->dict[str,Any]:
 data=path.read_bytes()
 size=len(data)
 head=data[:8192]
 categories=set(); suffix=path.suffix.lower()
 info=inspect_format(data,path.name)
 file_format=info["format"] if info else "unknown_binary" if looks_binary(data,suffix) else "text_or_unknown"
 if file_format in {"PE","DOTNET","ELF","APK","DEX","JAR","JAVA_CLASS","Unity IL2CPP global-metadata candidate"} or looks_binary(data,suffix) or suffix in (".py",".c",".h",".cpp",".cc",".rs",".java",".cs"):
  categories.add("reverse_engineering")
 if head.startswith((b"PK\x03\x04",b"\x89PNG\r\n\x1a\n",b"\xff\xd8\xff",b"%PDF-",b"SQLite format 3\x00",b"\x1f\x8b",b"BZh",b"\xfd7zXZ\x00",b"GIF87a",b"GIF89a",b"BM")) or suffix in (".pcap",".pcapng",".png",".jpg",".jpeg",".gif",".bmp",".tif",".tiff",".zip",".tar",".gz",".bz2",".xz",".pdf",".docx",".dmp",".dd"):categories.add("forensics")
 if suffix in (".c",".h",".cpp",".cc",".rs") or (b"#include" in head and any(token in head for token in (b"gets(",b"strcpy(",b"printf("))):categories.add("pwn")
 if suffix in (".html",".htm",".js",".php",".py",".sql",".json") and any(token in head.lower() for token in (b"<html",b"<form",b"request",b"http",b"jwt",b"password",b"token")):categories.add("web")
 if suffix in (".txt",".cipher",".enc"):
  categories.update(("crypto","misc"))
 if not categories:categories.add("misc")
 strings=_strings(data[:4*1024*1024])[:100]
 clues=_artifact_clues(path,strings,info)
 embedded=_embedded_artifacts(data) if looks_binary(data,suffix) else []
 return {"path":relative,"size":size,"sha256":hashlib.sha256(data).hexdigest(),"categories":sorted(categories),"header_hex":head[:32].hex(),
         "format":file_format,"structural_clues":clues,"embedded_artifacts":embedded,
         "priority":_artifact_priority(path,file_format,clues)}

def analyze_challenge(workspace:Path, filenames:list[str]|None=None, engines:list[str]|None=None)->dict[str,Any]:
 root=workspace.resolve(strict=True)
 try:
  paths=[]
  for rel in (filenames if filenames is not None else [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and not p.is_symlink()]):
   normalized=rel.replace("\\","/") if isinstance(rel,str) else ""
   if not normalized or normalized.startswith("/") or ":" in normalized or any(x in ("",".","..") for x in normalized.split("/")):raise ValueError("artifact path must be relative and normalized")
   p=(root/Path(*normalized.split("/"))).resolve(strict=True)
   if root not in p.parents or not p.is_file():raise ValueError("artifact path is outside the challenge workspace or is not a file")
   paths.append((p,normalized))
  if len(paths)>MAX_FILES:return _error("invalid_arguments","challenge exceeds analysis file count limit")
  total=sum(p.stat().st_size for p,_ in paths)
  if total>MAX_TOTAL or any(p.stat().st_size>MAX_PER_FILE for p,_ in paths):return _error("invalid_arguments","challenge exceeds analysis size limits")
  inventory=[classify_file(p,n) for p,n in paths]
  requested=set(engines or ENGINES)
  if not requested<=ENGINES:return _error("invalid_arguments","unknown engine requested")
  classes=sorted({c for i in inventory for c in i["categories"]})
  result={"success":True,"status":"analyzed","classification":classes,"inventory":inventory,
          "artifact_relationships":build_artifact_relationships(inventory),"engine_results":{},
          "findings":[],"candidate_flags":[],"hypotheses":[{"category":c,"status":"selected","basis":"one or more artifact signature, extension, or content heuristics"} for c in classes],"rejected_approaches":[],"verification_status":"unverified"}
  dispatch={"crypto":lambda p,n: analyze_crypto_pipeline(p.read_text(encoding="utf-8",errors="replace")[:65536],n,max_depth=3,max_nodes=48),"forensics":lambda p,n:analyze_forensics(p,n),"reverse_engineering":lambda p,n:analyze_binary(p,n),"pwn":lambda p,n:analyze_pwn(p,n),"web":lambda p,n:analyze_web(p,n),"misc":lambda p,n:analyze_misc(p,n)}
  for engine in sorted(requested):
   rows=[]
   for p,n in paths:
    if engine not in next(x["categories"] for x in inventory if x["path"]==n):continue
    try:r=dispatch[engine](p,n)
    except (OSError,ValueError,UnicodeError) as exc:r={"success":False,"status":"analysis_error","findings":[],"error":type(exc).__name__}
    for finding in r.get("findings",[]):
     finding.setdefault("engine",engine)
    rows.append({"source_file":n,"result":r});result["findings"].extend(r.get("findings",[]));result["candidate_flags"].extend(r.get("candidate_flags",[]))
   result["engine_results"][engine]={"status":"analyzed" if rows else "no_matching_artifacts","artifacts":rows}
   if not rows:result["rejected_approaches"].append({"engine":engine,"reason":"no artifacts matched this engine's heuristic classifier"})
  result["candidate_flags"]=_dedupe(result["candidate_flags"])
  handoffs=[]; cross_findings=[]
  # One bounded pass from artifact evidence to Crypto; it cannot recursively redispatch.
  if "crypto" not in result["engine_results"]:
   for engine,engine_result in result["engine_results"].items():
    if engine not in {"forensics","reverse_engineering","web"}:continue
    for row in engine_result["artifacts"]:
     for text in _evidence_strings(row["result"].get("findings",[])):
      compact=re.sub(r"\s+","",text)
      if len(compact)<16 or len(compact)>2048 or not (re.fullmatch(r"[A-Za-z0-9+/=_-]+",compact) or (len(compact)%2==0 and re.fullmatch(r"[0-9a-fA-F]+",compact))):continue
      crypto=analyze_crypto_pipeline(compact,row["source_file"],max_depth=2,max_nodes=24)
      if crypto.get("findings"):
       handoffs.append({"from_engine":engine,"to_engine":"crypto","source_file":row["source_file"],"candidate_sha256":hashlib.sha256(compact.encode()).hexdigest(),"status":"dispatched"})
       for finding in crypto["findings"]:
        finding["engine"]="crypto";finding["handoff_from"]=engine;cross_findings.append(finding)
       result["candidate_flags"].extend(crypto.get("candidate_flags",[]))
      if len(handoffs)>=16:break
  if handoffs:
   result["engine_results"]["crypto"]={"status":"analyzed_from_handoff","artifacts":[]}
   result["findings"].extend(cross_findings)
  result["handoffs"]=handoffs
  result["candidate_flags"]=_dedupe(result["candidate_flags"])
  result["findings"]=_dedupe_findings(result["findings"])
  return result
 except (ValueError,FileNotFoundError,OSError) as exc:return _error("invalid_arguments",str(exc))

def _error(status,msg):return {"success":False,"status":status,"findings":[],"candidate_flags":[],"error":msg}
def _dedupe(items):
 seen=set();out=[]
 for x in items:
  key=repr(sorted(x.items()))
  if key not in seen:seen.add(key);out.append(x)
 return out
def _dedupe_findings(items):
 seen=set();out=[]
 for f in items:
  key=(f.get("analysis_method"),f.get("source_file"),repr(f.get("evidence")))
  if key not in seen:seen.add(key);out.append(f)
 return out

def _evidence_strings(findings):
 out=[]
 def visit(v):
  if isinstance(v,str):out.append(v)
  elif isinstance(v,dict):
   for child in v.values():visit(child)
  elif isinstance(v,(list,tuple)):
   for child in v[:200]:visit(child)
 for finding in findings[:200]:visit(finding.get("evidence",{}))
 return out[:500]
