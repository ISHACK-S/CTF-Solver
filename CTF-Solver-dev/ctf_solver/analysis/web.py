"""Offline, bounded web challenge artifact triage. Does not send network requests."""
from __future__ import annotations
import base64,json,re,hmac,hashlib
from pathlib import Path
from typing import Any
from html.parser import HTMLParser
from .models import make_finding

class _HTML(HTMLParser):
 def __init__(self):super().__init__();self.forms=[];self.links=[];self.scripts=[];self.inputs=[];self._form=False
 def handle_starttag(self,t,a):
  d=dict(a)
  if t=="form":self.forms.append({"action":d.get("action",""),"method":d.get("method","get")})
  if t in ("a","link") and d.get("href"):self.links.append(d["href"][:512])
  if t=="script" and d.get("src"):self.scripts.append(d["src"][:512])
  if t in ("input","textarea") :self.inputs.append({"type":d.get("type",t),"name":d.get("name","")})

_RULES={"sql_string_concatenation":rb"(?:SELECT|UPDATE|DELETE|INSERT)[^\r\n]{0,200}(?:\+\s*\w+|\%s|\{\w+\})","dom_xss_sink":rb"\b(?:innerHTML|outerHTML|document\.write)\s*=","server_side_request_candidate":rb"\b(?:requests\.(?:get|post)|fetch|urllib\.request\.urlopen)\s*\([^)]*(?:url|target|host)","path_join_candidate":rb"(?:send_file|open)\s*\([^)]*(?:request\.(?:args|form)|filename)"}
def analyze_web(path: str|Path,source_name:str|None=None,jwt_hs256_key:str|None=None)->dict[str,Any]:
 p=Path(path).resolve(strict=True)
 if not p.is_file() or p.stat().st_size>16*1024*1024:return {"success":False,"status":"invalid_arguments","findings":[],"error":"source must be a regular file no larger than 16 MiB"}
 d=p.read_bytes();name=source_name or p.name; findings=[];text=d.decode("utf-8","replace")
 if p.suffix.lower() in (".html",".htm") or b"<html" in d[:4096].lower() or b"<!doctype html" in d[:4096].lower():
  try:
   h=_HTML();h.feed(d.decode("utf-8","replace")); evidence={"forms":h.forms[:100],"inputs":h.inputs[:200],"links":h.links[:200],"scripts":h.scripts[:100]}
   findings.append(make_finding("Extracted offline HTML routes and form structure",evidence,name,"html_structure_parse",.9,"Review form handling and linked local source files").to_dict())
  except Exception:pass
 js_routes=sorted(set(re.findall(r"['\"]((?:/api/|/auth/|/admin(?:/|['\"])|/login(?:/|['\"]))[A-Za-z0-9_./?=&-]{0,180})['\"]",text)))[:200]
 if js_routes:findings.append(make_finding("Found route-like strings in offline source",{"routes":js_routes},name,"offline_route_string_scan",.65,"Confirm routes against bundled source or a challenge-authorized target").to_dict())
 cookies=[m.group().decode("latin1","replace") for m in re.finditer(rb"(?:Set-Cookie|Cookie):[^\r\n]{1,1000}",d,re.I)][:100]
 if cookies:findings.append(make_finding("Found cookie and session header strings in stored source or response data",{"headers":cookies},name,"offline_cookie_header_scan",.65,"Review attributes, token construction, and server-side authorization").to_dict())
 for label,pat in _RULES.items():
  hits=[{ "offset":m.start(),"sample":m.group().decode("utf-8","replace")[:180]} for m in re.finditer(pat,d,re.I)][:40]
  if hits:findings.append(make_finding("Found a heuristic web source pattern for manual review",{"pattern":label,"matches":hits},name,"offline_source_pattern",.4,"Trace input validation and authorization in source context").to_dict())
 for match in re.finditer(r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])",text):
  token=match.group(2)
  try:
   part=token+"="*((4-len(token)%4)%4); payload=json.loads(base64.urlsafe_b64decode(part.encode()))
   hpart=match.group(1)+"="*((4-len(match.group(1))%4)%4); header=json.loads(base64.urlsafe_b64decode(hpart.encode()))
   signature_status="not_checked"
   if jwt_hs256_key is not None and header.get("alg")=="HS256":
    expected=base64.urlsafe_b64encode(hmac.new(jwt_hs256_key.encode(),(match.group(1)+"."+match.group(2)).encode(),hashlib.sha256).digest()).rstrip(b"=").decode()
    signature_status="valid" if hmac.compare_digest(expected,match.group(3)) else "invalid"
   elif jwt_hs256_key is not None:signature_status="unsupported_algorithm"
   findings.append(make_finding("Decoded JWT-like header and claims",{"header":header,"claims":payload,"signature_status":signature_status,"signature_verified":signature_status=="valid"},name,"jwt_payload_decode_and_optional_hs256_verify",.9 if signature_status=="valid" else .8,"Treat claims as untrusted unless the signature is valid with a challenge-provided key").to_dict())
  except (ValueError,UnicodeDecodeError,json.JSONDecodeError):pass
 return {"success":True,"status":"analyzed","engine":"web","findings":findings,"capabilities":{"offline_html_source_triage":True,"jwt_payload_decode":True,"jwt_hs256_verification":True,"active_http_testing":False,"target_authorization":False},"verification_status":"unverified"}

def analyze_web_evidence(text: str, source_name: str="live-response", jwt_hs256_key: str|None=None)->dict[str,Any]:
 """Analyze bounded text obtained by a scoped browser or HTTP request.

 Findings are leads and evidence records only; response patterns never confirm a vulnerability.
 """
 from .models import make_finding
 if not isinstance(text,str) or len(text.encode("utf-8"))>1024*1024:
  return {"success":False,"status":"invalid_arguments","engine":"web","findings":[],"error":"text must be a string no larger than 1 MiB"}
 if not isinstance(source_name,str) or not source_name or len(source_name)>256:
  return {"success":False,"status":"invalid_arguments","engine":"web","findings":[],"error":"source_name must contain 1 to 256 characters"}
 if jwt_hs256_key is not None and (not isinstance(jwt_hs256_key,str) or len(jwt_hs256_key)>4096):
  return {"success":False,"status":"invalid_arguments","engine":"web","findings":[],"error":"jwt_hs256_key must be at most 4096 characters"}
 data=text.encode("utf-8","replace");findings=[]
 if "<html" in text[:8192].lower() or "<form" in text[:8192].lower():
  try:
   parser=_HTML();parser.feed(text[:1024*1024])
   evidence={"forms":parser.forms[:100],"inputs":parser.inputs[:200],"links":parser.links[:200],"scripts":parser.scripts[:100]}
   findings.append(make_finding("Extracted live response HTML structure",evidence,source_name,"live_html_structure_parse",.9,"Review routes and form behavior using the authorized target scope").to_dict())
  except Exception: pass
 routes=sorted(set(re.findall(r"['\"]((?:/api/|/auth/|/admin(?:/|['\"])|/login(?:/|['\"]))[A-Za-z0-9_./?=&-]{0,180})['\"]",text)))[:200]
 if routes:
  findings.append(make_finding("Found route-like strings in scoped web evidence",{"routes":routes},source_name,"live_route_string_scan",.65,"Confirm each route through an in-scope browser or HTTP request").to_dict())
 for label,pattern in _RULES.items():
  matches=[{"offset":m.start(),"sample":m.group().decode("utf-8","replace")[:180]} for m in re.finditer(pattern,data,re.I)][:40]
  if matches:
   findings.append(make_finding("Found a heuristic web-source pattern for manual review",{"pattern":label,"matches":matches},source_name,"live_response_pattern",.4,"Reproduce the behavior harmlessly before considering a vulnerability confirmed").to_dict())
 for match in re.finditer(r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])",text):
  try:
   parts=match.groups();decode=lambda value:base64.urlsafe_b64decode(value+"="*((4-len(value)%4)%4))
   header=json.loads(decode(parts[0]));claims=json.loads(decode(parts[1]));verified=False;status="not_checked"
   if jwt_hs256_key is not None and header.get("alg")=="HS256":
    expected=base64.urlsafe_b64encode(hmac.new(jwt_hs256_key.encode(),(parts[0]+"."+parts[1]).encode(),hashlib.sha256).digest()).rstrip(b"=").decode()
    verified=hmac.compare_digest(expected,parts[2]);status="valid" if verified else "invalid"
   elif jwt_hs256_key is not None:status="unsupported_algorithm"
   findings.append(make_finding("Decoded a JWT-like token in scoped web evidence",{"header":header,"claims":claims,"signature_status":status,"signature_verified":verified},source_name,"live_jwt_decode_optional_hs256_verify",.9 if verified else .8,"Treat claims as untrusted unless signature verification succeeds with the challenge-provided key").to_dict())
  except (ValueError,UnicodeDecodeError,json.JSONDecodeError):pass
 return {"success":True,"status":"analyzed","engine":"web","findings":findings,"verification_status":"unverified","capabilities":{"live_response_triage":True,"active_http_testing":False,"vulnerabilities_confirmed":False}}
