"""Dependency-free text and file-format triage for miscellaneous challenges."""
from __future__ import annotations
import base64,re,unicodedata
from pathlib import Path
from typing import Any
from .models import make_finding

_SIGS=((b"\x89PNG\r\n\x1a\n","PNG"),(b"PK\x03\x04","ZIP"),(b"%PDF-","PDF"),(b"\x7fELF","ELF"),(b"MZ","PE candidate"),(b"RIFF","RIFF container"),(b"ID3","MP3"),(b"OggS","Ogg"),(b"GIF8","GIF"))
def analyze_misc(path:str|Path,source_name:str|None=None)->dict[str,Any]:
 p=Path(path).resolve(strict=True)
 if not p.is_file() or p.stat().st_size>32*1024*1024:return {"success":False,"status":"invalid_arguments","findings":[],"error":"source must be a regular file no larger than 32 MiB"}
 d=p.read_bytes();name=source_name or p.name; findings=[]
 sig=[{"offset":m.start(),"type":label} for signature,label in _SIGS for m in re.finditer(re.escape(signature),d)]
 if len(sig)>1:findings.append(make_finding("Detected multiple recognized file signatures",{"signatures":sig[:100]},name,"polyglot_signature_scan",.75,"Inspect overlapping structures and validate each format parser").to_dict())
 if not any(x[0]==d[:len(x[0])] for x in _SIGS): findings.append(make_finding("No common file signature matched",{"header_hex":d[:64].hex()},name,"unknown_format_header",.3,"Try challenge-specific parsers or inspect the bytes as text").to_dict())
 text=d.decode("utf-8","replace")
 hidden=[{"offset":m.start(),"codepoint":f"U+{ord(m.group()):04X}","name":unicodedata.name(m.group(),"UNKNOWN")} for m in re.finditer("[\u200b-\u200f\u202a-\u202e\u2060\ufeff]",text)][:500]
 if hidden:findings.append(make_finding("Found invisible or direction-control Unicode characters",{"characters":hidden},name,"unicode_hidden_character_scan",.8,"Map invisible characters to bits or delimiters and inspect neighboring text").to_dict())
 binary=re.findall(r"(?<![01])[01]{8,}(?![01])",text)
 decoded=[]
 for run in binary[:50]:
  usable=run[:len(run)//8*8]
  if usable:
   raw=bytes(int(usable[i:i+8],2) for i in range(0,len(usable),8)); decoded.append({"source":run[:128],"ascii":raw.decode("ascii","replace")[:256]})
 if decoded:findings.append(make_finding("Found byte-aligned binary text candidates",{"candidates":decoded},name,"binary_text_candidates",.55,"Check whether candidate bytes form a meaningful next encoding").to_dict())
 return {"success":True,"status":"analyzed","engine":"misc","findings":findings,"capabilities":{"signature_polyglot_scan":True,"unicode_scan":True,"binary_text_decode":True,"qr_audio_ocr":False},"verification_status":"unverified"}
