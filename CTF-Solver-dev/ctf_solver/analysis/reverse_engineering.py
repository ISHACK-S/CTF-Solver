"""Bounded static executable inspection; never loads or executes a target binary."""
from __future__ import annotations

import re
import struct
import zipfile
import io
from pathlib import Path
from typing import Any

from .models import make_finding

MAX_FILE = 128 * 1024 * 1024

def analyze_binary(path: str | Path, source_name: str | None = None) -> dict[str, Any]:
    p = Path(path).resolve(strict=True)
    if not p.is_file() or p.stat().st_size > MAX_FILE:
        return {"success": False, "status": "invalid_arguments", "findings": [], "error": "binary must be a regular file no larger than 128 MiB"}
    data = p.read_bytes(); name = source_name or p.name
    findings = []
    info = _elf(data) if data.startswith(b"\x7fELF") else _pe(data) if data.startswith(b"MZ") else _apk(data) if data.startswith(b"PK\x03\x04") else _unity_metadata(data, p.name)
    if info:
        findings.append(make_finding("Parsed executable headers without running the file", info, name, info["format"].lower()+"_header_parse", .98, "Review sections and code using an isolated disassembler").to_dict())
    strings = _strings(data)
    if strings:
        findings.append(make_finding("Extracted bounded printable strings", {"count":len(strings),"strings":strings[:200]}, name, "ascii_utf16le_strings", .85, "Search strings for prompts, URLs, keys, and flag checks").to_dict())
    return {"success": True, "status":"analyzed", "engine":"reverse_engineering", "format": info["format"] if info else "unknown", "findings":findings, "capabilities":{"static_headers":bool(info),"strings":True,"pe_imports_exports":bool(info and info.get("format")=="PE"),"elf_sections_symbols":bool(info and info.get("format")=="ELF"),"apk_inventory":bool(info and info.get("format")=="APK"),"disassembly":False,"decompilation":False}, "verification_status":"unverified"}

def _strings(data: bytes, minimum: int=4) -> list[str]:
    out=[]
    for pattern in (rb"[\x20-\x7e]{"+str(minimum).encode()+rb",}", rb"(?:[\x20-\x7e]\x00){"+str(minimum).encode()+rb",}"):
        for m in re.finditer(pattern,data):
            raw=m.group(); text=(raw if pattern.startswith(b"[") else raw[::2]).decode("ascii","replace")
            out.append(text[:512])
            if len(out)>=1000: return out
    return list(dict.fromkeys(out))

def _elf(d: bytes) -> dict[str, Any] | None:
    if len(d)<20:return None
    cls,endian=d[4],d[5]
    if cls not in (1,2) or endian not in (1,2):return None
    e="<" if endian==1 else ">"; bits=32 if cls==1 else 64
    try:
        machine=struct.unpack_from(e+"H",d,18)[0]
        entry=struct.unpack_from(e+("I" if cls==1 else "Q"),d,24)[0]
        phoff=struct.unpack_from(e+("I" if cls==1 else "Q"),d,28 if cls==1 else 32)[0]
        shoff=struct.unpack_from(e+("I" if cls==1 else "Q"),d,32 if cls==1 else 40)[0]
        shentsize,shnum,shstr=struct.unpack_from(e+"HHH",d,46 if cls==1 else 58)
        phentsize,phnum=struct.unpack_from(e+"HH",d,42 if cls==1 else 54)
        program_headers=[];has_stack=None;relro=False
        phfmt=e+("IIIIIIII" if cls==1 else "IIQQQQQQ");minph=struct.calcsize(phfmt)
        if phoff and phentsize>=minph and phnum<=8192 and phoff+phentsize*phnum<=len(d):
            for i in range(phnum):
                h=struct.unpack_from(phfmt,d,phoff+i*phentsize)
                typ=h[0];flags=h[6] if cls==1 else h[1]
                if typ==0x6474e551:has_stack=not bool(flags&1)
                if typ==0x6474e552:relro=True
                program_headers.append({"type":typ,"flags":hex(flags)})
        sections=[];symbols=[]
        if shoff and shentsize>=(40 if cls==1 else 64) and shnum<=8192 and shoff+shentsize*shnum<=len(d):
            fmt=e+("IIIIIIIIII" if cls==1 else "IIQQQQIIQQ")
            raw=[struct.unpack_from(fmt,d,shoff+i*shentsize) for i in range(shnum)]
            names=b""
            if shstr<len(raw):
                h=raw[shstr]; start,size=h[4],h[5]
                if start+size<=len(d):names=d[start:start+size]
            for idx,h in enumerate(raw):
                nidx,typ,flags,addr,offset,size,link,info_idx,align,entsize=h
                secname=_cstr(names,nidx)
                sections.append({"index":idx,"name":secname,"type":typ,"flags":hex(flags),"address":addr,"offset":offset,"size":size,"link":link})
                if typ not in (2,11) or not entsize or offset+size>len(d) or link>=len(raw):continue
                st=raw[link]; strtab=d[st[4]:st[4]+st[5]] if st[4]+st[5]<=len(d) else b""
                symfmt=e+("IIIBBH" if cls==1 else "IBBHQQ"); symstep=max(entsize,struct.calcsize(symfmt))
                for spos in range(offset,min(offset+size,len(d)),symstep):
                    if spos+struct.calcsize(symfmt)>len(d):break
                    ent=struct.unpack_from(symfmt,d,spos); nameidx=ent[0]
                    nm=_cstr(strtab,nameidx)
                    if nm and len(symbols)<5000:symbols.append({"name":nm,"table":"dynamic" if typ==11 else "static","section_index":ent[5] if cls==1 else ent[3]})
        elf_type=struct.unpack_from(e+"H",d,16)[0]
        return {"format":"ELF","bits":bits,"endianness":"little" if endian==1 else "big","type":elf_type,"architecture":{3:"x86",40:"ARM",62:"x86-64",183:"AArch64",243:"RISC-V"}.get(machine,"unknown"),"entry_point":entry,"program_headers_offset":phoff if phoff<len(d) else None,"section_headers_offset":shoff if shoff<len(d) else None,"sections":sections,"symbols":symbols,"program_headers":program_headers,"mitigations":{"pie_candidate":elf_type==3,"nx_stack":has_stack,"gnu_relro":relro,"stack_canary_string_present":b"__stack_chk_fail" in d},"file_size":len(d)}
    except struct.error:return None

def _pe(d: bytes) -> dict[str, Any] | None:
    if len(d)<0x40:return None
    try:
        off=struct.unpack_from("<I",d,0x3c)[0]
        if off+24>len(d) or d[off:off+4]!=b"PE\0\0":return None
        machine,nsec,_,_,_,optsz,chars=struct.unpack_from("<HHIIIHH",d,off+4)
        opt=off+24
        if opt+optsz>len(d) or optsz<2:return None
        magic=struct.unpack_from("<H",d,opt)[0]
        entry=struct.unpack_from("<I",d,opt+16)[0] if optsz>=20 else None
        imagebase=struct.unpack_from("<Q" if magic==0x20b else "<I",d,opt+(24 if magic==0x20b else 28))[0] if magic in (0x10b,0x20b) and optsz >= (32 if magic==0x20b else 32) else None
        sections=[]; pos=opt+optsz
        for i in range(min(nsec,96)):
            if pos+40>len(d):break
            s=d[pos:pos+40]; sections.append({"name":s[:8].split(b"\0")[0].decode("ascii","replace"),"virtual_size":struct.unpack_from("<I",s,8)[0],"raw_size":struct.unpack_from("<I",s,16)[0],"characteristics":hex(struct.unpack_from("<I",s,36)[0])});pos+=40
        dirs=opt+(112 if magic==0x20b else 96); dir_count=struct.unpack_from("<I",d,opt+(108 if magic==0x20b else 92))[0] if optsz>=(112 if magic==0x20b else 96) else 0
        dllchars=struct.unpack_from("<H",d,opt+70)[0] if optsz>=72 else 0
        sec_rows=[]; pos=opt+optsz
        for i in range(min(nsec,96)):
            if pos+40>len(d):break
            s=d[pos:pos+40]; sec_rows.append((struct.unpack_from("<I",s,12)[0],struct.unpack_from("<I",s,8)[0],struct.unpack_from("<I",s,20)[0],struct.unpack_from("<I",s,16)[0]));pos+=40
        def rva_offset(rva):
            for va,vsize,rawptr,rawsize in sec_rows:
                if va<=rva<va+max(vsize,rawsize):
                    off=rawptr+(rva-va)
                    return off if off<len(d) else None
            return rva if rva<len(d) else None
        def cstr_at(rva):
            off=rva_offset(rva)
            if off is None:return ""
            end=d.find(b"\0",off,min(len(d),off+4096))
            return d[off:end if end>=0 else min(len(d),off+4096)].decode("ascii","replace")
        imports=[];exports=[];directory_info=[]
        def directory(i):
            if i>=dir_count or dirs+(i+1)*8>opt+optsz:return (0,0)
            return struct.unpack_from("<II",d,dirs+i*8)
        exp_rva,exp_size=directory(0)
        if exp_rva and exp_size:
            eo=rva_offset(exp_rva)
            if eo is not None and eo+40<=len(d):
                _,_,_,_,name_rva,base,nfunc,nname,funcs,names,ords=struct.unpack_from("<IIHHIIIIIII",d,eo)
                no,oo=rva_offset(names),rva_offset(ords)
                if no is not None and oo is not None:
                    for i in range(min(nname,4096)):
                        if no+i*4+4>len(d) or oo+i*2+2>len(d):break
                        nr=struct.unpack_from("<I",d,no+i*4)[0]; ordinal=struct.unpack_from("<H",d,oo+i*2)[0]
                        exports.append({"name":cstr_at(nr),"ordinal":base+ordinal})
        imp_rva,imp_size=directory(1)
        io_rva=rva_offset(imp_rva) if imp_rva else None
        if io_rva is not None:
            width=8 if magic==0x20b else 4
            for i in range(min(256,imp_size//20+1)):
                at=io_rva+i*20
                if at+20>len(d):break
                oft,time,chain,name_rva,ft=struct.unpack_from("<IIIII",d,at)
                if not any((oft,time,chain,name_rva,ft)):break
                dll=cstr_at(name_rva); thunk=rva_offset(oft or ft); symbols=[]
                if thunk is not None:
                    for j in range(2048):
                        to=thunk+j*width
                        if to+width>len(d):break
                        val=int.from_bytes(d[to:to+width],"little")
                        if not val:break
                        ordinal_mask=1<<(width*8-1)
                        symbols.append({"ordinal":val&0xffff} if val&ordinal_mask else {"name":cstr_at(val+2) if rva_offset(val) is not None else ""})
                imports.append({"library":dll,"symbols":symbols})
        return {"format":"PE","machine":machine,"architecture":{0x14c:"x86",0x8664:"x86-64",0x1c0:"ARM",0xaa64:"ARM64"}.get(machine,"unknown"),"optional_header":"PE32+" if magic==0x20b else "PE32" if magic==0x10b else "unknown","entry_point_rva":entry,"image_base":imagebase,"section_count":nsec,"sections":sections,"imports":imports,"exports":exports,"dll_characteristics":hex(dllchars) if optsz>=72 else None,"mitigations":{"high_entropy_va":bool(dllchars&0x20),"aslr_dynamic_base":bool(dllchars&0x40),"dep_nx_compat":bool(dllchars&0x100),"control_flow_guard":bool(dllchars&0x4000),"relocations_stripped":bool(chars&0x0001)},"file_characteristics":hex(chars)}
    except struct.error:return None


def _cstr(table:bytes,offset:int)->str:
    if offset<0 or offset>=len(table):return ""
    end=table.find(b"\0",offset)
    return table[offset:end if end>=0 else len(table)].decode("utf-8","replace")[:512]


def _apk(data:bytes)->dict[str,Any]:
    result={"format":"APK","manifest_present":False,"manifest_xml":"unsupported_binary_xml","native_libraries":[],"dex_files":[],"entries":[]}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos=z.infolist()[:5000]; result["entries_count"]=len(z.infolist())
            for info in infos:
                name=info.filename
                if name=="AndroidManifest.xml":
                    result["manifest_present"]=True
                    if info.file_size<=2*1024*1024:
                        raw=z.read(info)
                        if raw.lstrip().startswith(b"<"):result["manifest_xml"]=raw.decode("utf-8","replace")[:200000]
                elif name.startswith("lib/") and name.endswith(".so"):result["native_libraries"].append(name)
                elif re.fullmatch(r"classes\d*\.dex",name):result["dex_files"].append(name)
                if len(result["entries"])<300:result["entries"].append(name)
    except (zipfile.BadZipFile,RuntimeError,OSError):result["format"]="malformed APK candidate"
    return result


def _unity_metadata(data:bytes,name:str)->dict[str,Any]|None:
    if len(data)>=8 and data[:4] in (b"\xaf\x1b\xb1\xfa",b"\xfa\xb1\x1b\xaf"):
        version=int.from_bytes(data[4:8],"little")
        return {"format":"Unity IL2CPP global-metadata candidate","metadata_version":version,"size":len(data),"name":name,"parsing":"header-only; method/field tables and Unity assets are not decoded"}
    return None
