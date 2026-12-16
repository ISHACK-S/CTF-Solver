"""Dependency-free initial forensic analysis for common CTF artifact formats."""

from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any

from .models import make_finding


def analyze_forensics(path: str | Path, source_name: str | None = None) -> dict[str, Any]:
    artifact = Path(path).resolve(strict=True)
    if not artifact.is_file() or artifact.stat().st_size > 128 * 1024 * 1024:
        return {"success": False, "status": "invalid_arguments", "findings": [], "error": "source must be a file no larger than 128 MiB"}
    data = artifact.read_bytes()
    name = source_name or artifact.name
    file_type = _detect_type(data[:8192])
    digest = hashlib.sha256(data).hexdigest()
    findings = [make_finding("Identified the file from its content signature", {"type": file_type, "size": len(data), "sha256": digest}, name, "signature_and_sha256", 1.0, "Choose a format-specific parser for deeper analysis").to_dict()]
    metadata = _image_metadata(data)
    if metadata:
        findings.append(make_finding("Extracted embedded image metadata", metadata, name, "png_jpeg_metadata", 0.9, "Review metadata for challenge clues").to_dict())
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        chunks = _png_chunks(data)
        if chunks:
            findings.append(make_finding("Parsed PNG chunk structure and CRCs", {"chunks": chunks[:500], "count": len(chunks)}, name, "png_chunk_inventory", 0.95, "Inspect ancillary chunks and any trailing bytes for hidden content").to_dict())
    if data.startswith(b"\xff\xd8"):
        eoi = data.rfind(b"\xff\xd9")
        if eoi >= 0 and eoi + 2 < len(data):
            trailer = data[eoi + 2:]
            trailer_hits = [{"offset": 0, "type": label} for signature, label in ((b"PK\x03\x04", "ZIP"), (b"\x7fELF", "ELF"), (b"\x89PNG\r\n\x1a\n", "PNG"), (b"%PDF-", "PDF")) if trailer.startswith(signature)]
            trailer_hits.extend(_embedded(trailer))
            findings.append(make_finding("Detected bytes appended after the JPEG end marker", {"eoi_offset": eoi, "trailing_size": len(trailer), "sha256": hashlib.sha256(trailer).hexdigest(), "embedded_signatures": trailer_hits[:100]}, name, "jpeg_trailing_data_inspection", 0.9, "Inspect the trailing bytes as a separate payload while preserving the original artifact").to_dict())
    embedded = _embedded(data)
    if embedded:
        findings.append(make_finding("Found embedded file signatures", {"offsets": embedded}, name, "embedded_signature_scan", 0.8, "Inspect the listed offsets as possible embedded payloads").to_dict())
    pcap = _pcap(data, file_type)
    if pcap:
        findings.append(make_finding("Summarized captured network protocols", pcap["summary"], name, "pcap_record_summary", 0.85, "Select a network protocol parser for relevant packets").to_dict())
        validation = _validate_capture(data)
        if validation["issues"]:
            findings.append(make_finding("Capture structure contains malformed or incomplete records", validation, name, "pcap_structure_validation", 0.98, "Treat packet counts and protocol findings as partial until the capture structure is repaired or validated").to_dict())
        if pcap["http"]:
            findings.append(make_finding("Found readable HTTP data in the challenge capture", {"messages": pcap["http"]}, name, "pcap_http_payload_scan", 0.7, "Validate any credential-like values in challenge context").to_dict())
        if pcap.get("tcp_streams"):
            findings.append(make_finding("Built best-effort sequence-ordered TCP payload streams", {"streams": pcap["tcp_streams"][:100], "reassembly_scope": "bounded payload ordering and overlap trimming; not a complete TCP implementation", "limitations": ["TCP sequence wrap, missing-segment gap recovery, and full retransmission semantics are not implemented"]}, name, "pcap_tcp_best_effort_stream_ordering", 0.75, "Validate stream completeness and protocol boundaries before interpreting reconstructed content").to_dict())
        if pcap.get("usb_hid_reports"):
            findings.append(make_finding("Extracted USBPcap HID keyboard report candidates", {"interfaces": pcap["usb_hid_interfaces"], "report_count": len(pcap["usb_hid_reports"]), "reports_hex": [item.hex() for item in pcap["usb_hid_reports"][:300]]}, name, "pcapng_usbhid_reports", 0.85, "Compare captures or decode key usage bytes in event order").to_dict())
    hid = _hid(data, file_type)
    if hid:
        findings.append(make_finding("Reconstructed text from USB HID keyboard reports", {"text": hid}, name, "usb_hid_boot_keyboard", 0.75, "Check keystrokes against the challenge prompt").to_dict())
    nested = _nested_zip(artifact)
    if nested:
        findings.append(make_finding("Archive contains nested ZIP entries", {"entries": nested}, name, "nested_zip_inventory", 0.9, "Use the bounded challenge intake extractor for nested archives").to_dict())
    protected = _encrypted_zip_entries(artifact)
    if protected:
        findings.append(make_finding("Archive contains password-protected entries", {"entries": protected[:100], "count": len(protected)}, name, "zip_encryption_flag_inspection", 0.95, "Obtain or investigate the challenge archive password before extraction").to_dict())
    return {"success": True, "status": "analyzed", "engine": "forensics", "file_type": file_type, "sha256": digest, "findings": findings, "candidate_flags": [], "verification_status": "unverified"}


def _detect_type(header: bytes) -> str:
    signatures = [(b"\x7fELF", "ELF"), (b"MZ", "PE candidate"), (b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"PK\x03\x04", "ZIP"), (b"%PDF-", "PDF"), (b"SQLite format 3\x00", "SQLite")]
    for signature, label in signatures:
        if header.startswith(signature):
            return label
    if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") or header.startswith(b"\x0a\x0d\x0d\x0a"):
        return "PCAP"
    return "unknown"


def _image_metadata(data: bytes) -> dict[str, Any]:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        offset, output = 8, {}
        while offset + 12 <= len(data):
            size = struct.unpack_from(">I", data, offset)[0]
            kind, chunk = data[offset + 4:offset + 8], data[offset + 8:offset + 8 + size]
            if len(chunk) != size:
                break
            if kind == b"IHDR" and len(chunk) >= 8:
                output["width"], output["height"] = struct.unpack_from(">II", chunk)
            elif kind == b"tEXt" and b"\x00" in chunk:
                key, value = chunk.split(b"\x00", 1)
                output[key.decode("latin1", "replace")] = value.decode("latin1", "replace")[:1024]
            elif kind == b"IEND":
                break
            offset += size + 12
        return output
    if data.startswith(b"\xff\xd8"):
        exif = _jpeg_exif(data)
        return {"jpeg_exif_marker_present": bool(exif), "jpeg_comment_marker_count": data.count(b"\xff\xfe"), **exif}
    if data.startswith((b"II*\x00", b"MM\x00*")):
        return _tiff_metadata(data, 0)
    return {}


def _png_chunks(data: bytes) -> list[dict[str, Any]]:
    out=[]; pos=8
    while pos+12<=len(data) and len(out)<10000:
        size=struct.unpack_from(">I",data,pos)[0]; kind=data[pos+4:pos+8]
        if size>len(data)-pos-12: out.append({"type":kind.decode("latin1"),"offset":pos,"truncated":True});break
        payload=data[pos+8:pos+8+size]; stored=struct.unpack_from(">I",data,pos+8+size)[0]
        out.append({"type":kind.decode("latin1"),"offset":pos,"length":size,"crc_valid":(zlib.crc32(kind+payload)&0xffffffff)==stored})
        pos+=size+12
        if kind==b"IEND":
            if pos<len(data):out.append({"type":"TRAILING_DATA","offset":pos,"length":len(data)-pos})
            break
    return out


_TIFF_NAMES={0x010E:"ImageDescription",0x010F:"Make",0x0110:"Model",0x0112:"Orientation",0x011A:"XResolution",0x011B:"YResolution",0x0131:"Software",0x0132:"DateTime",0x013B:"Artist",0x8298:"Copyright",0x8769:"ExifIFDPointer",0x8825:"GPSInfoIFDPointer",0x9003:"DateTimeOriginal",0x9004:"DateTimeDigitized",0x9286:"UserComment",0xA000:"FlashpixVersion",0xA001:"ColorSpace",0xA002:"PixelXDimension",0xA003:"PixelYDimension",0x0001:"GPSLatitudeRef",0x0002:"GPSLatitude",0x0003:"GPSLongitudeRef",0x0004:"GPSLongitude",0x001D:"GPSDateStamp"}
_TIFF_SIZES={1:1,2:1,3:2,4:4,5:8,7:1,8:2,9:4,10:8
}
def _tiff_metadata(data:bytes,base:int)->dict[str,Any]:
    if base<0 or base+8>len(data):return {}
    order=data[base:base+2]; endian="<" if order==b"II" else ">" if order==b"MM" else ""
    if not endian:return {}
    try:
        if struct.unpack_from(endian+"H",data,base+2)[0]!=42:return {}
        first=struct.unpack_from(endian+"I",data,base+4)[0]
    except struct.error:return {}
    result={};queue=[(first,"IFD0",0)];seen=set()
    while queue and len(seen)<32:
        rel,group,depth=queue.pop(0); absolute=base+rel
        if rel in seen or absolute+2>len(data):continue
        seen.add(rel);count=struct.unpack_from(endian+"H",data,absolute)[0]
        if count>2048 or absolute+2+count*12+4>len(data):continue
        for i in range(count):
            entry=absolute+2+i*12; tag,typ,n=struct.unpack_from(endian+"HHI",data,entry)
            unit=_TIFF_SIZES.get(typ)
            if not unit or n>1_000_000:continue
            total=unit*n; valuepos=entry+8 if total<=4 else base+struct.unpack_from(endian+"I",data,entry+8)[0]
            if valuepos<base or valuepos+total>len(data):continue
            raw=data[valuepos:valuepos+total]; key=f"{group}:{_TIFF_NAMES.get(tag,hex(tag))}"
            try:
                if typ==2:
                    val=raw.rstrip(b"\0").decode("utf-8","replace")
                    if tag==0x9286 and len(raw)>=8:
                        encoding=raw[:8].rstrip(b"\0").decode("ascii","replace")
                        val={"encoding":encoding,"value":raw[8:].rstrip(b"\0").decode("utf-8","replace")}
                elif typ==7 and tag==0x9286 and len(raw)>=8:
                    encoding=raw[:8].rstrip(b"\0").decode("ascii","replace")
                    val={"encoding":encoding,"value":raw[8:].rstrip(b"\0").decode("utf-8","replace")}
                elif typ in (1,7):val=raw.hex() if typ==7 else list(raw) if n>1 else raw[0]
                elif typ in (3,8):
                    vals=list(struct.unpack(endian+str(n)+("H" if typ==3 else "h"),raw));val=vals if n>1 else vals[0]
                elif typ in (4,9):
                    vals=list(struct.unpack(endian+str(n)+("I" if typ==4 else "i"),raw));val=vals if n>1 else vals[0]
                else:
                    fmt="II" if typ==5 else "ii"; vals=[struct.unpack_from(endian+fmt,raw,j*8) for j in range(n)]
                    val=[(a,b) for a,b in vals] if n>1 else (vals[0][0],vals[0][1])
            except (UnicodeError,struct.error):continue
            result[key]=val
            if tag in (0x8769,0x8825) and isinstance(val,int) and depth<4:queue.append((val,"EXIF" if tag==0x8769 else "GPS",depth+1))
        nextpos=absolute+2+count*12
        if nextpos+4<=len(data):
            nxt=struct.unpack_from(endian+"I",data,nextpos)[0]
            if nxt and depth<4:queue.append((nxt,group+"_next",depth+1))
    return result


def _jpeg_exif(data:bytes)->dict[str,Any]:
    pos=2
    while pos+4<=len(data) and data[pos]==0xff:
        while pos<len(data) and data[pos]==0xff:pos+=1
        if pos>=len(data):break
        marker=data[pos];pos+=1
        if marker in (0xd8,0xd9) or 0xd0<=marker<=0xd7:continue
        if pos+2>len(data):break
        length=struct.unpack_from(">H",data,pos)[0]
        if length<2 or pos+length>len(data):break
        payload=data[pos+2:pos+length]
        if marker==0xe1 and payload.startswith(b"Exif\0\0"):
            return _tiff_metadata(payload,6)
        if marker==0xda:break
        pos+=length
    return {}


def _embedded(data: bytes) -> list[dict[str, Any]]:
    signatures = {b"PK\x03\x04": "ZIP", b"\x7fELF": "ELF", b"\x89PNG\r\n\x1a\n": "PNG", b"%PDF-": "PDF"}
    hits = []
    for signature, label in signatures.items():
        offset = 1
        while (index := data.find(signature, offset)) >= 0:
            hits.append({"offset": index, "type": label})
            offset = index + len(signature)
            if len(hits) >= 100:
                return sorted(hits, key=lambda item: item["offset"])
    return sorted(hits, key=lambda item: item["offset"])


def _pcap(data: bytes, file_type: str):
    if file_type != "PCAP":
        return None
    if data.startswith(b"\x0a\x0d\x0d\x0a"):
        interfaces, packets = _read_pcapng(data)
        summary, streams, hid = _analyze_packets(packets, interfaces)
        return {"summary": {"format":"pcapng","size":len(data),"packets":len(packets),"interfaces":interfaces,**summary},"http":_http(b"\n".join(streams)),"tcp_streams":[x.decode("latin1","replace")[:65536] for x in streams[:100]],"usb_hid_interfaces":[i for i,x in enumerate(interfaces) if x==249],"usb_hid_reports":hid[:10000]}
    endian = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    offset, protocols, records = 24, Counter(), []
    while offset + 16 <= len(data) and len(records) < 100000:
        _, _, captured, _ = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if captured > len(data) - offset or captured > 16 * 1024 * 1024:
            break
        packet = data[offset:offset + captured]
        offset += captured
        records.append((0,packet))
    summary, streams, hid = _analyze_packets(records,[1])
    return {"summary":{"format":"pcap","packets":len(records),"protocols":summary},"http":_http(b"\n".join(streams)),"tcp_streams":[x.decode("latin1","replace")[:65536] for x in streams[:100]],"usb_hid_interfaces":[],"usb_hid_reports":hid}


def _validate_capture(data: bytes) -> dict[str, Any]:
    issues: list[str] = []
    packets = blocks = 0
    if data.startswith(b"\x0a\x0d\x0d\x0a"):
        pos = 0; endian = ""
        while pos < len(data):
            if len(data) - pos < 12:
                issues.append(f"trailing truncated block header at offset {pos}"); break
            if data[pos:pos+4] == b"\x0a\x0d\x0d\x0a":
                bom = data[pos+8:pos+12]
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else ""
                if not endian:
                    issues.append(f"invalid byte-order magic at offset {pos}"); break
                kind = 0x0A0D0D0A
            elif endian:
                kind = struct.unpack_from(endian+"I", data, pos)[0]
            else:
                issues.append("section header block missing at start of PCAPNG"); break
            length = struct.unpack_from(endian+"I", data, pos+4)[0]
            if length < 12 or length % 4 or length > len(data)-pos:
                issues.append(f"invalid/truncated block length {length} at offset {pos}"); break
            if struct.unpack_from(endian+"I", data, pos+length-4)[0] != length:
                issues.append(f"block length trailer mismatch at offset {pos}"); break
            if kind == 6: packets += 1
            blocks += 1; pos += length
        return {"format": "PCAPNG", "valid": not issues, "blocks_validated": blocks, "enhanced_packet_blocks": packets, "issues": issues}
    if len(data) < 24:
        return {"format": "PCAP", "valid": False, "packets_validated": 0, "issues": ["global header is truncated"]}
    endian = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    major, minor = struct.unpack_from(endian+"HH", data, 4)
    snaplen = struct.unpack_from(endian+"I", data, 16)[0]
    if (major, minor) != (2, 4): issues.append(f"unexpected PCAP version {major}.{minor}")
    if snaplen == 0: issues.append("snapshot length is zero")
    pos = 24
    while pos < len(data):
        if len(data)-pos < 16:
            issues.append(f"packet header truncated at offset {pos}"); break
        _, _, captured, original = struct.unpack_from(endian+"IIII", data, pos)
        if captured > snaplen:
            issues.append(f"captured packet length exceeds snaplen at offset {pos}"); break
        if captured > len(data)-(pos+16):
            issues.append(f"packet payload truncated at offset {pos}"); break
        if original < captured:
            issues.append(f"original packet length smaller than captured length at offset {pos}")
        packets += 1; pos += 16+captured
    return {"format": "PCAP", "valid": not issues, "packets_validated": packets, "issues": issues}


def _read_pcapng(data:bytes):
    pos=0; endian="<"; interfaces=[]; packets=[]; blocks=0
    while pos+12<=len(data) and blocks<200000:
        if data[pos:pos+4]==b"\x0a\x0d\x0d\x0a":
            if pos+12>len(data):break
            bom=data[pos+8:pos+12]; endian="<" if bom==b"\x4d\x3c\x2b\x1a" else ">" if bom==b"\x1a\x2b\x3c\x4d" else ""
            if not endian:break
            typ=0x0a0d0d0a
        else:
            if not endian:break
            typ=struct.unpack_from(endian+"I",data,pos)[0]
        length=struct.unpack_from(endian+"I",data,pos+4)[0]
        if length<12 or length>len(data)-pos or struct.unpack_from(endian+"I",data,pos+length-4)[0]!=length:break
        block=data[pos:pos+length];blocks+=1
        if typ==1 and length>=20:interfaces.append(struct.unpack_from(endian+"H",block,8)[0])
        elif typ==6 and length>=32:
            iid,caplen=struct.unpack_from(endian+"I",block,8)[0],struct.unpack_from(endian+"I",block,20)[0]
            if caplen<=length-32:packets.append((iid,block[28:28+caplen]))
        elif typ==3 and length>=16 and interfaces:packets.append((0,block[12:length-4][:length-16]))
        pos+=length
    return interfaces,packets


def _analyze_packets(packets,interfaces):
    protocols=Counter(); streams={}; hid=[]
    for iid,packet in packets[:100000]:
        link=interfaces[iid] if iid<len(interfaces) else -1
        if link==249:
            if len(packet)>=28:
                try:
                    hlen=struct.unpack_from("<H",packet,0)[0]; function=struct.unpack_from("<H",packet,14)[0]; info=packet[16]; dev=struct.unpack_from("<H",packet,19)[0]; endpoint=packet[21]
                    payload=packet[hlen:]
                    if function==9 and info==1 and dev==3 and endpoint==0x81 and len(payload)>=8:hid.append(payload[:8])
                except struct.error:pass
            continue
        if link!=1 or len(packet)<14:continue
        typ=struct.unpack_from(">H",packet,12)[0]; off=14
        while typ==0x8100 and off+4<=len(packet):typ=struct.unpack_from(">H",packet,off+2)[0];off+=4
        if typ==0x0806:protocols["ARP"]+=1;continue
        if typ==0x86dd:protocols["IPv6"]+=1;continue
        if typ!=0x0800 or off+20>len(packet):continue
        ihl=(packet[off]&15)*4
        if ihl<20 or off+ihl>len(packet):continue
        proto=packet[off+9];src=packet[off+12:off+16];dst=packet[off+16:off+20];protocols["IPv4"]+=1;protocols[{6:"TCP",17:"UDP"}.get(proto,f"IP protocol {proto}")]+=1
        if proto!=6 or off+ihl+20>len(packet):continue
        tcp=off+ihl; sport,dport,seq=struct.unpack_from(">HHI",packet,tcp); thl=(packet[tcp+12]>>4)*4
        if thl<20:continue
        payload=packet[tcp+thl:]
        if payload:
            key=(src,dst,sport,dport); streams.setdefault(key,[]).append((seq,payload))
    assembled=[]
    for key,parts in list(streams.items())[:1000]:
        out=bytearray();end=None
        for seq,payload in sorted(parts,key=lambda x:x[0]):
            if end is not None and seq<end:
                overlap=end-seq
                if overlap>=len(payload):continue
                payload=payload[overlap:]
            out.extend(payload);end=seq+len(payload)
            if len(out)>2*1024*1024:break
        assembled.append(bytes(out[:2*1024*1024]))
    return dict(protocols),assembled,hid


def _http(data: bytes) -> list[str]:
    patterns = (rb"(?:GET|POST|PUT|DELETE|PATCH|HTTP/1\.[01]) [^\r\n]{1,500}", rb"(?:Authorization|Cookie|Set-Cookie|Host|Content-Type): [^\r\n]{1,500}", rb"(?:username|user)=.{0,200}&(?:password|pass)=.{1,300}")
    found=[m.group().decode("latin1", "replace") for pattern in patterns for m in re.finditer(pattern, data, re.IGNORECASE)]
    for block in re.split(rb"\r?\n\r?\n",data):
        if re.search(rb"\b(?:GET|POST|PUT|DELETE|PATCH)\s+",block,re.I) and len(block)<=65536:
            found.append(block.decode("latin1","replace"))
    return list(dict.fromkeys(found))[:100]


_HID_KEYS = {code: chr(code + 93) for code in range(4, 30)} | {0x28: "\n", 0x2C: " "} | dict(zip(range(0x1E, 0x28), "1234567890"))
_HID_SHIFT = dict(zip("abcdefghijklmnopqrstuvwxyz1234567890", "ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()"))


def _hid(data: bytes, file_type: str) -> str:
    if file_type != "PCAP":
        return ""
    output = []
    for offset in range(max(0, len(data) - 7)):
        report = data[offset:offset + 8]
        if len(report) != 8 or report[1] != 0 or not any(report[2:]):
            continue
        key = next((value for code, value in _HID_KEYS.items() if code in report[2:]), None)
        if key:
            output.append(_HID_SHIFT.get(key, key) if report[0] & 0x22 else key)
    return "".join(output)[:4096]


def compare_hid_captures(player_path: str | Path, reference_path: str | Path, player_name="player.pcapng", reference_name="reference.pcapng") -> dict[str, Any]:
    """Compare supported USBPcap boot-keyboard reports; candidate bytes remain unverified."""
    results=[]
    for path in (player_path,reference_path):
        p=Path(path).resolve(strict=True)
        if not p.is_file() or p.stat().st_size>128*1024*1024:return {"success":False,"status":"invalid_arguments","findings":[],"error":"capture must be a regular file no larger than 128 MiB"}
        data=p.read_bytes(); kind=_detect_type(data[:8192]); parsed=_pcap(data,kind)
        if parsed is None:return {"success":False,"status":"invalid_arguments","findings":[],"error":"both artifacts must be supported PCAP or PCAPNG captures"}
        if not parsed.get("usb_hid_interfaces"):
            return {"success":False,"status":"unsupported","findings":[],"error":"capture does not contain a supported USBPcap interface"}
        results.append(parsed["usb_hid_reports"])
    if not results[0] or not results[1]:
        return {"success":False,"status":"unsupported","findings":[],"error":"no completed keyboard reports matched the supported device 3 / endpoint 0x81 layout"}
    player,reference=results; findings=[]
    if len(player)!=len(reference):
        findings.append(make_finding("USB HID capture report counts differ",{"player_count":len(player),"reference_count":len(reference)},player_name,"usb_hid_report_count_comparison",.7,"Align captures by device and timestamp before comparing reports").to_dict())
        return {"success":True,"status":"analyzed","engine":"forensics","findings":findings,"candidate_flags":[],"verification_status":"unverified"}
    differences=[]; decoded=[]
    for index,(left,right) in enumerate(zip(player,reference)):
        for position in range(2,8):
            if left[position]!=right[position]:
                delta=(left[position]-right[position])&255
                differences.append({"report_index":index,"keycode_slot":position,"player":left[position],"reference":right[position],"delta":delta})
                decoded.append(delta)
    text=bytes(decoded).decode("ascii","replace")
    findings.append(make_finding("Compared matching USB HID boot-keyboard report positions",{"report_count":len(player),"changed_keycode_slots":len(differences),"differences":differences[:500],"candidate_text":text if text.isprintable() else "","player_capture":player_name,"reference_capture":reference_name},player_name,"usb_hid_differential_comparison",.7,"Check capture alignment, HID descriptors, and whether changes form a challenge-consistent message").to_dict())
    return {"success":True,"status":"analyzed","engine":"forensics","findings":findings,"candidate_flags":[],"verification_status":"unverified"}


def _nested_zip(path: Path) -> list[str]:
    output=[];seen=0;expanded=0
    def scan(blob:bytes,prefix:str,depth:int):
        nonlocal seen,expanded
        if depth>4 or seen>=500 or expanded>=64*1024*1024:return
        try:
            with zipfile.ZipFile(io.BytesIO(blob)) as archive:
                for item in archive.infolist():
                    seen+=1
                    name=f"{prefix}{item.filename}"
                    if item.is_dir():continue
                    if item.file_size>16*1024*1024 or expanded+item.file_size>64*1024*1024:
                        output.append(f"{name} (skipped: per-file or aggregate analysis cap)");continue
                    if item.compress_size and item.file_size/max(1,item.compress_size)>200:
                        output.append(f"{name} (skipped: compression-ratio cap)");continue
                    if item.file_size<=2 and not name.lower().endswith(".zip"):continue
                    try:
                        with archive.open(item) as source: child=source.read(min(item.file_size,16*1024*1024)+1)
                    except (OSError,RuntimeError,zipfile.BadZipFile):continue
                    expanded+=len(child)
                    if child.startswith(b"PK\x03\x04"):
                        output.append(name)
                        if depth<4:scan(child,name+"!",depth+1)
        except (zipfile.BadZipFile,OSError,ValueError):return
    try:
        if zipfile.is_zipfile(path):scan(path.read_bytes(),"",0)
    except OSError:return []
    return output[:100]


def _encrypted_zip_entries(path: Path) -> list[dict[str, Any]]:
    try:
        with zipfile.ZipFile(path) as archive:
            return [{"name": info.filename, "size": info.file_size, "compressed_size": info.compress_size}
                    for info in archive.infolist()[:10000] if info.flag_bits & 1]
    except (zipfile.BadZipFile, OSError):
        return []
