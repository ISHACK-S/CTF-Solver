import struct
import tempfile
import unittest
import zipfile
import io
import base64
import hashlib
import hmac
import json
from pathlib import Path

from ctf_solver.analysis.misc import analyze_misc
from ctf_solver.analysis.orchestrator import analyze_challenge
from ctf_solver.analysis.pwn import analyze_pwn
from ctf_solver.analysis.registry import run_analysis
from ctf_solver.analysis.reverse_engineering import analyze_binary
from ctf_solver.analysis.web import analyze_web
from ctf_solver.registry import discover_engine


class MultiDomainTests(unittest.TestCase):
    def test_pe_headers_and_strings_are_static(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "sample.bin"
            # Minimal PE signature, COFF header, and PE32 optional header.
            data = bytearray(0x200)
            data[:2] = b"MZ"; struct.pack_into("<I", data, 0x3c, 0x80)
            data[0x80:0x84] = b"PE\0\0"
            struct.pack_into("<HHIIIHH", data, 0x84, 0x14c, 0, 0, 0, 0, 0xe0, 0x102)
            struct.pack_into("<H", data, 0x98, 0x10b)
            data[0x180:0x195] = b"CTF_STATIC_MARKER\0"
            p.write_bytes(data)
            result = analyze_binary(p)
        self.assertEqual("PE", result["format"])
        self.assertIn("PE", str(result["findings"]))
        self.assertFalse(result["capabilities"]["disassembly"])

    def test_pe_import_export_tables_are_parsed_from_synthetic_fixture(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"imports.exe";p.write_bytes(_synthetic_pe_tables())
            result=analyze_binary(p)
        info=next(f["evidence"] for f in result["findings"] if f["analysis_method"]=="pe_header_parse")
        self.assertEqual("ExitProcess",info["imports"][0]["symbols"][0]["name"])
        self.assertEqual("check_password",info["exports"][0]["name"])

    def test_elf_sections_symbols_and_mitigation_headers(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"sample.elf";p.write_bytes(_synthetic_elf());result=analyze_binary(p)
        info=next(f["evidence"] for f in result["findings"] if f["analysis_method"]=="elf_header_parse")
        self.assertIn(".symtab",[s["name"] for s in info["sections"]])
        self.assertIn("challenge_check",[s["name"] for s in info["symbols"]])

    def test_validated_objdump_can_disassemble_session_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/"sample.exe").write_bytes(_synthetic_pe_tables())
            probe=discover_engine().run("objdump.version",{})
            result=run_analysis("reverse_engineering.disassemble",{"filename":"sample.exe"},root)
        if probe.get("success"):
            self.assertTrue(result["success"],result)
            self.assertIn("objdump_static_disassembly",{f["analysis_method"] for f in result["findings"]})
        else:self.assertEqual("unsupported",result["status"])

    def test_apk_inventory_and_il2cpp_header_are_identified(self):
        with tempfile.TemporaryDirectory() as temp:
            apk=Path(temp)/"app.apk";buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w") as z:
                z.writestr("AndroidManifest.xml", "<manifest package='test.fixture'/>")
                z.writestr("lib/x86_64/libsample.so", b"\\x7fELF"+b"0"*32)
                z.writestr("classes.dex", b"dex\\n")
            apk.write_bytes(buf.getvalue());r=analyze_binary(apk)
            metadata=Path(temp)/"global-metadata.dat";metadata.write_bytes(bytes.fromhex("af1bb1fa6b000000")+b"0"*40)
            u=analyze_binary(metadata)
        apkinfo=next(f["evidence"] for f in r["findings"] if f["analysis_method"]=="apk_header_parse")
        self.assertIn("lib/x86_64/libsample.so",apkinfo["native_libraries"])
        self.assertEqual("Unity IL2CPP global-metadata candidate",u["format"])

    def test_pwn_source_patterns_are_leads_not_confirmed_vulnerabilities(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"vuln.c";p.write_text('void f(char *x) { gets(x); printf(x); }')
            result=analyze_pwn(p)
        patterns={f["evidence"]["pattern"] for f in result["findings"]}
        self.assertEqual({"unbounded_copy","format_string_candidate"},patterns)
        self.assertTrue(all(f["confidence"]<.5 for f in result["findings"]))

    def test_web_analysis_is_offline_and_decodes_jwt_payload_only(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"index.html"
            p.write_text('<form action="/login" method="post"><input name="user"></form><script>let x=1</script>')
            r=analyze_web(p)
        self.assertTrue(r["capabilities"]["offline_html_source_triage"])
        self.assertFalse(r["capabilities"]["active_http_testing"])
        self.assertIn("html_structure_parse",{f["analysis_method"] for f in r["findings"]})

    def test_jwt_hs256_signature_verification_uses_supplied_key(self):
        key="synthetic-only-key"
        b64=lambda x:base64.urlsafe_b64encode(x).rstrip(b"=").decode()
        header=b64(b'{"alg":"HS256","typ":"JWT"}');payload=b64(b'{"role":"admin"}')
        signature=b64(hmac.new(key.encode(),f"{header}.{payload}".encode(),hashlib.sha256).digest())
        token=f"{header}.{payload}.{signature}"
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"response.txt";p.write_text(token)
            valid=analyze_web(p,jwt_hs256_key=key);invalid=analyze_web(p,jwt_hs256_key="wrong")
        vf=next(x for x in valid["findings"] if x["analysis_method"].startswith("jwt_"))
        inf=next(x for x in invalid["findings"] if x["analysis_method"].startswith("jwt_"))
        self.assertEqual("valid",vf["evidence"]["signature_status"])
        self.assertEqual("invalid",inf["evidence"]["signature_status"])

    def test_web_handoff_dispatches_encoded_link_to_crypto_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/"index.html").write_text('<html><a href="SGVsbG9UZXN0Q1RG">go</a></html>')
            result=analyze_challenge(root,engines=["web"])
        self.assertEqual("web",result["handoffs"][0]["from_engine"])
        self.assertEqual("crypto",result["handoffs"][0]["to_engine"])
        self.assertIn("analyzed_from_handoff",result["engine_results"]["crypto"]["status"])

    def test_misc_detects_hidden_unicode_and_multiple_signatures(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"odd.bin";p.write_bytes(b"\x89PNG\r\n\x1a\nabc" + "\u200b".encode("utf-8") + b"PK\x03\x04")
            result=analyze_misc(p)
        methods={f["analysis_method"] for f in result["findings"]}
        self.assertIn("polyglot_signature_scan",methods)
        self.assertIn("unicode_hidden_character_scan",methods)

    def test_orchestrator_multilabels_and_bounds(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/"page.html").write_text('<form action="/x"><input name="a"></form>')
            result=analyze_challenge(root,engines=["web","misc"])
            self.assertIn("web",result["classification"])
            self.assertIn("web",result["engine_results"])
            self.assertTrue(all("engine" in f for f in result["findings"]))
            self.assertEqual("invalid_arguments",analyze_challenge(root,["..\\secret"])["status"])

    def test_registry_exposes_typed_native_operations(self):
        with tempfile.TemporaryDirectory() as temp:
            p=Path(temp)/"a.html";p.write_text("<html><form></form></html>")
            self.assertEqual("analyzed",run_analysis("web.file",{"filename":"a.html"},Path(temp))["status"])
            self.assertEqual("unsupported",run_analysis("android.apk",{},Path(temp))["status"])

    def test_registered_strings_integration_extracts_fixture_marker(self):
        from ctf_solver.registry import discover_engine
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);artifact=root/"strings.txt";artifact.write_text("SYNTHETIC_NATIVE_STRINGS_MARKER_15\n")
            engine=discover_engine();cap=engine.capabilities.get("strings")
            if not cap or not cap.supported:self.skipTest("GNU strings is not installed")
            result=run_analysis("reverse_engineering.native_tools",{"filename":"strings.txt"},root)
        self.assertTrue(result["success"],result)
        self.assertIn("SYNTHETIC_NATIVE_STRINGS_MARKER_15",str(result["findings"]))
        self.assertEqual("completed",result["operations_attempted"][0]["status"])

    def test_investigator_selects_native_tools_only_when_available(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/"challenge.elf").write_bytes(_synthetic_elf())
            result=run_analysis("analysis.investigate",{"engines":["reverse_engineering"],"budgets":{"max_iterations":4}},root)
        operations={row["operation"]:row for row in result["operations_performed"]}
        self.assertIn("reverse_engineering.native_tools",operations)
        self.assertTrue(operations["reverse_engineering.native_tools"]["success"])

    def test_investigator_dispatches_capture_to_unified_forensics_operation(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);capture=root/"synthetic.pcap"
            capture.write_bytes(bytes.fromhex("d4c3b2a1")+(2).to_bytes(2,"little")+(4).to_bytes(2,"little")+
                                bytes(8)+(65535).to_bytes(4,"little")+(1).to_bytes(4,"little"))
            result=run_analysis("analysis.investigate",{"engines":["forensics"],"budgets":{"max_iterations":1}},root)
        self.assertTrue(result["operations_performed"])
        self.assertEqual("forensics.file",result["operations_performed"][0]["operation"])
        self.assertEqual("completed",result["operations_performed"][0]["state"])


if __name__ == "__main__": unittest.main()


def _synthetic_pe_tables():
    d=bytearray(0x600);pe=0x80;opt=pe+24;section=opt+0xe0
    d[:2]=b"MZ";struct.pack_into("<I",d,0x3c,pe);d[pe:pe+4]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",d,pe+4,0x8664,1,0,0,0,0xe0,0x202)
    struct.pack_into("<H",d,opt,0x20b);struct.pack_into("<I",d,opt+108,16)
    struct.pack_into("<II",d,opt+112,0x1100,0x100);struct.pack_into("<II",d,opt+120,0x1140,40)
    d[section:section+8]=b".rdata\0\0";struct.pack_into("<IIII",d,section+8,0x400,0x1000,0x400,0x200)
    struct.pack_into("<I",d,section+36,0x40000040)
    def off(rva):return 0x200+rva-0x1000
    struct.pack_into("<IIHHIIIIIII",d,off(0x1100),0,0,0,0,0x1180,1,1,1,0x1190,0x1194,0x1198)
    struct.pack_into("<I",d,off(0x1190),0x1200);struct.pack_into("<I",d,off(0x1194),0x11a0);struct.pack_into("<H",d,off(0x1198),0)
    d[off(0x1180):off(0x1180)+11]=b"sample.dll\0";d[off(0x11a0):off(0x11a0)+15]=b"check_password\0"
    struct.pack_into("<IIIII",d,off(0x1140),0x1160,0,0,0x1170,0x1160);struct.pack_into("<IIIII",d,off(0x1154),0,0,0,0,0)
    struct.pack_into("<QQ",d,off(0x1160),0x11b0,0);d[off(0x1170):off(0x1170)+13]=b"KERNEL32.dll\0"
    struct.pack_into("<H",d,off(0x11b0),0);d[off(0x11b2):off(0x11b2)+12]=b"ExitProcess\0"
    return bytes(d)


def _synthetic_elf():
    d=bytearray(0x300);d[:16]=b"\x7fELF"+bytes([2,1,1])+b"\0"*9
    struct.pack_into("<HHIQQQIHHHHHH",d,16,2,62,1,0x400000,0,0x100,0,64,0,0,64,4,1)
    shnames=b"\0.shstrtab\0.strtab\0.symtab\0";strtab=b"\0challenge_check\0"
    d[0x80:0x80+len(shnames)]=shnames;d[0xb0:0xb0+len(strtab)]=strtab
    # Null symbol followed by a global function symbol named challenge_check.
    d[0xc0:0xc0+24]=b"\0"*24;struct.pack_into("<IBBHQQ",d,0xd8,1,0x12,0,1,0x400000,8)
    rows=[(0,0,0,0,0,0,0,0,0,0),
          (1,3,0,0,0x80,len(shnames),0,0,1,0),
          (11,3,0,0,0xb0,len(strtab),0,0,1,0),
          (19,2,0,0,0xc0,48,2,1,8,24)]
    for i,row in enumerate(rows):struct.pack_into("<IIQQQQIIQQ",d,0x100+i*64,*row)
    return bytes(d)
