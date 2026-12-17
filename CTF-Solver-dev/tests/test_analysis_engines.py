import base64
import hashlib
import gzip
import bz2
import lzma
import io
import struct
import tempfile
import tarfile
import unittest
import zipfile
from pathlib import Path

from ctf_solver.analysis.crypto import analyze_crypto, analyze_rsa
from ctf_solver.analysis.forensics import analyze_forensics, compare_hid_captures
from ctf_solver.analysis.registry import run_analysis


class CryptoEngineTests(unittest.TestCase):
    def test_base64_decode_finding(self):
        result = analyze_crypto(base64.b64encode(b"synthetic message").decode(), "encoded.txt")
        finding = next(item for item in result["findings"] if item["analysis_method"] == "base64_decode")
        self.assertTrue({"description", "evidence", "source_file", "analysis_method", "confidence", "suggested_next_step"}.issubset(finding))
        self.assertEqual("unverified", result["verification_status"])

    def test_base32_and_hex_decode_candidates(self):
        sample = b"synthetic"
        for encoded, method in ((base64.b32encode(sample).decode(), "base32_decode"), (sample.hex(), "hex_decode")):
            result = analyze_crypto(encoded)
            self.assertIn(method, {item["analysis_method"] for item in result["findings"]})

    def test_substitution_candidate_is_explicitly_unverified(self):
        result = analyze_crypto("QEB NRFZH YOLTK CLU GRJMP LSBO QEB IXWV ALD " * 2)
        finding = next(item for item in result["findings"] if item["analysis_method"] == "classical_monoalphabetic_substitution")
        self.assertTrue(finding["evidence"]["candidate_count"])
        self.assertEqual("unverified", result["verification_status"])

    def test_xor_hero_source_transcribed_regression(self):
        fixture = Path(__file__).parent / "fixtures" / "xor_hero" / "ciphertext.hex"
        encoded = fixture.read_text(encoding="ascii").strip()
        ciphertext = bytes.fromhex(encoded)
        self.assertEqual(39, len(ciphertext))
        self.assertEqual(64, len(hashlib.sha256(encoded.encode("ascii")).hexdigest()))

        result = analyze_crypto(encoded, "xor_hero/ciphertext.hex")
        finding = next(item for item in result["findings"] if item["analysis_method"] == "single_byte_xor_rank" and item["evidence"]["input_encoding"] == "hex")
        self.assertEqual("hex", finding["evidence"]["input_encoding"])
        self.assertEqual(256, finding["evidence"]["keys_tested"])
        ranked = finding["evidence"]["ranked_candidates"]
        self.assertGreater(ranked[0]["score"]["score"], 0.60)
        self.assertGreater(ranked[0]["score"]["score"], ranked[1]["score"]["score"])
        self.assertTrue(all(char.isprintable() for char in ranked[0]["plaintext_preview"]))
        self.assertEqual(1, len(result["candidate_flags"]))
        self.assertFalse(result["candidate_flags"][0]["verified"])
        self.assertEqual("unverified", result["verification_status"])

    def test_shared_prime_and_common_modulus(self):
        p, q1, q2 = 101, 113, 127
        records = [{"n": p * q1, "e": 7, "c": 123}, {"n": p * q2, "e": 11, "c": 456}]
        result = analyze_rsa({"records": records})
        methods = {item["analysis_method"] for item in result["findings"]}
        self.assertIn("pairwise_gcd", methods)
        n = 101 * 113
        message = 42
        common = analyze_rsa({"records": [{"n": n, "e": 7, "c": pow(message, 7, n)}, {"n": n, "e": 11, "c": pow(message, 11, n)}]})
        common_finding = next(item for item in common["findings"] if item["analysis_method"] == "common_modulus_detection")
        self.assertEqual(str(message), common_finding["evidence"]["message_integer"])

    def test_wiener_and_broadcast_detection(self):
        p, q, d = 1009, 1013, 5
        phi = (p - 1) * (q - 1)
        e = pow(d, -1, phi)
        wiener = analyze_rsa({"n": p * q, "e": e, "c": 99})
        self.assertIn("wiener_convergents", {item["analysis_method"] for item in wiener["findings"]})
        message, exponent = 42, 3
        moduli = [307 * 311, 313 * 317, 331 * 337]
        records = [{"n": n, "e": exponent, "c": pow(message, exponent, n)} for n in moduli]
        broadcast = analyze_rsa({"records": records})
        finding = next(item for item in broadcast["findings"] if item["analysis_method"] == "broadcast_attack_detection")
        self.assertEqual(str(message), finding["evidence"]["message_integer"])

    def test_unsupported_specialist_and_invalid_input(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual("unsupported", run_analysis("pwn.binary", {}, Path(temp))["status"])
        self.assertEqual("invalid_arguments", analyze_rsa({"n": -3, "e": 0})["status"])
        self.assertEqual("invalid_arguments", analyze_rsa({"n": 91, "e": 7, "c": 100})["status"])


class ForensicsEngineTests(unittest.TestCase):
    def test_png_signature_metadata_and_hash(self):
        data = _png("Synthetic CTF metadata")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "misleading.dat"
            path.write_bytes(data)
            result = analyze_forensics(path)
        self.assertEqual("PNG", result["file_type"])
        methods = {item["analysis_method"] for item in result["findings"]}
        self.assertIn("png_jpeg_metadata", methods)
        self.assertEqual(64, len(result["sha256"]))

    def test_nested_archive_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bundle.zip"
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as archive:
                archive.writestr("note.txt", "fixture")
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("inner.zip", inner.getvalue())
            result = analyze_forensics(path)
        self.assertIn("nested_zip_inventory", {item["analysis_method"] for item in result["findings"]})

    def test_pcap_ipv4_tcp_summary(self):
        # Classic little-endian PCAP with one Ethernet/IPv4/TCP frame.
        global_header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
        ethernet = bytes.fromhex("00112233445566778899aabb0800")
        ipv4 = bytes.fromhex("4500002800000000400600007f0000017f000001")
        tcp = bytes.fromhex("0050005000000000000000005002000000000000")
        packet = ethernet + ipv4 + tcp
        record = struct.pack("<IIII", 1, 0, len(packet), len(packet)) + packet
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "capture.bin"
            path.write_bytes(global_header + record)
            result = analyze_forensics(path)
        finding = next(item for item in result["findings"] if item["analysis_method"] == "pcap_record_summary")
        self.assertEqual(1, finding["evidence"]["packets"])
        self.assertEqual(1, finding["evidence"]["protocols"]["TCP"])

    def test_tcp_reassembly_recovers_segmented_http_post_body(self):
        request = b"POST /login HTTP/1.1\r\nHost: toon-tv.lab\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername=fixture&password=synthetic-pass"
        split = request.index(b"password") + 5
        packets = [_ethernet_ipv4_tcp(1000, request[:split]), _ethernet_ipv4_tcp(1000 + split, request[split:])]
        capture = _pcap_header(packets)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "segmented.pcap"
            path.write_bytes(capture)
            result = analyze_forensics(path)
        finding = next(item for item in result["findings"] if item["analysis_method"] == "pcap_tcp_best_effort_stream_ordering")
        self.assertIn("synthetic-pass", str(finding["evidence"]))
        self.assertIn("not a complete TCP implementation", finding["evidence"]["reassembly_scope"])
        self.assertIn("username=fixture&password=synthetic-pass", str(result["findings"]))

    def test_jpeg_appended_zip_payload_is_detected_without_extraction(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"appended.jpg"
            path.write_bytes(b"\xff\xd8\xff\xd9"+b"PK\x03\x04synthetic appended archive marker")
            result=analyze_forensics(path)
        finding=next(item for item in result["findings"] if item["analysis_method"]=="jpeg_trailing_data_inspection")
        self.assertEqual("ZIP",finding["evidence"]["embedded_signatures"][0]["type"])
        self.assertEqual("unverified",result["verification_status"])

    def test_malformed_pcap_global_header_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"bad.pcap"
            path.write_bytes(b"\xd4\xc3\xb2\xa1"+b"\x00"*5)
            result=analyze_forensics(path)
        finding=next(item for item in result["findings"] if item["analysis_method"]=="pcap_structure_validation")
        self.assertFalse(finding["evidence"]["valid"])
        self.assertIn("global header is truncated",finding["evidence"]["issues"])

    def test_encrypted_zip_flag_is_detected_without_attempting_extraction(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"encrypted.zip"
            buffer=io.BytesIO()
            with zipfile.ZipFile(buffer,"w") as archive: archive.writestr("secret.txt","synthetic")
            data=bytearray(buffer.getvalue())
            local=data.find(b"PK\x03\x04")
            central=data.find(b"PK\x01\x02")
            struct.pack_into("<H",data,local+6,struct.unpack_from("<H",data,local+6)[0]|1)
            struct.pack_into("<H",data,central+8,struct.unpack_from("<H",data,central+8)[0]|1)
            path.write_bytes(data)
            result=analyze_forensics(path)
        finding=next(item for item in result["findings"] if item["analysis_method"]=="zip_encryption_flag_inspection")
        self.assertEqual("secret.txt",finding["evidence"]["entries"][0]["name"])

    def test_pcapng_extracts_usb_hid_reports(self):
        packet = bytearray(28 + 8)
        struct.pack_into("<H", packet, 0, 28)
        struct.pack_into("<H", packet, 14, 9)
        packet[16] = 1
        struct.pack_into("<H", packet, 19, 3)
        packet[21] = 0x81
        packet[28:] = bytes([0, 0, 4, 0, 0, 0, 0, 0])
        capture = _pcapng_usb(bytes(packet))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "usb.pcapng"
            path.write_bytes(capture)
            result = analyze_forensics(path)
        finding = next(item for item in result["findings"] if item["analysis_method"] == "pcapng_usbhid_reports")
        self.assertEqual(1, finding["evidence"]["report_count"])
        self.assertEqual("0000040000000000", finding["evidence"]["reports_hex"][0])

    def test_paired_hid_capture_difference_is_candidate_only(self):
        def report(key):
            packet=bytearray(36);struct.pack_into("<H",packet,0,28);struct.pack_into("<H",packet,14,9);packet[16]=1;struct.pack_into("<H",packet,19,3);packet[21]=0x81;packet[30]=key
            return bytes(packet)
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);player=root/"player.pcapng";reference=root/"reference.pcapng"
            player.write_bytes(_pcapng_usb(report(0x53)));reference.write_bytes(_pcapng_usb(report(0x07)))
            result=compare_hid_captures(player,reference)
        evidence=result["findings"][0]["evidence"]
        self.assertEqual("L",evidence["candidate_text"])
        self.assertEqual("unverified",result["verification_status"])

    def test_jpeg_exif_usercomment_is_decoded(self):
        # Minimal little-endian TIFF IFD with ImageDescription and UserComment.
        comment = b"ASCII\x00\x00\x00secret synthetic note"
        tiff = bytearray(b"II*\x00\x08\x00\x00\x00")
        tiff += struct.pack("<H", 1) + struct.pack("<HHII", 0x8769, 4, 1, 26) + b"\x00\x00\x00\x00"
        tiff += struct.pack("<H", 1) + struct.pack("<HHII", 0x9286, 7, len(comment), 44) + b"\x00\x00\x00\x00"
        tiff += comment
        app = b"Exif\x00\x00" + bytes(tiff)
        segment = b"\xff\xe1" + struct.pack(">H", len(app) + 2) + app
        jpeg = b"\xff\xd8" + segment + b"\xff\xd9"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "synthetic.jpg"
            path.write_bytes(jpeg)
            result = analyze_forensics(path)
        metadata = next(item["evidence"] for item in result["findings"] if item["analysis_method"] == "png_jpeg_metadata")
        self.assertEqual("secret synthetic note", metadata["EXIF:UserComment"]["value"])

    def test_png_crc_anomaly_and_flag_metadata_remain_unverified(self):
        data = bytearray(_png("CTF{png_metadata_fixture}"))
        data[-8] ^= 0x01
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "odd.png"; path.write_bytes(data)
            result = analyze_forensics(path)
        methods = {item["analysis_method"] for item in result["findings"]}
        self.assertIn("png_structural_anomaly_review", methods)
        candidate = next(item for item in result["candidate_flags"] if item["value"] == "CTF{png_metadata_fixture}")
        self.assertFalse(candidate["verified"])
        self.assertEqual("unverified", result["verification_status"])

    def test_gzip_and_tar_metadata_are_bounded_and_nonextracting(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            gz = root / "note.gz"; gz.write_bytes(gzip.compress(b"CTF{gzip_fixture}"))
            gzip_result = analyze_forensics(gz)
            gz_finding = next(x for x in gzip_result["findings"] if x["analysis_method"] == "archive_metadata_inventory")
            self.assertEqual("GZIP", gz_finding["evidence"]["format"])
            self.assertFalse(gz_finding["evidence"]["extraction_performed"])
            for suffix, packed, expected_format in (("bz2", bz2.compress(b"CTF{bzip_fixture}"), "BZIP2"),
                                                     ("xz", lzma.compress(b"CTF{xz_fixture}"), "XZ")):
                compressed_path = root / f"note.{suffix}"; compressed_path.write_bytes(packed)
                compressed_result = analyze_forensics(compressed_path)
                compressed_info = next(x["evidence"] for x in compressed_result["findings"] if x["analysis_method"] == "archive_metadata_inventory")
                self.assertEqual(expected_format, compressed_info["format"])
                self.assertTrue(compressed_info["valid"])

            tar_path = root / "bundle.tar"
            with tarfile.open(tar_path, "w") as archive:
                payload = b"synthetic content"
                info = tarfile.TarInfo("note.txt"); info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            tar_result = analyze_forensics(tar_path)
            tar_finding = next(x for x in tar_result["findings"] if x["analysis_method"] == "archive_metadata_inventory")
            self.assertEqual("note.txt", tar_finding["evidence"]["entries"][0]["name"])
            self.assertFalse(tar_finding["evidence"]["extraction_performed"])
            tar_bytes = io.BytesIO()
            with tarfile.open(fileobj=tar_bytes, mode="w") as archive:
                payload = b"nested tar member"
                info = tarfile.TarInfo("inside.txt"); info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            tar_gz = root / "bundle.tar.gz"; tar_gz.write_bytes(gzip.compress(tar_bytes.getvalue()))
            wrapped = analyze_forensics(tar_gz)
            wrapped_info = next(x["evidence"] for x in wrapped["findings"] if x["analysis_method"] == "archive_metadata_inventory")
            self.assertEqual("inside.txt", wrapped_info["nested_tar_inventory"]["entries"][0]["name"])

            bomb = root / "high-ratio.gz"; bomb.write_bytes(gzip.compress(b"A" * (2 * 1024 * 1024)))
            bomb_result = analyze_forensics(bomb)
            bomb_info = next(x["evidence"] for x in bomb_result["findings"] if x["analysis_method"] == "archive_metadata_inventory")
            self.assertTrue(bomb_info["resource_limit_exceeded"])
            malformed = root / "bad.gz"; malformed.write_bytes(b"\x1f\x8bnot-a-gzip-stream")
            malformed_result = analyze_forensics(malformed)
            malformed_info = next(x["evidence"] for x in malformed_result["findings"] if x["analysis_method"] == "archive_metadata_inventory")
            self.assertFalse(malformed_info["valid"])

    def test_bmp_gif_and_pdf_structure_inventory(self):
        bmp = bytearray(58); bmp[:2] = b"BM"; struct.pack_into("<I", bmp, 2, len(bmp)); struct.pack_into("<I", bmp, 10, 54)
        struct.pack_into("<IiiHHIIiiII", bmp, 14, 40, 1, 1, 1, 24, 0, 4, 0, 0, 0, 0)
        gif = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0, 0, 0) + b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0) + b"\x02\x02\x44\x01\x00\x3b"
        pdf = b"%PDF-1.7\n1 0 obj << /Title (Synthetic Evidence) /OpenAction 2 0 R >> endobj\n/JavaScript\n%%EOF"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = []
            for name, raw, expected in (("image.bmp", bytes(bmp), "bmp_structure_inventory"),
                                        ("image.gif", gif, "gif_structure_inventory"),
                                        ("doc.pdf", pdf, "pdf_structure_inventory")):
                path = root / name; path.write_bytes(raw)
                result = analyze_forensics(path)
                finding = next(x for x in result["findings"] if x["analysis_method"] == expected)
                rows.append((result["file_type"], finding["evidence"]))
        self.assertEqual(["BMP", "GIF", "PDF"], [row[0] for row in rows])
        self.assertEqual((1, 1), (rows[0][1]["width"], rows[0][1]["height"]))
        self.assertEqual(1, rows[1][1]["frame_count"])
        self.assertIn("open_action", rows[2][1]["security_indicators"])

    def test_pcap_sequence_gaps_and_dns_questions_are_reported(self):
        first = _ethernet_ipv4_tcp(100, b"GET /first HTTP/1.1\r\n")
        second = _ethernet_ipv4_tcp(200, b"Host: synthetic.invalid\r\n\r\n")
        dns_name = b"\x07example\x03com\x00"
        dns = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + dns_name + struct.pack(">HH", 1, 1)
        ethernet = bytes.fromhex("00112233445566778899aabb0800")
        udp = struct.pack(">HHHH", 53000, 53, len(dns) + 8, 0) + dns
        ip = bytearray(20); ip[0] = 0x45; struct.pack_into(">H", ip, 2, 20 + len(udp)); ip[8], ip[9] = 64, 17
        ip[12:16] = bytes((10, 0, 0, 1)); ip[16:20] = bytes((10, 0, 0, 2))
        dns_packet = ethernet + bytes(ip) + udp
        capture = _pcap_header([first, second, dns_packet])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "dns_gap.pcap"; path.write_bytes(capture)
            result = analyze_forensics(path)
        quality = next(item["evidence"]["streams"] for item in result["findings"] if item["analysis_method"] == "pcap_tcp_sequence_quality")
        self.assertGreater(quality[0]["gap_count"], 0)
        dns_finding = next(item["evidence"] for item in result["findings"] if item["analysis_method"] == "pcap_dns_question_inventory")
        self.assertEqual("example.com", dns_finding["messages"][0]["questions"][0]["name"])


def _png(comment):
    def chunk(kind, payload):
        import zlib
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff)
    import zlib
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">2I5B", 1, 1, 8, 2, 0, 0, 0)) + chunk(b"tEXt", b"Comment\x00" + comment.encode()) + chunk(b"IDAT", zlib.compress(b"\x00\x10\x20\x30")) + chunk(b"IEND", b"")


def _ethernet_ipv4_tcp(sequence, payload):
    import ipaddress
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    tcp = struct.pack(">HHIIBBHHH", 12345, 80, sequence, 0, 0x50, 0x18, 4096, 0, 0) + payload
    ip = bytearray(20)
    ip[0] = 0x45
    struct.pack_into(">H", ip, 2, 20 + len(tcp))
    ip[8], ip[9] = 64, 6
    ip[12:16] = ipaddress.ip_address("10.0.0.1").packed
    ip[16:20] = ipaddress.ip_address("10.0.0.2").packed
    return ethernet + bytes(ip) + tcp


def _pcap_header(packets):
    header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
    return header + b"".join(struct.pack("<IIII", i + 1, 0, len(p), len(p)) + p for i, p in enumerate(packets))


def _pcapng_usb(packet):
    def block(kind, body):
        length = 12 + len(body)
        padding = b"\0" * ((-length) % 4)
        length += len(padding)
        return struct.pack("<II", kind, length) + body + padding + struct.pack("<I", length)
    shb = block(0x0A0D0D0A, bytes.fromhex("4d3c2b1a01000000ffffffffffffffff"))
    idb = block(1, struct.pack("<HHI", 249, 0, 65535))
    epb = block(6, struct.pack("<IIIII", 0, 0, 0, len(packet), len(packet)) + packet)
    return shb + idb + epb


if __name__ == "__main__":
    unittest.main()
