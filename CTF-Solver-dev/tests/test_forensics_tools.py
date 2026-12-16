import json
import unittest

from ctf_solver.analysis.forensics_tools import (
    parse_7zip_listing,
    parse_exiftool_json,
    parse_tshark_fields,
    parse_tshark_follow,
)


class ForensicToolParserTests(unittest.TestCase):
    def test_exiftool_json_becomes_structured_metadata_and_source_path_is_removed(self):
        parsed, error = parse_exiftool_json(json.dumps([{
            "SourceFile": "C:\\temporary\\staged.jpg", "EXIF:UserComment": "synthetic fixture",
            "GPS:GPSLatitude": "12.5", "XMP:CreatorTool": "test generator", "MakerNotes:Tag": "value",
        }]))
        self.assertIsNone(error)
        self.assertNotIn("SourceFile", parsed)
        self.assertEqual("synthetic fixture", parsed["EXIF:UserComment"])
        self.assertEqual("12.5", parsed["GPS:GPSLatitude"])

    def test_invalid_exiftool_json_is_rejected(self):
        parsed, error = parse_exiftool_json("not json")
        self.assertIsNone(parsed)
        self.assertIn("invalid ExifTool JSON", error)

    def test_tshark_fields_are_aggregated_into_protocol_network_and_evidence_records(self):
        header = ["frame.number", "frame.time_epoch", "frame.protocols", "eth.src", "eth.dst",
                  "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport",
                  "tcp.stream", "tcp.seq_raw", "tcp.len", "tcp.analysis.flags", "tcp.analysis.lost_segment",
                  "tcp.analysis.retransmission", "tcp.analysis.out_of_order", "tcp.analysis.duplicate_ack",
                  "tcp.flags.syn", "tcp.flags.fin", "tcp.flags.reset", "udp.srcport", "udp.dstport",
                  "dns.qry.name", "dns.flags.response", "dns.a", "dns.aaaa", "http.request.method",
                  "http.host", "http.request.uri", "http.response.code", "http.authorization", "http.cookie",
                  "tls.handshake.extensions_server_name"]
        values = {key: "" for key in header}
        values.update({"frame.number": "7", "frame.time_epoch": "1.0", "frame.protocols": "eth:ip:tcp:http",
                       "ip.src": "192.0.2.5", "ip.dst": "198.51.100.8", "tcp.srcport": "1234",
                       "tcp.dstport": "80", "tcp.stream": "2", "tcp.len": "42", "http.request.method": "POST",
                       "http.host": "fixture.invalid", "http.request.uri": "/login", "http.authorization": "Basic synthetic",
                       "tcp.analysis.lost_segment": "1"})
        output = "|".join(header) + "\n" + "|".join(values[key] for key in header) + "\n"
        result = parse_tshark_fields(output)
        self.assertEqual(1, result["packet_count"])
        self.assertIn("http", result["protocol_hierarchy_counts"])
        self.assertEqual("fixture.invalid", result["http_messages"][0]["host"])
        self.assertEqual("Basic synthetic", result["http_messages"][0]["authorization"])
        self.assertEqual([7], result["tcp_streams"][0]["anomaly_frames"])
        self.assertEqual(2, result["tcp_streams"][0]["stream_id"])

    def test_tshark_follow_parser_extracts_only_follow_payload_columns(self):
        output = "Follow: tcp,ascii\nFilter: tcp.stream eq 2\n00000000  47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31  |GET / HTTP/1.1|\n"
        self.assertEqual("GET / HTTP/1.1", parse_tshark_follow(output))

    def test_7zip_slt_listing_reports_sizes_crc_and_encryption_without_extraction(self):
        output = "Path = archive.zip\nType = zip\n\n----------\nPath = nested.zip\nSize = 12\nPacked Size = 8\nCRC = A1B2C3D4\nEncrypted = +\nFolder = -\n\n"
        result = parse_7zip_listing(output)
        entry = next(row for row in result if row["path"] == "nested.zip")
        self.assertEqual(12, entry["size"])
        self.assertEqual("A1B2C3D4", entry["crc"])
        self.assertTrue(entry["encrypted"])


if __name__ == "__main__":
    unittest.main()
