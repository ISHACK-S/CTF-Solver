import base64
import json
import tempfile
import unittest
from unittest.mock import patch

from mcp.shared.memory import create_connected_server_and_client_session

from ctf_solver.application import CtfSolverApplication
from ctf_solver.sessions import SessionStore
from my_server.mcp_server import KaliToolsClient, setup_mcp_server


def _tool_json(result):
    if result.structuredContent:
        value = result.structuredContent
        return value.get("result", value) if isinstance(value, dict) else value
    if result.content and getattr(result.content[0], "text", None):
        return json.loads(result.content[0].text)
    raise AssertionError(f"MCP tool returned no structured content: {result!r}")


class McpApplicationAdapterTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = SessionStore(
            root=self.temp.name,
            quota_bytes=4096,
            max_upload_bytes=64,
        )
        self.application = CtfSolverApplication(session_store=self.store)
        self.kali_client = KaliToolsClient("http://127.0.0.1:1", timeout=1)
        self.mcp_server = setup_mcp_server(
            self.kali_client,
            application=self.application,
        )

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def _invoke(self, tool_name, arguments):
        async with create_connected_server_and_client_session(self.mcp_server) as client:
            await client.initialize()
            return _tool_json(await client.call_tool(tool_name, arguments))

    async def test_session_and_artifact_operations_use_injected_core(self):
        with patch.object(self.kali_client, "safe_get") as safe_get, \
                patch.object(self.kali_client, "safe_post") as safe_post:
            created = await self._invoke(
                "create_analysis_session",
                {"user_id": "untrusted-owner-label"},
            )
            self.assertEqual({"success", "session_id"}, set(created))

            session_id = created["session_id"]
            retrieved = await self._invoke(
                "get_challenge_context",
                {"session_id": session_id},
            )
            self.assertTrue(retrieved["success"])
            self.assertEqual(session_id, retrieved["session_id"])
            self.assertIsNone(retrieved["challenge_context"])
            self.assertEqual([], retrieved["active_web_history"])

            encoded = base64.b64encode(b"core-backed artifact").decode("ascii")
            uploaded = await self._invoke("upload_binary", {
                "session_id": session_id,
                "filename": "nested/clue.bin",
                "content_base64": encoded,
                "executable": False,
            })
            self.assertEqual({
                "success": True,
                "filename": "nested/clue.bin",
                "size": len(b"core-backed artifact"),
            }, uploaded)

            listed = await self._invoke(
                "list_session_files",
                {"session_id": session_id},
            )
            self.assertEqual(
                [{"filename": "nested/clue.bin", "size": len(b"core-backed artifact")}],
                listed["artifacts"],
            )

            downloaded = await self._invoke("download_session_artifact", {
                "session_id": session_id,
                "filename": "nested/clue.bin",
            })
            self.assertEqual(encoded, downloaded["content"])
            self.assertEqual(len(b"core-backed artifact"), downloaded["size"])

            deleted_artifact = await self._invoke("delete_session_artifact", {
                "session_id": session_id,
                "filename": "nested/clue.bin",
            })
            self.assertEqual({"success": True, "status": "deleted"}, deleted_artifact)

            deleted_session = await self._invoke(
                "delete_analysis_session",
                {"session_id": session_id},
            )
            self.assertEqual({"success": True, "status": "deleted"}, deleted_session)
            safe_get.assert_not_called()
            safe_post.assert_not_called()

    async def test_core_created_session_is_visible_through_mcp(self):
        session = self.application.create_session({})
        history = [{"event": index} for index in range(105)]
        self.store.update_context(
            session.session_id,
            "local",
            "active_web_history",
            history,
        )
        self.store.update_context(
            session.session_id,
            "local",
            "challenge",
            {"challenge_id": "shared"},
        )
        self.application.upload_artifact({
            "session_id": session.session_id,
            "filename": "already-here.txt",
            "content_base64": base64.b64encode(b"shared core").decode("ascii"),
        })

        listed = await self._invoke("list_analysis_sessions", {})
        self.assertIn(session.session_id, {
            row["session_id"] for row in listed["sessions"]
        })
        retrieved = await self._invoke("get_challenge_context", {
            "session_id": session.session_id,
        })
        self.assertEqual({"challenge_id": "shared"}, retrieved["challenge_context"])
        self.assertEqual(history[-100:], retrieved["active_web_history"])
        downloaded = await self._invoke("download_session_artifact", {
            "session_id": session.session_id,
            "filename": "already-here.txt",
        })
        self.assertEqual(
            base64.b64encode(b"shared core").decode("ascii"),
            downloaded["content"],
        )

    async def test_errors_preserve_mcp_statuses_and_do_not_leak_other_sessions(self):
        missing = "00000000-0000-0000-0000-000000000001"
        absent = await self._invoke("get_challenge_context", {
            "session_id": missing,
        })
        self.assertEqual("missing_session", absent["status"])

        foreign = self.store.create("another-owner")["session_id"]
        hidden = await self._invoke("get_challenge_context", {
            "session_id": foreign,
        })
        self.assertEqual("missing_session", hidden["status"])

        session = self.application.create_session({})
        invalid_path = await self._invoke("download_session_artifact", {
            "session_id": session.session_id,
            "filename": "..\\outside.txt",
        })
        self.assertEqual("invalid_arguments", invalid_path["status"])
        self.assertNotIn(self.temp.name, invalid_path["error"])

        missing_artifact = await self._invoke("download_session_artifact", {
            "session_id": session.session_id,
            "filename": "absent.txt",
        })
        self.assertEqual("missing_artifact", missing_artifact["status"])

        self.store.max_upload_bytes = 4
        oversized = await self._invoke("upload_binary", {
            "session_id": session.session_id,
            "filename": "large.bin",
            "content_base64": base64.b64encode(b"12345").decode("ascii"),
        })
        self.assertEqual("upload_too_large", oversized["status"])

        self.store.max_upload_bytes = 64
        self.store.quota_bytes = 0
        quota_exceeded = await self._invoke("upload_binary", {
            "session_id": session.session_id,
            "filename": "empty.bin",
            "content_base64": "",
        })
        self.assertEqual("quota_exceeded", quota_exceeded["status"])

    async def test_mcp_input_schemas_remain_compatible(self):
        async with create_connected_server_and_client_session(self.mcp_server) as client:
            await client.initialize()
            tools = {item.name: item for item in (await client.list_tools()).tools}

        self.assertTrue({
            "create_analysis_session",
            "get_challenge_context",
            "list_analysis_sessions",
            "delete_analysis_session",
            "upload_binary",
            "list_session_files",
            "download_session_artifact",
            "delete_session_artifact",
        }.issubset(tools))
        upload_schema = tools["upload_binary"].inputSchema
        self.assertEqual(
            {"session_id", "filename", "content_base64", "executable"},
            set(upload_schema["properties"]),
        )
        self.assertEqual(
            {"session_id", "filename", "content_base64"},
            set(upload_schema["required"]),
        )
        self.assertEqual(
            {"session_id"},
            set(tools["get_challenge_context"].inputSchema["required"]),
        )


if __name__ == "__main__":
    unittest.main()
