"""Unit tests for Global Agent Commander Chat store and API endpoints."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from arkhound.web.global_chat import GlobalChatStore
from arkhound.web.server import create_app


class TestGlobalChat(unittest.TestCase):
    def test_chat_store_crud_pin_and_autotitle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = GlobalChatStore(Path(tmp) / ".arkhound_chats")
            c1 = store.create_chat()
            c2 = store.create_chat(title="固定作战室")
            self.assertEqual(c1["title"], "新对话")
            self.assertEqual(c2["title"], "固定作战室")

            store.append_message(
                c1["chat_id"],
                {"msg_id": "M1", "ts": 1.0, "role": "user", "content": "查看当前所有运行中任务和存活漏洞"},
            )
            c1_after = store.get_chat(c1["chat_id"])
            self.assertIsNotNone(c1_after)
            assert c1_after is not None
            self.assertIn("查看当前所有运行中任务", c1_after["title"])
            self.assertEqual(c1_after["message_count"], 1)

            store.update_chat(c2["chat_id"], pinned=True)
            listed = store.list_chats()
            self.assertEqual(listed[0]["chat_id"], c2["chat_id"])

            self.assertTrue(store.clear_messages(c1["chat_id"]))
            self.assertEqual(store.read_messages(c1["chat_id"]), [])

            self.assertTrue(store.delete_chat(c1["chat_id"]))
            self.assertIsNone(store.get_chat(c1["chat_id"]))

    def test_global_chat_http_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            runs_dir.mkdir(parents=True, exist_ok=True)
            app = create_app(runs_dir=runs_dir)
            client = TestClient(app)

            r = client.post("/api/chats", json={"title": "总控测试"})
            self.assertEqual(r.status_code, 200)
            cid = r.json()["chat"]["chat_id"]

            r_list = client.get("/api/chats")
            self.assertEqual(r_list.status_code, 200)
            self.assertTrue(any(c["chat_id"] == cid for c in r_list.json()["chats"]))

            r_patch = client.patch(f"/api/chats/{cid}", json={"pinned": True, "title": "置顶总控"})
            self.assertEqual(r_patch.status_code, 200)
            self.assertTrue(r_patch.json()["chat"]["pinned"])
            self.assertEqual(r_patch.json()["chat"]["title"], "置顶总控")

            r_get = client.get(f"/api/chats/{cid}")
            self.assertEqual(r_get.status_code, 200)
            self.assertEqual(r_get.json()["messages"], [])

            r_del = client.delete(f"/api/chats/{cid}")
            self.assertEqual(r_del.status_code, 200)
            self.assertTrue(r_del.json()["deleted"])


if __name__ == "__main__":
    unittest.main()
