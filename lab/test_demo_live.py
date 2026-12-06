import http.server
import json
import threading
import unittest
from urllib.parse import unquote

from lab import demo_live


class FakeVampiHandler(http.server.BaseHTTPRequestHandler):
    state = {"users": [], "books": []}

    def log_message(self, format, *args):
        return

    def _send_json(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

    def do_GET(self):
        path = unquote(self.path)
        if path == "/":
            self._send_json(200, {"message": "VAmPI", "vulnerable": 1})
        elif path == "/createdb":
            FakeVampiHandler.state = {
                "users": [{"username": "name1", "password": "pass1", "email": "mail1@mail.com", "admin": False}],
                "books": [],
            }
            self._send_json(200, {"message": "Database populated."})
        elif path == "/users/v1/_debug":
            self._send_json(200, {"users": FakeVampiHandler.state["users"]})
        elif path == "/books/v1/bobSecretBook":
            if self.headers.get("Authorization") != "Bearer token-alice_p21":
                self._send_json(401, {"status": "fail"})
                return
            book = next((b for b in FakeVampiHandler.state["books"] if b["book_title"] == "bobSecretBook"), None)
            self._send_json(200 if book else 404, book or {"status": "fail"})
        elif path == "/users/v1/' OR 1=1 --":
            u = FakeVampiHandler.state["users"][0]
            self._send_json(200, {"username": u["username"], "email": u["email"]})
        else:
            self._send_json(404, {"status": "fail"})

    def do_POST(self):
        data = self._read_json()
        if self.path == "/users/v1/register":
            FakeVampiHandler.state["users"].append({
                "username": data["username"],
                "password": data["password"],
                "email": data["email"],
                "admin": False,
            })
            self._send_json(200, {"status": "success"})
        elif self.path == "/users/v1/login":
            self._send_json(200, {"auth_token": f"token-{data['username']}"})
        elif self.path == "/books/v1":
            if self.headers.get("Authorization") != "Bearer token-bob_p21":
                self._send_json(401, {"status": "fail"})
                return
            FakeVampiHandler.state["books"].append({
                "book_title": data["book_title"],
                "secret": data["secret"],
                "owner": "bob_p21",
            })
            self._send_json(200, {"status": "success"})
        else:
            self._send_json(404, {"status": "fail"})


class DemoLiveTests(unittest.TestCase):
    def test_run_demo_executes_setup_and_three_attacks(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeVampiHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            results = demo_live.run_demo(f"http://127.0.0.1:{port}", pause=False)
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(len(results), 3)
        self.assertEqual(results[0]["status"], 200)
        self.assertTrue(any(u["username"] == "name1" for u in results[0]["body"]["users"]))
        self.assertEqual(results[1]["status"], 200)
        self.assertEqual(results[1]["body"]["secret"], "bob-confidential-secret")
        self.assertEqual(results[2]["status"], 200)
        self.assertEqual(results[2]["body"]["username"], "name1")


if __name__ == "__main__":
    unittest.main()
