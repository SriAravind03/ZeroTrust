import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class PortalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.path = Path(directory.name) / "portal.db"
        with patch.dict(os.environ, DATABASE_PATH=str(cls.path)):
            import app
            import seed_data
        cls.app = app.app
        cls.app.config.update(DATABASE=str(cls.path), TESTING=True)
        cls.seed = staticmethod(seed_data.seed)

    def test_web_assets(self):
        client = self.app.test_client()
        for page in ("/", "/register/user", "/login", "/static/style.css", "/static/soc.css"):
            with client.get(page) as response:
                self.assertEqual(response.status_code, 200, page)
        self.assertNotIn(b"/register/admin", client.get("/").data)
        for name in self.app.jinja_env.list_templates():
            self.app.jinja_env.get_template(name)

    def test_seed_is_non_destructive(self):
        self.seed()
        with self.assertRaises(SystemExit):
            self.seed()
        conn = sqlite3.connect(self.path)
        self.addCleanup(conn.close)
        self.assertEqual(conn.execute("SELECT count(*) FROM users").fetchone()[0], 6)
