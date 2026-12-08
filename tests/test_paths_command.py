#!/usr/bin/env python3
"""Tests: `rules_db.py paths` — the read-only install-topology poll.

Contract: installers and other agents poll the engine to find where its data
lives. Polling must never create the data home, the database, or the registry,
and must report registered agents from the shared installs.json registry.
"""
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import rules_db  # noqa: E402


class _Args:
    def __init__(self, json_mode=False):
        self.json = json_mode


class PathsCommandTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.home = pathlib.Path(self.tmp.name) / "data-home"
        self._saved = (rules_db.DATA_HOME, rules_db.DB_PATH, rules_db.REF_DIR)
        rules_db.DATA_HOME = self.home
        rules_db.DB_PATH = self.home / "rules.db"
        rules_db.REF_DIR = self.home / "references"

    def tearDown(self):
        (rules_db.DATA_HOME, rules_db.DB_PATH,
         rules_db.REF_DIR) = self._saved
        self.tmp.cleanup()

    def _run(self, json_mode=False):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rules_db.cmd_paths(_Args(json_mode))
        return buf.getvalue()

    def test_poll_before_init_creates_nothing(self):
        out = self._run()
        self.assertIn("missing", out)
        self.assertFalse(self.home.exists(),
                         "paths must not create the data home")
        self.assertFalse((self.home / "rules.db").exists())
        self.assertFalse((self.home / "installs.json").exists())

    def test_json_report_shape_before_init(self):
        info = json.loads(self._run(json_mode=True))
        self.assertEqual(info["data_home"], str(self.home))
        self.assertEqual(info["db_path"], str(self.home / "rules.db"))
        self.assertFalse(info["db_exists"])
        self.assertIsNone(info["rule_count"])
        self.assertIsNone(info["schema_version"])
        self.assertEqual(info["engine_schema_version"], rules_db.SCHEMA_VERSION)
        self.assertEqual(info["installed_agents"], [])
        self.assertFalse(info["registry_exists"])

    def test_human_readable_report_names_every_field(self):
        out = self._run()
        for label in ("data_home:", "db_path:", "skill_dir:", "registry:", "engine:"):
            self.assertIn(label, out)
        self.assertIn("no agents registered", out)

    def test_reports_rules_and_schema_after_init(self):
        con = rules_db.connect()
        try:
            rules_db.init_db(con)
        finally:
            con.close()
        info = json.loads(self._run(json_mode=True))
        self.assertTrue(info["db_exists"])
        self.assertEqual(info["rule_count"], 0)
        self.assertEqual(info["schema_version"], rules_db.SCHEMA_VERSION)

    def test_reports_registered_agents(self):
        self.home.mkdir(parents=True)
        (self.home / "installs.json").write_text(json.dumps({
            "version": 1,
            "agents": {"hermes": {"registered_at": "x"},
                       "claude": {"registered_at": "y"}},
        }), encoding="utf-8")
        info = json.loads(self._run(json_mode=True))
        self.assertEqual(info["installed_agents"], ["claude", "hermes"])
        self.assertTrue(info["registry_exists"])
        self.assertIn("claude, hermes", self._run())

    def test_corrupt_registry_reads_as_no_agents(self):
        self.home.mkdir(parents=True)
        (self.home / "installs.json").write_text("{not json", encoding="utf-8")
        info = json.loads(self._run(json_mode=True))
        self.assertEqual(info["installed_agents"], [])

    def test_cli_paths_json_never_creates_database(self):
        """End-to-end poll contract: the CLI subprocess answers from env and
        leaves a missing data home untouched."""
        env = dict(os.environ, STANDING_RULES_HOME=str(self.home))
        result = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "rules_db.py"), "paths", "--json"],
            capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        info = json.loads(result.stdout)
        self.assertEqual(info["data_home"], str(self.home))
        self.assertFalse(info["db_exists"])
        self.assertFalse(self.home.exists(),
                         "the CLI poll must not create the data home")


if __name__ == "__main__":
    unittest.main()