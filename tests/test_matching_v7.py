"""Labelled matching and resumable-migration acceptance coverage."""
from __future__ import annotations

import json
import io
import pathlib
import sqlite3
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import matching_engine  # noqa: E402
import rules_db  # noqa: E402


class MatchingAcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_db_path, self.old_ref_dir = rules_db.DB_PATH, rules_db.REF_DIR
        rules_db.DB_PATH = pathlib.Path(self.tmp.name) / "rules.db"
        rules_db.REF_DIR = pathlib.Path(self.tmp.name) / "references"
        self.con = rules_db.connect()
        rules_db.init_db(self.con)

    def tearDown(self):
        self.con.close()
        rules_db.DB_PATH, rules_db.REF_DIR = self.old_db_path, self.old_ref_dir
        self.tmp.cleanup()

    def add_rule(self, rule_id, trigger_terms=(), trigger_phrases=(), *,
                 domain="general", candidates=(), applicability=None,
                 text="A stored standing rule."):
        rules_db.upsert_rule(self.con, {
            "id": rule_id, "name": rule_id, "text": text, "tier": 2,
            "domain": domain, "priority": "MED",
        })
        row = self.con.execute("SELECT * FROM rules WHERE rule_id=?", (rule_id,)).fetchone()
        metadata = {
            "schema_version": 1,
            "rule_id": rule_id,
            "source_sha256": matching_engine.source_digest(row),
            "canonical_concepts": list(trigger_terms) + list(trigger_phrases),
            "trigger_terms": list(trigger_terms),
            "trigger_phrases": list(trigger_phrases),
            "context_domains": [],
            "conditions": [], "actions": [], "prohibitions": [],
            "exceptions": [], "qualifiers": [], "negations": [],
            "applicability": applicability or {"all_of": [], "any_of": [], "unless": []},
            "equivalence_candidates": list(candidates),
            "explanation": "Prepared from the complete authoritative rule.",
        }
        ok, errors = rules_db._apply_matching_metadata(self.con, metadata)
        self.assertTrue(ok, errors)
        rules_db._refresh_matching_migration(self.con)
        self.con.commit()
        return metadata

    def matched(self, query):
        return {row["rule_id"] for row in rules_db.query_rules(self.con, query)
                if row["tier"] == 2}

    def test_required_labelled_vocabulary_and_plural_forms(self):
        self.add_rule("APP", ["application"])
        self.add_rule("REPO", ["repository"])
        self.add_rule("AUTHN", ["authentication"])
        self.add_rule("AUTHZ", ["authorization"])
        self.add_rule("SYSTEM", ["system"])
        self.add_rule("SYSTEMATIC", ["systematic"])
        self.add_rule("DATABASE", ["database"])
        self.add_rule("NEWS", ["news"])

        for query in ("app", "application", "apps"):
            self.assertEqual(self.matched(query), {"APP"}, query)
        self.assertEqual(self.matched("repo"), {"REPO"})
        self.assertEqual(self.matched("auth"), {"AUTHN"})
        self.assertEqual(self.matched("authz"), {"AUTHZ"})
        self.assertEqual(self.matched("authentication"), {"AUTHN"})
        self.assertEqual(self.matched("authorization"), {"AUTHZ"})
        self.assertEqual(self.matched("system"), {"SYSTEM"})
        self.assertEqual(self.matched("systematic"), {"SYSTEMATIC"})
        self.assertEqual(self.matched("databases"), {"DATABASE"})
        self.assertEqual(self.matched("news"), {"NEWS"})
        self.assertNotIn("NEWS", self.matched("new"))
        for plural, singular in (
                ("applications", "application"), ("repositories", "repository"),
                ("libraries", "library"), ("configurations", "configuration"),
                ("rules", "rule"), ("policies", "policy"),
                ("categories", "category"), ("entries", "entry"),
                ("lenses", "lens"), ("aliases", "alias"),
                ("canvases", "canvas"), ("houses", "house")):
            with self.subTest(plural=plural):
                self.assertEqual(matching_engine.normalize_token(plural), singular)
        for singular in ("news", "lens", "alias", "bias", "atlas", "chaos", "always", "means"):
            with self.subTest(singular=singular):
                self.assertEqual(matching_engine.normalize_token(singular), singular)

    def test_stop_words_do_not_trigger_and_short_logic_terms_are_preserved(self):
        self.add_rule("DEPLOY", ["deployment"])
        self.assertEqual(self.matched("is are the"), set())
        self.assertEqual(matching_engine.normalize_tokens("not authorized"), ["not", "authorized"])
        self.assertEqual(matching_engine.normalize_tokens("unless access is approved"),
                         ["unless", "access", "is", "approved"])

    def test_negation_and_applicability_are_not_erased(self):
        self.add_rule("POSITIVE", ["authorized"])
        self.add_rule("NEGATIVE_PHRASE", trigger_phrases=["not authorized"])
        self.add_rule("REQUIRES_AUTH", ["access"], applicability={
            "all_of": ["authorized"], "any_of": [], "unless": [],
        })
        self.assertEqual(self.matched("not authorized"), {"NEGATIVE_PHRASE"})
        self.assertIn("POSITIVE", self.matched("not only authorized"))
        self.assertNotIn("REQUIRES_AUTH", self.matched("access not authorized"))
        self.assertIn("REQUIRES_AUTH", self.matched("access authorized"))

    def test_rule_scoped_equivalences_are_classified_and_contextual(self):
        self.add_rule("WIDGET", ["widget"], candidates=[{
            "canonical_term": "widget", "term": "gadget",
            "relationship": "direct_equivalent",
        }])
        self.add_rule("FILE_DELETE", ["delete"], domain="filesystem", candidates=[{
            "canonical_term": "delete", "term": "remove",
            "relationship": "contextual_equivalent", "context": "file",
        }])
        self.add_rule("AUTH_DISTINCTION", ["authentication"], candidates=[{
            "canonical_term": "authentication", "term": "authorization",
            "relationship": "related_not_equivalent",
        }])
        self.assertEqual(self.matched("gadget"), {"WIDGET"})
        self.assertEqual(self.matched("remove file"), {"FILE_DELETE"})
        self.assertNotIn("FILE_DELETE", self.matched("remove joke"))
        self.assertNotIn("AUTH_DISTINCTION", self.matched("authorization"))
        row = next(r for r in rules_db.query_rules(self.con, "gadget") if r["rule_id"] == "WIDGET")
        self.assertEqual(row["match_provenance"][0]["relationship"], "direct_synonym")

    def test_curated_contextual_pairs_require_compatible_context(self):
        self.add_rule("WORKFLOW", ["workflow"])
        self.add_rule("BUG", ["bug"])
        self.assertNotIn("WORKFLOW", self.matched("pipeline"))
        self.assertIn("WORKFLOW", self.matched("software pipeline"))
        self.assertNotIn("BUG", self.matched("defect"))
        self.assertIn("BUG", self.matched("software defect"))

    def test_new_rule_can_save_with_ai_metadata_in_one_operation(self):
        rule = {"rule_id": "NEW1", "name": "New widget rule", "text": "Use the widget API.",
                "summary": None, "tier": 2, "domain": "software", "tags": None}
        expected_hash = matching_engine.source_digest(rule)
        out = io.StringIO()
        metadata = {
            "schema_version": 1, "rule_id": "NEW1", "source_sha256": expected_hash,
            "canonical_concepts": ["widget"], "trigger_terms": ["widget"],
            "trigger_phrases": [], "context_domains": ["software"],
            "conditions": [], "actions": ["use"], "prohibitions": [],
            "exceptions": [], "qualifiers": [], "negations": [],
            "applicability": {"all_of": [], "any_of": [], "unless": []},
            "equivalence_candidates": [], "explanation": "Widget rule metadata.",
        }
        metadata_path = pathlib.Path(self.tmp.name) / "new-rule-metadata.json"
        metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
        args = types.SimpleNamespace(
            id="NEW1", name="New widget rule", text="Use the widget API.",
            summary=None, tier=2, domain="software", priority="MED", tags=None,
            owner="local", status="active", by="test", matching_json=str(metadata_path))
        with redirect_stdout(out):
            rules_db.cmd_add(self.con, args)
        row = next(r for r in rules_db.query_rules(self.con, "widget") if r["rule_id"] == "NEW1")
        self.assertEqual(row["matching_state"], "validated")
        self.assertEqual(rules_db._matching_status(self.con)["status"], "complete")

    def test_matching_digest_command_matches_rule_hash(self):
        args = types.SimpleNamespace(id="R1", name="Rule", text="Keep source authoritative.",
                                     summary="summary", tier=2, domain="docs", tags="docs")
        expected = matching_engine.source_digest({
            "rule_id": "R1", "name": "Rule", "text": "Keep source authoritative.",
            "summary": "summary", "tier": 2, "domain": "docs", "tags": "docs"})
        out = io.StringIO()
        with redirect_stdout(out):
            rules_db.cmd_matching_digest(self.con, args)
        self.assertEqual(out.getvalue().strip(), expected)

    def test_shadow_report_identifies_lost_prefix_match(self):
        self.add_rule("PREFIX", ["systematic"], text="Use the systematic process.")
        rules_db.upsert_rule(self.con, {"id": "PENDING", "name": "PENDING", "text": "pending rule"})
        rules_db._refresh_matching_migration(self.con)
        args = types.SimpleNamespace(match="system", json=True)
        out = io.StringIO()
        with redirect_stdout(out):
            rules_db.cmd_matching_shadow(self.con, args)
        report = json.loads(out.getvalue())
        self.assertIn("PREFIX", report["lost_existing_matches"])
        self.assertEqual(report["unconverted_rules"], 1)

    def test_malformed_metadata_is_rejected_and_must_not_report_complete(self):
        self.add_rule("APP", ["application"], text="Application settings are retained.")
        stored = json.loads(self.con.execute(
            "SELECT metadata_json FROM rule_match_metadata WHERE rule_id='APP'").fetchone()[0])
        stored["trigger_terms"] = []
        self.con.execute(
            "UPDATE rule_match_metadata SET metadata_json=? WHERE rule_id='APP'",
            (json.dumps(stored),))
        report = rules_db._matching_status(self.con, refresh=True)
        self.assertEqual(report["status"], "pending")
        self.assertGreater(report["pending_rules"], 0)
        result = rules_db.query_rules(self.con, "application")
        self.assertEqual(result[0]["matching_state"], "legacy_fallback")


class MatchingMigrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_db_path, self.old_ref_dir = rules_db.DB_PATH, rules_db.REF_DIR
        rules_db.DB_PATH = pathlib.Path(self.tmp.name) / "rules.db"
        rules_db.REF_DIR = pathlib.Path(self.tmp.name) / "references"
        self.con = rules_db.connect()
        rules_db.init_db(self.con)

    def tearDown(self):
        self.con.close()
        rules_db.DB_PATH, rules_db.REF_DIR = self.old_db_path, self.old_ref_dir
        self.tmp.cleanup()

    def test_empty_and_completed_migration_states(self):
        self.assertEqual(rules_db._matching_status(self.con)["status"], "complete")
        rules_db.upsert_rule(self.con, {"id": "M1", "name": "rule", "text": "rule text"})
        report = rules_db._matching_status(self.con, refresh=True)
        self.assertEqual(report["status"], "pending")
        self.assertEqual(report["pending_rules"], 1)
        row = self.con.execute("SELECT * FROM rules WHERE rule_id='M1'").fetchone()
        metadata = {
            "schema_version": 1, "rule_id": "M1",
            "source_sha256": matching_engine.source_digest(row),
            "canonical_concepts": ["rule"], "trigger_terms": ["rule"],
            "trigger_phrases": [], "context_domains": [], "conditions": [],
            "actions": [], "prohibitions": [], "exceptions": [], "qualifiers": [],
            "negations": [], "applicability": {"all_of": [], "any_of": [], "unless": []},
            "equivalence_candidates": [], "explanation": "metadata",
        }
        self.assertEqual(rules_db._apply_matching_metadata(self.con, metadata), (True, []))
        rules_db._refresh_matching_migration(self.con)
        report = rules_db._matching_status(self.con)
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["validated_rules"], 1)

    def test_rule_change_invalidates_metadata_and_reuses_legacy_fallback(self):
        rules_db.upsert_rule(self.con, {
            "id": "EDITED", "name": "EDITED", "text": "Original term retained.",
            "tier": 2, "domain": "general", "priority": "MED",
        })
        row = self.con.execute("SELECT * FROM rules WHERE rule_id='EDITED'").fetchone()
        metadata = {
            "schema_version": 1, "rule_id": "EDITED",
            "source_sha256": matching_engine.source_digest(row),
            "canonical_concepts": ["originalterm"], "trigger_terms": ["originalterm"],
            "trigger_phrases": [], "context_domains": [], "conditions": [],
            "actions": [], "prohibitions": [], "exceptions": [], "qualifiers": [],
            "negations": [], "applicability": {"all_of": [], "any_of": [], "unless": []},
            "equivalence_candidates": [], "explanation": "metadata",
        }
        self.assertTrue(rules_db._apply_matching_metadata(self.con, metadata)[0])
        self.con.execute("UPDATE rules SET text='Revised term retained.' WHERE rule_id='EDITED'")
        rules_db._refresh_matching_migration(self.con)
        self.con.commit()
        report = rules_db._matching_status(self.con)
        self.assertEqual(report["status"], "pending")
        result = rules_db.query_rules(self.con, "revised")
        self.assertEqual(result[0]["matching_state"], "legacy_fallback")

    def test_matching_version_change_requeues_metadata(self):
        rules_db.upsert_rule(self.con, {
            "id": "VERSIONED", "name": "VERSIONED", "text": "Versioned rule text",
        })
        row = self.con.execute("SELECT * FROM rules WHERE rule_id='VERSIONED'").fetchone()
        metadata = {
            "schema_version": 1, "rule_id": "VERSIONED",
            "source_sha256": matching_engine.source_digest(row),
            "canonical_concepts": ["versioned"], "trigger_terms": ["versioned"],
            "trigger_phrases": [], "context_domains": [], "conditions": [],
            "actions": [], "prohibitions": [], "exceptions": [], "qualifiers": [],
            "negations": [], "applicability": {"all_of": [], "any_of": [], "unless": []},
            "equivalence_candidates": [], "explanation": "metadata",
        }
        self.assertTrue(rules_db._apply_matching_metadata(self.con, metadata)[0])
        rules_db._refresh_matching_migration(self.con)
        with mock.patch.object(matching_engine, "STOP_WORDS_VERSION", "2"):
            rules_db._refresh_matching_migration(self.con)
            report = rules_db._matching_status(self.con)
            self.assertEqual(report["status"], "pending")
            self.assertEqual(report["pending_rules"], 1)

    def test_failure_retry_and_batch_resume(self):
        for i in range(3):
            rules_db.upsert_rule(self.con, {
                "id": f"B{i}", "name": f"B{i}", "text": f"batch item {i}",
            })
        rules_db._refresh_matching_migration(self.con)
        first = self.con.execute("SELECT * FROM rules WHERE rule_id='B0'").fetchone()
        good = {
            "schema_version": 1, "rule_id": "B0",
            "source_sha256": matching_engine.source_digest(first),
            "canonical_concepts": ["batch"], "trigger_terms": ["batch"],
            "trigger_phrases": [], "context_domains": [], "conditions": [],
            "actions": [], "prohibitions": [], "exceptions": [], "qualifiers": [],
            "negations": [], "applicability": {"all_of": [], "any_of": [], "unless": []},
            "equivalence_candidates": [], "explanation": "metadata",
        }
        bad = dict(good, rule_id="B1", source_sha256="0" * 64)
        self.assertFalse(rules_db._apply_matching_metadata(self.con, bad)[0])
        self.con.commit()
        report = rules_db._matching_status(self.con, refresh=True)
        self.assertEqual(report["failed_rules"], 1)
        self.assertEqual(report["pending_rules"], 2)
        rules_db._apply_matching_metadata(self.con, good)
        self.con.commit()
        self.assertIsNotNone(self.con.execute(
            "SELECT 1 FROM rule_match_metadata WHERE rule_id='B0'").fetchone())
        self.con.execute("UPDATE matching_migration_items SET status='failed' WHERE rule_id='B1'")
        rules_db.cmd_matching_retry(self.con, types.SimpleNamespace(rule_id="B1"))
        report = rules_db._matching_status(self.con, refresh=True)
        self.assertEqual(report["failed_rules"], 0)
        self.assertEqual(report["pending_rules"], 2)

    def test_interrupted_metadata_batch_keeps_committed_prefix(self):
        metadata_items = []
        for i in range(2):
            rule_id = f"INTERRUPT-{i}"
            rules_db.upsert_rule(self.con, {
                "id": rule_id, "name": rule_id, "text": f"batch term {i}",
            })
            row = self.con.execute("SELECT * FROM rules WHERE rule_id=?", (rule_id,)).fetchone()
            metadata_items.append({
                "schema_version": 1, "rule_id": rule_id,
                "source_sha256": matching_engine.source_digest(row),
                "canonical_concepts": ["batch"], "trigger_terms": ["batch"],
                "trigger_phrases": [], "context_domains": [], "conditions": [],
                "actions": [], "prohibitions": [], "exceptions": [], "qualifiers": [],
                "negations": [], "applicability": {"all_of": [], "any_of": [], "unless": []},
                "equivalence_candidates": [], "explanation": "metadata",
            })
        rules_db._refresh_matching_migration(self.con)
        self.con.commit()
        payload_path = pathlib.Path(self.tmp.name) / "interrupted-batch.json"
        payload_path.write_text(json.dumps({"items": metadata_items}), encoding="utf-8")
        original_apply = rules_db._apply_matching_metadata

        def stop_on_second(con, metadata):
            if metadata["rule_id"] == "INTERRUPT-1":
                raise RuntimeError("simulated process interruption")
            return original_apply(con, metadata)

        with mock.patch.object(rules_db, "_apply_matching_metadata", side_effect=stop_on_second):
            with self.assertRaisesRegex(RuntimeError, "interruption"):
                rules_db.cmd_matching_apply(self.con, types.SimpleNamespace(path=str(payload_path)))
        self.assertIsNotNone(self.con.execute(
            "SELECT 1 FROM rule_match_metadata WHERE rule_id='INTERRUPT-0'").fetchone())
        self.assertIsNone(self.con.execute(
            "SELECT 1 FROM rule_match_metadata WHERE rule_id='INTERRUPT-1'").fetchone())
        report = rules_db._matching_status(self.con, refresh=True)
        self.assertEqual(report["validated_rules"], 1)
        self.assertEqual(report["pending_rules"], 1)

    def test_large_legacy_database_is_preserved_and_queued(self):
        rows = [(f"LEGACY-{i:05d}", f"legacy {i}", f"authoritative text {i}",
                 None, 2, "legacy", "MED", "active", "local", None,
                 rules_db.now(), rules_db.now(), None) for i in range(1500)]
        self.con.executemany(
            "INSERT INTO rules(rule_id,name,text,summary,tier,domain,priority,status,owner,tags,"
            "created_at,updated_at,effective_from) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        rules_db._refresh_matching_migration(self.con)
        self.con.commit()
        report = rules_db._matching_status(self.con)
        self.assertEqual(report["total_rules"], 1500)
        self.assertEqual(report["pending_rules"], 1500)
        self.assertEqual(self.con.execute("SELECT COUNT(*) FROM rules").fetchone()[0], 1500)
        self.assertEqual(self.con.execute(
            "SELECT text FROM rules WHERE rule_id='LEGACY-00042'").fetchone()[0],
            "authoritative text 42")

    def test_backup_and_upgrade_from_each_legacy_schema_version(self):
        self.con.close()
        for old_version in range(1, rules_db.SCHEMA_VERSION):
            with self.subTest(schema=old_version):
                path = pathlib.Path(self.tmp.name) / f"legacy-v{old_version}.db"
                old = sqlite3.connect(path)
                owner_field = "owner TEXT NOT NULL DEFAULT 'local'," if old_version >= 3 else ""
                fact_fields = "fact_key TEXT,fact_value TEXT," if old_version >= 2 else ""
                old.executescript(f"""
                    CREATE TABLE rules(rule_id TEXT PRIMARY KEY,name TEXT NOT NULL,text TEXT NOT NULL,
                      summary TEXT,tier INTEGER NOT NULL DEFAULT 2,domain TEXT,
                      priority TEXT NOT NULL DEFAULT 'MED',status TEXT NOT NULL DEFAULT 'active',
                      {owner_field}tags TEXT,created_at TEXT,updated_at TEXT,effective_from TEXT);
                    CREATE TABLE facts(domain TEXT NOT NULL,text TEXT NOT NULL,{fact_fields}created_at TEXT,updated_at TEXT);
                    CREATE TABLE query_telemetry(q_id INTEGER PRIMARY KEY,ts TEXT NOT NULL,
                      match_str TEXT NOT NULL,matched_ids TEXT NOT NULL,match_count INTEGER NOT NULL);
                    CREATE TABLE schema_version(v INTEGER NOT NULL);
                    INSERT INTO schema_version(v) VALUES (""" + str(old_version) + ");")
                old.execute("INSERT INTO rules(rule_id,name,text,created_at) VALUES('KEEP','legacy','unchanged','now')")
                old.commit(); old.close()
                rules_db.DB_PATH = path
                upgraded = sqlite3.connect(path)
                upgraded.row_factory = sqlite3.Row
                rules_db.init_db(upgraded)
                self.assertEqual(upgraded.execute("SELECT MAX(v) FROM schema_version").fetchone()[0],
                                 rules_db.SCHEMA_VERSION)
                self.assertEqual(upgraded.execute("SELECT text FROM rules WHERE rule_id='KEEP'").fetchone()[0],
                                 "unchanged")
                self.assertIn("owner", {r[1] for r in upgraded.execute("PRAGMA table_info(rules)")})
                self.assertTrue({"fact_key", "fact_value"}.issubset(
                    {r[1] for r in upgraded.execute("PRAGMA table_info(facts)")}))
                self.assertIn("match_provenance_json", {
                    r[1] for r in upgraded.execute("PRAGMA table_info(query_telemetry)")})
                backup_path = path.with_suffix(path.suffix + ".pre-matching-v7.bak")
                self.assertTrue(backup_path.exists())
                backup = sqlite3.connect(backup_path)
                self.assertEqual(backup.execute("SELECT MAX(v) FROM schema_version").fetchone()[0],
                                 old_version)
                restored = sqlite3.connect(":memory:")
                backup.backup(restored)
                self.assertEqual(restored.execute(
                    "SELECT text FROM rules WHERE rule_id='KEEP'").fetchone()[0], "unchanged")
                restored.close()
                backup.close()
                upgraded.close()
        rules_db.DB_PATH = pathlib.Path(self.tmp.name) / "rules.db"
        self.con = rules_db.connect()
        rules_db.init_db(self.con)


if __name__ == "__main__":
    unittest.main()
