"""Spec §10.1 acceptance + over-matching regression coverage.

The old engine over-matched because (a) ANY rule change flipped the whole
database onto the loose v6 matcher (1-token overlap, 3-char prefix,
rule_id in the haystack) and (b) that matcher then ran on every rule.
These tests pin the per-rule behavior the spec requires: exact rule-ID
lookup, no prefix matching, preserved stop/negation semantics, and
per-rule (never database-wide) invalidation.
"""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import matching_engine  # noqa: E402
import rules_db  # noqa: E402


class OvermatchFixTest(unittest.TestCase):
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

    # ---- helpers ---------------------------------------------------------

    def _add_legacy_rule(self, rule_id, text, *, name=None, domain=None, tags=None):
        """Add a tier-2 active rule without metadata (compatibility matching)."""
        rules_db.upsert_rule(self.con, {
            "id": rule_id, "name": name or rule_id, "text": text, "tier": 2,
            "domain": domain, "priority": "MED", "tags": tags,
        })
        self.con.commit()

    def _add_validated_rule(self, rule_id, trigger_terms, *, text=None):
        """Add a rule plus validated AI matching metadata."""
        text = text or f"Standalone rule {rule_id}."
        rules_db.upsert_rule(self.con, {
            "id": rule_id, "name": rule_id, "text": text, "tier": 2,
            "domain": "general", "priority": "MED",
        })
        row = self.con.execute("SELECT * FROM rules WHERE rule_id=?", (rule_id,)).fetchone()
        metadata = {
            "schema_version": 1, "rule_id": rule_id,
            "source_sha256": matching_engine.source_digest(row),
            "canonical_concepts": list(trigger_terms),
            "trigger_terms": list(trigger_terms), "trigger_phrases": [],
            "context_domains": [], "conditions": [], "actions": [], "prohibitions": [],
            "exceptions": [], "qualifiers": [], "negations": [],
            "applicability": {"all_of": [], "any_of": [], "unless": []},
            "equivalence_candidates": [], "explanation": "metadata",
        }
        ok, errors = rules_db._apply_matching_metadata(self.con, metadata)
        self.assertTrue(ok, errors)
        rules_db._refresh_matching_migration(self.con)
        self.con.commit()

    def _matched(self, query):
        return {r["rule_id"] for r in rules_db.query_rules(self.con, query)
                if r["tier"] == 2}

    def _states(self, query):
        return {r["rule_id"]: r["matching_state"]
                for r in rules_db.query_rules(self.con, query) if r["tier"] == 2}

    # ---- spec §10.1: no prefix matching ----------------------------------

    def test_prefix_query_does_not_match_longer_term(self):
        self._add_legacy_rule("SR-SYS", "Use the systematic review process.")
        self._add_legacy_rule("SR-SYSTEM", "Restart the system before deploys.")
        self.assertEqual(self._matched("system"), {"SR-SYSTEM"})
        self.assertEqual(self._matched("systematic"), {"SR-SYS"})

    def test_short_prefix_query_matches_nothing(self):
        self._add_legacy_rule("SR-SYS", "Use the systematic review process.")
        self.assertEqual(self._matched("sys"), set())

    def test_stop_words_do_not_trigger_in_fallback(self):
        self._add_legacy_rule("SR-GRAMMAR", "The deployment is approved when ready.")
        self.assertEqual(self._matched("is are the"), set())

    def test_negation_preserved_in_fallback(self):
        self._add_legacy_rule("SR-AUTH", "Only authorized users may deploy.")
        self.assertEqual(self._matched("not authorized"), set())
        self.assertEqual(self._matched("authorized user"), {"SR-AUTH"})

    # ---- rule-ID handling --------------------------------------------------

    def test_rule_id_token_does_not_pollute_haystack(self):
        # The old v6 matcher matched EVERY rule for any query containing "sr"
        # (every rule_id starts with SR). Now only real terms match.
        self._add_legacy_rule("SR-101", "Deploy the release early.", tags="deploy")
        self._add_legacy_rule("SR-102", "Database backups run nightly.")
        self._add_legacy_rule("SR-103", "Rotate secrets quarterly.")
        self.assertEqual(self._matched("sr-777 deploy"), {"SR-101"})
        self.assertEqual(self._matched("sr-777 backups"), {"SR-102"})

    def test_exact_rule_id_reference_resolves_that_rule(self):
        self._add_legacy_rule("SR-101", "Deploy the release early.")
        self._add_legacy_rule("SR-102", "Database backups run nightly.")
        self._add_legacy_rule("SR-103", "Rotate secrets quarterly.")
        self.assertEqual(self._matched("please check SR-102"), {"SR-102"})
        # "sr-10" is a prefix of SR-101/102/103, not an exact reference
        self.assertEqual(self._matched("sr-10"), set())
        # a rule ID inside a longer word does not resolve
        self.assertEqual(self._matched("sr102"), set())

    # ---- recall safety (equivalences, plurals) -----------------------------

    def test_deploy_deployment_equivalence_kept(self):
        self._add_legacy_rule("SR-DEP", "Always use the deployment pipeline.")
        self._add_legacy_rule("SR-DEP2", "Redeploy after any config change.",
                              tags="deploy")
        self.assertIn("SR-DEP", self._matched("deploy"))
        self.assertIn("SR-DEP2", self._matched("deployment"))

    def test_plural_normalization_kept(self):
        self._add_legacy_rule("SR-DB", "Back up every database nightly.")
        self.assertEqual(self._matched("databases"), {"SR-DB"})

    # ---- per-rule invalidation (the old global flip) -----------------------

    def test_rule_change_invalidates_only_that_rule(self):
        self._add_validated_rule("SR-200", ["widget"], text="Handle the widget carefully.")
        self._add_validated_rule("SR-201", ["gadget"], text="Handle the gadget carefully.")
        self.assertEqual(self._matched("widget"), {"SR-200"})
        self.assertEqual(self._states("widget"), {"SR-200": "validated"})
        status_before = rules_db._ensure_matching_rollout_state(self.con)["status"]

        self.con.execute("UPDATE rules SET text='Revised widget handling.' "
                         "WHERE rule_id='SR-200'")
        rules_db._refresh_matching_migration(self.con)
        self.con.commit()

        report = rules_db._matching_status(self.con)
        self.assertEqual(report["status"], "pending")
        self.assertEqual(report["pending_rules"], 1)
        # changed rule still finds 'widget' through strict compatibility matching
        self.assertEqual(self._matched("widget"), {"SR-200"})
        self.assertEqual(self._states("widget"), {"SR-200": "legacy_fallback"})
        # sibling rule untouched and still validated
        self.assertEqual(self._states("gadget"), {"SR-201": "validated"})
        # a rule change must never flip the rollout state (that was the old
        # global invalidation that dragged every rule onto the loose matcher)
        self.assertEqual(rules_db._ensure_matching_rollout_state(self.con)["status"],
                         status_before)

    def test_v6_only_queries_no_longer_match(self):
        # 3-char prefix overlap ("sys" ~ "systematic") and rule_id token
        # overlap were the old v6 behaviors; both must be gone.
        self._add_legacy_rule("SR-SYS", "Use the systematic review process.")
        self.assertEqual(self._matched("sys"), set())
        self.assertEqual(self._matched("sr-1"), set())


if __name__ == "__main__":
    unittest.main()
