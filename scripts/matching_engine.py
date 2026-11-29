"""Versioned deterministic matching helpers for standing rules.

Rule text stays authoritative. This module only normalizes query text and
compares it with explicit, AI-prepared matching metadata.
"""
from __future__ import annotations

import json
import hashlib
import pathlib
import re
import unicodedata

MATCHING_DATA_DIR = pathlib.Path(__file__).resolve().parent / "matching"
NORMALIZER_VERSION = "2"
STOP_WORDS_VERSION = "1"
EQUIVALENCE_VERSION = "1"
INGESTION_SPEC_VERSION = "1"
METADATA_SCHEMA_VERSION = 1
REQUIRED_METADATA_ARRAYS = (
    "canonical_concepts", "trigger_terms", "trigger_phrases", "context_domains",
    "conditions", "actions", "prohibitions", "exceptions", "qualifiers", "negations",
)
REQUIRED_APPLICABILITY_ARRAYS = ("all_of", "any_of", "unless")

_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)
_CLAUSE_BOUNDARY = "\u001f"
_BOUNDARY_RE = re.compile(r"([,;.!?:\n]+|\u001f)")
_CONTRACTIONS = {
    "can't": "cannot", "cannot": "cannot", "won't": "will not",
    "don't": "do not", "doesn't": "does not", "didn't": "did not",
    "isn't": "is not", "aren't": "are not", "wasn't": "was not",
    "weren't": "were not", "shouldn't": "should not", "wouldn't": "would not",
    "couldn't": "could not", "mustn't": "must not", "hasn't": "has not",
    "haven't": "have not", "hadn't": "had not", "needn't": "need not",
}
_IRREGULAR_PLURALS = {
    "children": "child", "people": "person", "men": "man", "women": "woman",
    "mice": "mouse", "geese": "goose", "feet": "foot", "teeth": "tooth",
    "statuses": "status", "indices": "index", "matrices": "matrix",
    "analyses": "analysis", "theses": "thesis", "crises": "crisis",
    "criteria": "criterion", "bacteria": "bacterium", "data": "data",
    "movies": "movie", "cookies": "cookie", "pies": "pie", "ties": "tie",
    "lies": "lie", "dies": "die", "species": "species", "series": "series",
    "axes": "axis", "aliases": "alias", "biases": "bias", "atlases": "atlas",
    "canvases": "canvas", "lenses": "lens", "buses": "bus", "houses": "house",
    "cases": "case", "bases": "base", "courses": "course", "phrases": "phrase",
    "uses": "use", "gases": "gas", "leaves": "leaf", "lives": "life",
    "wolves": "wolf", "knives": "knife", "wives": "wife", "loaves": "loaf",
    "halves": "half", "calves": "calf", "selves": "self", "thieves": "thief",
    "scarves": "scarf", "shelves": "shelf",
}
_COMMON_VERB_SUBJECTS = frozenset({
    "i", "you", "he", "she", "it", "we", "they", "agent", "user", "system",
    "application", "program", "process", "service", "client", "server", "machine",
})
_SINGULAR_S_TERMS = frozenset({
    "news", "lens", "alias", "bias", "atlas", "canvas", "chaos", "always", "means",
})
_PROTECTED_ENDINGS = ("ss", "us", "is", "ous", "ics", "ness", "itis")
_NEGATORS = {"not", "no", "never", "without", "cannot"}
_LOGIC_WORDS = {
    "if", "when", "unless", "except", "only", "must", "should", "can", "may",
    "not", "no", "never", "without", "cannot", "and", "or", "but",
}


def _read_json(name: str, fallback):
    try:
        return json.loads((MATCHING_DATA_DIR / name).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return fallback


_STOP_DATA = _read_json("stop_words.v1.json", {"version": "1", "words": []})
STOP_WORDS = frozenset(str(w).casefold() for w in _STOP_DATA.get("words", []))
STOP_WORDS_VERSION = str(_STOP_DATA.get("version", STOP_WORDS_VERSION))
_EQUIV_DATA = _read_json("term_equivalents.v1.json", {"version": "1", "equivalences": []})
DEFAULT_EQUIVALENCES = tuple(_EQUIV_DATA.get("equivalences", []))
EQUIVALENCE_VERSION = str(_EQUIV_DATA.get("version", EQUIVALENCE_VERSION))


def normalize_token(token: str) -> str:
    """Normalize one token with conservative plural handling."""
    token = unicodedata.normalize("NFKC", str(token)).casefold()
    if token in _IRREGULAR_PLURALS:
        return _IRREGULAR_PLURALS[token]
    if token in _SINGULAR_S_TERMS:
        return token
    if len(token) <= 3:
        return token
    if token.endswith("ies") and len(token) > 4:
        return token[:-3] + "y"
    if token.endswith(("sses", "shes", "ches", "xes", "zes", "oes")):
        return token[:-2]
    if token.endswith("s") and not token.endswith(_PROTECTED_ENDINGS):
        return token[:-1]
    return token


def normalize_tokens(text: str) -> list[str]:
    """Normalize text while retaining punctuation that ends a clause."""
    text = unicodedata.normalize("NFKC", str(text or "")).casefold()
    text = text.replace("’", "'").replace("‘", "'")
    for contraction, expanded in sorted(_CONTRACTIONS.items(), key=lambda x: -len(x[0])):
        text = re.sub(r"(?<![\w])" + re.escape(contraction) + r"(?![\w])", expanded, text)
    tokens = []
    for part in _BOUNDARY_RE.split(text):
        if not part:
            continue
        if part == _CLAUSE_BOUNDARY or _BOUNDARY_RE.fullmatch(part):
            if tokens and tokens[-1] != _CLAUSE_BOUNDARY:
                tokens.append(_CLAUSE_BOUNDARY)
            continue
        words = _WORD_RE.findall(part)
        for index, word in enumerate(words):
            folded = word.casefold()
            previous = words[index - 1].casefold() if index else ""
            if folded == "leaves" and previous in _COMMON_VERB_SUBJECTS:
                tokens.append("leave")
            elif folded == "lives" and previous in _COMMON_VERB_SUBJECTS:
                tokens.append("live")
            else:
                tokens.append(normalize_token(word))
    while tokens and tokens[-1] == _CLAUSE_BOUNDARY:
        tokens.pop()
    return tokens


def normalize_phrase(text: str) -> str:
    return " ".join(normalize_tokens(text))


def content_tokens(tokens: list[str]) -> list[str]:
    """Drop only configured grammatical stop words; retain logic operators."""
    return [t for t in tokens if t != _CLAUSE_BOUNDARY and t not in STOP_WORDS]


def _context_features(tokens: list[str]) -> set[str]:
    values = set(content_tokens(tokens))
    start = 0
    for end in range(len(tokens) + 1):
        if end < len(tokens) and tokens[end] != _CLAUSE_BOUNDARY:
            continue
        segment = tokens[start:end]
        for size in range(2, min(4, len(segment)) + 1):
            values.update(" ".join(segment[i:i + size])
                          for i in range(0, len(segment) - size + 1))
        start = end + 1
    return values


def _negated_positions(tokens: list[str]) -> set[int]:
    negated = set()
    for i in range(len(tokens)):
        if tokens[i] not in _NEGATORS or tokens[i] == _CLAUSE_BOUNDARY:
            continue
        if tokens[i] == "not" and i + 1 < len(tokens) and tokens[i + 1] == "only":
            continue
        for j in range(i + 1, len(tokens)):
            if tokens[j] == _CLAUSE_BOUNDARY or tokens[j] in {
                    "but", "however", "although", "yet", "unless", "except"}:
                break
            negated.add(j)
    return negated


def _entry_contexts(entry: dict) -> set[str]:
    value = entry.get("context")
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
            value = decoded if isinstance(decoded, list) else [value]
        except ValueError:
            value = [part.strip() for part in value.split("|") if part.strip()]
    return {normalize_phrase(v) for v in (value or []) if str(v).strip()}


def equivalence_relation(left: str, right: str, equivalences=None,
                         query_context=None, rule_context=None):
    """Return (relationship, context) only for a configured equivalence."""
    left_n, right_n = normalize_phrase(left), normalize_phrase(right)
    if left_n == right_n:
        return ("exact", None)
    query_context = {normalize_phrase(x) for x in (query_context or [])}
    rule_context = {normalize_phrase(x) for x in (rule_context or [])}
    for entry in equivalences if equivalences is not None else DEFAULT_EQUIVALENCES:
        if not entry.get("enabled", True):
            continue
        canonical = normalize_phrase(entry.get("canonical_term", ""))
        alternate = normalize_phrase(entry.get("equivalent_term", ""))
        if not canonical or not alternate or {left_n, right_n} != {canonical, alternate}:
            continue
        relationship = entry.get("relationship", "")
        contexts = _entry_contexts(entry)
        if relationship == "contextual_synonym":
            if not contexts or not (contexts & query_context or contexts & rule_context):
                continue
        elif relationship not in {"abbreviation", "direct_synonym", "spelling_variant",
                                  "morphological_variant"}:
            continue
        return (relationship, sorted(contexts)[0] if contexts else None)
    return None


def _metadata_array(metadata, key):
    value = metadata.get(key, []) if isinstance(metadata, dict) else []
    return [str(x).strip() for x in value if isinstance(x, str) and x.strip()]


def source_digest(rule) -> str:
    """Hash the authoritative fields that affect rule meaning/applicability."""
    keys = ("rule_id", "name", "text", "summary", "tier", "domain", "tags")
    if hasattr(rule, "keys"):
        payload = {key: rule[key] for key in keys if key in rule.keys()}
    else:
        payload = {key: rule.get(key) for key in (
            "rule_id", "name", "text", "summary", "tier", "domain", "tags")}
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_metadata(metadata, rule_id: str, expected_hash: str) -> tuple[dict | None, list[str]]:
    """Validate AI-produced metadata without ever changing the rule text."""
    errors = []
    if not isinstance(metadata, dict):
        return None, ["metadata must be an object"]
    if metadata.get("schema_version") != METADATA_SCHEMA_VERSION:
        errors.append(f"schema_version must be {METADATA_SCHEMA_VERSION}")
    supported_versions = {
        "normalizer_version": NORMALIZER_VERSION,
        "stop_words_version": STOP_WORDS_VERSION,
        "equivalence_version": EQUIVALENCE_VERSION,
        "ingestion_spec_version": INGESTION_SPEC_VERSION,
    }
    for key, supported in supported_versions.items():
        if key in metadata and str(metadata[key]) != supported:
            errors.append(f"{key} is outdated; regenerate metadata with version {supported}")
    if metadata.get("rule_id") != rule_id:
        errors.append("rule_id does not match the stored rule")
    if metadata.get("source_sha256") != expected_hash:
        errors.append("source_sha256 is stale or does not match the stored rule")
    for key in REQUIRED_METADATA_ARRAYS:
        value = metadata.get(key)
        if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
            errors.append(f"{key} must be an array of non-empty strings")
    applicability = metadata.get("applicability")
    if not isinstance(applicability, dict):
        errors.append("applicability must contain all_of, any_of, and unless arrays")
        applicability = {}
    for key in REQUIRED_APPLICABILITY_ARRAYS:
        value = applicability.get(key)
        if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
            errors.append(f"applicability.{key} must be an array of non-empty strings")
    candidates = metadata.get("equivalence_candidates")
    valid_relationships = {"direct_equivalent", "contextual_equivalent", "related_not_equivalent"}
    if not isinstance(candidates, list):
        errors.append("equivalence_candidates must be an array")
    else:
        searchable_canonicals = {
            normalize_phrase(term)
            for key in ("trigger_terms", "trigger_phrases")
            for term in _metadata_array(metadata, key)
        }
        for i, candidate in enumerate(candidates):
            if (not isinstance(candidate, dict)
                    or not isinstance(candidate.get("term"), str)
                    or not candidate.get("term", "").strip()
                    or not isinstance(candidate.get("canonical_term"), str)
                    or not candidate.get("canonical_term", "").strip()
                    or candidate.get("relationship") not in valid_relationships):
                errors.append(f"equivalence_candidates[{i}] needs canonical_term, term, and a supported relationship")
            elif normalize_phrase(candidate["canonical_term"]) not in searchable_canonicals:
                errors.append(f"equivalence_candidates[{i}].canonical_term must identify a trigger term or phrase")
    if not isinstance(metadata.get("explanation"), str):
        errors.append("explanation must be a string")
    if not _metadata_array(metadata, "canonical_concepts"):
        errors.append("canonical_concepts must identify at least one concept")
    terms = metadata.get("trigger_terms", [])
    if isinstance(terms, list):
        for term in terms:
            normalized = normalize_tokens(term) if isinstance(term, str) else []
            if len(normalized) != 1:
                errors.append(f"trigger term {term!r} must normalize to one term; use trigger_phrases for phrases")
            if normalized and all(t in STOP_WORDS or t in _LOGIC_WORDS for t in normalized):
                errors.append(f"trigger term {term!r} contains only stop words or logic operators")
    phrases = metadata.get("trigger_phrases", [])
    if isinstance(phrases, list):
        for phrase in phrases:
            normalized = normalize_tokens(phrase) if isinstance(phrase, str) else []
            if normalized and all(t in STOP_WORDS or t in _LOGIC_WORDS for t in normalized):
                errors.append(f"trigger phrase {phrase!r} contains only stop words or logic operators")
    if not metadata.get("trigger_terms") and not metadata.get("trigger_phrases"):
        errors.append("at least one explicit trigger term or phrase is required")
    if isinstance(candidates, list):
        for i, candidate in enumerate(candidates):
            if (isinstance(candidate, dict)
                    and candidate.get("relationship") == "contextual_equivalent"
                    and not str(candidate.get("context") or "").strip()):
                errors.append(f"equivalence_candidates[{i}] needs context for a contextual equivalent")
    if errors:
        return None, errors
    cleaned = dict(metadata)
    cleaned["normalizer_version"] = NORMALIZER_VERSION
    cleaned["stop_words_version"] = STOP_WORDS_VERSION
    cleaned["equivalence_version"] = EQUIVALENCE_VERSION
    cleaned["ingestion_spec_version"] = INGESTION_SPEC_VERSION
    return cleaned, []


def _metadata_equivalences(metadata: dict, equivalences=None) -> list[dict]:
    """Combine the curated vocabulary with validated rule-scoped candidates.

    AI candidates are scoped to one rule and explicitly classified. Related
    concepts are retained for explanation but never become substitutions.
    """
    combined = list(equivalences if equivalences is not None else DEFAULT_EQUIVALENCES)
    for candidate in metadata.get("equivalence_candidates", []):
        if not isinstance(candidate, dict):
            continue
        relationship = candidate.get("relationship")
        if relationship == "related_not_equivalent":
            continue
        if relationship not in {"direct_equivalent", "contextual_equivalent"}:
            continue
        combined.append({
            "canonical_term": candidate.get("canonical_term", ""),
            "equivalent_term": candidate.get("term", ""),
            "relationship": ("direct_synonym" if relationship == "direct_equivalent"
                             else "contextual_synonym"),
            "context": candidate.get("context", []),
            "enabled": True,
        })
    return combined


def match_metadata(query: str, metadata: dict, rule: dict,
                   equivalences=None) -> list[dict]:
    """Match explicit trigger metadata and return explainable match paths."""
    if not query or not isinstance(metadata, dict):
        return []
    equivalences = _metadata_equivalences(metadata, equivalences)
    tokens = normalize_tokens(query)
    if not tokens:
        return []
    query_context = _context_features(tokens)
    rule_context = _context_features(normalize_tokens(str(rule.get("domain") or "")))
    rule_context.update(_context_features(normalize_tokens(
        " ".join(_metadata_array(metadata, "context_domains")))))
    context = metadata.get("context") or {}
    if isinstance(context, dict):
        for key in ("domains", "applicability_terms"):
            rule_context.update(content_tokens(normalize_tokens(" ".join(_metadata_array(context, key)))))
        restricted = _metadata_array(context, "required_terms")
        if restricted:
            allowed = False
            negated = _negated_positions(tokens)
            for term in restricted:
                nt = normalize_phrase(term)
                parts = nt.split()
                if not parts:
                    continue
                for start in range(0, len(tokens) - len(parts) + 1):
                    window = tokens[start:start + len(parts)]
                    if (_CLAUSE_BOUNDARY not in window and window == parts
                            and not any(i in negated for i in range(start, start + len(parts)))):
                        allowed = True
                        break
                if allowed:
                    break
            if not allowed:
                return []

    applicability = metadata.get("applicability") or {}
    if isinstance(applicability, dict):
        negated_positions = _negated_positions(tokens)

        def term_present(term):
            term_tokens = normalize_tokens(term)
            if not term_tokens:
                return False
            for start in range(0, len(tokens) - len(term_tokens) + 1):
                window = tokens[start:start + len(term_tokens)]
                if _CLAUSE_BOUNDARY in window:
                    continue
                # A positive applicability condition is not satisfied by a
                # negated mention (e.g. "not authorized" does not satisfy
                # all_of=["authorized"]). Explicitly negative phrases can
                # still match their exact wording.
                if not any(t in _NEGATORS for t in term_tokens) and any(
                        i in negated_positions for i in range(start, start + len(window))):
                    continue
                if window == term_tokens:
                    return True
                if equivalence_relation(" ".join(window), " ".join(term_tokens),
                                        equivalences, query_context, rule_context):
                    return True
                if all(equivalence_relation(q, r, equivalences, query_context, rule_context)
                       for q, r in zip(window, term_tokens)):
                    return True
            return False
        required_all = _metadata_array(applicability, "all_of")
        required_any = _metadata_array(applicability, "any_of")
        excluded = _metadata_array(applicability, "unless")
        if any(not term_present(term) for term in required_all):
            return []
        if required_any and not any(term_present(term) for term in required_any):
            return []
        if any(term_present(term) for term in excluded):
            return []

    negated_positions = _negated_positions(tokens)
    positive_query_terms = {t for i, t in enumerate(tokens)
                            if t != _CLAUSE_BOUNDARY and t not in STOP_WORDS and t not in _LOGIC_WORDS
                            and i not in negated_positions}
    provenance: list[dict] = []

    for trigger in _metadata_array(metadata, "trigger_terms"):
        trigger_n = normalize_phrase(trigger)
        if not trigger_n:
            continue
        trigger_parts = trigger_n.split()
        for qterm in positive_query_terms:
            relation = equivalence_relation(qterm, trigger_n, equivalences,
                                            query_context, rule_context)
            if relation:
                kind, context_name = relation
                provenance.append({"path": "equivalence" if kind != "exact" else "exact_term",
                                   "query": qterm, "trigger": trigger,
                                   "relationship": kind, "context": context_name})
                break

    # Phrase matching retains stop words and logic operators, so "without
    # permission" and "not authorized" cannot collapse to their positive term.
    for phrase in _metadata_array(metadata, "trigger_phrases"):
        phrase_n = normalize_phrase(phrase)
        phrase_parts = phrase_n.split()
        if not phrase_parts:
            continue
        found = False
        window_sizes = {len(phrase_parts)}
        for entry in equivalences:
            canonical = normalize_phrase(entry.get("canonical_term", ""))
            alternate = normalize_phrase(entry.get("equivalent_term", ""))
            if canonical == phrase_n and alternate:
                window_sizes.add(len(alternate.split()))
            elif alternate == phrase_n and canonical:
                window_sizes.add(len(canonical.split()))
        for size in sorted(window_sizes):
            if size < 1 or size > len(tokens):
                continue
            for start in range(0, len(tokens) - size + 1):
                window = tokens[start:start + size]
                if _CLAUSE_BOUNDARY in window:
                    continue
                query_phrase = " ".join(window)
                if not any(t in _NEGATORS for t in phrase_parts) and any(
                        i in negated_positions for i in range(start, start + size)):
                    continue
                relation = None
                if window == phrase_parts:
                    relation = ("exact", None)
                elif size == len(phrase_parts) and all(
                        equivalence_relation(q, r, equivalences, query_context, rule_context)
                        for q, r in zip(window, phrase_parts)):
                    relation = ("phrase_terms", None)
                else:
                    relation = equivalence_relation(query_phrase, phrase_n, equivalences,
                                                    query_context, rule_context)
                if relation:
                    kind, context_name = relation
                    provenance.append({"path": "exact_phrase" if kind == "exact" else "equivalent_phrase",
                                       "query": query_phrase, "trigger": phrase,
                                       "relationship": kind, "context": context_name})
                    found = True
                    break
            if found:
                break
        if found:
            continue
    # Stable de-duplication keeps telemetry compact while retaining each path.
    seen = set()
    out = []
    for item in provenance:
        key = json.dumps(item, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def match_legacy(query: str, hay: str, equivalences=None) -> list[dict]:
    """Conservative compatibility matcher for rules not yet AI-ingested.

    It searches legacy descriptive fields while migration is pending, but uses
    exact normalized tokens and the controlled vocabulary; it never uses
    arbitrary prefixes or substring matching.
    """
    if not query:
        return []
    q_tokens = normalize_tokens(query)
    h_tokens = normalize_tokens(hay)
    negated = _negated_positions(q_tokens)
    q_terms = {t for i, t in enumerate(q_tokens)
               if t != _CLAUSE_BOUNDARY and t not in STOP_WORDS
               and t not in _LOGIC_WORDS and i not in negated}
    h_negated = _negated_positions(h_tokens)
    h_terms = {t for i, t in enumerate(h_tokens)
               if t != _CLAUSE_BOUNDARY and t not in STOP_WORDS
               and t not in _LOGIC_WORDS and i not in h_negated}
    q_context = _context_features(q_tokens)
    hits = []
    for q in q_terms:
        if q in h_terms:
            hits.append({"path": "legacy_exact_term", "query": q,
                         "trigger": q, "relationship": "exact"})
            continue
        for h in h_terms:
            relation = equivalence_relation(q, h, equivalences, q_context, h_terms)
            if relation:
                kind, context_name = relation
                hits.append({"path": "legacy_equivalence", "query": q,
                             "trigger": h, "relationship": kind,
                             "context": context_name})
                break
    # Preserve meaningful exact phrases such as "not authorized".
    q_phrases = {" ".join(q_tokens[i:i + n]) for n in range(2, 7)
                 for i in range(max(0, len(q_tokens) - n + 1))
                 if _CLAUSE_BOUNDARY not in q_tokens[i:i + n]}
    h_phrases = {" ".join(h_tokens[i:i + n]) for n in range(2, 7)
                 for i in range(max(0, len(h_tokens) - n + 1))
                 if _CLAUSE_BOUNDARY not in h_tokens[i:i + n]}
    for phrase in q_phrases & h_phrases:
        if any(t in _NEGATORS for t in phrase.split()):
            hits.append({"path": "legacy_negated_phrase", "query": phrase,
                         "trigger": phrase, "relationship": "exact"})
    return hits


def match_previous_v6(query: str, hay: str) -> bool:
    """Exact implementation of the v6 token/prefix matcher for shadow reports."""
    if not query:
        return False
    if re.search(r"[^\x00-\x7f]", query):
        return any(part.casefold() in hay.casefold() for part in query.split() if part)
    q_tokens = set(re.findall(r"[a-z0-9]+", query.casefold()))
    h_tokens = set(re.findall(r"[a-z0-9]+", hay.casefold()))
    q_exact = {t[:-1] if len(t) > 3 and t.endswith("s") else t for t in q_tokens}
    h_exact = {t[:-1] if len(t) > 3 and t.endswith("s") else t for t in h_tokens}
    if q_exact & h_exact:
        return True
    for q in (t for t in q_tokens if len(t) >= 3):
        for h in (t for t in h_tokens if len(t) >= 3):
            if q.startswith(h) or h.startswith(q):
                return True
    return False
