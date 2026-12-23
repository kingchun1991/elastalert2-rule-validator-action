"""The filter simulation and the query_string check against real engine answers.

tests/engine_answers.json holds what OpenSearch and Elasticsearch answered for
the same documents, filters and query texts, with three index mappings.
scripts/check_engine_answers.py (in elastalert2-rule-validator-action) asks
another engine version the same questions.
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR = ROOT / "validator" if (ROOT / "validator" / "validate_rules.py").is_file() else ROOT / "scripts"
sys.path.insert(0, str(VALIDATOR))

import validate_rules as v  # noqa: E402

ANSWERS = json.loads((Path(__file__).with_name("engine_answers.json")).read_text(encoding="utf-8"))


class FilterAnswerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.outcomes = []
        for query, *by_mapping in ANSWERS["filters"]:
            text = json.dumps(query)
            # `.keyword` exists only with dynamic mapping (the first one).
            answers = by_mapping[:1] if '.keyword"' in text else by_mapping
            answers = [ids for ids in answers if ids is not None]
            if not answers or ("must_not" in text and len(answers) == 2):
                continue
            for number, doc in enumerate(ANSWERS["documents"]):
                result = v.evaluate_query([json.loads(text)], doc, set())
                cls.outcomes.append((text, number, result, [number in ids for ids in answers]))

    def test_no_document_the_engine_returns_is_removed(self):
        """A removed document means 0 alerts: a correct rule would get an ERROR."""
        wrong = []
        for text, number, result, returned in self.outcomes:
            # Under must_not the usual mapping decides, so one agreeing mapping is enough.
            if result == v.NO_MATCH and (all(returned) if "must_not" in text else any(returned)):
                wrong.append((text, number))
        self.assertEqual(wrong, [])

    def test_match_is_right_with_one_of_the_mappings(self):
        wrong = [
            (text, number)
            for text, number, result, returned in self.outcomes
            # A filter that mixes `x` and `x.keyword` needs both mappings at once.
            if result == v.MATCH and not any(returned) and not ('"bool"' in text and '.keyword"' in text)
        ]
        self.assertEqual(wrong, [])

    def test_most_results_are_decided(self):
        """UNKNOWN keeps a document: too many of them would hide wrong filters."""
        undecided = sum(result == v.UNKNOWN for _text, _number, result, _returned in self.outcomes)
        self.assertGreater(len(self.outcomes), 10000)
        self.assertLess(undecided / len(self.outcomes), 0.05)


class QueryStringAnswerTests(unittest.TestCase):
    def test_accepted_texts_are_not_errors(self):
        wrong = [(t, e) for t in ANSWERS["query_strings_accepted"] if (e := v.query_string_issues(t)[0])]
        self.assertEqual(wrong, [])

    def test_refused_texts_are_errors(self):
        self.assertEqual([t for t in ANSWERS["query_strings_refused"] if not v.query_string_issues(t)[0]], [])


if __name__ == "__main__":
    unittest.main()
