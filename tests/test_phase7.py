import json
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch

from research.evaluation.v1.phase7 import run, METHODS, ROOT, NOTES
from research.evaluation.v1.compare import metrics, compare


class TestPhase7(unittest.TestCase):
    def test_metrics(self):
        counts = dict(flag_as_flag=3, flag_as_abstain=3, abstain_as_flag=1, abstain_as_abstain=5)
        result = dict(counts=counts, pairs=[], pairs_correct=0)
        row = metrics(result)
        self.assertEqual((row["precision"], row["recall"], row["f1"]), (.75, .5, .6))
        counts["flag_as_invalid"] = 1
        self.assertIsNone(metrics(result)["f1"])

    @patch("research.evaluation.v1.phase7.rank", return_value=([1]*len(NOTES), []))
    @patch("reasoning.llm_client._call_groq")
    def test_blind_resume_and_score(self, groq, rank):
        packets = [json.loads(f.read_text()) for f in (ROOT/"packets").glob("*.json")]
        def respond(prompt, tokens, system, retries, **kwargs):
            self.assertIn("jointly contributing", system)
            self.assertIn("Abstain for mere timing", system)
            payload = json.loads(prompt)
            self.assertEqual(set(payload), {"context","guidance"})
            self.assertIn(payload["context"], packets)
            self.assertIn(payload["guidance"], [[], NOTES[:2]])
            self.assertFalse(any(f.stem in system+prompt for f in (ROOT/"packets").glob("*.json")))
            return json.dumps(dict(decision="abstain", reason="test", e1_quote=payload["context"]["E1"]))
        groq.side_effect = respond
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            run(folder)
            run(folder)
            self.assertEqual(groq.call_count, 60)
            results = compare(folder)["results"]
            for method in METHODS:
                self.assertEqual(results[method]["fn"], 6)
                self.assertEqual(results[method]["tn"], 6)
                self.assertEqual(results[method]["f1"], 0)
            path = next((folder/"semantic").glob("*.json"))
            path.unlink()
            self.assertIsNone(compare(folder)["results"]["semantic"]["recall"])

    @patch("reasoning.llm_client.GROQ_API_KEY", "test")
    @patch("reasoning.llm_client.requests.post")
    def test_exhausted_requests_stop(self, post):
        from reasoning.llm_client import _call_groq
        post.return_value.status_code = 429
        post.return_value.headers = {"x-ratelimit-remaining-requests": "0", "retry-after": "864"}
        with self.assertRaisesRegex(RuntimeError, "864"):
            _call_groq("test", 10, "test", 4, model="openai/gpt-oss-20b")
        post.assert_called_once()
