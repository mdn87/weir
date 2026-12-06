import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from weir.bench import BenchRecord, BenchTask, load_corpus, run_benchmark, summarize
from weir.engines import FakeReader
from weir.engines.base import EngineFailure

CORPUS = Path(__file__).resolve().parents[1] / "benchmarks" / "tasks" / "fake-smoke.json"


class BenchTests(unittest.TestCase):
    def test_load_corpus(self):
        tasks = load_corpus(CORPUS)
        self.assertEqual(
            [t.task_id for t in tasks],
            ["fake-ok", "fake-cannot-read", "fake-failure"],
        )

    def test_run_benchmark_normalizes_outcomes(self):
        tasks = load_corpus(CORPUS)
        with tempfile.TemporaryDirectory() as tmp:
            out_path, records = run_benchmark([FakeReader()], tasks, Path(tmp), run_id="bench-test")
            lines = out_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)
        by_task = {r.task_id: r for r in records}

        ok = by_task["fake-ok"]
        self.assertEqual(ok.verdict, "success")
        self.assertTrue(ok.content_hash.startswith("sha256:"))
        self.assertIsNone(ok.failure_class)

        self.assertEqual(by_task["fake-cannot-read"].verdict, "failure")
        self.assertEqual(by_task["fake-cannot-read"].failure_class, "cannot_read")
        self.assertEqual(by_task["fake-failure"].failure_class, "engine_failure")

    def test_records_are_valid_jsonl(self):
        tasks = [BenchTask(task_id="t1", url="fake://ok/one")]
        with tempfile.TemporaryDirectory() as tmp:
            out_path, _ = run_benchmark([FakeReader()], tasks, Path(tmp), run_id="bench-jsonl")
            record = json.loads(out_path.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(record["engine"], "fake")
        self.assertEqual(record["run_id"], "bench-jsonl")

    def test_unrecognized_engine_reason_stays_out_of_benchmark_output(self):
        reader = FakeReader()
        failure = EngineFailure(
            "private fixture message", reason_code="private_fixture_reason", upstream_status=700,
        )
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(reader, "read", side_effect=failure),
        ):
            path, records = run_benchmark([reader], [BenchTask("owned", "fake://ok/a")], Path(tmp))
            output = path.read_text(encoding="utf-8")
        self.assertEqual(records[0].reason_code, "engine_failure")
        self.assertIsNone(records[0].upstream_status)
        self.assertNotIn("private", output)
        row = json.loads(output)
        self.assertEqual(BenchRecord(**row), records[0])
        del row["reason_code"]
        self.assertEqual(BenchRecord(**row), records[0])

    def test_summarize_counts_by_engine(self):
        tasks = load_corpus(CORPUS)
        with tempfile.TemporaryDirectory() as tmp:
            _, records = run_benchmark([FakeReader()], tasks, Path(tmp))
        summary = summarize(records)
        self.assertEqual(summary["fake"]["success"], 1)
        self.assertEqual(summary["fake"]["failure"], 2)
        self.assertEqual(
            summary["fake"]["failure_classes"],
            {"cannot_read": 1, "engine_failure": 1},
        )


if __name__ == "__main__":
    unittest.main()
