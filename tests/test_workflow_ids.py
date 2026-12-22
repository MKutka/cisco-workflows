"""Checks the IDs of every workflow export in the repository."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import workflow_ids  # noqa: E402


class WorkflowIds(unittest.TestCase):
    def test_every_export_has_valid_ids_and_matching_names(self):
        paths = workflow_ids.exports()
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path.name):
                self.assertEqual(workflow_ids.bad_ids(path), [])
                name = json.loads(path.read_text())["workflow"]["unique_name"]
                self.assertEqual(path.stem, name)
                self.assertTrue(path.parent.name.endswith("__" + name))

    def test_new_ids_are_valid_and_made_up_ones_are_not(self):
        rejected = "definition_workflow_02F6mfHnEHIjPyg2Qkv0MXkQEoSf1cBZgoN"  # failed to import on 2026-12-22
        good = [workflow_ids.new_id("definition_workflow") for _ in range(200)]
        self.assertEqual(len(set(good)), 200)
        for name, bad in [(g, []) for g in good] + [(rejected, [rejected])]:
            with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
                json.dump({"workflow": {"unique_name": name}}, f)
                f.flush()
                self.assertEqual(workflow_ids.bad_ids(f.name), bad)


if __name__ == "__main__":
    unittest.main()
