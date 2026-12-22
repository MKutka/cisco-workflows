"""Checks that workflows call APIs through Cisco-managed atomics, not generic requests."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import workflow_ids  # noqa: E402

# Steps that may use a generic request because Cisco has no atomic for the call.
# Key: the step's unique_name. Value: the API call and when the lack of an atomic was confirmed.
NO_SYSTEM_ATOMIC = {}


def steps(node):
    if isinstance(node, dict):
        if node.get("object_type") == "definition_activity":
            yield node
        for value in node.values():
            yield from steps(value)
    elif isinstance(node, list):
        for value in node:
            yield from steps(value)


class SystemAtomics(unittest.TestCase):
    def test_no_generic_api_requests(self):
        for path in workflow_ids.exports():
            export = json.loads(path.read_text())
            generic = [s["title"] for s in steps(export)
                       if s["type"].endswith(("api_request", "http_request")) and s["unique_name"] not in NO_SYSTEM_ATOMIC]
            with self.subTest(path.name):
                self.assertEqual(generic, [])

    def test_atomics_used_are_listed(self):
        for path in workflow_ids.exports():
            export = json.loads(path.read_text())
            used = {s["properties"]["workflow_id"] for s in steps(export) if s["type"] == "workflow.atomic_workflow"}
            with self.subTest(path.name):
                self.assertEqual(used, set(export.get("atomic_workflows", [])))
                used |= {s["properties"]["workflow_id"] for s in steps(export) if s["type"] == "workflow.sub_workflow"}
                self.assertLessEqual(used, set(export.get("dependent_workflows", [])))


if __name__ == "__main__":
    unittest.main()
