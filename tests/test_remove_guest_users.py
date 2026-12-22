"""Runs the exported workflow against a fake Meraki API.

This is a small stand-in for the Workflows engine. It follows the activity
order, conditions, loops and references in the export, so it checks the logic
and wiring. It does not prove that the real engine accepts the import.

Run: python3 -m unittest discover tests
"""
import base64
import glob
import json
import os
import re
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = glob.glob(ROOT + "/Meraki/RemoveExpiredandInactiveGuestUsers__*/*.json")[0]
REF = re.compile(r"\$((?:workflow|activity)\.[\w.\[\]@]+)\$")

RUNNER = """
import json, sys
job = json.load(sys.stdin)
sys.argv = job["argv"]
scope = {}
exec(job["script"], scope)
print(json.dumps({name: scope[name] for name in job["names"]}))
"""


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.123456Z")


def user(email, expires=("Never",), kind="Guest", created=400, admin=False):
    return {"id": base64.b64encode(("%s,%s" % (email, kind)).encode()).decode(), "email": email, "name": email,
            "createdAt": ago(created), "accountType": kind, "isAdmin": admin,
            "authorizations": [{"ssidNumber": i, "expiresAt": e} for i, e in enumerate(expires)]}


class Stop(Exception):
    pass


class Engine:
    def __init__(self, api, **inputs):
        with open(PATH) as f:
            self.wf = json.load(f)["workflow"]
        self.api, self.calls, self.values, self.ids = api, [], {}, {}
        for v in self.wf["variables"]:
            p = v["properties"]
            ref = "workflow.%s.%s.%s" % (self.wf["unique_name"], p["scope"], v["unique_name"])
            self.ids[p["name"]] = ref
            self.values[ref] = inputs.get(p["name"], p["value"])
        self.completion = None
        try:
            self.run(self.wf["actions"])
        except Stop:
            pass

    def __getitem__(self, name):
        return self.values[self.ids[name]]

    def resolve(self, value):
        if not isinstance(value, str):
            return value
        whole = REF.fullmatch(value)
        if whole:
            return self.values[whole.group(1)]
        text = lambda v: str(v).lower() if isinstance(v, bool) else str(v)
        return REF.sub(lambda m: text(self.values[m.group(1)]), value)

    def test(self, c):
        a, b = (self.test(c[s]) if isinstance(c[s], dict) else self.resolve(c[s]) for s in ("left_operand", "right_operand"))
        return {"eq": lambda: a == b, "ne": lambda: a != b, "gt": lambda: a > b, "and": lambda: a and b}[c["operator"]]()

    def run(self, actions):
        for a in actions:
            getattr(self, a["type"].replace(".", "_"))(a, a["properties"], "activity.%s." % a["unique_name"])

    def logic_group(self, a, p, me):
        self.run(a["actions"])

    def logic_if_else(self, a, p, me):
        for block in a["blocks"]:
            if self.test(block["properties"]["condition"]):
                return self.run(block["actions"])

    def logic_for_each(self, a, p, me):
        for row in self.resolve(p["source_array"]):
            for column, value in row.items():
                self.values[me + "input.source_array[@]." + column] = value
            self.run(a["actions"])

    def logic_completed(self, a, p, me):
        self.completion = p["completion_type"]
        raise Stop

    def core_set_multiple_variables(self, a, p, me):
        for item in p["variables_to_update"]:
            self.values[item["variable_to_update"].strip("$")] = self.resolve(item["variable_value_new"])

    def corejava_read_table_from_json(self, a, p, me):
        columns = [c["column_name"] for c in p["table_columns"]]
        self.values[me + "output.read_table_from_json"] = [
            {c: row[c] for c in columns} for row in json.loads(self.resolve(p["input_json"]))]

    def meraki_api_request(self, a, p, me):
        url = self.resolve(p["api_url"])
        self.calls.append((p["api_method"], url))
        status, body = self.api(p["api_method"], url)
        self.values.update({me + "output.status_code": status, me + "output.response_body": json.dumps(body),
                            me + "output.error.message": "" if status < 300 else "HTTP error"})

    def python3_script(self, a, p, me):
        names = [q["script_query_name"] for q in p["script_queries"]]
        text = lambda v: str(v).lower() if isinstance(v, bool) else str(v)
        job = {"argv": ["script"] + [text(self.resolve(v)) for v in p["script_arguments"]], "script": p["script"], "names": names}
        run = subprocess.run([sys.executable, "-c", RUNNER], input=json.dumps(job), capture_output=True, text=True)
        if run.returncode:
            raise AssertionError(run.stderr)
        for name, value in json.loads(run.stdout).items():
            self.values[me + "output.script_queries." + name] = value


class Meraki:
    """Two tagged networks unless told otherwise."""

    def __init__(self, users, logins=(), fail=()):
        self.users, self.logins, self.fail = users, logins, fail

    def __call__(self, method, url):
        parts = urlsplit(url)
        for key, status in self.fail:
            if key in method + " " + url:
                return status, {"errors": ["no"]}
        if parts.path.endswith("/networks"):
            assert parse_qs(parts.query)["tags[]"] == ["guest"]
            return 200, [{"id": "L_1", "name": "One", "tags": ["guest", "x"]}, {"id": "N_2", "name": "Two", "tags": ["guest"]},
                         {"id": "L_3", "name": "Untagged", "tags": ["guests"]}]
        network = parts.path.split("/")[4]
        if method == "DELETE":
            assert parts.query == "delete=true"
            return 204, None
        if parts.path.endswith("/merakiAuthUsers"):
            return 200, self.users.get(network, [])
        return 200, [{"login": e, "loginAt": ago(1), "authorization": s} for e, s in self.logins] if network == "L_1" else []


def run(api, **over):
    return Engine(api, **{"Organization ID": "123", "Network Tag": "guest", "Report Only": False, **over})


def deleted(engine):
    return sorted(base64.b64decode(urlsplit(u).path.rsplit("/", 1)[1]).decode().split(",")[0]
                  for m, u in engine.calls if m == "DELETE")


class ExportFormat(unittest.TestCase):
    def test_ids_match_the_format_cisco_generates(self):
        """The import rejects other IDs with 'invalid workflow_unique_name'."""
        with open(PATH) as f:
            text = f.read()
        ids = re.findall(r"(?:definition_workflow|definition_activity|variable_workflow|category)_(?!type\b)([0-9A-Za-z]+)", text)
        self.assertTrue(ids)
        for value in ids:
            self.assertRegex(value, r"^0[0-9A-Z]{12}[0-7][0-9A-Za-z]{21}$")
        workflow = json.loads(text)["workflow"]["unique_name"]
        self.assertEqual(os.path.basename(PATH), workflow + ".json")
        self.assertTrue(os.path.dirname(PATH).endswith("__" + workflow))


class GuestCleanup(unittest.TestCase):
    people = [
        user("expired@example.com", (ago(3),)),
        user("half@example.com", (ago(3), ago(-3))),
        user("future@example.com", (ago(-5),)),
        user("noauth@example.com", ()),
        user("odd@example.com", ("soon",)),
        user("vpn@example.com", (ago(3),), "Client VPN"),
        user("radius@example.com", (ago(3),), "802.1X"),
        user("admin@example.com", (ago(3),), admin=True),
    ]

    def test_only_fully_expired_guests_are_removed(self):
        e = run(Meraki({"L_1": self.people}))
        self.assertEqual(deleted(e), ["expired@example.com"])
        self.assertEqual((e["Users Flagged"], e["Users Removed"], e["Status Code"], e.completion), (1, 1, "200", "succeeded"))
        self.assertFalse(any("L_3" in u for _, u in e.calls))

    def test_report_only_is_the_default_and_removes_nothing(self):
        e = Engine(Meraki({"L_1": self.people}), **{"Organization ID": "123", "Network Tag": "guest"})
        self.assertEqual(deleted(e), [])
        self.assertEqual((e["Users Flagged"], e["Users Removed"]), (1, 0))
        self.assertIn("Would be removed", e["Result"])

    def test_inactive(self):
        people = [user("Active@example.com"), user("idle@example.com"), user("tried@example.com"), user("new@example.com", created=5)]
        logins = [("active@example.com", "success"), ("tried@example.com", "failure")]
        self.assertEqual(deleted(run(Meraki({"L_1": people}, logins), **{"Inactive Days": 30})), ["idle@example.com", "tried@example.com"])
        self.assertEqual(deleted(run(Meraki({"L_1": people}, logins), **{"Inactive Days": 0})), [])

    def test_inactivity_is_not_judged_without_login_data(self):
        people = {"L_1": [user("idle@example.com")]}
        for api in (Meraki(people), Meraki(people, [("a@example.com", "success")], [("splashLogin", 500)])):
            e = run(api)
            self.assertEqual(deleted(e), [])
            self.assertIn("skipped", e["Result"])

    def test_failures_are_reported_and_other_networks_still_run(self):
        users = {"L_1": self.people, "N_2": self.people}
        e = run(Meraki(users, fail=[("GET /api/v1/networks/L_1/merakiAuthUsers", 400)]))
        self.assertEqual((deleted(e), e["Status Code"], e.completion), (["expired@example.com"], "207", "failed-completed"))
        for status in (403, 404):
            e = run(Meraki(users, fail=[("DELETE", status)]))
            self.assertEqual((e["Users Removed"], e["Status Code"]), (0, "207"))
            self.assertIn("Not removed (%d)" % status, e["Result"])

    def test_bad_inputs_stop_before_any_api_call(self):
        for bad in ({"Network Tag": ""}, {"Network Tag": "a b"}, {"Organization ID": ""}, {"Inactive Days": 91}):
            e = run(Meraki({}), **bad)
            self.assertEqual((e.calls, e["Status Code"], e.completion), ([], "400", "failed-completed"))

    def test_network_lookup_failures(self):
        self.assertEqual(run(Meraki({}, fail=[("/networks?", 404)]))["Status Code"], 404)
        e = Engine(lambda m, u: (200, []), **{"Organization ID": "123", "Network Tag": "guest"})
        self.assertEqual((e["Status Code"], len(e.calls)), ("404", 1))

    def test_no_more_than_500_per_network(self):
        e = run(Meraki({"L_1": [user("u%d@example.com" % i, (ago(3),)) for i in range(503)]}))
        self.assertEqual(e["Users Removed"], 500)
        self.assertIn("| One | 503 | skipped, no splash logins in the last 90 days | 3 |", e["Result"])


if __name__ == "__main__":
    unittest.main()
