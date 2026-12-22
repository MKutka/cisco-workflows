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
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = glob.glob(ROOT + "/Meraki/RemoveExpiredandInactiveGuestUsers__*/*.json")[0]
REF = re.compile(r"\$((?:workflow|activity)\.[\w.\[\]@]+)\$")

# The Cisco-managed atomics, as their definitions read in the dashboard on 2026-12-22.
NETWORK = "/api/v1/networks/%(network)s/"
ATOMICS = {
    "definition_workflow_02L9TZH5W95870XebPF2g8kSyIYcawUvljX": {
        "count": 10, "ok": 200,
        "inputs": {"02L9TZH6C81473IDtFQ0NIzW3jmXrgchtN9": "org", "02LNK5WW0SM7R5SjIvnnytN6vYzR7wfDHeE": "tags",
                   "02LNK5WW0RTCB1AXbOwJOBVWvUx1wdyKtkt": "filter", "02LNK5WW0SE2H1zmchhUHyfX7L0XGvKmB7W": "per_page"},
        "call": lambda i: ("GET", "/api/v1/organizations/%s/networks?" % i["org"] + urlencode(
            {"perPage": i["per_page"], "tags[]": i["tags"], "tagsFilterType": i["filter"]}, doseq=True)),
        "status": "02L9TZH6C9HVU3eHnLNP91ZKEfJOnaYpBsh", "result": "02L9TZH6C8OZI7c9t9Z0h0JHAbqCc7LuTGT",
        "error": "02L9TZH6C9OFH6vfd2aZL0UruYGmQNXc5Od"},
    "definition_workflow_02OARCDO20ZDS23PwSRvz7FUHMIq3V7EaH8": {
        "count": 1, "ok": 200, "inputs": {"02OARCDO210XC5MDCSiXEtxUaeCXRD1MfVY": "network"},
        "call": lambda i: ("GET", NETWORK % i + "merakiAuthUsers"),
        "status": "02OARCDO2138O2YCT6dMwzHT4icq3Oc0jcV", "result": "02OARCDO214S827RM6Zo6EFtv6Q79ASmzsl",
        "error": "02OARCDO2140G3JoA6J3AdMAgjAvJdfu9PE"},
    "definition_workflow_02OARCF4UR7IO5yokbzIcYh0kmSoFrR5QvU": {
        "count": 4, "ok": 200,
        "inputs": {"02OARCF4URALS0xYKIvcOZGa0SiOYngrs2E": "network", "02P69985HSLYG5NFlhRYDPA0nPDHhl2y0pk": "timespan"},
        "call": lambda i: ("GET", NETWORK % i + "splashLoginAttempts?timespan=%(timespan)s" % i),
        "status": "02OARCF4URC5C5GliCpNLNJedxLsOa484WE", "result": "02OARCF4URDOW2z0RG7Mdtg4gsh0M6sPpHT",
        "error": "02OARCF4URCX45IFPZgj1eeeNAdnT1FKZrg"},
    "definition_workflow_02OARCDQBPOCO0Hf6c9lT1vKBa6DAq0gq6e": {
        "count": 4, "ok": 204,
        "inputs": {"02OARCDQBPSZC2apsy54ltkgHKWYY4AvvRD": "network", "02OARCDQBPTR43an7yaMzQVSL5ITLkAjOCa": "user",
                   "02P6996NSJ3XC4jaaMPQ3Ydy6Ri4JG9mX8g": "delete"},
        "call": lambda i: ("DELETE", NETWORK % i + "merakiAuthUsers/%(user)s?delete=%(delete)s" % i),
        "status": "02OARCDQBPW2G5t4l6U3515JRbokSoNfOnq", "result": "02OARCDQBPYDS2T8sm2enFhotcKevvzVgyN",
        "error": "02OARCDQBPWU81l2vr2ZePT7tSt0U5FNlj5"},
}

# Meraki - Get Organization By Name or ID, as its definition reads in the dashboard on 2026-12-22.
ORGANIZATION = {"id": "definition_workflow_02M605GS81XN44qr4RBWrJ6Zazk7k0ArIYX", "input": "02M605GTHU5L72i8goD4nuYixYOvQEFV7rN",
                "status": "02M605GTHEWOW4TGG1xjMEivKqrrMbc2hM3", "organization": "02M605GTJITQP1fcLQlR8CLYAHoMomGWZvE",
                "error": "02M626PI3Q2OV0mssfVdKVoL7b05VXvEYFK"}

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
            "authorizations": [{"ssidNumber": i, "authorizedZone": "Guest %d" % i, "expiresAt": e} for i, e in enumerate(expires)]}


class Stop(Exception):
    pass


class Engine:
    path, atomics = PATH, ATOMICS
    organizations = {"Example Org": "123", "123": "123", "555": "777"}

    def __init__(self, api, **inputs):
        with open(self.path) as f:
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

    def workflow_atomic_workflow(self, a, p, me):
        atomic = self.atomics[p["workflow_id"]]
        given = {name: self.resolve(p["input"]["variable_workflow_" + key]) for key, name in atomic["inputs"].items()}
        assert len(p["input"]) == atomic["count"] and p["continue_on_failure"]
        method, url = atomic["call"](given)
        self.calls.append((method, url))
        status, body = self.api(method, url)
        ok = status == atomic["ok"]
        for name, value in (("status", status), ("result", json.dumps(body) if ok else ""), ("error", "" if ok else "HTTP error")):
            self.values[me + "output.variable_workflow_" + atomic[name]] = value

    def workflow_sub_workflow(self, a, p, me):
        assert p["workflow_id"] == ORGANIZATION["id"] and p["continue_on_failure"]
        found = self.organizations.get(self.resolve(p["input"]["variable_workflow_" + ORGANIZATION["input"]]))
        self.values[me + "output.variable_workflow_" + ORGANIZATION["status"]] = 200 if found else 404
        self.values[me + "output.variable_workflow_" + ORGANIZATION["organization"]] = found or ""
        self.values[me + "output.variable_workflow_" + ORGANIZATION["error"]] = "" if found else "Not found"

    def python3_script(self, a, p, me):
        types = {q["script_query_name"]: q["script_query_type"] for q in p["script_queries"]}
        names = list(types)
        text = lambda v: str(v).lower() if isinstance(v, bool) else str(v)
        job = {"argv": ["script"] + [text(self.resolve(v)) for v in p["script_arguments"]], "script": p["script"], "names": names}
        run = subprocess.run([sys.executable, "-c", RUNNER], input=json.dumps(job), capture_output=True, text=True)
        if run.returncode:
            raise AssertionError(run.stderr)
        for name, value in json.loads(run.stdout).items():
            if types[name] == "array":
                value = json.loads(value)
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
    return Engine(api, **{"Organization Name or ID": "123", "Network Tag": "guest", "Report Only": False, **over})


def deleted(engine):
    return sorted(base64.b64decode(urlsplit(u).path.rsplit("/", 1)[1]).decode().split(",")[0]
                  for m, u in engine.calls if m == "DELETE")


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
        e = Engine(Meraki({"L_1": self.people}), **{"Organization Name or ID": "123", "Network Tag": "guest"})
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

    def test_report_shows_ssid_and_expiry(self):
        expired = user("a@example.com", ("2025-03-01T09:30:00.000000Z", "2025-03-02T00:00:00.000000Z"))
        del expired["authorizations"][1]["authorizedZone"]
        e = run(Meraki({"L_1": [expired, user("b@example.com")]}, [("c@example.com", "success")]), **{"Report Only": True})
        self.assertIn("| One | a@example.com | a@example.com | Expired | Guest 0; SSID number 1 | "
                      "2025-03-01 09:30 UTC; 2025-03-02 00:00 UTC | Would be removed |", e["Result"])
        self.assertIn("| Inactive, no login in 90 days | Guest 0 | Never |", e["Result"])
        self.assertFalse(any("ssids" in url for _, url in e.calls))  # the SSID call returns Wi-Fi passwords

    def test_organization_by_name_or_id(self):
        for given, shown in (("Example Org", "Example Org (123)"), ("123", "123")):
            e = run(Meraki({"L_1": self.people}), **{"Organization Name or ID": given})
            self.assertIn("/organizations/%s/networks?" % shown.strip(")").split("(")[-1], e.calls[0][1])
            self.assertIn("Organization: %s\n" % shown, e["Result"])
        for bad, code in (("Unknown Org", "404"), ("456", "404"), ("555", "400")):
            e = run(Meraki({"L_1": self.people}), **{"Organization Name or ID": bad})
            self.assertEqual((e.calls, e["Status Code"], e.completion), ([], code, "failed-completed"))

    def test_bad_inputs_stop_before_any_api_call(self):
        for bad in ({"Network Tag": ""}, {"Network Tag": "a b"}, {"Organization Name or ID": ""}, {"Inactive Days": 91}):
            e = run(Meraki({}), **bad)
            self.assertEqual((e.calls, e["Status Code"], e.completion), ([], "400", "failed-completed"))

    def test_network_lookup_failures(self):
        self.assertEqual(run(Meraki({}, fail=[("/networks?", 404)]))["Status Code"], 404)
        e = Engine(lambda m, u: (200, []), **{"Organization Name or ID": "123", "Network Tag": "guest"})
        self.assertEqual((e["Status Code"], len(e.calls)), ("404", 1))

    def test_no_more_than_500_per_network(self):
        e = run(Meraki({"L_1": [user("u%d@example.com" % i, (ago(3),)) for i in range(503)]}))
        self.assertEqual(e["Users Removed"], 500)
        self.assertIn("| One | 503 | skipped, no splash logins in the last 90 days | 3 |", e["Result"])


if __name__ == "__main__":
    unittest.main()
