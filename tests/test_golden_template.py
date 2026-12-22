"""Runs the golden template checker against a fake Meraki API.

It uses the same stand-in engine as test_remove_guest_users.py, so it checks
the logic and wiring, not whether the real engine accepts the import.

Run: python3 -m unittest discover tests
"""
import copy
import glob
import json
import os
import sys
import unittest
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_remove_guest_users as base  # noqa: E402

NETWORKS = "definition_workflow_02L9TZH5W95870XebPF2g8kSyIYcawUvljX"
ORG = "/api/v1/organizations/%(org)s/"


def atomic(count, inputs, url, status, result, error):
    return {"count": count, "ok": 200, "inputs": inputs, "call": lambda i: ("GET", url % i),
            "status": status, "result": result, "error": error}


# The Cisco-managed atomics, as their definitions read in the dashboard on 2026-12-22.
ATOMICS = {
    NETWORKS: base.ATOMICS[NETWORKS],
    "definition_workflow_02LO4XQ0BBV9S72cwjCGdhDolGmWSj7PSa8": atomic(
        1, {"02LO4XQ0BBZWG3yxs7stSHWzJSjpLLoMJqg": "org"}, ORG + "configTemplates",
        "02LO4XQ0BC27S0MWJILkNdWPnmUQcccMZ7r", "02LO4XQ0BC4J46DG9z7GvZ0GK74t20F8pnO", "02LO4XQ0BC3RC6mTc6xxp9XgARF8A5UnTrz"),
    "definition_workflow_02OARCK9P3MDS6fp2DVaeaI3aETmGTlRjfj": atomic(
        2, {"02OARCK9P3PGW5bQdgehcU8UkyTEfpmOXHA": "template", "02OARCK9P3OP42mLNIFGQCxezh1CPpNpRgG": "org"},
        ORG + "configTemplates/%(template)s/switch/profiles",
        "02OARCK9P3R0G6FjsuxPA0uLfCjRKzvStGx", "02OARCK9P3TBS3haxKmjvC7mlOQhcawZ6A9", "02OARCK9P3TBS5jGoA2izoveOK4tkz2gXGh"),
    "definition_workflow_02OARCKAETI682ZUqra01JfLARXxM2Bzlf4": atomic(
        3, {"02OARCKAETMSW4nWnDBwfjPx6VPwUk2PLqi": "template", "02OARCKAETM142hxuzXsXhlDYrQ306yClkU": "org",
            "02OARCKAETNKO19tIWgBsK6DUgdAreA2j7H": "profile"},
        ORG + "configTemplates/%(template)s/switch/profiles/%(profile)s/ports",
        "02OARCKAETPW02mYyrw5QOhTyJy7NiBnO2S", "02OARCKAETS7C4xE0z94wdZXk9oI7Uzm7UI", "02OARCKAETQNS6Hmg4eD1xSpzKgZr1ZoUdU"),
    "definition_workflow_02MN4XD4FINLC4h2i95QOdYECcfArPzx1eY": atomic(
        1, {"02MN4XD4FIP4W3FWhabwFykP3DiQaZHmfTR": "network"}, base.NETWORK + "appliance/firewall/l3FirewallRules",
        "02MN4XD4FIQOG0udjI82Gn6l19oPOym5CTt", "02MN4XD4FIS801gUrtzo8CEOhwoP6kzmgvY", "02MN4XD4FIRG879fpMURqyAYtWBUX0PYBpz"),
    "definition_workflow_02OARCAX0HDE82XNc4QCzdDuef8MjlkTP6l": atomic(
        1, {"02OARCAX0HISO3qZ1ajX8LXecnQfDLdcNYd": "network"}, base.NETWORK + "appliance/firewall/l7FirewallRules",
        "02OARCAX0HL404uJDIx9UQ8pB2WxcBsBhjM", "02OARCAX0HMNK2Av69D5un3UX1hbjn6dscQ", "02OARCAX0HLVS36LHYERd4nfheDB6vOu3je"),
    "definition_workflow_02OARCMJKBJLS5fHpKmUxq8EVFbXitEA3MI": atomic(
        12, {"02OARCMJKBO8G2AvMoMPvEJBFLglHUYQvgd": "org", "02P699HX6YCM05dklSmDjPX3ds4fwdfz2eF": "networks",
             "02P699HX6Y5O07lYzeKcKqPBjL4tZCEpLDS": "per_page"},
        ORG + "switch/ports/bySwitch?perPage=%(per_page)s&networkIds=%(networks)s",
        "02OARCMJKBUEO0x0LHJfRGcsJ2g1o2yHbIw", "02OARCMJKBVY82OPowc2r8HPtmpzjHK6zoF", "02OARCMJKBV6G5ZYYqC5kFkTGTjDaUdpgFW"),
    "definition_workflow_02LMMIX69QRG862H70cLti854jYGLC9XkXi": atomic(
        1, {"02LMMIX69QVB46kBQAMWGKnhDOAL96VoUNs": "network"}, base.NETWORK + "wireless/ssids",
        "02LMMIX69QXMG2ri6tNXAQqU1ste74FDzqQ", "02LMMIX69QZ602injfd7jhPOkTMsZZEJyE2", "02LMMIX69QYE82tA05UCELWGKRBlZATgd6d"),
}


class Engine(base.Engine):
    path = glob.glob(base.ROOT + "/Meraki/CheckNetworksAgainstaGoldenTemplate__*/*.json")[0]
    atomics = ATOMICS


def rule(cidr, policy="deny", **over):
    return {"comment": "x", "policy": policy, "protocol": "tcp", "srcPort": "Any", "srcCidr": "Any", "destPort": "443",
            "destCidr": cidr, "syslogEnabled": False, **over}


def port(number, **over):
    return {"portId": str(number), "name": "p", "tags": [], "enabled": True, "poeEnabled": True, "type": "access", "vlan": 10,
            "voiceVlan": 20, "allowedVlans": "all", "rstpEnabled": True, "stpGuard": "disabled",
            "linkNegotiation": "Auto negotiate", "accessPolicyType": "Open", **over}


def ssid(number, name, **over):
    return {"number": number, "name": name, "enabled": True, "authMode": "psk", "psk": "Hunter2-secret", "visible": True,
            "radiusServers": [{"id": "r%d" % number, "host": "10.0.0.1", "port": 1812}], **over}


ALL = ["appliance", "switch", "wireless"]


class Meraki:
    """A template and two networks that match it, until a test changes something."""

    def __init__(self):
        l3 = {"rules": [rule("10.0.0.0/8"), rule("a.com,b.com"), rule("Any", "allow", comment="Default rule")]}
        l7 = {"rules": [{"policy": "deny", "type": "host", "value": "bad.example"},
                        {"policy": "deny", "type": "applicationCategory", "value": {"id": "c/1", "name": "Gaming"}}]}
        self.templates = [{"id": "T_1", "name": "Golden", "productTypes": ALL}, {"id": "T_2", "name": "Twin"}, {"id": "T_3", "name": "Twin"}]
        self.networks = [{"id": "N_1", "name": "One", "tags": ["golden"], "productTypes": ALL, "isBoundToConfigTemplate": True, "configTemplateId": "T_1"},
                         {"id": "N_2", "name": "Two", "tags": ["golden"], "productTypes": ALL, "isBoundToConfigTemplate": False}]
        self.l3 = {n: copy.deepcopy(l3) for n in ("T_1", "N_1", "N_2")}
        self.l7 = {n: copy.deepcopy(l7) for n in ("T_1", "N_1", "N_2")}
        self.ssids = {n: [ssid(0, "Corp"), ssid(1, "Unconfigured", enabled=False)] for n in ("T_1", "N_1", "N_2")}
        self.profiles = [{"switchProfileId": "P1", "name": "Access 8", "model": "MS120-8"}]
        self.profile_ports = {"P1": [port(n) for n in range(1, 9)]}
        self.switches = [self.switch("N_1", "sw1"), self.switch("N_2", "sw2")]
        self.fail = {}

    @staticmethod
    def switch(network, name, model="MS120-8"):
        return {"name": name, "serial": "Q-" + name, "model": model, "network": {"id": network, "name": "n"},
                "ports": [port(n, name="other", tags=["t"]) for n in range(1, 9)]}

    def __call__(self, method, url):
        assert method == "GET"
        for key, status in self.fail.items():
            if key in url:
                return status, {"errors": ["no"]}
        path = urlsplit(url).path
        bits = path.split("/")
        if path.endswith("/123/networks"):
            return 200, self.networks
        if path.endswith("/configTemplates"):
            return 200, self.templates
        if path.endswith("/switch/profiles"):
            return 200, self.profiles
        if "/switch/profiles/" in path:
            return 200, self.profile_ports[bits[-2]]
        if path.endswith("/bySwitch"):
            wanted = json.loads(url.split("networkIds=")[1])
            return 200, [s for s in self.switches if s["network"]["id"] in wanted]
        return 200, {"l3FirewallRules": self.l3, "l7FirewallRules": self.l7, "ssids": self.ssids}[bits[-1]][bits[4]]


def run(api, **over):
    return Engine(api, **{"Organization Name or ID": "Example Org", "Golden Template Name or ID": "Golden", "Network Tag": "golden",
                          "Check SSIDs": True, **over})


def totals(e):
    return e["Networks Checked"], e["Networks With Differences"], e["Differences Found"], e["Status Code"], e.completion


class GoldenTemplate(unittest.TestCase):
    def test_matching_networks(self):
        e = run(Meraki())
        self.assertEqual(totals(e), (2, 0, 0, "200", "succeeded"))
        self.assertIn("| One | Match | This template | Match | Match | Match |", e["Result"])
        self.assertIn("| Two | Match | None |", e["Result"])
        self.assertTrue(all(method == "GET" for method, _ in e.calls))

    def test_layer_3_rules(self):
        api = Meraki()
        api.l3["N_1"]["rules"][0]["destCidr"] = "10.0.0.0/16"
        api.l3["N_2"]["rules"][1]["destCidr"] = "B.com, a.com"  # same rule, written differently
        e = run(api)
        self.assertEqual(totals(e), (2, 1, 2, "200", "succeeded"))
        self.assertIn("| One | Layer 3 rules | Missing rule 1 | deny tcp from any port any to 10.0.0.0/8 port 443 | not set |", e["Result"])
        self.assertIn("| One | Layer 3 rules | Extra rule 1 | not set | deny tcp from any port any to 10.0.0.0/16 port 443 |", e["Result"])

    def test_layer_3_order_matters_and_layer_7_order_does_not(self):
        api = Meraki()
        api.l3["N_1"]["rules"][:2] = reversed(api.l3["N_1"]["rules"][:2])
        api.l7["N_2"]["rules"].reverse()
        e = run(api)
        self.assertEqual(totals(e)[1:3], (1, 1))
        self.assertIn("Order, first change", e["Result"])

    def test_switch_ports_are_grouped(self):
        api = Meraki()
        for n in (0, 1, 2, 5):
            api.switches[0]["ports"][n]["vlan"] = 30
        api.switches[1]["ports"][0].update(type="trunk", allowedVlans="1,5")
        e = run(api)
        self.assertIn("| One | sw1 (MS120-8), ports 1-3, 6 | vlan | 10 | 30 |", e["Result"])
        self.assertIn("| Two | sw2 (MS120-8), ports 1 | type | access | trunk |", e["Result"])
        self.assertEqual(e["Differences Found"], 2)

    def test_allowed_vlans(self):
        api = Meraki()
        api.profile_ports["P1"][0].update(type="trunk", allowedVlans="1-4094")
        for s in api.switches:
            s["ports"][0].update(type="trunk")
        self.assertEqual(run(api)["Differences Found"], 0)
        api.switches[0]["ports"][0]["allowedVlans"] = "1,5"
        self.assertEqual(run(api)["Differences Found"], 1)

    def test_closest_profile_is_used_when_a_model_has_several(self):
        api = Meraki()
        api.profiles.insert(0, {"switchProfileId": "P2", "name": "Other", "model": "MS120-8"})
        api.profile_ports["P2"] = [port(n, vlan=99) for n in range(1, 9)]
        e = run(api)
        self.assertEqual(e["Differences Found"], 0)
        self.assertIn("compared with its closest profile, Access 8", e["Result"])

    def test_a_switch_without_a_profile_is_not_called_a_match(self):
        api = Meraki()
        api.switches[0]["model"] = "MS225-24"
        e = run(api)
        self.assertIn("| One | Partly checked |", e["Result"])
        self.assertIn("sw1 (MS225-24) was not checked", e["Result"])
        self.assertIn("1 could not be fully checked", e["Status Message"])

    def test_ports_that_exist_on_one_side_only(self):
        api = Meraki()
        api.switches[0]["ports"].pop()
        api.switches[1]["ports"].append(port("1_MOD_1"))
        e = run(api)
        self.assertEqual(e["Differences Found"], 1)
        self.assertIn("not on the switch", e["Result"])
        self.assertIn("does not cover: 1_MOD_1", e["Result"])

    def test_ssids_and_no_password_in_any_variable(self):
        api = Meraki()
        api.ssids["N_1"][0].update(name="Corp2", psk="Different-secret", radiusServers=[{"id": "zz", "host": "10.0.0.1", "port": 1812}])
        api.ssids["N_2"][1]["name"] = "Unused"
        e = run(api)
        self.assertEqual(e["Differences Found"], 1)
        self.assertIn("| One | SSID 0 (Corp) | name | Corp | Corp2 |", e["Result"])
        kept = [str(v) for k, v in e.values.items() if k.startswith("workflow.") or "script_queries" in k]
        self.assertFalse(any("secret" in v for v in kept))

    def test_ssids_are_not_read_by_default(self):
        api = Meraki()
        e = Engine(api, **{"Organization Name or ID": "123", "Golden Template Name or ID": "T_1", "Network Tag": "golden"})
        self.assertFalse(any("ssids" in url for _, url in e.calls))
        self.assertIn("| Turned off |", e["Result"])
        self.assertEqual(totals(e)[3:], ("200", "succeeded"))

    def test_products_that_do_not_apply(self):
        api = Meraki()
        api.networks[0]["productTypes"] = ["camera"]
        api.templates[0]["productTypes"] = ["switch"]
        e = run(api)
        self.assertIn("| One | Nothing to check |", e["Result"])
        self.assertIn("| Two | Match | None | Template has no appliance | Match | Template has no wireless |", e["Result"])
        self.assertFalse(any("firewall" in url or "ssids" in url for _, url in e.calls))

    def test_failed_reads_are_never_called_a_match(self):
        for key in ("N_1/appliance/firewall/l7", "T_1/appliance/firewall/l3", "switch/profiles", "profiles/P1/ports", "bySwitch", "T_1/wireless"):
            api = Meraki()
            api.fail = {key: 403}
            e = run(api)
            self.assertEqual(totals(e)[1:], (0, 0, "207", "failed-completed"), key)
            self.assertIn("| One | Could not verify |", e["Result"], key)
            self.assertIn("403", e["Error Message"], key)

    def test_stops(self):
        for over, code in (({"Network Tag": ""}, "400"), ({"Golden Template Name or ID": " "}, "400"),
                           ({"Check Firewall Rules": False, "Check Switch Ports": False, "Check SSIDs": False}, "400"),
                           ({"Organization Name or ID": "Nope"}, "404"), ({"Golden Template Name or ID": "golden"}, "404"),
                           ({"Golden Template Name or ID": "Twin"}, "400"), ({"Network Tag": "other"}, "404")):
            e = run(Meraki(), **over)
            self.assertEqual((e["Status Code"], e.completion), (code, "failed-completed"), over)
            self.assertFalse(any("firewall" in url for _, url in e.calls))

    def test_many_networks_stay_under_the_variable_limit(self):
        api = Meraki()
        bad = [rule("10.%d.0.0/16" % n) for n in range(80)]
        api.networks = [{"id": "N_%d" % n, "name": "Network %d" % n, "tags": ["golden"], "productTypes": ["appliance"]} for n in range(200)]
        api.l3.update({n["id"]: {"rules": bad} for n in api.networks})
        api.l7.update({n["id"]: api.l7["T_1"] for n in api.networks})
        e = run(api)
        self.assertEqual(e["Networks With Differences"], 200)
        self.assertLess(max(len(str(v)) for v in e.values.values()), 1_000_000)
        self.assertIn("more not listed", e["Result"])


if __name__ == "__main__":
    unittest.main()
