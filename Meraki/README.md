# Meraki workflows

## Remove Expired and Inactive Guest Users

Reviews the guest users under **Network-wide > Configure > Users** on every network that has a given tag, and removes the ones that are expired or inactive. By default it only reports.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| Organization Name or ID | none | Organization that holds the networks. A name must match exactly, including case |
| Network Tag | none | One tag, case-sensitive. Only networks with exactly this tag are processed |
| Inactive Days | 90 | 1 to 90, or 0 to act on expired guests only |
| Report Only | True | True lists what would be removed. False removes it |

### How a guest is judged

- **Expired:** every authorization the guest has on the network is past its expiry date. One that is still valid, or set to Never, keeps the guest.
- **Inactive:** the account is older than Inactive Days and has no successful splash login in that time.
- **Always kept:** Client VPN users, 802.1X users, dashboard administrators, guests with no authorization, and any guest whose dates cannot be read.

The Meraki user list has no last-login field, so the workflow uses the network's splash logins, which go back about three months. If a network has no splash logins in the period, or they cannot be read, the inactivity check is skipped there and the report says so. If the splash page asks guests to sign in less often than Inactive Days, a regular guest can look inactive, so set Inactive Days higher than the splash frequency.

### What removal does

The guest loses access to the tagged network. Meraki also deletes the account if no other network in the organization uses it. This cannot be undone. At most 500 guests per network are removed in one run.

### API calls

Every Meraki call goes through a Cisco-managed atomic or workflow, with no generic API requests.

| Step | Atomic |
|---|---|
| Get Organization | Meraki - Get Organization By Name or ID (sub-workflow) |
| Get Networks With the Tag | Meraki - Get Organization Networks |
| Get Meraki Auth Users | Meraki - Get Network Meraki Auth Users |
| Get Splash Logins | Meraki - Get Network Splash Login Attempts |
| Remove Guest User | Meraki - Delete Network Meraki Auth User |

`tests/test_system_atomics.py` fails if a workflow in this repository uses a generic request that is not listed there as having no system atomic.

### Outputs

`Result` holds the report. `Status Code` is 200 when everything worked and 207 when some networks or removals failed, with details in `Error Message`. `Users Flagged` and `Users Removed` hold the counts. The report contains guest names and email addresses.

For each flagged guest the report shows the SSID they were authorized on and when that access expires, in UTC. The SSID name comes from the user list itself, so the workflow never reads SSID settings, which include Wi-Fi passwords. A guest can be in the report but missing from the dashboard's Users page, for example when the SSID has been disabled since.

### Tests

`python3 -m unittest discover tests` runs the exported file against a simulated Meraki API. It checks the logic and wiring, not whether the Workflows engine accepts the file.

## Check Networks Against a Golden Template

Compares every network that has a given tag with a Meraki configuration template and reports what differs. It only reads settings and never changes anything.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| Organization Name or ID | none | Organization that holds the networks and the template. A name must match exactly, including case |
| Golden Template Name or ID | none | The configuration template that holds the golden config. A name must match exactly |
| Network Tag | none | One tag, case-sensitive. Only networks with exactly this tag are checked |
| Check Firewall Rules | True | Appliance layer 3 and layer 7 rules |
| Check Switch Ports | True | Every switch, against the template's switch profile for its model |
| Check SSIDs | False | SSID settings. See the warning below |

**SSID warning:** Meraki includes Wi-Fi passwords in the SSID data. With Check SSIDs on, they are visible in the run history of the two SSID steps to anyone who can view it. The report and the workflow's own variables never hold them.

### What is compared

- **Layer 3 rules:** every field except the comment, and the order of the rules.
- **Layer 7 rules:** policy, type and value. Order is ignored.
- **Switch ports:** enabled, type, VLAN, voice VLAN, allowed VLANs, PoE, RSTP, STP guard, link negotiation and access policy type. These are the settings Meraki returns for both a profile and a switch.
- **SSIDs:** name, state, authentication, encryption, splash page, addressing, VLANs, visibility, bandwidth limits, radio settings and RADIUS servers. An SSID that is off on both sides is skipped.
- **Not compared:** port names, port tags, rule comments and Wi-Fi passwords.

### Limits

- A switch profile is for one switch model. A switch whose model has no profile is listed under Notes and its network shows as Partly checked. If a model has several profiles, the closest one is used and named.
- Networks do not have to be bound to the template. Rules that use VLAN objects in the template may show as different when a network lists the subnet instead.
- The template's ID is used as a network ID to read its rules and SSIDs. This is known to work but is not in Meraki's API documentation.
- Up to 50 switches per network and fewer than 1,000 networks. A run stops after 60 minutes, so split very large tags.
- With many networks, only the first differences per network are listed. The counts are always complete.

### API calls

| Step | Atomic |
|---|---|
| Get Organization | Meraki - Get Organization By Name or ID (sub-workflow) |
| Get Configuration Templates | Meraki - Get Organization Config Templates |
| Get Networks With the Tag | Meraki - Get Organization Networks |
| Get Golden and Network Layer 3 Rules | Meraki - Get Network Appliance Firewall L3 Firewall Rules |
| Get Golden and Network Layer 7 Rules | Meraki - Get Network Appliance Firewall L7 Firewall Rules |
| Get Golden Switch Profiles | Meraki - Get Organization Config Template Switch Profiles |
| Get Golden Switch Ports | Meraki - Get Organization Config Template Switch Profile Ports |
| Get Network Switch Ports | Meraki - Get Organization Switch Ports By Switch |
| Get Golden and Network SSIDs | Meraki - Get Network Wireless SSIDs |

### Outputs

`Result` holds the report. `Status Code` is 200 when everything could be read, even if differences were found, and 207 when something could not be read. `Networks Checked`, `Networks With Differences` and `Differences Found` hold the counts.
