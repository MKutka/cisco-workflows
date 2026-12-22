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
