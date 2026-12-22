# cisco-workflows

Workflow exports for Cisco Workflows (Meraki Dashboard > Automation), one folder per workflow. See [Meraki](Meraki/README.md) for what each one does.

## Workflow IDs

**Never make up the IDs in an export. Generate them with the tool below.** The first hand-built export here failed to import with:

> There was a problem importing the workflow: Bad request - invalid workflow_unique_name from URL

Its IDs had the right length (35 characters) but were random letters and digits. The next version, with IDs in Cisco's format, imported on 2026-12-22. That version also added a category, which every Cisco example has, so include one too.

An ID is a prefix such as `definition_workflow_`, `definition_activity_`, `variable_workflow_` or `category_`, followed by:

| Part | Length | Content |
|---|---|---|
| Time | 13 | Nanoseconds since 2014-05-13 16:53:20 UTC (Unix time 1400000000), in base 36: `0-9A-Z`, no lowercase |
| Random | 22 | 128 random bits in base 62: `0-9A-Za-z`, so the first character is `0` to `7` |

Cisco does not document this. It was worked out from the 1,393 IDs in [Cisco's example workflows](https://github.com/CiscoDevNet/CiscoWorkflowsAutomation), which all match it.

```
python3 tools/workflow_ids.py new definition_activity 5   # create IDs
python3 tools/workflow_ids.py check                       # check every export here
python3 tools/workflow_ids.py check path/to/export.json   # check one file
```

The folder and file names must carry the same workflow ID: `<Area>/<NameNoSpaces>__<workflow ID>/<workflow ID>.json`.

## Tests

Run these before importing or committing an export. They include the ID check for every workflow.

```
python3 -m unittest discover tests
```
