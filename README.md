# MISP Bricolage

A collection of tools and scripts for [MISP](https://www.misp-project.org/) administrators and contributors. Browse by MISP release to find a tool, check its requirements and see how to interpret its output.

## Tools

| MISP release | Tool | What it does |
| --- | --- | --- |
| [3.0](3.0/) | [Database index audit](3.0/README.md#database-index-audit) | Compares live indexes with a reference schema and suggests SQL for missing indexes. Reads metadata only. |

## Getting started

Clone the repository or download the individual script you need. For example, to see the database index auditor's options without connecting to a database, run the following commands with Git and Python 3.9 or later.

```sh
git clone https://github.com/adulau/misp-bricolage.git
cd misp-bricolage
python3 3.0/misp_index_audit.py --help
```

See the [audit guide](3.0/README.md) for MariaDB, MySQL and PostgreSQL examples.

## Adding a tool

Place the script in the directory for the MISP release it supports and add it to the table above. In that directory's README, document dependencies, required permissions, a working example and how to interpret the result. State whether the tool changes data or configuration.
