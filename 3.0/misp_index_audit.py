#!/usr/bin/env python3
"""Read-only MISP 3.0 index report. Python 3.9+ and mariadb/mysql or psql.

Run with a SELECT-only account that can see the entire schema. Examples:
  python3 misp_index_audit.py -d misp -u auditor -p
  python3 misp_index_audit.py -d misp -u auditor -p --json > report.json
  python3 misp_index_audit.py --engine postgres -d misp -u auditor
  python3 misp_index_audit.py -d misp -u auditor -p --reference-db misp_clean

By default compare with the fully migrated MISP 3.0.1 reference below.
For another release give a known-good, fully migrated --reference-db on the
same server and engine, with the same schema name on PostgreSQL. That mode
takes its expected indexes from the reference instead of the bundled list.
No MISP bootstrap, migration commands, application rows or DDL execution.
Exit 0 = match (extras informational), 1 = differences, 2 = incomplete/error.
Never pipe this report into a SQL client. Review migration state, available
space, duplicate values and locking impact before considering any proposal.
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass

# MISP/MISP (AGPL-3.0), https://github.com/MISP/MISP/tree/4fc693ef8be11e55b1b1023aafeb7c6efcfe5717
# INSTALL/{MARIADB,MYSQL,POSTGRESQL}.sql plus 20261028_100344 and
# 20261118_080050 (collection_element_removals and standalone_objects).
# Every table has PRIMARY KEY (id). Tokens: [+unique or *fulltext]name[:columns].
# A bare name is a one-column index on that column. Parentheses are prefix lengths.
BASELINE = """
access_logs user_id
admin_settings +setting
analyst_data_blocklists analyst_data_orgc analyst_data_uuid
analyst_graphs distribution forked_from_uuid object_type object_uuid org_uuid orgc_uuid sharing_group_id +uuid
analyst_profile_selections +org_id uuid
analyst_profiles default enabled name org_id shared user_id +uuid
attachment_scans index:type,attribute_id
attr_value_counts +value_id
attribute_tags idx_attr_tags_attr_tag:attribute_id,tag_id idx_attr_tags_event_tag:event_id,tag_id tag_id
attribute_values +hash value:value(128) *value_search:value
attributes category created first_seen idx_attr_acl_primary:deleted,distribution,sharing_group_id,event_id idx_attr_acl_type:event_id,distribution,sharing_group_id,deleted,type idx_attr_deleted_ts:deleted,timestamp,id idx_attr_obj_dist:object_id,distribution idx_attr_objrel_acl:object_relation,event_id,distribution,sharing_group_id,deleted idx_attr_search_core:type,to_ids,deleted,distribution,sharing_group_id,event_id idx_attr_ts_acl:timestamp,deleted,distribution,sharing_group_id,event_id idx_attr_type_event:type,event_id idx_attr_type_id:type,id idx_attr_vid_combo:value1_id,value2_id idx_event_deleted_object:event_id,deleted,object_id idx_vid1_source:event_id,value1_id,deleted,disable_correlation,type,id idx_vid1_target:value1_id,event_id,deleted,disable_correlation,type,id idx_vid2_source:event_id,value2_id,deleted,disable_correlation,type,id idx_vid2_target:value2_id,event_id,deleted,disable_correlation,type,id last_seen sharing_group_id +uuid
audit_logs action authkey_id created event_id model_id:model,model_id org_id user_id
auth_keys authkey_end authkey_start created expiration user_id
bookmarks name org_id user_id
bruteforces
cake_sessions expires
cerebrates org_id url
collection_element_removals collection_id +unique_element:element_uuid,collection_id +unique_element_sha256:element_sha256,collection_id
collection_elements collection_id element_type +unique_element:element_uuid,collection_id +unique_element_sha256:element_sha256,collection_id +uuid
collections distribution name org_id orgc_id sharing_group_id type user_id +uuid
correlation_exclusions +value:value(191)
correlation_rules name selector_type uuid
cryptographic_keys fingerprint parent_id parent_type type uuid
dashboards name restrict_to_org_id restrict_to_permission_flag user_id +uuid
decaying_model_mappings model_id
decaying_models all_orgs enabled name org_id uuid version
default_correlations 1_attribute_id 1_event_id idx_corr_acl_dst:1_object_id,1_org_id,1_distribution,1_sharing_group_id,1_event_distribution,1_event_sharing_group_id idx_corr_acl_dst_obj:1_object_id,1_org_id,1_distribution,1_sharing_group_id,1_object_distribution,1_object_sharing_group_id,1_event_distribution,1_event_sharing_group_id idx_corr_acl_src:object_id,org_id,distribution,sharing_group_id,event_distribution,event_sharing_group_id idx_corr_acl_src_obj:object_id,org_id,distribution,sharing_group_id,object_distribution,object_sharing_group_id,event_distribution,event_sharing_group_id idx_corr_evt_1evt:event_id,1_event_id +unique_correlation:attribute_id,1_attribute_id,value_id value_id
event_blocklists event_orgc +event_uuid
event_delegations event_id org_id
event_graph event_id org_id timestamp user_id
event_locks event_id timestamp user_id
event_report_tags event_report_id tag_id
event_report_template_variables name
event_reports event_id name +u_uuid:uuid
event_tags idx_event_tags_event_tag:event_id,tag_id tag_id
event_template_object_dependencies event_template_id object_template_uuid
event_templates active exposed name org_id +uuid
events extends_uuid first_publication idx_evt_acl:distribution,sharing_group_id idx_evt_acl_flex:org_id,distribution,sharing_group_id,id idx_evt_id_acl:id,org_id,distribution,sharing_group_id idx_evt_ts_pub:timestamp,published info:info(255) orgc_id +uuid
favourite_tags tag_id user_id
feeds input_source orgc_id
fuzzy_correlate_ssdeep attribute_id chunk
galaxies name namespace type +uuid
galaxy_cluster_blocklists cluster_orgc cluster_uuid
galaxy_cluster_relation_tags galaxy_cluster_relation_id tag_id
galaxy_cluster_relations default galaxy_cluster_id galaxy_cluster_uuid referenced_galaxy_cluster_id referenced_galaxy_cluster_type:referenced_galaxy_cluster_type(255) referenced_galaxy_cluster_uuid sharing_group_id
galaxy_clusters collection_uuid default extends_uuid extends_version galaxy_id org_id orgc_id sharing_group_id tag_name type uuid value:value(255) version
galaxy_elements galaxy_cluster_id key value:value(255)
inbox ip timestamp title type user_agent_sha256 +uuid
jobs
logs idx_logs_action:action idx_logs_created:created idx_logs_email:email idx_logs_model_id:model,model_id idx_logs_org:org idx_logs_user_id_action:user_id,action
news
no_acl_correlations 1_event_id idx_nac_1attr_1evt:1_attribute_id,1_event_id idx_nac_attr_evt:attribute_id,event_id idx_nac_evt_1evt:event_id,1_event_id idx_nac_val_1attr:value_id,1_attribute_id idx_nac_val_attr:value_id,attribute_id +unique_correlation:attribute_id,1_attribute_id,value_id
notes distribution object_sha256 object_type object_uuid org_uuid orgc_uuid sharing_group_id +uuid
noticelist_entries noticelist_id
noticelists geographical_area name
notification_logs org_id type
object_references event_id object_id referenced_id +uuid
object_relationships name
object_template_elements object_relation object_template_id type
object_templates meta-category name org_id user_id uuid
objects first_seen idx_event_deleted_name:event_id,deleted,name idx_obj_acl:event_id,distribution,sharing_group_id,deleted idx_obj_id_acl:id,event_id,distribution idx_obj_meta:meta-category,timestamp last_seen name template_uuid template_version timestamp +uuid
opinions distribution object_sha256 object_type object_uuid opinion org_uuid orgc_uuid sharing_group_id +uuid
org_blocklists org_name +org_uuid
organisations +name +uuid
over_correlating_values occurrence +value_id
regexp
relationships distribution object_sha256 object_type object_uuid org_uuid orgc_uuid related_object_sha256 related_object_type related_object_uuid relationship_type sharing_group_id +uuid
rest_client_histories org_id timestamp user_id
roles
scheduled_tasks
schema_migrations +migration_id
servers org_id priority remote_org_id
shadow_attributes category event_id event_org_id event_uuid first_seen last_seen old_id type uuid value1_id value2_id
sharing_group_blueprints name org_id sharing_group_id uuid
sharing_group_orgs org_id sharing_group_id
sharing_group_servers server_id sharing_group_id
sharing_groups +name org_id organisation_uuid sync_user_id +uuid
sighting_blocklists org_name org_uuid
sightingdb_orgs org_id sightingdb_id
sightingdbs host name owner port
sightings attribute_id event_id org_id source type +uuid
standalone_objects +uuid
system_settings +setting
tag_collection_tags tag_collection_id tag_id
tag_collections org_id user_id +uuid
tags +name numerical_value org_id user_id
taxii_servers baseurl:discovery_url name uuid
taxonomies
taxonomy_entries numerical_value taxonomy_predicate_id
taxonomy_predicates numerical_value taxonomy_id
threat_levels
user_login_profiles geoip +hash ip status user_id
user_settings setting +unique_setting:user_id,setting
users +email org_id server_id +sub
value_enrichment_runs last_run +run:org_id,value_hash,module,type
value_ip_ranges start_end:ip_start,ip_end,value_id +value_id
warninglist_entries idx_warn_values:value(64) idx_wle_list_value:warninglist_id,value(191) warninglist_id
warninglist_types
warninglists
workflow_blueprints name timestamp uuid
workflows name timestamp trigger_id uuid
"""

@dataclass(frozen=True)
class Index:
    kind: str                 # PRIMARY / UNIQUE / INDEX
    method: str               # BTREE / FULLTEXT / HASH / GIN ...
    keys: str                 # ordered columns with prefixes, or PG expression
    status: str = ""

    def describe(self):
        return f"{self.kind} {self.method} ({self.keys}) {self.status}".strip()


def bundled(pg):
    tables = {}
    for line in BASELINE.strip().splitlines():
        table, *tokens = line.split()
        pk = table + "_pkey" if pg else "PRIMARY"
        indexes = tables[table] = {pk: Index("PRIMARY", "BTREE", "id")}
        for token in tokens:
            name, _, cols = token.lstrip("+*").partition(":")
            cols = cols or name
            kind = "UNIQUE" if token.startswith("+") else "INDEX"
            method = "FULLTEXT" if token.startswith("*") else "BTREE"
            if pg:
                if name == "idx_wle_list_value":
                    continue
                if not name.startswith("idx_"):
                    name = f"idx_{table}_{name}"
                if name == "idx_attribute_values_value":
                    cols = "lower(left(value,128))"
                elif method == "FULLTEXT":
                    method, cols = "GIN", "value gin_trgm_ops"
                elif "(" in cols:
                    cols = cols.split("(")[0]
                    if kind != "UNIQUE":
                        method = "HASH"
            indexes[name] = Index(kind, method, cols)
    if pg:
        tables["tags"]["idx_tags_name_lower"] = Index("UNIQUE", "BTREE", "lower(name)")
    if len(tables) != 101 or sum(map(len, tables.values())) != 458:
        raise ValueError("Incomplete embedded reference")
    return tables


# Database names go to the client as options. PostgreSQL schema names are
# restricted to a small identifier alphabet before substitution.
# Only fixed metadata SELECTs run, inside a server-enforced read-only transaction.
MYSQL = """
START TRANSACTION READ ONLY;
SELECT JSON_ARRAY('column', c.TABLE_NAME, c.COLUMN_NAME)
FROM information_schema.COLUMNS c JOIN information_schema.TABLES t
  ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
WHERE c.TABLE_SCHEMA = DATABASE() AND t.TABLE_TYPE = 'BASE TABLE';
SELECT JSON_ARRAY('index', TABLE_NAME, INDEX_NAME, NON_UNIQUE, INDEX_TYPE,
       SEQ_IN_INDEX, COLUMN_NAME, SUB_PART, COLLATION, {hidden})
FROM information_schema.STATISTICS
WHERE TABLE_SCHEMA = DATABASE()
ORDER BY BINARY TABLE_NAME, BINARY INDEX_NAME, SEQ_IN_INDEX;
ROLLBACK;
"""
PG = """
BEGIN READ ONLY;
SELECT json_build_array('column', c.relname, a.attname)
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
WHERE n.nspname=:'schema' AND c.relkind IN ('r','p')
AND a.attnum>0 AND NOT a.attisdropped;
SELECT json_build_array('index', c.relname, x.relname, i.indisprimary,
       i.indisunique, i.indisvalid AND i.indisready AND i.indislive,
       am.amname, pg_catalog.pg_get_indexdef(i.indexrelid))
FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid
JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
JOIN pg_catalog.pg_class x ON x.oid=i.indexrelid
JOIN pg_catalog.pg_am am ON am.oid=x.relam
WHERE n.nspname=:'schema' AND c.relkind IN ('r','p');
ROLLBACK;
"""


def query(args, database):
    pg = args.engine == "postgres"
    if pg:
        cmd = ["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "--dbname=" + database]
        if args.password:
            cmd.append("-W")
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", args.schema):
            raise ValueError("Invalid PostgreSQL schema name")
        for statement in PG.replace(":'schema'", "'" + args.schema + "'").strip().split(";"):
            if statement.strip():
                cmd.extend(["-c", statement.strip()])
    else:
        binary = shutil.which("mariadb") or shutil.which("mysql")
        if not binary:
            raise ValueError("Install the MariaDB or MySQL command-line client")
        cmd = [binary, "--no-defaults", "--batch", "--raw", "--skip-column-names",
               "--default-character-set=utf8mb4", "--database=" + database]
        if args.socket:
            cmd.append("--socket=" + args.socket)
        if args.password:
            cmd.append("--password")
        hidden = "IGNORED = 'YES'" if args.engine == "mariadb" else "IS_VISIBLE = 'NO'"
        cmd.append("--execute=" + MYSQL.format(hidden=hidden))
    for name in ("user", "host", "port"):
        val = getattr(args, name)
        if val is not None:
            cmd.append("--" + ("username" if pg and name == "user" else name) + "=" + str(val))
    # Leave stdin attached to the terminal so client password prompts work.
    result = subprocess.run(cmd, stdout=subprocess.PIPE,
                            encoding="utf-8", timeout=120, check=False)
    if result.returncode:
        raise ValueError("Metadata query failed. Check account, engine and connection settings.")
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def pg_keys(definition):
    # Keep WHERE, INCLUDE, sort order, operator classes and nondefault collations
    # visible in the comparison. Normalize the two expressions used by MISP.
    keys = definition.rsplit(" USING ", 1)[-1].partition(" ")[2]
    keys = re.sub(r'"([a-z0-9_-]+)"', r'\1', keys)
    keys = re.sub(r',\s*', ',', keys)
    if keys == "(lower((name)::text))":
        return "lower(name)"
    if keys.startswith("(") and keys.endswith(")"):
        return keys[1:-1]
    return keys


def read_catalog(args, database):
    columns, indexes, parts = {}, {}, {}
    for row in query(args, database):
        tag, table, name, *data = row
        if tag == "column":
            columns.setdefault(table, set()).add(name)
            indexes.setdefault(table, {})
            continue
        if tag != "index" or table not in columns:
            raise ValueError("Incomplete metadata for " + table)
        if args.engine == "postgres":
            primary, unique, valid, method, definition = data
            kind = "PRIMARY" if primary else "UNIQUE" if unique else "INDEX"
            ix = Index(kind, method.upper(), pg_keys(definition), "" if valid else "INVALID")
        else:
            nonunique, method, seq, column, prefix, direction, hidden = data
            kind = "PRIMARY" if name == "PRIMARY" else "INDEX" if int(nonunique) else "UNIQUE"
            key = column or "<expression>"
            if prefix is not None:
                key += f"({int(prefix)})"
            if direction == "D":
                key += " DESC"
            keys = parts.setdefault((table, name), [])
            if int(seq) != len(keys) + 1:
                raise ValueError(f"Incomplete index metadata for {table}.{name}")
            keys.append(key)
            ix = Index(kind, method.upper(), ",".join(keys), "DISABLED" if int(hidden) else "")
        indexes[table][name] = ix
    if not indexes or not any(indexes.values()):
        raise ValueError(f"No usable index metadata for {database}. Check database and privileges.")
    return columns, indexes


def quote(name, pg):
    char = '"' if pg else chr(96)
    return char + name.replace(char, char * 2) + char


def proposal(args, table, name, ix, columns):
    """Render a narrow set of known forms. Never copy arbitrary SQL from a reference."""
    pg = args.engine == "postgres"
    q = lambda s: quote(s, pg)
    scope = args.schema if pg else args.database
    target = q(scope) + "." + q(table)
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]+", n) for n in (name, table, scope)):
        return None, "Review nonstandard identifiers manually."
    if ix.status or ix.method not in (("BTREE", "GIN", "HASH") if pg else ("BTREE", "FULLTEXT")):
        return None, "Review the reference index type or status."
    expr = {"lower(name)": ("name", 'lower("name")'),
            "lower(left(value,128))": ("value", 'lower(left("value", 128))'),
            "value gin_trgm_ops": ("value", '"value" gin_trgm_ops')}
    fields, rendered = [], []
    if pg and ix.keys in expr:
        column, text = expr[ix.keys]
        fields.append(column)
        rendered.append(text)
    else:
        for part in ix.keys.split(","):
            m = re.fullmatch(r"([a-zA-Z0-9_-]+)(\([1-9][0-9]*\))?( DESC)?", part)
            if not m or (pg and m[2]):
                return None, "Review this expression or index option manually."
            fields.append(m[1])
            rendered.append(q(m[1]) + (m[2] or "") + (m[3] or ""))
    missing = sorted(set(fields) - columns)
    if missing:
        return None, "Missing columns: " + ", ".join(missing) + ". Check migrations first."
    keys = ", ".join(rendered)
    note = ""
    if ix.kind in ("PRIMARY", "UNIQUE"):
        note = "Check for duplicate keys first."
    if ix.kind == "PRIMARY":
        constraint = "CONSTRAINT " + q(name) + " " if pg else ""
        return f"ALTER TABLE {target} ADD {constraint}PRIMARY KEY ({keys});", note + " Check NULLs too."
    prefix = "UNIQUE " if ix.kind == "UNIQUE" else ""
    using = ""
    if ix.method == "FULLTEXT":
        prefix = "FULLTEXT "
        note = "MISP builds this FULLTEXT index with innodb_ft_enable_stopword disabled for the session."
    if pg and ix.method != "BTREE":
        using = " USING " + ix.method.lower()
        if ix.method == "GIN":
            note = "Requires pg_trgm."
    return f"CREATE {prefix}INDEX {q(name)} ON {target}{using} ({keys});", note


def compare(args, expected, columns, live):
    findings = []
    pg = args.engine == "postgres"
    fold = (lambda x: x) if pg else str.lower
    pg_names = {name for indexes in live.values() for name in indexes} | set(live)
    for table in sorted(expected.keys() | live.keys()):
        if table not in live:
            findings.append(dict(issue="MISSING_TABLE", table=table, indexes=sorted(expected[table]),
                                 note="Check table visibility and migrations before adding indexes."))
            continue
        if table not in expected:
            findings.append(dict(issue="EXTRA_TABLE", table=table, indexes=sorted(live[table])))
            continue
        current = live[table]
        names = {fold(n): n for n in current}
        used = {names[fold(n)] for n in expected[table] if fold(n) in names}
        for name, ix in sorted(expected[table].items()):
            item = dict(table=table, index=name, expected=ix.describe())
            actual = names.get(fold(name))
            if actual is not None:
                if current[actual] != ix:
                    findings.append(dict(item, issue="INCORRECT", actual=current[actual].describe(),
                                         note="Review the existing index. No automatic replacement."))
                continue
            aliases = sorted(n for n, other in current.items() if other == ix)
            if aliases:
                used.update(aliases)
                findings.append(dict(item, issue="DIFFERENT_NAME", equivalent=aliases,
                                     note="Equivalent definition found. Avoid a duplicate."))
                continue
            clash = [n for n, other in current.items() if other.keys == ix.keys
                     or (ix.kind == "PRIMARY" and other.kind == "PRIMARY")]
            if clash or (pg and name in pg_names):
                findings.append(dict(item, issue="MISSING", conflicts=sorted(clash),
                                     note="Review existing keys or occupied name before adding an index."))
                continue
            sql, note = proposal(args, table, name, ix, columns[table])
            findings.append(dict(item, issue="MISSING", proposed_sql=sql, note=note))
        for name in sorted(current.keys() - used):
            findings.append(dict(table=table, index=name, issue="EXTRA", actual=current[name].describe()))
    return findings


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-d", "--database", required=True, help="MISP database name")
    p.add_argument("-u", "--user", help="Database account")
    p.add_argument("-p", "--password", action="store_true", help="Prompt via database client (interactive terminal)")
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p.add_argument("--socket", help="MySQL/MariaDB Unix socket")
    p.add_argument("--engine", choices=["mariadb", "mysql", "postgres"], default="mariadb",
                   help="Default mariadb. Use mysql for Oracle MySQL 8 or postgres for PostgreSQL.")
    p.add_argument("--schema", default="public", help="PostgreSQL schema (default public)")
    p.add_argument("--reference-db", help="Optional fully migrated clean database on the same server")
    p.add_argument("--json", action="store_true", help="Print JSON including proposed_sql fields")
    args = p.parse_args()
    if args.password and not sys.stdin.isatty():
        p.error("-p needs a terminal. Omit it for socket authentication or a client login profile.")
    if args.engine == "postgres" and args.socket:
        p.error("For PostgreSQL use --host /path/to/socket/directory")
    if args.engine != "postgres" and args.schema != "public":
        p.error("--schema applies only to PostgreSQL")
    for value in (args.database, args.reference_db, args.schema):
        if value is not None and not re.fullmatch(r"[a-zA-Z0-9_-]+", value):
            p.error("Use a plain database/schema name (letters, digits, underscores, hyphens)")
    if args.reference_db and args.reference_db.lower() == args.database.lower():
        p.error("The reference must be a different database")
    expected = bundled(args.engine == "postgres")
    if args.reference_db:
        _, expected = read_catalog(args, args.reference_db)
        if not {"events", "attributes", "schema_migrations", "attribute_values"} <= expected.keys():
            raise ValueError("Reference lacks core MISP 3.0 tables")
        if any(not idx or any(i.status for i in idx.values()) for idx in expected.values()):
            raise ValueError("Reference contains an unindexed table or disabled/invalid index")
    columns, live = read_catalog(args, args.database)
    if not ({"events", "attributes"} & live.keys() and
            {"schema_migrations", "attribute_values"} & live.keys()):
        raise ValueError("Cannot identify a MISP 3.0 database. Verify database and metadata privileges.")
    results = compare(args, expected, columns, live)
    counts = Counter(item["issue"] for item in results)
    problems = sum(v for k, v in counts.items() if not k.startswith("EXTRA"))
    summary = dict(database=args.database, engine=args.engine,
                   reference=args.reference_db or "MISP 3.0.1 @ 4fc693ef8b",
                   tables_visible=len(live), tables_expected=len(expected),
                   indexes_expected=sum(map(len, expected.values())),
                   indexes_visible=sum(map(len, live.values())),
                   tables_compared=len(live.keys() & expected.keys()), counts=counts,
                   proposals=sum(bool(item.get("proposed_sql")) for item in results))
    if args.engine == "postgres":
        summary["schema"] = args.schema
    if args.json:
        print(json.dumps(dict(summary=summary, findings=results), indent=2))
    else:
        print("Read-only MISP index audit |", args.database, "|", args.engine, "|", summary["reference"])
        print("Confirm the release, migration status and metadata access before acting.")
        print("Proposals are printed only. Review locks, disk space and backups first.")
        for item in results:
            print("\n" + item["issue"], item["table"] + ("." + item["index"] if "index" in item else ""))
            for key, value in item.items():
                if key not in {"issue", "index", "table"} and value:
                    text = ", ".join(value) if isinstance(value, list) else value
                    print("  " + key + ": " + text)
        print(f"\nCompared {summary['tables_compared']}/{len(expected)} expected tables. "
              f"{summary['indexes_visible']} visible indexes, {summary['indexes_expected']} expected.")
        print(", ".join(f"{key}={counts[key]}" for key in sorted(counts)) or "All expected indexes match.")
        print(f"{summary['proposals']} proposed statements. No changes made.")
    return int(bool(problems))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("Audit incomplete:", error, file=sys.stderr)
        sys.exit(2)
