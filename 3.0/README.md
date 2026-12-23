# MISP 3.0 tools

## Database index audit

[`misp_index_audit.py`](misp_index_audit.py) checks the indexes that exist in your MISP database. Use it after an upgrade or when you suspect a missing index. A migration can be marked as applied even if someone later removed an index.

**The audit is read-only.** It queries database metadata in a read-only transaction and rolls it back. It never reads MISP application rows, runs migrations or executes the SQL it suggests.

### Choose a reference

The bundled reference covers **458 indexes on 101 tables** in [MISP 3.0.1 at `4fc693e`](https://github.com/MISP/MISP/tree/4fc693ef8be11e55b1b1023aafeb7c6efcfe5717). The script does not detect your MISP release. For a different 3.0 release, [compare with a matching database](#compare-with-a-matching-database) to avoid reporting legitimate version differences.

### Run the audit

You need Python 3.9 or later, a database client on your `PATH` and a read-only database account with visibility into every MISP table. The script uses the Python standard library and runs independently of MISP.

Run **one** of these commands from the repository root. Replace `misp` with the database name and `auditor` with the database user. The `-p` flag prompts for a password in your terminal.

```sh
# MariaDB (default), with the mariadb or mysql client
python3 3.0/misp_index_audit.py -d misp -u auditor -p

# MySQL 8, with the mariadb or mysql client
python3 3.0/misp_index_audit.py --engine mysql -d misp -u auditor -p

# PostgreSQL, with psql
python3 3.0/misp_index_audit.py --engine postgres -d misp -u auditor -p
```

If you downloaded only the script, run it from its directory and omit `3.0/` from the commands.

- For a remote server, add `--host db.example.org` and, if needed, `--port` followed by the port number.
- For MariaDB and MySQL, the script passes `--no-defaults` to the client. Specify a custom socket with `--socket /path/to/mysql.sock`.
- For PostgreSQL, use `--schema` if MISP uses a schema other than `public`. For a Unix socket, pass its directory to `--host`.

### Compare with a matching database

Use `--reference-db` to replace the bundled definitions with those from a separate, known-good database. Choose a fully migrated installation of the same MISP release on the same database server and engine. The account must see both databases. PostgreSQL uses the same schema name in both.

```sh
python3 3.0/misp_index_audit.py -d misp -u auditor -p --reference-db misp_clean
```

Here, `misp` is the database under review and `misp_clean` supplies the expected indexes. The client may prompt for a password twice.

### Read the report

For example, if the `value` index is missing on MariaDB, the report includes its expected prefix length and a proposed statement.

```text
MISSING attribute_values.value
  expected: INDEX BTREE (value(128))
  proposed_sql: CREATE INDEX `value` ON `misp`.`attribute_values` (`value`(128));
```

| Finding | What to check |
| --- | --- |
| `MISSING` | Look for `proposed_sql`. If a column is missing, a key conflicts or the definition needs manual review, read the note instead. |
| `INCORRECT` | Compare `expected` and `actual` for column order, prefix lengths, uniqueness, index method and disabled or invalid status. |
| `DIFFERENT_NAME` | An equivalent index already exists. Review the name before creating a duplicate. |
| `MISSING_TABLE` | Verify the database, schema, account permissions and migration status first. |
| `EXTRA` or `EXTRA_TABLE` | These may be intentional local additions. The audit reports them for information only. |

**Never pipe the report into a SQL client.** Before applying a proposal, confirm the reference and migration status, check backups and free disk space, and plan for locking. Check for duplicate values before adding a unique or primary key and for nulls before adding a primary key.

### JSON and exit codes

Save the report for later review with `--json`. The output contains a `summary` object and a `findings` array. The summary includes the reference, table and index counts, findings by type and the number of proposed statements.

```sh
python3 3.0/misp_index_audit.py -d misp -u auditor -p --json > index-report.json
```

For unattended runs, omit `-p` and configure non-interactive authentication, such as Unix socket authentication. Check the exit code before processing the report.

| Exit code | Meaning |
| --- | --- |
| `0` | All expected indexes match. Extra indexes or tables may still appear. |
| `1` | The audit completed and found differences to review, including name differences. |
| `2` | The audit could not complete. Check the error on standard error before retrying. |
