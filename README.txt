Tamper-Evident Logging System
============================

Overview
--------
This project implements a secure audit log that links every entry to the previous one using a cryptographic hash chain. Once a log entry is added, any modification, deletion, or reordering of earlier entries can be detected during a verification pass.

Design
------
- Each log record stores:
  - `index`: sequential entry number
  - `timestamp`: ISO 8601 UTC timestamp
  - `event_type`: type of event (login attempt, transaction, activity, etc.)
  - `description`: human-readable event details
  - `user`: optional user identity
  - `metadata`: optional structured data for extra details
  - `prev_hash`: hash of the previous log entry
  - `hash`: SHA-256 digest of this entry's payload and `prev_hash`

- Log entries are written to `logs.json` as a valid JSON array so editors can display the file normally.
- Verification walks the entire chain, recomputes each entry hash, and checks the previous-hash linkage.
- Tampering is detected if any entry's content is changed, entries are removed, or entries are reordered.

Tamper-Evident Mechanism
------------------------
1. A new entry is built from event data and the last stored hash.
2. The entry is canonicalized with stable JSON serialization.
3. SHA-256 is applied to the entry payload including `prev_hash`.
4. The resulting digest is stored in the entry as `hash`.
5. The entry is appended to the log file.

This creates a chain where each entry depends on all previous entries.
If any earlier entry is modified, the next entry's `prev_hash` will no longer match, and the chain verification will fail.

Assumptions and Limitations
---------------------------
- The system assumes the log file is stored in a location where the log data can be safely rewritten as a JSON array.
- It detects local tampering inside the recorded log chain.
- If an attacker has full control of the log file and can recompute the entire chain, a standalone local system cannot guarantee absolute protection without an external trusted anchor.
- The mechanism is designed for audit evidence and integrity checks, not as a replacement for a secure hardware module or remote notarization.

How to Use
----------
From the project directory, use Python to add events and verify the log.

Add a log entry:

```bash
python tamper_log.py add --event-type login_attempt --description "User alice failed to log in" --user alice --metadata '{"ip":"127.0.0.1"}'
```

On PowerShell, use single quotes around JSON metadata to avoid shell escaping issues:

```powershell
python tamper_log.py add --event-type login_attempt --description "User alice failed to log in" --user alice --metadata '{"ip":"127.0.0.1"}'
```

This parser also accepts metadata tokens split by PowerShell, for example:

```powershell
python tamper_log.py add --event-type login_attempt --description "User alice failed to log in" --user alice --metadata "{\"ip\":\"127.0.0.1\"}"
```

Or use a comma-separated list:

```powershell
python tamper_log.py add --event-type login_attempt --description "User alice failed to log in" --user alice --metadata ip=127.0.0.1
```

Verify the complete log:

```bash
python tamper_log.py verify
```

Create or refresh an external anchor file for the current log chain:

```bash
python tamper_log.py --anchor-path logs.anchor.json anchor
```

Verify with an anchor file:

```bash
python tamper_log.py --anchor-path logs.anchor.json verify
```

List stored entries:

```bash
python tamper_log.py list
```

Delete a specific entry by index:

```bash
python tamper_log.py delete --index 3
```

Optional log file path:

```bash
python tamper_log.py --log-path logs.json add --event-type transaction --description "Transferred funds"
```

Verification Output
-------------------
- If the log is valid, the verifier reports the total entry count.
- If tampering is found, the verifier reports the earliest failing entry and the type of inconsistency.

Example Detection Cases
-----------------------
- Altered entry content: stored hash no longer matches recomputed hash.
- Deleted entry: sequential index mismatch triggers verification failure.
- Reordered entries: previous-hash linkage breaks when order changes.

Implementation Notes
--------------------
- Stable JSON serialization is used so the same payload always generates the same hash.
- The log file is stored as a valid JSON array and can be opened directly by JSON-aware editors.
- The code is intentionally simple and portable while demonstrating secure audit logging principles.
