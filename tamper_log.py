import argparse
import datetime
import hashlib
import json
import os
from typing import Any, Dict, List, Optional

LOG_ENCODING = "utf-8"
GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(entry: Dict[str, Any]) -> str:
    payload = {key: entry[key] for key in entry if key != "hash"}
    serialized = canonical_json(payload)
    return hashlib.sha256(serialized.encode(LOG_ENCODING)).hexdigest()


class TamperEvidentLog:
    def __init__(self, path: str = "logs.json", anchor_path: Optional[str] = None):
        self.path = path
        self.anchor_path = anchor_path
        self.entries: List[Dict[str, Any]] = self.load_entries()

    def load_entries(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.path):
            return []

        with open(self.path, "r", encoding="utf-8-sig") as file:
            content = file.read().strip()
            if not content:
                return []

            if content.lstrip().startswith("["):
                try:
                    data = json.loads(content)
                    if isinstance(data, list):
                        return data
                except json.JSONDecodeError:
                    pass

        entries: List[Dict[str, Any]] = []
        with open(self.path, "r", encoding="utf-8-sig") as file:
            for line_number, line in enumerate(file, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Malformed entry on line {line_number} in {self.path}: {exc}")
                entries.append(entry)
        return entries

    def save_entries(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)) or ".", exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as file:
            json.dump(self.entries, file, ensure_ascii=False, indent=2)
            file.write("\n")

    def append_entry(self, entry: Dict[str, Any]) -> None:
        self.entries.append(entry)
        self.save_entries()

    def rebuild_chain(self) -> None:
        prev_hash = GENESIS_HASH
        for position, entry in enumerate(self.entries, start=1):
            entry["index"] = position
            entry["prev_hash"] = prev_hash
            entry["hash"] = compute_entry_hash(entry)
            prev_hash = entry["hash"]

    def remove_entry(self, index: int) -> Dict[str, Any]:
        if index < 1 or index > len(self.entries):
            raise IndexError(f"Entry index {index} is out of range")
        removed = self.entries.pop(index - 1)
        self.rebuild_chain()
        self.save_entries()
        if self.anchor_path:
            self.save_anchor(self.anchor_path)
        return removed

    def last_hash(self) -> str:
        if not self.entries:
            return GENESIS_HASH
        return self.entries[-1]["hash"]

    def root_hash(self) -> str:
        return self.last_hash()

    def save_anchor(self, anchor_path: str) -> None:
        anchor_data = {
            "entry_count": len(self.entries),
            "root_hash": self.root_hash(),
            "timestamp": datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z",
        }
        os.makedirs(os.path.dirname(os.path.abspath(anchor_path)) or ".", exist_ok=True)
        with open(anchor_path, "w", encoding=LOG_ENCODING) as file:
            json.dump(anchor_data, file, ensure_ascii=False, indent=2)
            file.write("\n")

    def load_anchor(self, anchor_path: str) -> Dict[str, Any]:
        with open(anchor_path, "r", encoding=LOG_ENCODING) as file:
            data = json.load(file)
        if not isinstance(data, dict):
            raise ValueError(f"Anchor file {anchor_path} must contain a JSON object.")
        return data

    def verify_anchor(self, anchor_path: str) -> Dict[str, Any]:
        if not os.path.exists(anchor_path):
            return {"present": False, "valid": False, "reason": "missing anchor file"}
        anchor = self.load_anchor(anchor_path)
        actual_root = self.root_hash()
        return {
            "present": True,
            "valid": anchor.get("root_hash") == actual_root,
            "expected_root_hash": anchor.get("root_hash"),
            "actual_root_hash": actual_root,
            "entry_count": anchor.get("entry_count"),
        }

    def add_entry(
        self,
        event_type: str,
        description: str,
        user: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        if metadata is None:
            metadata = {}

        timestamp = timestamp or datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
        index = len(self.entries) + 1
        prev_hash = self.last_hash()

        entry: Dict[str, Any] = {
            "index": index,
            "timestamp": timestamp,
            "event_type": event_type,
            "description": description,
            "user": user,
            "metadata": metadata,
            "prev_hash": prev_hash,
        }
        entry["hash"] = compute_entry_hash(entry)
        self.append_entry(entry)
        if self.anchor_path:
            self.save_anchor(self.anchor_path)
        return entry

    def verify(self) -> Dict[str, Any]:
        errors: List[Dict[str, Any]] = []
        expected_prev = GENESIS_HASH
        seen_indices = set()

        for position, entry in enumerate(self.entries, start=1):
            actual_index = entry.get("index")
            if actual_index != position:
                errors.append(
                    {
                        "position": position,
                        "type": "index_mismatch",
                        "message": f"Expected index {position}, found {actual_index}.",
                    }
                )

            if actual_index in seen_indices:
                errors.append(
                    {
                        "position": position,
                        "type": "duplicate_index",
                        "message": f"Duplicate index {actual_index}.",
                    }
                )
            seen_indices.add(actual_index)

            if entry.get("prev_hash") != expected_prev:
                errors.append(
                    {
                        "position": position,
                        "type": "prev_hash_mismatch",
                        "message": f"Expected prev_hash {expected_prev}, found {entry.get('prev_hash')}.",
                    }
                )

            computed = compute_entry_hash(entry)
            if computed != entry.get("hash"):
                errors.append(
                    {
                        "position": position,
                        "type": "hash_mismatch",
                        "message": f"Computed hash {computed} does not match stored hash {entry.get('hash')}.",
                    }
                )

            expected_prev = entry.get("hash")

        result = {
            "valid": len(errors) == 0,
            "errors": errors,
            "tamper_index": errors[0]["position"] if errors else None,
            "entry_count": len(self.entries),
        }
        if self.anchor_path:
            result["anchor"] = self.verify_anchor(self.anchor_path)
        return result

    def list_entries(self) -> List[Dict[str, Any]]:
        return list(self.entries)


def load_metadata(raw: Optional[str]) -> Dict[str, Any]:
    if not raw:
        return {}

    def parse_key_value_pairs(value: str) -> Dict[str, Any]:
        metadata: Dict[str, Any] = {}
        for item in value.split(","):
            item = item.strip()
            if not item:
                continue
            if "=" not in item:
                raise ValueError("Metadata key/value pairs must use the format key=value.")
            key, val = item.split("=", 1)
            metadata[key.strip()] = val.strip()
        return metadata

    def normalize_value(value: str) -> str:
        value = value.strip()
        if len(value) >= 2 and ((value[0] == value[-1] == '"') or (value[0] == value[-1] == "'")):
            value = value[1:-1]
        value = value.replace('\\"', '"').replace("\\'", "'")
        return value

    def parse_broken_shell_metadata(value: str) -> Dict[str, Any]:
        cleaned = value.replace("\\", "").strip()
        if cleaned.startswith("{") and cleaned.endswith("}"):
            trimmed = cleaned[1:-1].strip()
            if not trimmed:
                return {}
            metadata: Dict[str, Any] = {}
            for item in trimmed.split(","):
                item = item.strip()
                if not item:
                    continue
                if ":" in item:
                    key, val = item.split(":", 1)
                    metadata[key.strip().strip('"').strip("'")] = val.strip().strip('"').strip("'")
                    continue
                if "=" in item:
                    key, val = item.split("=", 1)
                    metadata[key.strip()] = val.strip()
                    continue
                raise ValueError("Malformed metadata item")
            return metadata
        raise ValueError("Unable to normalize metadata from shell-escaped input")

    raw = normalize_value(raw)

    try:
        metadata = json.loads(raw)
    except json.JSONDecodeError:
        try:
            metadata = json.loads(raw.replace("'", '"'))
        except json.JSONDecodeError:
            try:
                metadata = parse_key_value_pairs(raw)
            except ValueError:
                try:
                    metadata = parse_broken_shell_metadata(raw)
                except ValueError as exc:
                    raise argparse.ArgumentTypeError(f"Invalid metadata format: {exc}")
    if not isinstance(metadata, dict):
        raise argparse.ArgumentTypeError("Metadata must be a JSON object or comma-separated key=value list.")
    return metadata


def main() -> int:
    parser = argparse.ArgumentParser(description="Tamper-evident logging system")
    parser.add_argument("--log-path", default="logs.json", help="Path to the append-only log file")
    parser.add_argument("--anchor-path", help="Optional anchor file path for external log root anchoring")

    subparsers = parser.add_subparsers(dest="command", required=True)

    add_parser = subparsers.add_parser("add", help="Add a new log entry")
    add_parser.add_argument("--event-type", required=True, help="Type of event, for example login_attempt or transaction")
    add_parser.add_argument("--description", required=True, help="Human-readable description of the event")
    add_parser.add_argument("--user", help="Optional user associated with the event")
    add_parser.add_argument(
        "--metadata",
        nargs="+",
        help='Optional metadata as JSON or comma-separated key=value pairs, e.g. "{\"ip\": \"127.0.0.1\"}" or ip=127.0.0.1',
    )

    subparsers.add_parser("verify", help="Verify the integrity of the complete log chain")
    subparsers.add_parser("list", help="List stored log entries")
    delete_parser = subparsers.add_parser("delete", help="Delete a log entry by index")
    delete_parser.add_argument("--index", type=int, required=True, help="Index of the entry to delete")
    subparsers.add_parser("anchor", help="Create or refresh the anchor file for the current log chain")

    args = parser.parse_args()
    log = TamperEvidentLog(path=args.log_path, anchor_path=args.anchor_path)

    if args.command == "add":
        metadata_raw = None
        if args.metadata:
            metadata_raw = " ".join(args.metadata)
        entry = log.add_entry(
            event_type=args.event_type,
            description=args.description,
            user=args.user,
            metadata=load_metadata(metadata_raw),
        )
        print("Added entry:")
        print(json.dumps(entry, indent=2, ensure_ascii=False))
        return 0

    if args.command == "verify":
        result = log.verify()
        if result["valid"]:
            print(f"Log integrity verified for {result['entry_count']} entries.")
            if result.get("anchor"):
                anchor = result["anchor"]
                if not anchor["present"]:
                    print(f"Anchor file missing at {args.anchor_path}.")
                elif anchor["valid"]:
                    print(f"Anchor file verified: root hash {anchor['actual_root_hash']}." )
                else:
                    print("Anchor mismatch detected:")
                    print(f"  expected={anchor['expected_root_hash']}")
                    print(f"  actual={anchor['actual_root_hash']}")
                    return 2
            return 0

        print(f"Log integrity failed at entry {result['tamper_index']}.")
        for error in result["errors"]:
            print(f"- [{error['type']}] {error['message']}")
        if result.get("anchor"):
            anchor = result["anchor"]
            if not anchor["present"]:
                print(f"Anchor file missing at {args.anchor_path}.")
            elif not anchor["valid"]:
                print("Anchor mismatch detected:")
                print(f"  expected={anchor['expected_root_hash']}")
                print(f"  actual={anchor['actual_root_hash']}")
        return 2

    if args.command == "delete":
        try:
            removed = log.remove_entry(args.index)
            print(f"Deleted entry {removed['index']}:")
            print(json.dumps(removed, indent=2, ensure_ascii=False))
            return 0
        except IndexError as exc:
            print(str(exc))
            return 2

    if args.command == "anchor":
        if not args.anchor_path:
            print("An anchor path must be provided with --anchor-path.")
            return 1
        log.save_anchor(args.anchor_path)
        print(f"Anchor file written to {args.anchor_path}.")
        return 0

    if args.command == "list":
        for entry in log.list_entries():
            print(json.dumps(entry, indent=2, ensure_ascii=False))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
