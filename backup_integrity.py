"""Create trusted manifests and verify backups without modifying the backup tree."""
import argparse
from collections import Counter
import hashlib
import heapq
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import unicodedata

VERSION = "0.15.0"
SCHEMA = "ayamil.backup-integrity/v1"
MAX_ENTRIES, MAX_BYTES, MAX_MANIFEST, MAX_DEPTH = 100_000, 16 << 30, 64 << 20, 64
CHUNK = 1 << 20
DEFAULT_SUBTREE_LIMIT, MAX_SUBTREE_LIMIT = 10, 100
RESERVED = re.compile(r"(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])", re.I)
INVALID = set(chr(92) + ':<>|?*"')


def portable(path):
    if not isinstance(path, str) or len(path) > 2048:
        raise ValueError("invalid path")
    parts = path.split("/")
    if len(parts) > MAX_DEPTH or any(
        not p or p in (".", "..") or p[-1] in " ."
        or RESERVED.fullmatch(p.split(".")[0].rstrip())
        or any(c in INVALID or unicodedata.category(c) in ("Cc", "Cs", "Cf") for c in p)
        for p in parts
    ):
        raise ValueError("invalid or nonportable path")
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", path).casefold())


def linked(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def local_path(path):
    """Reject explicitly network/URL/device-style paths before any filesystem I/O.

    Raw CLI spelling is retained until this guard runs, so Path normalization
    cannot turn a URI or UNC input into an apparently ordinary path.
    """
    raw = os.fspath(path)
    if (not isinstance(raw, str) or not raw or chr(0) in raw
            or raw.startswith(("//", chr(92))) or "://" in raw):
        raise ValueError("expected a local ordinary path")
    candidate = Path(raw)
    scheme = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", raw)
    if scheme and not (os.name == "nt" and len(scheme.group()) == 2
                       and candidate.drive and candidate.is_absolute()):
        raise ValueError("expected a local ordinary path")
    if os.name == "nt":
        if (candidate.drive and not candidate.is_absolute()
                or candidate.root and not candidate.drive
                or ":" in raw[len(candidate.drive):]):
            raise ValueError("expected a local ordinary path")
    if ".." in candidate.parts:
        raise ValueError("parent path components are not supported")
    return candidate


def ordinary(path):
    path = local_path(path).absolute()
    for entry in reversed([path, *path.parents]):
        if linked(entry.lstat()):
            raise ValueError("linked path")
    return path


def fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def read_regular(path, cap, digest=True):
    before = path.lstat()
    if linked(before) or not stat.S_ISREG(before.st_mode) or before.st_nlink > 1:
        raise ValueError("linked or nonregular input")
    if before.st_size > cap:
        raise ValueError("byte limit exceeded")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    total, data = 0, hashlib.sha256() if digest else bytearray()
    with os.fdopen(os.open(path, flags), "rb") as stream:
        fs = os.fstat(stream.fileno())
        # Windows can report different creation/change times via a path and a handle.
        same_open_file = fingerprint(fs)[:4] == fingerprint(before)[:4] if os.name == "nt" else fingerprint(fs) == fingerprint(before)
        if not stat.S_ISREG(fs.st_mode) or not same_open_file:
            raise ValueError("input changed before reading")
        while block := stream.read(min(CHUNK, cap - total + 1)):
            total += len(block)
            if total > cap:
                raise ValueError("byte limit exceeded")
            (data.update if digest else data.extend)(block)
        if total != before.st_size or fingerprint(os.fstat(stream.fileno())) != fingerprint(fs) or fingerprint(path.lstat()) != fingerprint(before):
            raise ValueError("input changed while reading")
    return total, data.hexdigest() if digest else bytes(data)


def inventory_signature(info):
    """Path-side identity and metadata used for the bounded final stability check."""
    return (stat.S_IFMT(info.st_mode), linked(info), info.st_nlink, *fingerprint(info))


def snapshot(root, *, max_entries=MAX_ENTRIES, max_bytes=MAX_BYTES):
    root = ordinary(root)
    root_info = root.lstat()
    if not stat.S_ISDIR(root_info.st_mode):
        raise ValueError("root must be a directory")
    rows, keys, stack = {}, set(), [(root, "", root_info)]
    # Store only metadata, never file content. One row per entry plus the root.
    observations = [(root, inventory_signature(root_info))]
    total = 0
    while stack:
        folder, prefix, original = stack.pop()
        before = ordinary(folder).lstat()
        if not stat.S_ISDIR(before.st_mode) or fingerprint(before) != fingerprint(original):
            raise ValueError("directory changed during inventory")
        with os.scandir(folder) as entries:
            for entry in entries:
                if len(rows) >= max_entries:
                    raise ValueError("entry count limit exceeded")
                path = prefix + entry.name
                key = portable(path)
                if key in keys:
                    raise ValueError("paths collide under portable case or Unicode normalization")
                keys.add(key)
                info = (folder / entry.name).lstat()
                if linked(info) or info.st_dev != root_info.st_dev:
                    raise ValueError("linked path or foreign filesystem")
                local = folder / entry.name
                observations.append((local, inventory_signature(info)))
                if stat.S_ISDIR(info.st_mode):
                    rows[path] = {"kind": "directory"}
                    stack.append((local, path + "/", info))
                elif stat.S_ISREG(info.st_mode):
                    size, sha = read_regular(ordinary(local), max_bytes - total)
                    if inventory_signature(local.lstat()) != inventory_signature(info):
                        raise ValueError("file changed during inventory")
                    total += size
                    rows[path] = {"kind": "file", "size": size, "sha256": sha}
                else:
                    raise ValueError("special file is not supported")
        if fingerprint(folder.lstat()) != fingerprint(before):
            raise ValueError("directory changed during inventory")
    # Earlier entries may change after their individual read or enumeration.
    # Recheck them once (including the root last) before using or publishing rows.
    # It is not a second content scan and cannot make the inventory atomic.
    for local, signature in reversed(observations):
        current = ordinary(local).lstat()
        if inventory_signature(current) != signature:
            raise ValueError("tree changed before inventory completed")
    return rows


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate manifest key")
        out[key] = value
    return out


def check_json_depth(data):
    """Bound decoder nesting while ignoring quoted and escaped brackets."""
    depth, quoted, escaped = 0, False, False
    for char in data:
        if quoted:
            if escaped:
                escaped = False
            elif char == 92:
                escaped = True
            elif char == 34:
                quoted = False
        elif char == 34:
            quoted = True
        elif char in (91, 123):
            depth += 1
            if depth > 3:
                raise ValueError("manifest nesting limit exceeded")
        elif char in (93, 125):
            depth -= 1
            if depth < 0:
                raise ValueError("manifest must be valid UTF-8 JSON")


def manifest_integer(value):
    if len(value.removeprefix("-")) > len(str(MAX_BYTES)):
        raise ValueError("manifest integer limit exceeded")
    return int(value)


def invalid_number(_value):
    raise ValueError("manifest numbers must be integers")


def read_manifest(path, expected_sha256=None):
    """Validate and fingerprint the exact same bounded bytes used for decoding."""
    if expected_sha256 is not None and not re.fullmatch("[0-9a-fA-F]{64}", expected_sha256):
        raise ValueError("expected manifest SHA-256 must contain 64 hexadecimal characters")
    size, data = read_regular(ordinary(path), MAX_MANIFEST, digest=False)
    sha256 = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None and sha256 != expected_sha256.lower():
        raise ValueError("trusted manifest SHA-256 mismatch")
    check_json_depth(data)
    try:
        manifest = json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                              parse_int=manifest_integer, parse_float=invalid_number,
                              parse_constant=invalid_number)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("manifest must be valid UTF-8 JSON") from None
    if not isinstance(manifest, dict) or set(manifest) != {"schema", "entries"} or manifest["schema"] != SCHEMA:
        raise ValueError("unsupported manifest schema")
    rows = manifest["entries"]
    if not isinstance(rows, dict) or len(rows) > MAX_ENTRIES:
        raise ValueError("invalid manifest entry count")
    seen, total = set(), 0
    for path, row in rows.items():
        key = portable(path)
        if key in seen:
            raise ValueError("colliding manifest paths")
        seen.add(key)
        parent = path.rpartition("/")[0]
        if parent and rows.get(parent) != {"kind": "directory"}:
            raise ValueError("manifest missing parent directory")
        if row == {"kind": "directory"}:
            continue
        if (
            not isinstance(row, dict) or set(row) != {"kind", "size", "sha256"}
            or row["kind"] != "file" or type(row["size"]) is not int or row["size"] < 0
            or not isinstance(row["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", row["sha256"])
        ):
            raise ValueError("invalid manifest file entry")
        total += row["size"]
        if total > MAX_BYTES:
            raise ValueError("manifest byte limit exceeded")
    return rows, sha256, size


def load_manifest(path, expected_sha256=None):
    return read_manifest(path, expected_sha256)[0]


def inspect_manifest(path, expected_sha256=None):
    rows, sha256, size = read_manifest(path, expected_sha256)
    files = sum(row["kind"] == "file" for row in rows.values())
    return {"status": "valid", "manifest_sha256": sha256, "manifest_bytes": size,
            "entries": len(rows), "files": files, "directories": len(rows) - files,
            "recorded_file_bytes": sum(row["size"] for row in rows.values() if row["kind"] == "file")}


def compare(expected, actual):
    buckets = {key: [] for key in ("missing", "unexpected", "changed", "type_changed")}
    for path in sorted(expected.keys() | actual.keys()):
        if path not in actual:
            buckets["missing"].append(path)
        elif path not in expected:
            buckets["unexpected"].append(path)
        elif actual[path]["kind"] != expected[path]["kind"]:
            buckets["type_changed"].append(path)
        elif actual[path] != expected[path]:
            buckets["changed"].append(path)
    return buckets


def content_identity(row):
    """A nonempty regular file's recorded size and digest, not its path."""
    if row["kind"] == "file" and row["size"] > 0:
        return row["size"], row["sha256"]
    return None


def content_matches(expected, actual, changes):
    """Find unique identical-content hints between missing and unexpected paths.

    Count occurrences across the entire two inventories, not only changed paths.
    Duplicate content is ambiguous. No cross-product of candidate paths is built.
    These hints do not alter the primary comparison or assert a rename.
    """
    before_counts = Counter(key for row in expected.values() if (key := content_identity(row)) is not None)
    after_counts = Counter(key for row in actual.values() if (key := content_identity(row)) is not None)

    def first_paths(rows, paths):
        result = {}
        for path in paths:
            key = content_identity(rows[path])
            if key is not None:
                result.setdefault(key, path)
        return result

    missing = first_paths(expected, changes["missing"])
    unexpected = first_paths(actual, changes["unexpected"])
    pairs, ambiguous = [], 0
    for key in missing.keys() & unexpected.keys():
        if before_counts[key] == after_counts[key] == 1:
            pairs.append({"missing_path": missing[key], "unexpected_path": unexpected[key], "bytes": key[0]})
        else:
            ambiguous += 1
    pairs.sort(key=lambda pair: (pair["missing_path"], pair["unexpected_path"]))
    return {"unique_pairs": len(pairs), "paired_bytes": sum(pair["bytes"] for pair in pairs),
            "ambiguous_content_groups": ambiguous, "pairs": pairs}


def portable_path_hints(expected, actual, changes):
    """Pair different exact paths that share the existing portable path key.

    Validated inventories reject case/Unicode-normalization collisions within
    each tree. Across trees, equivalent keys can help investigate restore name
    drift. The pairs are hints only; the exact-path comparison stays unchanged.
    No paths are resolved, content reread, or normalized keys disclosed.
    """
    unexpected_by_key = {portable(path): path for path in changes["unexpected"]}
    counts = {"same_record": 0, "different_file": 0, "different_kind": 0}
    pairs = []
    for missing in changes["missing"]:
        # Lookup only in the already validated candidate inventory.
        unexpected = unexpected_by_key.get(portable(missing))
        if unexpected is None:
            continue
        before, after = expected[missing], actual[unexpected]
        if before["kind"] != after["kind"]:
            comparison = "different_kind"
        elif before == after:
            comparison = "same_record"
        else:
            comparison = "different_file"
        counts[comparison] += 1
        pairs.append({"missing_path": missing, "unexpected_path": unexpected,
                      "comparison": comparison})
    pairs.sort(key=lambda pair: (pair["missing_path"], pair["unexpected_path"]))
    return {"total_pairs": len(pairs), "counts": counts, "pairs": pairs}


def byte_impact(expected, actual, changes):
    """Summarize logical file bytes from complete, validated inventories.

    Each changed path belongs to exactly one primary diff category. Directories
    and absent rows count as zero bytes; their descendant files are counted at
    their own paths. No file reads, names, digests or storage estimates are added.
    """
    def size(rows, path):
        row = rows.get(path)
        return row["size"] if row is not None and row["kind"] == "file" else 0

    by_category = {
        category: {
            "expected_file_bytes": sum(size(expected, path) for path in paths),
            "actual_file_bytes": sum(size(actual, path) for path in paths),
        } for category, paths in changes.items()
    }
    expected_bytes = sum(row["size"] for row in expected.values() if row["kind"] == "file")
    actual_bytes = sum(row["size"] for row in actual.values() if row["kind"] == "file")
    return {
        "expected_file_bytes": expected_bytes,
        "actual_file_bytes": actual_bytes,
        "net_file_bytes": actual_bytes - expected_bytes,
        "affected_expected_file_bytes": sum(row["expected_file_bytes"] for row in by_category.values()),
        "affected_actual_file_bytes": sum(row["actual_file_bytes"] for row in by_category.values()),
        "by_category": by_category,
    }


def subtree_impact(expected, actual, changes, *, limit=DEFAULT_SUBTREE_LIMIT, summary_only=False):
    """Group complete differences by the first exact relative path component.

    Compact accumulators hold the four primary counts, expected affected bytes
    and actual affected bytes. Each differing path is visited once, and a
    directory contributes no bytes beyond its independently counted children.
    Do not resolve path prefixes or open any files to produce this report.
    """
    if type(limit) is not int or not 1 <= limit <= MAX_SUBTREE_LIMIT:
        raise ValueError("subtree detail limit must be between 1 and 100")
    categories = ("missing", "unexpected", "changed", "type_changed")
    grouped = {}

    def size(rows, path):
        row = rows.get(path)
        return row["size"] if row is not None and row["kind"] == "file" else 0

    for index, category in enumerate(categories):
        for path in changes[category]:
            prefix = path.partition("/")[0]
            values = grouped.setdefault(prefix, [0, 0, 0, 0, 0, 0])
            values[index] += 1
            values[4] += size(expected, path)
            values[5] += size(actual, path)

    def rank(item):
        prefix, values = item
        # Larger affected expected bytes first; candidate bytes and counts
        # break ties. Exact prefix ordering makes output deterministic.
        return (-values[4], -values[5], -sum(values[:4]), prefix)

    listed = [] if summary_only else heapq.nsmallest(limit, grouped.items(), key=rank)
    result = {
        "total_groups": len(grouped),
        "affected_entries": sum(sum(values[:4]) for values in grouped.values()),
        "affected_expected_file_bytes": sum(values[4] for values in grouped.values()),
        "affected_actual_file_bytes": sum(values[5] for values in grouped.values()),
        "listed_groups": len(listed),
        "unlisted_groups": len(grouped) - len(listed),
    }
    if not summary_only:
        result["groups"] = [
            {"path_prefix": prefix, "counts": dict(zip(categories, values[:4])),
             "affected_entries": sum(values[:4]),
             "affected_expected_file_bytes": values[4],
             "affected_actual_file_bytes": values[5]} for prefix, values in listed
        ]
    return result


def match_coverage(expected, actual):
    """Report aggregate exact-record coverage against both inventory denominators.

    Files match only by exact path, kind, size and SHA-256; directories match
    by exact path and kind, not by whether their children match. No reads,
    names, content, hashes or estimates of recoverability enter the report.
    """
    sides = {"expected": expected, "actual": actual}
    report = {}
    for label, rows in sides.items():
        total = {"entries": len(rows), "files": 0, "directories": 0, "file_bytes": 0}
        matched = dict.fromkeys(total, 0)
        other = sides["actual" if label == "expected" else "expected"]
        for path, row in rows.items():
            kind = "files" if row["kind"] == "file" else "directories"
            size = row.get("size", 0)
            total[kind] += 1
            total["file_bytes"] += size
            if other.get(path) == row:
                matched["entries"] += 1
                matched[kind] += 1
                matched["file_bytes"] += size
        report[label] = {
            "total": total,
            "matched": matched,
            "unmatched": {key: total[key] - matched[key] for key in total},
        }
    return report


def content_coverage(expected, actual):
    """Multiset overlap of validated file size/digest identities, irrespective of path.

    Duplicate occurrences contribute at most the minimum multiplicity across
    both inventories. Logical byte totals do not imply recoverability or
    correct restore paths; no digest or filename is returned.
    """
    def occurrence_counts(rows):
        return Counter((row["size"], row["sha256"])
                       for row in rows.values() if row["kind"] == "file")

    left, right = occurrence_counts(expected), occurrence_counts(actual)
    shared = left & right
    def totals(counter):
        return {"files": sum(counter.values()),
                "file_bytes": sum(size * count for (size, _), count in counter.items())}
    matched = totals(shared)
    return {"matched": matched, "expected_only": totals(left - shared),
            "actual_only": totals(right - shared),
            "expected_total": totals(left), "actual_total": totals(right)}


def directory_sets_and_affected(expected, actual, changes):
    """Return both exact directory sets and the union of affected directory paths."""
    expected_dirs = {path for path, row in expected.items() if row["kind"] == "directory"}
    actual_dirs = {path for path, row in actual.items() if row["kind"] == "directory"}
    directories = expected_dirs | actual_dirs
    affected = set()
    for paths in changes.values():
        for path in paths:
            while path:
                if path in affected:
                    # Its ancestors were already marked by an earlier difference.
                    break
                if path in directories:
                    affected.add(path)
                path = path.rpartition("/")[0]
    return expected_dirs, actual_dirs, affected


def directory_coverage(expected, actual, changes):
    """Count whole recorded directory subtrees with exact path and record matches.

    A directory is intact only if both its own record and all descendants agree;
    any missing, unexpected, changed, or type-changed path affects its ancestors.
    No filenames, hashes, additional reads, or recoverability claims.
    """
    expected_dirs, actual_dirs, affected = directory_sets_and_affected(expected, actual, changes)
    report = {}
    for label, rows in (("expected", expected_dirs), ("actual", actual_dirs)):
        impacted = len(rows & affected)
        report[label] = {"directories": len(rows), "intact": len(rows) - impacted,
                         "affected": impacted}
    return report


def directory_change_profile(expected, actual, changes):
    """Partition each inventory's directories by exact path and descendant drift.

    Each recorded directory on each side contributes once. A missing/type-changed
    directory is classified at its own path and not counted again as a descendant
    mismatch; an otherwise matching directory with changed descendants belongs
    to descendant_only. This does not infer damage causes or recovery feasibility.
    """
    expected_dirs, actual_dirs, affected = directory_sets_and_affected(expected, actual, changes)
    report = {}
    for label, dirs, other in (("expected", expected_dirs, actual),
                               ("actual", actual_dirs, expected)):
        totals = dict.fromkeys(("absent_on_other_side", "different_kind_at_path",
                                "descendant_only", "intact"), 0)
        for path in dirs:
            opposing = other.get(path)
            if opposing is None:
                category = "absent_on_other_side"
            elif opposing["kind"] != "directory":
                category = "different_kind_at_path"
            elif path in affected:
                category = "descendant_only"
            else:
                category = "intact"
            totals[category] += 1
        report[label] = {"directories": len(dirs), **totals}
    return report


def file_change_profile(expected, actual, changes):
    """Describe size transitions of changed regular files at identical paths.

    The existing comparison already partitions records into primary categories.
    Only its changed category is considered. Each changed file contributes to
    exactly one size-transition bucket; no size-based cause is inferred.
    """
    fields = ("files", "expected_file_bytes", "actual_file_bytes")
    categories = ("same_size", "became_empty", "became_nonempty", "smaller", "larger")
    groups = {category: dict.fromkeys(fields, 0) for category in categories}
    for path in changes["changed"]:
        before, after = expected[path]["size"], actual[path]["size"]
        if before == after:
            category = "same_size"
        elif after == 0:
            category = "became_empty"
        elif before == 0:
            category = "became_nonempty"
        elif after < before:
            category = "smaller"
        else:
            category = "larger"
        row = groups[category]
        row["files"] += 1
        row["expected_file_bytes"] += before
        row["actual_file_bytes"] += after
    return {"changed_files": sum(row["files"] for row in groups.values()),
            "by_transition": groups}


def emit(doc):
    print(json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True))


def manifest_destination(root, output, replace):
    output = local_path(output).absolute()
    portable(output.name)
    parent = ordinary(output.parent)
    if not parent.is_dir():
        raise ValueError("output parent must be an existing directory")
    destination = parent / output.name
    if destination.is_relative_to(root.resolve()):
        raise ValueError("keep the manifest outside the backup tree")
    try:
        info = destination.lstat()
    except FileNotFoundError:
        return destination
    if linked(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("output is linked or not an ordinary file")
    if not replace:
        raise ValueError("output exists; use --replace to overwrite it")
    return destination


def write_manifest(root, output, data, *, replace=False):
    destination = manifest_destination(root, output, replace)
    fd, path = tempfile.mkstemp(prefix=".backup-integrity-", suffix=".tmp", dir=destination.parent)
    temp = Path(path)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        manifest_destination(root, destination, replace)
        if replace:
            os.replace(temp, destination)
        else:
            try:
                os.link(temp, destination)
            except FileExistsError:
                raise ValueError("output exists; use --replace to overwrite it") from None
            except OSError:
                raise ValueError("cannot publish without overwrite; check link support and output permissions") from None
    finally:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            print("backup-integrity: could not remove pending output in output directory", file=sys.stderr)


def main(argv=None):
    class QuietParser(argparse.ArgumentParser):
        def error(self, message):
            # argparse's default diagnostics may echo untrusted argument text.
            self.exit(2, "backup-integrity: invalid arguments; use --help\n")
    ap = QuietParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", allow_abbrev=False, help="write a manifest to stdout or to a file")
    create.add_argument("root")
    create.add_argument("-o", "--output", help="save a manifest outside the backup tree")
    create.add_argument("--replace", action="store_true", help="allow overwriting an ordinary output file")
    verify = sub.add_parser("verify", allow_abbrev=False, help="compare a tree with a trusted manifest")
    verify.add_argument("root")
    verify.add_argument("manifest")
    verify.add_argument("--format", choices=("json", "text"), default="text")
    verify.add_argument("--manifest-sha256", metavar="HEX",
                        help="require the independently stored SHA-256 of the exact baseline file")
    verify.add_argument("--summary-only", action="store_true",
                        help="report totals without listing backup paths")
    verify.add_argument("--content-matches", action="store_true",
                        help="report unique identical-content hints between missing and unexpected files")
    verify.add_argument("--byte-impact", action="store_true",
                        help="report logical file-byte totals by difference category")
    verify.add_argument("--portable-path-hints", action="store_true",
                        help="report exact path drift under portable case/Unicode comparison")
    verify.add_argument("--subtree-impact", action="store_true",
                        help="rank affected top-level path groups by logical byte impact")
    verify.add_argument("--subtree-limit", type=int, metavar="N",
                        help="list 1 to 100 ranked groups (default 10); requires --subtree-impact")
    verify.add_argument("--match-coverage", action="store_true",
                        help="report exact-match coverage against both inventory totals")
    verify.add_argument("--content-coverage", action="store_true",
                        help="report path-independent multiset content coverage without names or hashes")
    verify.add_argument("--directory-coverage", action="store_true",
                        help="count whole recorded directory subtrees that match exactly")
    verify.add_argument("--directory-change-profile", action="store_true",
                        help="classify directories by absence, kind change, descendant drift or exact subtree match")
    verify.add_argument("--file-change-profile", action="store_true",
                        help="profile size transitions of changed files at the same paths")
    compare_manifests = sub.add_parser("compare-manifests", allow_abbrev=False,
                                       help="compare two trusted manifest files without reading either backup tree")
    compare_manifests.add_argument("baseline")
    compare_manifests.add_argument("candidate")
    compare_manifests.add_argument("--format", choices=("json", "text"), default="text")
    compare_manifests.add_argument("--summary-only", action="store_true",
                                   help="report totals without listing backup paths")
    compare_manifests.add_argument("--baseline-sha256", metavar="HEX",
                                   help="require the independently stored SHA-256 of the baseline file")
    compare_manifests.add_argument("--candidate-sha256", metavar="HEX",
                                   help="require the independently stored SHA-256 of the candidate file")
    compare_manifests.add_argument("--content-matches", action="store_true",
                                   help="report identical-content hints from recorded manifest digests")
    compare_manifests.add_argument("--byte-impact", action="store_true",
                                   help="report logical file-byte totals from recorded inventories")
    compare_manifests.add_argument("--portable-path-hints", action="store_true",
                                   help="report portable path hints from recorded inventories")
    compare_manifests.add_argument("--subtree-impact", action="store_true",
                                   help="rank affected path groups from recorded inventories")
    compare_manifests.add_argument("--subtree-limit", type=int, metavar="N",
                                   help="list 1 to 100 ranked groups (default 10); requires --subtree-impact")
    compare_manifests.add_argument("--match-coverage", action="store_true",
                                   help="report exact-match coverage from recorded inventories")
    compare_manifests.add_argument("--content-coverage", action="store_true",
                                   help="report recorded path-independent content overlap")
    compare_manifests.add_argument("--directory-coverage", action="store_true",
                                   help="count exact whole-directory coverage from recorded inventories")
    compare_manifests.add_argument("--directory-change-profile", action="store_true",
                                   help="classify recorded directory drift by exact path and descendants")
    compare_manifests.add_argument("--file-change-profile", action="store_true",
                                   help="profile changed file size transitions from recorded inventories")
    inspect = sub.add_parser("inspect-manifest", allow_abbrev=False,
                             help="validate a saved manifest and report its exact-byte SHA-256 and totals")
    inspect.add_argument("manifest")
    inspect.add_argument("--format", choices=("json", "text"), default="text")
    inspect.add_argument("--manifest-sha256", metavar="HEX",
                         help="require an independently stored manifest SHA-256")
    args = ap.parse_args(argv)
    try:
        # Validate every explicit path's spelling before accessing any of them,
        # including output/baseline paths that would otherwise be opened later.
        for field in ("root", "output", "manifest", "baseline", "candidate"):
            value = getattr(args, field, None)
            if value is not None:
                setattr(args, field, local_path(value))
        if args.command == "create":
            root = ordinary(args.root)
            if args.replace and args.output is None:
                raise ValueError("--replace requires --output")
            if args.output is not None:
                manifest_destination(root, args.output, args.replace)
            payload = json.dumps({"schema": SCHEMA, "entries": snapshot(root)}, sort_keys=True, indent=2, ensure_ascii=True)
            if len(payload) + 1 > MAX_MANIFEST:
                raise ValueError("serialized manifest exceeds byte limit")
            if args.output is None:
                print(payload)
            else:
                write_manifest(root, args.output, (payload + "\n").encode("ascii"), replace=args.replace)
            return 0
        if args.command == "inspect-manifest":
            report = inspect_manifest(args.manifest, args.manifest_sha256)
            if args.format == "json":
                emit(report)
            else:
                print("VALID")
                for key, value in report.items():
                    if key != "status":
                        print(f"{key}: {value}")
            return 0
        if args.subtree_limit is not None:
            if not args.subtree_impact:
                raise ValueError("--subtree-limit requires --subtree-impact")
            if not 1 <= args.subtree_limit <= MAX_SUBTREE_LIMIT:
                raise ValueError("subtree detail limit must be between 1 and 100")
        if args.command == "compare-manifests":
            before = load_manifest(args.baseline, args.baseline_sha256)
            after = load_manifest(args.candidate, args.candidate_sha256)
        else:
            root = ordinary(args.root)
            baseline = ordinary(args.manifest)
            if baseline.resolve().is_relative_to(root.resolve()):
                raise ValueError("keep the manifest outside the backup tree")
            before, after = load_manifest(baseline, args.manifest_sha256), snapshot(root)
        changes = compare(before, after)
        counts = {key: len(value) for key, value in changes.items()}
        clean = not any(counts.values())
        hints = content_matches(before, after, changes) if args.content_matches else None
        impact = byte_impact(before, after, changes) if args.byte_impact else None
        portable_hints = portable_path_hints(before, after, changes) if args.portable_path_hints else None
        subtree = subtree_impact(
            before, after, changes,
            limit=args.subtree_limit if args.subtree_limit is not None else DEFAULT_SUBTREE_LIMIT,
            summary_only=args.summary_only,
        ) if args.subtree_impact else None
        coverage = match_coverage(before, after) if args.match_coverage else None
        content = content_coverage(before, after) if args.content_coverage else None
        profile = file_change_profile(before, after, changes) if args.file_change_profile else None
        directories = directory_coverage(before, after, changes) if args.directory_coverage else None
        directory_profile = directory_change_profile(
            before, after, changes) if args.directory_change_profile else None
        if portable_hints is not None and args.summary_only:
            del portable_hints["pairs"]
        if hints is not None and args.summary_only:
            del hints["pairs"]
        if args.format == "json":
            report = {"status": "match" if clean else "different", "counts": counts,
                      "expected_entries": len(before), "actual_entries": len(after)}
            if not args.summary_only:
                report["changes"] = changes
            if hints is not None:
                report["content_matches"] = hints
            if impact is not None:
                report["byte_impact"] = impact
            if portable_hints is not None:
                report["portable_path_hints"] = portable_hints
            if subtree is not None:
                report["subtree_impact"] = subtree
            if coverage is not None:
                report["match_coverage"] = coverage
            if content is not None:
                report["content_coverage"] = content
            if profile is not None:
                report["file_change_profile"] = profile
            if directories is not None:
                report["directory_coverage"] = directories
            if directory_profile is not None:
                report["directory_change_profile"] = directory_profile
            emit(report)
        else:
            print("MATCH" if clean else "DIFFERENT")
            if args.summary_only:
                print(f"expected_entries: {len(before)}")
                print(f"actual_entries: {len(after)}")
                for key, count in counts.items():
                    print(f"{key}: {count}")
            else:
                for key, paths in changes.items():
                    for path in paths:
                        print(f"{key}: {ascii(path)}")
            if hints is not None:
                print(f"content_matches_unique_pairs: {hints['unique_pairs']}")
                print(f"content_matches_paired_bytes: {hints['paired_bytes']}")
                print(f"content_matches_ambiguous_groups: {hints['ambiguous_content_groups']}")
                for pair in hints.get("pairs", ()):
                    print(f"content_match: {ascii(pair['missing_path'])} -> "
                          f"{ascii(pair['unexpected_path'])} ({pair['bytes']} bytes)")
            if impact is not None:
                for key, value in impact.items():
                    if key != "by_category":
                        print(f"byte_impact_{key}: {value}")
                for category, values in impact["by_category"].items():
                    for key, value in values.items():
                        print(f"byte_impact_{category}_{key}: {value}")
            if portable_hints is not None:
                print(f"portable_path_hints_total_pairs: {portable_hints['total_pairs']}")
                for key, count in portable_hints["counts"].items():
                    print(f"portable_path_hints_{key}: {count}")
                for pair in portable_hints.get("pairs", ()):
                    print(f"portable_path_hint: {ascii(pair['missing_path'])} -> "
                          f"{ascii(pair['unexpected_path'])} ({pair['comparison']})")
            if subtree is not None:
                for key, value in subtree.items():
                    if key != "groups":
                        print(f"subtree_impact_{key}: {value}")
                for group in subtree.get("groups", ()):
                    counts_text = ", ".join(f"{key}={value}" for key, value in group["counts"].items())
                    print(f"subtree_group: {ascii(group['path_prefix'])} "
                          f"(entries={group['affected_entries']}, "
                          f"expected_bytes={group['affected_expected_file_bytes']}, "
                          f"actual_bytes={group['affected_actual_file_bytes']}; {counts_text})")
            if coverage is not None:
                for side, groups in coverage.items():
                    for group, totals in groups.items():
                        for key, value in totals.items():
                            print(f"match_coverage_{side}_{group}_{key}: {value}")
            if content is not None:
                for group, totals in content.items():
                    for key, value in totals.items():
                        print(f"content_coverage_{group}_{key}: {value}")
            if directories is not None:
                for side, totals in directories.items():
                    for key, value in totals.items():
                        print(f"directory_coverage_{side}_{key}: {value}")
            if directory_profile is not None:
                for side, totals in directory_profile.items():
                    for key, value in totals.items():
                        print(f"directory_change_profile_{side}_{key}: {value}")
            if profile is not None:
                print(f"file_change_profile_changed_files: {profile['changed_files']}")
                for category, totals in profile["by_transition"].items():
                    for key, value in totals.items():
                        print(f"file_change_profile_{category}_{key}: {value}")
        return 0 if clean else 1
    except (OSError, ValueError, RecursionError) as err:
        reason = "filesystem input unavailable or unreadable" if isinstance(err, OSError) else str(err)
        if getattr(args, "format", "") == "json":
            emit({"status": "incomplete", "reason": reason})
        else:
            print(f"backup-integrity: incomplete: {ascii(reason)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
