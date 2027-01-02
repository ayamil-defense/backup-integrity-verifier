import contextlib
import io
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import backup_integrity as app


class BackupIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / "backup"
        self.root.mkdir()
        self.manifest = self.base / "baseline.json"

    def run_cli(self, *arguments):
        return subprocess.run([sys.executable, str(Path(app.__file__).resolve()), *map(str, arguments)],
                              capture_output=True, text=True, check=False)

    def create(self):
        p = self.run_cli("create", self.root)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.manifest.write_text(p.stdout, encoding="ascii")
        return p

    def verify(self):
        result = self.run_cli("verify", self.root, self.manifest, "--format", "json")
        return result.returncode, json.loads(result.stdout)

    def test_explicit_network_uri_device_and_drive_relative_paths_rejected(self):
        # Pure lexical checks only: no network filesystem access.
        rejected = ("//fixture.invalid/share/manifest.json",
                    r"\\fixture.invalid\share\manifest.json",
                    r"\\?\C:\fixture.json",
                    r"\\.\fixture",
                    "https://fixture.invalid/manifest.json",
                    "file:///fixture.json",
                    "https:/fixture.invalid/manifest.json",
                    "C:fixture.json", "", "fixture\x00.json")
        for raw in rejected:
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "expected a local ordinary path"):
                app.local_path(raw)
        self.assertEqual(app.local_path("fixture.json"), Path("fixture.json"))
        self.assertEqual(app.local_path(self.root), self.root)
        if os.name == "nt":
            for raw in (r"C:\fixture.json:stream", "/fixture.json", r"\fixture.json"):
                with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "expected a local ordinary path"):
                    app.local_path(raw)

    def test_invalid_secondary_path_refused_before_any_filesystem_io(self):
        raw = "//fixture.invalid/share/FIXTURE_CANARY.json"
        commands = [
            ["create", str(self.root), "--output", raw],
            ["verify", str(self.root), raw, "--format", "json", "--directory-change-profile"],
            ["compare-manifests", str(self.manifest), raw, "--format", "json", "--directory-change-profile"],
            ["inspect-manifest", raw, "--format", "json"],
        ]
        for argv in commands:
            out, err = io.StringIO(),io.StringIO()
            with self.subTest(command=argv[0]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                 patch.object(app, "ordinary") as ordinary, patch.object(app, "snapshot") as snap, \
                 patch.object(app, "read_regular") as read, patch.object(app, "write_manifest") as write:
                self.assertEqual(app.main(argv),2)
                ordinary.assert_not_called()
                snap.assert_not_called()
                read.assert_not_called()
                write.assert_not_called()
            self.assertNotIn("CANARY",out.getvalue()+err.getvalue())
            if "--format" in argv:
                self.assertEqual(json.loads(out.getvalue()),{"status":"incomplete","reason":"expected a local ordinary path"})
            else:
                self.assertEqual(out.getvalue(),"")
                self.assertIn("expected a local ordinary path",err.getvalue())

    def test_ordinary_preflight_rejects_even_normalized_uri_path(self):
        for path in (Path("https://fixture.invalid/test"), Path("file:///fixture/test")):
            with self.subTest(path=path), patch.object(Path,"lstat") as metadata:
                with self.assertRaisesRegex(ValueError,"expected a local ordinary path"):
                    app.ordinary(path)
                metadata.assert_not_called()

    def test_parent_components_refused_before_other_argument_io(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out),patch.object(app,"ordinary") as ordinary:
            code=app.main(["compare-manifests",str(self.manifest),
                           str(self.base/".."/"FIXTURE_CANARY.json"),"--format","json"])
        self.assertEqual(code,2)
        ordinary.assert_not_called()
        self.assertEqual(json.loads(out.getvalue()),{"status":"incomplete","reason":"parent path components are not supported"})

    def test_invalid_cli_diagnostics_and_abbreviation_are_quiet(self):
        for argv in (["FIXTURE_CANARY"],["create",str(self.root),"--FIXTURE_CANARY"],
                     ["verify",str(self.root),str(self.manifest),"--format","FIXTURE_CANARY"],
                     ["verify",str(self.root),str(self.manifest),"--summary"]):
            with self.subTest(argv=argv),patch.object(app,"ordinary") as ordinary, \
                 contextlib.redirect_stderr(io.StringIO()) as err,contextlib.redirect_stdout(io.StringIO()) as out:
                with self.assertRaises(SystemExit) as ex:
                    app.main(argv)
                self.assertEqual(ex.exception.code,2)
                ordinary.assert_not_called()
                self.assertEqual(out.getvalue(),"")
                self.assertEqual(err.getvalue(),"backup-integrity: invalid arguments; use --help\n")

    def test_directory_change_profile_partition_live_and_reconcile(self):
        for name in ("intact/nested","lost/deep","swap","same/deep","container"):
            (self.root/name).mkdir(parents=True)
        (self.root/"same/deep/file").write_bytes(b"before")
        (self.root/"swap_in").write_bytes(b"before")
        self.create()
        (self.root/"lost/deep").rmdir()
        (self.root/"lost").rmdir()
        (self.root/"swap").rmdir()
        (self.root/"swap").write_bytes(b"after")
        (self.root/"swap_in").unlink()
        (self.root/"swap_in/new").mkdir(parents=True)
        (self.root/"container/new").mkdir()
        (self.root/"same/deep/file").write_bytes(b"after")
        p = self.run_cli("verify",self.root,self.manifest,"--directory-change-profile",
                         "--directory-coverage","--summary-only","--format","json")
        self.assertEqual(p.returncode,1,p.stderr)
        result=json.loads(p.stdout)
        expected={"directories":8,"absent_on_other_side":2,"different_kind_at_path":1,
                  "descendant_only":3,"intact":2}
        self.assertEqual(result["directory_change_profile"],{"expected":expected,"actual":expected})
        for side,profile in result["directory_change_profile"].items():
            self.assertEqual(profile["directories"],sum(v for k,v in profile.items() if k!="directories"))
            self.assertEqual(result["directory_coverage"][side]["affected"],profile["directories"]-profile["intact"])
        for canary in ("swap_in","container/new","same/deep","sha256"):
            self.assertNotIn(canary,p.stdout)
        self.assertEqual(result["counts"]["changed"],1)
        text=self.run_cli("verify",self.root,self.manifest,"--summary-only","--directory-change-profile")
        self.assertEqual(text.returncode,1,text.stderr)
        self.assertIn("directory_change_profile_expected_descendant_only: 3",text.stdout)
        self.assertNotIn("swap_in",text.stdout)

    def test_directory_change_profile_nested_missing_is_not_double_counted(self):
        dirs = {"kind":"directory"}
        expected = {"root":dirs,"root/sub":dirs,"root/sub/child":dirs,
                    "root/sub/child/file":{"kind":"file","size":1,"sha256":"0"*64}}
        actual = {"root":dirs}
        changes=app.compare(expected,actual)
        result=app.directory_change_profile(expected,actual,changes)
        self.assertEqual(result["expected"],{"directories":3,"absent_on_other_side":2,
            "different_kind_at_path":0,"descendant_only":1,"intact":0})
        self.assertEqual(result["actual"],{"directories":1,"absent_on_other_side":0,
            "different_kind_at_path":0,"descendant_only":1,"intact":0})

    def test_directory_change_profile_historical_pins_no_tree_reads(self):
        (self.root/"FIXTURE_CANARY").mkdir()
        self.create()
        (self.root/"FIXTURE_CANARY"/"file").write_bytes(b"new")
        candidate=self.base/"candidate.json"
        self.assertEqual(self.run_cli("create",self.root,"--output",candidate).returncode,0)
        pin=lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        args=["compare-manifests",str(self.manifest),str(candidate),"--summary-only","--format","json",
              "--directory-change-profile","--baseline-sha256",pin(self.manifest),
              "--candidate-sha256",pin(candidate)]
        out=io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(app,"snapshot") as scanner, \
             patch.object(app,"read_regular",wraps=app.read_regular) as reader:
            self.assertEqual(app.main(args),1)
            scanner.assert_not_called()
            self.assertEqual(reader.call_count,2)
        data=json.loads(out.getvalue())
        for side in ("expected","actual"):
            self.assertEqual(data["directory_change_profile"][side]["descendant_only"],1)
        self.assertNotIn("CANARY",out.getvalue())
        args[-1]="0"*64
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(app.main(args),2)
        self.assertEqual(json.loads(out.getvalue())["status"],"incomplete")
        self.assertNotIn("directory_change_profile",json.loads(out.getvalue()))

    def test_directory_change_profile_clean_empty_and_default_unchanged(self):
        self.create()
        p=self.run_cli("verify",self.root,self.manifest,"--directory-change-profile","--format","json")
        self.assertEqual(p.returncode,0,p.stderr)
        zero={"directories":0,"absent_on_other_side":0,"different_kind_at_path":0,"descendant_only":0,"intact":0}
        self.assertEqual(json.loads(p.stdout)["directory_change_profile"],{"expected":zero,"actual":zero})
        self.assertNotIn("directory_change_profile",self.verify()[1])
        self.manifest.write_text("invalid")
        p=self.run_cli("verify",self.root,self.manifest,"--directory-change-profile","--format","json")
        self.assertEqual(p.returncode,2)
        self.assertNotIn("directory_change_profile",json.loads(p.stdout))

    def test_directory_change_profile_many_dirs_matches_naive_partition(self):
        dirrow={"kind":"directory"}
        file_a={"kind":"file","size":1,"sha256":"1"*64}
        file_b={"kind":"file","size":2,"sha256":"2"*64}
        expected,actual={},{}
        for i in range(240):
            prefix=f"folder{i}/child"
            root=prefix.partition("/")[0]
            expected[root]=dirrow
            expected[prefix]=dirrow
            expected[prefix+"/file"]=file_a
            case=i%4
            if case==1:
                continue
            actual[root]=dirrow
            if case==2:
                actual[prefix]=file_b
            else:
                actual[prefix]=dirrow
                actual[prefix+"/file"]=file_b if case==3 else file_a
        changes=app.compare(expected,actual)
        categories=app.directory_change_profile(expected,actual,changes)
        changed_paths=[p for rows in changes.values() for p in rows]
        for side,left,right in (("expected",expected,actual),("actual",actual,expected)):
            result=dict.fromkeys(("directories","absent_on_other_side","different_kind_at_path","descendant_only","intact"),0)
            for path,row in left.items():
                if row["kind"]!="directory":continue
                result["directories"]+=1
                if path not in right:result["absent_on_other_side"]+=1
                elif right[path]["kind"]!="directory":result["different_kind_at_path"]+=1
                elif any(p.startswith(path+"/") for p in changed_paths):result["descendant_only"]+=1
                else:result["intact"]+=1
            self.assertEqual(categories[side],result)

    def test_directory_coverage_exact_subtrees_both_sides(self):
        for name in ("affected/nested", "intact", "missing", "typechange", "parent"):
            (self.root / name).mkdir(parents=True, exist_ok=True)
        (self.root / "affected/nested/file").write_bytes(b"before")
        (self.root / "intact/file").write_bytes(b"stable")
        self.create()
        (self.root / "affected/nested/file").write_bytes(b"after")
        (self.root / "missing").rmdir()
        (self.root / "typechange").rmdir()
        (self.root / "typechange").write_bytes(b"replacement")
        (self.root / "parent/unexpected").mkdir()
        p = self.run_cli("verify", self.root, self.manifest, "--directory-coverage",
                         "--summary-only", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        report = json.loads(p.stdout)
        self.assertEqual(report["directory_coverage"], {
            "expected":{"directories":6,"intact":1,"affected":5},
            "actual":{"directories":5,"intact":1,"affected":4}})
        self.assertNotIn("unexpected/", p.stdout)
        self.assertNotIn("typechange", p.stdout)
        self.assertNotIn("sha256", p.stdout)
        self.assertEqual(report["counts"]["changed"],1)

    def test_directory_coverage_saved_manifests_and_no_additional_reads(self):
        (self.root / "stable").mkdir()
        self.create()
        second = self.base / "candidate.json"
        self.assertEqual(self.run_cli("create", self.root, "--output", second).returncode,0)
        # Both saved inventories remain usable even after the selected tree changes.
        (self.root / "stable").rmdir()
        p = self.run_cli("compare-manifests", self.manifest, second,
                         "--directory-coverage", "--summary-only", "--format", "json")
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(json.loads(p.stdout)["directory_coverage"], {
            "expected":{"directories":1,"intact":1,"affected":0},
            "actual":{"directories":1,"intact":1,"affected":0}})
        p = self.run_cli("compare-manifests", self.manifest, second, "--directory-coverage")
        self.assertIn("directory_coverage_expected_intact: 1",p.stdout)

    def test_directory_coverage_empty_root_default_and_incomplete(self):
        self.create()
        p = self.run_cli("verify", self.root, self.manifest, "--directory-coverage", "--format", "json")
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(json.loads(p.stdout)["directory_coverage"]["expected"],
                         {"directories":0,"intact":0,"affected":0})
        self.assertNotIn("directory_coverage",self.verify()[1])
        self.manifest.write_text("not-json")
        p = self.run_cli("verify", self.root, self.manifest, "--directory-coverage", "--format", "json")
        self.assertEqual(p.returncode,2)
        self.assertNotIn("directory_coverage",json.loads(p.stdout))

    def test_content_coverage_duplicate_multiplicity_and_rename(self):
        for name, data in {"a": b"same", "b": b"same", "empty": b"", "lost": b"abc"}.items():
            (self.root / name).write_bytes(data)
        self.create()
        (self.root / "a").rename(self.root / "renamed")
        (self.root / "b").unlink()
        (self.root / "lost").write_bytes(b"new")
        p = self.run_cli("verify", self.root, self.manifest, "--content-coverage",
                         "--summary-only", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        result = json.loads(p.stdout)
        self.assertEqual(result["content_coverage"], {
            "matched": {"files": 2, "file_bytes": 4},
            "expected_only": {"files": 2, "file_bytes": 7},
            "actual_only": {"files": 1, "file_bytes": 3},
            "expected_total": {"files": 4, "file_bytes": 11},
            "actual_total": {"files": 3, "file_bytes": 7}})
        self.assertNotIn("renamed", p.stdout)
        self.assertNotIn("sha256", p.stdout)

    def test_content_coverage_saved_manifests_preserves_primary_exit(self):
        (self.root / "old").write_bytes(b"abcd")
        self.create()
        (self.root / "old").rename(self.root / "new")
        second = self.base / "candidate.json"
        candidate = self.run_cli("create", self.root, "--output", second)
        self.assertEqual(candidate.returncode, 0, candidate.stderr)
        p = self.run_cli("compare-manifests", self.manifest, second,
                         "--summary-only", "--content-coverage", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        r = json.loads(p.stdout)
        self.assertEqual(r["counts"]["missing"], 1)
        self.assertEqual(r["counts"]["unexpected"], 1)
        self.assertEqual(r["content_coverage"]["matched"], {"files": 1, "file_bytes": 4})
        self.assertEqual(r["content_coverage"]["expected_only"]["files"], 0)
        p = self.run_cli("compare-manifests", self.manifest, second, "--content-coverage")
        self.assertIn("content_coverage_matched_files: 1", p.stdout)

    def test_content_coverage_default_empty_and_invalid(self):
        self.create()
        p = self.run_cli("verify", self.root, self.manifest, "--format", "json")
        self.assertNotIn("content_coverage", json.loads(p.stdout))
        p = self.run_cli("verify", self.root, self.manifest, "--content-coverage", "--format", "json")
        self.assertEqual(p.returncode, 0)
        self.assertTrue(all(t == {"files": 0, "file_bytes": 0}
                            for t in json.loads(p.stdout)["content_coverage"].values()))
        self.manifest.write_text("invalid")
        p = self.run_cli("verify", self.root, self.manifest, "--content-coverage", "--format", "json")
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("content_coverage", json.loads(p.stdout))

    def test_file_change_profile_live_all_transitions(self):
        files = {"Same": b"old", "Empty": b"old!", "Filled": b"",
                 "Shorter": b"12345", "Longer": b"x", "Keep": b"keep",
                 "Missing": b"lost", "Swap": b"file"}
        for name, data in files.items():
            (self.root / name).write_bytes(data)
        self.create()
        changed = {"Same": b"new", "Empty": b"", "Filled": b"abc",
                   "Shorter": b"12", "Longer": b"123456"}
        for name, data in changed.items():
            (self.root / name).write_bytes(data)
        (self.root / "Missing").unlink()
        (self.root / "Swap").unlink()
        (self.root / "Swap").mkdir()
        (self.root / "Unexpected").write_bytes(b"new!")
        p = self.run_cli("verify", self.root, self.manifest, "--file-change-profile",
                         "--byte-impact", "--match-coverage", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["counts"], {"missing": 1, "unexpected": 1,
                                         "changed": 5, "type_changed": 1})
        profile = doc["file_change_profile"]
        self.assertEqual(profile["changed_files"], 5)
        def row(expected, actual):
            return {"files": 1, "expected_file_bytes": expected, "actual_file_bytes": actual}
        self.assertEqual(profile["by_transition"], {
            "same_size": row(3, 3), "became_empty": row(4, 0),
            "became_nonempty": row(0, 3), "smaller": row(5, 2), "larger": row(1, 6)})
        for side in ("expected", "actual"):
            key = f"{side}_file_bytes"
            self.assertEqual(sum(v[key] for v in profile["by_transition"].values()),
                             doc["byte_impact"]["by_category"]["changed"][key])

    def test_file_change_profile_clean_and_default(self):
        (self.root / "file").write_bytes(b"abc")
        self.create()
        plain = self.run_cli("verify", self.root, self.manifest, "--format", "json")
        enhanced = self.run_cli("verify", self.root, self.manifest,
                                "--file-change-profile", "--format", "json")
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertEqual(enhanced.returncode, 0, enhanced.stderr)
        result = json.loads(enhanced.stdout)
        profile = result.pop("file_change_profile")
        self.assertEqual(result, json.loads(plain.stdout))
        self.assertEqual(profile["changed_files"], 0)
        self.assertEqual(set(profile["by_transition"]), {
            "same_size", "became_empty", "became_nonempty", "smaller", "larger"})
        self.assertTrue(all(value == 0 for row in profile["by_transition"].values()
                            for value in row.values()))

    def test_file_change_profile_nonchanged_drift_not_counted(self):
        (self.root / "old").write_bytes(b"abc")
        (self.root / "switch").mkdir()
        self.create()
        (self.root / "old").rename(self.root / "new")
        (self.root / "switch").rmdir()
        (self.root / "switch").touch()
        p = self.run_cli("verify", self.root, self.manifest, "--content-matches",
                         "--file-change-profile", "--format", "json")
        self.assertEqual(p.returncode, 1)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["content_matches"]["unique_pairs"], 1)
        self.assertEqual(doc["file_change_profile"]["changed_files"], 0)
        self.assertEqual(doc["counts"], {"missing": 1, "unexpected": 1,
                                         "changed": 0, "type_changed": 1})

    def test_file_change_profile_historical_pinned_and_private(self):
        (self.root / "PrivateName").write_bytes(b"secret")
        self.create()
        candidate = self.base / "candidate.json"
        (self.root / "PrivateName").write_bytes(b"")
        self.assertEqual(self.run_cli("create", self.root, "-o", candidate).returncode, 0)
        (self.root / "PrivateName").unlink()
        self.root.rmdir()
        data = (self.manifest.read_bytes(), candidate.read_bytes())
        for fmt in ("text", "json"):
            with self.subTest(fmt=fmt):
                p = self.run_cli("compare-manifests", self.manifest, candidate,
                                 "--file-change-profile", "--summary-only",
                                 "--format", fmt,
                                 "--baseline-sha256", hashlib.sha256(data[0]).hexdigest(),
                                 "--candidate-sha256", hashlib.sha256(data[1]).hexdigest())
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertNotIn("PrivateName", p.stdout + p.stderr)
                self.assertNotIn(hashlib.sha256(b"secret").hexdigest(), p.stdout)
                if fmt == "text":
                    self.assertIn("file_change_profile_changed_files: 1", p.stdout)
                    self.assertIn("file_change_profile_became_empty_expected_file_bytes: 6", p.stdout)
                else:
                    doc = json.loads(p.stdout)
                    self.assertNotIn("changes", doc)
                    self.assertEqual(doc["file_change_profile"]["by_transition"]["became_empty"],
                                     {"files": 1, "expected_file_bytes": 6, "actual_file_bytes": 0})
        self.assertEqual((self.manifest.read_bytes(), candidate.read_bytes()), data)

    def test_file_change_profile_incomplete_has_no_partial_metrics(self):
        self.create()
        for argv in (("verify", self.root / "missing", self.manifest),
                     ("verify", self.root, self.manifest, "--manifest-sha256", "0" * 64),
                     ("compare-manifests", self.manifest, self.base / "missing.json")):
            with self.subTest(argv=argv):
                p = self.run_cli(*argv, "--file-change-profile", "--format", "json")
                self.assertEqual(p.returncode, 2, p.stderr)
                doc = json.loads(p.stdout)
                self.assertEqual(doc["status"], "incomplete")
                self.assertNotIn("file_change_profile", doc)

    def test_file_change_profile_counts_all_changed_files(self):
        before = {f"file-{n}": {"kind": "file", "size": n, "sha256": "a" * 64}
                  for n in range(1, 1001)}
        after = {path: {"kind": "file", "size": row["size"] * 2, "sha256": "b" * 64}
                 for path, row in before.items()}
        profile = app.file_change_profile(before, after, app.compare(before, after))
        self.assertEqual(profile["changed_files"], 1000)
        self.assertEqual(profile["by_transition"]["larger"],
                         {"files": 1000, "expected_file_bytes": 500500,
                          "actual_file_bytes": 1001000})

    def test_match_coverage_live_mixed_types_and_bytes(self):
        folder = self.root / "Folder"
        folder.mkdir()
        (folder / "empty").touch()
        (folder / "keep").write_bytes(b"abc")
        (self.root / "gone").write_bytes(b"xy")
        (self.root / "changed").write_bytes(b"old!")
        swap = self.root / "swap"
        swap.mkdir()
        (swap / "child").write_bytes(b"x")
        self.create()
        (self.root / "gone").unlink()
        (self.root / "changed").write_bytes(b"new!!")
        (swap / "child").unlink()
        swap.rmdir()
        swap.write_bytes(b"123456")
        (self.root / "new").mkdir()
        (self.root / "new" / "child").write_bytes(b"1234567")
        p = self.run_cli("verify", self.root, self.manifest,
                         "--match-coverage", "--byte-impact", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["counts"], {"missing": 2, "unexpected": 2,
                                         "changed": 1, "type_changed": 1})
        coverage = doc["match_coverage"]
        matched = {"entries": 3, "files": 2, "directories": 1, "file_bytes": 3}
        self.assertEqual(coverage, {
            "expected": {"total": {"entries": 7, "files": 5, "directories": 2, "file_bytes": 10},
                         "matched": matched,
                         "unmatched": {"entries": 4, "files": 3, "directories": 1, "file_bytes": 7}},
            "actual": {"total": {"entries": 7, "files": 5, "directories": 2, "file_bytes": 21},
                       "matched": matched,
                       "unmatched": {"entries": 4, "files": 3, "directories": 1, "file_bytes": 18}}})
        for side in ("expected", "actual"):
            self.assertEqual(coverage[side]["unmatched"]["file_bytes"],
                             doc["byte_impact"][f"affected_{side}_file_bytes"])

    def test_match_coverage_empty_and_default_unchanged(self):
        self.create()
        result = self.run_cli("verify", self.root, self.manifest, "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads(result.stdout)
        self.assertNotIn("match_coverage", doc)
        result = self.run_cli("verify", self.root, self.manifest,
                              "--match-coverage", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        coverage = json.loads(result.stdout).pop("match_coverage")
        zero = dict.fromkeys(("entries", "files", "directories", "file_bytes"), 0)
        side = dict.fromkeys(("total", "matched", "unmatched"), zero)
        self.assertEqual(coverage, {"expected": side, "actual": side})
        result_doc = json.loads(result.stdout)
        del result_doc["match_coverage"]
        self.assertEqual(result_doc, doc)

    def test_match_coverage_zero_byte_and_asymmetric_denominators(self):
        (self.root / "kept").touch()
        (self.root / "removed").touch()
        self.create()
        (self.root / "removed").unlink()
        p = self.run_cli("verify", self.root, self.manifest,
                         "--match-coverage", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        coverage = json.loads(p.stdout)["match_coverage"]
        self.assertEqual(coverage["expected"]["total"]["entries"], 2)
        self.assertEqual(coverage["expected"]["unmatched"]["files"], 1)
        self.assertEqual(coverage["actual"]["total"]["entries"], 1)
        self.assertEqual(coverage["actual"]["unmatched"]["entries"], 0)
        self.assertEqual(coverage["expected"]["unmatched"]["file_bytes"], 0)

    def test_match_coverage_historical_pinned_summary_privacy(self):
        (self.root / "Private").mkdir()
        (self.root / "Private" / "secret").write_bytes(b"old")
        self.create()
        candidate = self.base / "after.json"
        (self.root / "Private" / "secret").write_bytes(b"new!")
        self.assertEqual(self.run_cli("create", self.root, "-o", candidate).returncode, 0)
        (self.root / "Private" / "secret").unlink()
        (self.root / "Private").rmdir()
        self.root.rmdir()
        original = (self.manifest.read_bytes(), candidate.read_bytes())
        for fmt in ("text", "json"):
            with self.subTest(fmt=fmt):
                p = self.run_cli("compare-manifests", self.manifest, candidate,
                                 "--match-coverage", "--summary-only", "--byte-impact",
                                 "--format", fmt,
                                 "--baseline-sha256", hashlib.sha256(original[0]).hexdigest(),
                                 "--candidate-sha256", hashlib.sha256(original[1]).hexdigest())
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertNotIn("Private", p.stdout)
                self.assertNotIn("secret", p.stdout)
                self.assertNotIn(hashlib.sha256(b"old").hexdigest(), p.stdout)
                if fmt == "json":
                    doc = json.loads(p.stdout)
                    self.assertNotIn("changes", doc)
                    self.assertEqual(doc["match_coverage"]["expected"]["matched"]["directories"], 1)
                    self.assertEqual(doc["match_coverage"]["actual"]["unmatched"]["file_bytes"], 4)
                else:
                    self.assertIn("match_coverage_expected_matched_directories: 1", p.stdout)
                    self.assertIn("match_coverage_actual_unmatched_file_bytes: 4", p.stdout)
        self.assertEqual((self.manifest.read_bytes(), candidate.read_bytes()), original)

    def test_match_coverage_incomplete_has_no_partial_metrics(self):
        self.create()
        for argv in (("verify", self.root / "missing", self.manifest),
                     ("verify", self.root, self.manifest, "--manifest-sha256", "0" * 64),
                     ("compare-manifests", self.manifest, self.base / "missing.json")):
            with self.subTest(argv=argv):
                p = self.run_cli(*argv, "--match-coverage", "--format", "json")
                self.assertEqual(p.returncode, 2, p.stderr)
                doc = json.loads(p.stdout)
                self.assertEqual(doc["status"], "incomplete")
                self.assertNotIn("match_coverage", doc)

    def test_match_coverage_not_equivalent_names_or_content(self):
        item = {"kind": "file", "size": 4, "sha256": "a" * 64}
        before = {"Path": item, "same-size": item}
        after = {"path": item, "same-size": {**item, "sha256": "b" * 64}}
        coverage = app.match_coverage(before, after)
        for side in ("expected", "actual"):
            self.assertEqual(coverage[side]["matched"]["entries"], 0)
            self.assertEqual(coverage[side]["unmatched"]["file_bytes"], 8)

    def test_inspect_manifest_sha_and_counts_without_tree(self):
        (self.root / "private").mkdir()
        (self.root / "private" / "secret.txt").write_bytes(b"abc")
        (self.root / "empty").mkdir()
        self.create()
        contents = self.manifest.read_bytes()
        digest = hashlib.sha256(contents).hexdigest()
        (self.root / "private" / "secret.txt").unlink()
        (self.root / "private").rmdir()
        (self.root / "empty").rmdir()
        self.root.rmdir()
        p = self.run_cli("inspect-manifest", self.manifest, "--format", "json")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout), {"status": "valid",
            "manifest_sha256": digest, "manifest_bytes": len(contents),
            "entries": 3, "files": 1, "directories": 2, "recorded_file_bytes": 3})
        self.assertNotIn("secret.txt", p.stdout + p.stderr)
        p = self.run_cli("inspect-manifest", self.manifest, "--manifest-sha256", digest.upper())
        self.assertEqual(p.returncode, 0)
        self.assertIn("VALID", p.stdout)
        self.assertIn(digest, p.stdout)
        self.assertNotIn("secret.txt", p.stdout + p.stderr)
        self.assertEqual(self.manifest.read_bytes(), contents)

    def test_pinned_verification_passes_and_reformat_fails(self):
        (self.root / "private.txt").touch()
        self.create()
        trusted = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        args = ("verify", self.root, self.manifest, "--format", "json", "--summary-only")
        plain = self.run_cli(*args)
        pinned = self.run_cli(*args, "--manifest-sha256", trusted)
        self.assertEqual((pinned.returncode, pinned.stdout), (0, plain.stdout))
        # JSON remains valid and describes the same backup, but the file bytes differ.
        self.manifest.write_text(json.dumps(json.loads(self.manifest.read_text())))
        self.assertEqual(self.run_cli(*args).returncode, 0)
        p = self.run_cli(*args, "--manifest-sha256", trusted)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout), {"status": "incomplete", "reason": "trusted manifest SHA-256 mismatch"})
        self.assertNotIn("private.txt", p.stdout + p.stderr)
        self.assertNotIn(trusted, p.stdout + p.stderr)

    def test_wrong_manifest_pin_rejected_before_inventory(self):
        self.create()
        with patch.object(app, "snapshot", side_effect=AssertionError("must not scan backup")):
            self.assertEqual(app.main(["verify", str(self.root), str(self.manifest),
                                      "--manifest-sha256", "f" * 64]), 2)

    def test_inspect_wrong_pin_and_malformed_digest(self):
        self.create()
        for value in ("", "1" * 63, "1" * 65, "g" * 64, "ff" * 32):
            with self.subTest(value=value):
                p = self.run_cli("inspect-manifest", self.manifest, "--format", "json",
                                 "--manifest-sha256", value)
                self.assertEqual(p.returncode, 2)
                doc = json.loads(p.stdout)
                self.assertEqual(doc["status"], "incomplete")
                self.assertNotIn("manifest_sha256", doc)

    def test_inspect_matching_digest_does_not_accept_invalid_manifest(self):
        for value in (b'{"schema":"incorrect","entries":{}}',
                      b'{"schema":"ayamil.backup-integrity/v1","entries":{"../private":{"kind":"directory"}}}'):
            with self.subTest(value=value):
                self.manifest.write_bytes(value)
                p = self.run_cli("inspect-manifest", self.manifest, "--format", "json",
                                 "--manifest-sha256", hashlib.sha256(value).hexdigest())
                self.assertEqual(p.returncode, 2)
                self.assertEqual(json.loads(p.stdout)["status"], "incomplete")
                self.assertNotIn("../private", p.stdout + p.stderr)

    def test_compare_pins_independently_and_preserves_drift_status(self):
        self.create()
        candidate = self.base / "candidate.json"
        (self.root / "private.txt").write_bytes(b"new")
        self.assertEqual(self.run_cli("create", self.root, "-o", candidate).returncode, 0)
        baseline_sha = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        candidate_sha = hashlib.sha256(candidate.read_bytes()).hexdigest()
        args = ("compare-manifests", self.manifest, candidate, "--format", "json", "--summary-only")
        good = self.run_cli(*args, "--baseline-sha256", baseline_sha, "--candidate-sha256", candidate_sha)
        self.assertEqual(good.returncode, 1)
        self.assertEqual(json.loads(good.stdout)["counts"]["unexpected"], 1)
        for flag in ("--candidate-sha256", "--baseline-sha256"):
            p = self.run_cli(*args, flag, "0" * 64)
            self.assertEqual(p.returncode, 2)
            self.assertEqual(json.loads(p.stdout), {"status": "incomplete", "reason": "trusted manifest SHA-256 mismatch"})
            self.assertNotIn("private.txt", p.stdout + p.stderr)

    def test_inspect_linked_manifest_rejected(self):
        self.create()
        target = self.base / "linked.json"
        try:
            target.symlink_to(self.manifest)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        p = self.run_cli("inspect-manifest", target, "--format", "json")
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)["status"], "incomplete")

    def test_file_modified_after_hash_is_incomplete(self):
        for name in ("private-first", "private-second"):
            (self.root / name).write_bytes(b"old")
        self.create()
        original = app.read_regular
        read = []
        def mutate_earlier(path, cap, digest=True):
            result = original(path, cap, digest)
            if digest:
                read.append(path)
                if len(read) == 2:
                    read[0].write_bytes(b"later mutation")
            return result
        out = io.StringIO()
        with patch.object(app, "read_regular", side_effect=mutate_earlier), contextlib.redirect_stdout(out):
            code = app.main(["verify", str(self.root), str(self.manifest),
                             "--format", "json", "--summary-only"])
        self.assertEqual(len(read), 2)
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out.getvalue()), {"status": "incomplete",
            "reason": "tree changed before inventory completed"})
        self.assertNotIn("private-", out.getvalue())

    def test_root_changed_while_hashing_nested_file_is_incomplete(self):
        nested = self.root / "nested"
        nested.mkdir()
        (nested / "data").write_bytes(b"data")
        original = app.read_regular
        def add_root_entry(path, cap, digest=True):
            result = original(path, cap, digest)
            (self.root / "late").touch()
            # Explicitly change root mtime to avoid coarse timestamp filesystems.
            info = self.root.stat()
            os.utime(self.root, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
            return result
        with patch.object(app, "read_regular", side_effect=add_root_entry):
            with self.assertRaisesRegex(ValueError, "tree changed before inventory completed"):
                app.snapshot(self.root)

    def test_late_mutation_cannot_replace_baseline(self):
        for name in ("one", "two"):
            (self.root / name).write_bytes(b"x")
        self.create()
        old = self.manifest.read_bytes()
        original = app.read_regular
        read = []
        def mutate_earlier(path, cap, digest=True):
            result = original(path, cap, digest)
            read.append(path)
            if len(read) == 2:
                read[0].write_bytes(b"longer")
            return result
        err = io.StringIO()
        with patch.object(app, "read_regular", side_effect=mutate_earlier), contextlib.redirect_stderr(err):
            code = app.main(["create", str(self.root), "-o", str(self.manifest), "--replace"])
        self.assertEqual(code, 2)
        self.assertIn("tree changed before inventory completed", err.getvalue())
        self.assertEqual(self.manifest.read_bytes(), old)
        self.assertFalse(list(self.base.glob(".backup-integrity-*.tmp")))

    def test_manifest_only_commands_do_not_scan_tree(self):
        self.create()
        out = io.StringIO()
        with patch.object(app, "snapshot", side_effect=AssertionError("must not scan tree")), contextlib.redirect_stdout(out):
            self.assertEqual(app.main(["inspect-manifest", str(self.manifest)]), 0)
            self.assertEqual(app.main(["compare-manifests", str(self.manifest), str(self.manifest)]), 0)

    def test_content_matches_unique_pair_keeps_drift_status(self):
        (self.root / "private-old").write_bytes(b"payload")
        (self.root / "ordinary").write_bytes(b"different")
        self.create()
        (self.root / "private-old").rename(self.root / "private-new")
        p = self.run_cli("verify", self.root, self.manifest, "--format", "json", "--content-matches")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["status"], "different")
        self.assertEqual(doc["counts"], {"missing": 1, "unexpected": 1, "changed": 0, "type_changed": 0})
        self.assertEqual(doc["content_matches"], {"unique_pairs": 1, "paired_bytes": 7,
            "ambiguous_content_groups": 0, "pairs": [{"missing_path": "private-old",
            "unexpected_path": "private-new", "bytes": 7}]})
        self.assertNotIn(hashlib.sha256(b"payload").hexdigest(), p.stdout)
        p = self.run_cli("verify", self.root, self.manifest, "--format", "json")
        self.assertEqual(p.returncode, 1)
        self.assertNotIn("content_matches", json.loads(p.stdout))

    def test_content_matches_duplication_anywhere_is_ambiguous(self):
        (self.root / "old").write_bytes(b"duplicated")
        (self.root / "still-here").write_bytes(b"duplicated")
        self.create()
        (self.root / "old").rename(self.root / "new")
        p = self.run_cli("verify", self.root, self.manifest, "--content-matches", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertEqual(json.loads(p.stdout)["content_matches"], {"unique_pairs": 0,
            "paired_bytes": 0, "ambiguous_content_groups": 1, "pairs": []})

    def test_content_matches_many_to_many_not_expanded(self):
        old = {f"old-{i}": {"kind": "file", "size": 4, "sha256": "a" * 64} for i in range(1000)}
        new = {f"new-{i}": {"kind": "file", "size": 4, "sha256": "a" * 64} for i in range(1000)}
        self.assertEqual(app.content_matches(old, new, app.compare(old, new)),
            {"unique_pairs": 0, "paired_bytes": 0, "ambiguous_content_groups": 1, "pairs": []})

    def test_content_matches_summary_omits_paths_in_both_formats(self):
        (self.root / "private-old").write_bytes(b"payload")
        self.create()
        (self.root / "private-old").rename(self.root / "private-new")
        for fmt in ("text", "json"):
            with self.subTest(fmt=fmt):
                p = self.run_cli("verify", self.root, self.manifest, "--summary-only",
                                 "--content-matches", "--format", fmt)
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertNotIn("private-", p.stdout + p.stderr)
                self.assertNotIn(hashlib.sha256(b"payload").hexdigest(), p.stdout)
                if fmt == "json":
                    doc = json.loads(p.stdout)
                    self.assertNotIn("changes", doc)
                    self.assertEqual(doc["content_matches"], {"unique_pairs": 1, "paired_bytes": 7,
                        "ambiguous_content_groups": 0})
                else:
                    self.assertIn("content_matches_unique_pairs: 1", p.stdout)
                    self.assertIn("content_matches_paired_bytes: 7", p.stdout)

    def test_historical_content_matches_without_tree_and_pins(self):
        (self.root / "before").write_bytes(b"sample")
        self.create()
        (self.root / "before").rename(self.root / "after")
        candidate = self.base / "candidate.json"
        self.assertEqual(self.run_cli("create", self.root, "-o", candidate).returncode, 0)
        (self.root / "after").unlink()
        self.root.rmdir()
        args = ("compare-manifests", self.manifest, candidate, "--content-matches", "--format", "json",
                "--baseline-sha256", hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
                "--candidate-sha256", hashlib.sha256(candidate.read_bytes()).hexdigest())
        p = self.run_cli(*args)
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertEqual(json.loads(p.stdout)["content_matches"]["pairs"],
                         [{"missing_path": "before", "unexpected_path": "after", "bytes": 6}])

    def test_empty_files_and_directories_not_counted_as_content_matches(self):
        (self.root / "empty-file").touch()
        (self.root / "empty-folder").mkdir()
        self.create()
        (self.root / "empty-file").rename(self.root / "other-file")
        (self.root / "empty-folder").rename(self.root / "other-folder")
        p = self.run_cli("verify", self.root, self.manifest, "--content-matches", "--format", "json")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(json.loads(p.stdout)["content_matches"], {"unique_pairs": 0,
            "paired_bytes": 0, "ambiguous_content_groups": 0, "pairs": []})

    def test_content_matches_clean_and_incomplete(self):
        (self.root / "normal").write_bytes(b"content")
        self.create()
        p = self.run_cli("verify", self.root, self.manifest, "--content-matches", "--format", "json")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["content_matches"], {"unique_pairs": 0,
            "paired_bytes": 0, "ambiguous_content_groups": 0, "pairs": []})
        self.manifest.write_text("broken")
        p = self.run_cli("verify", self.root, self.manifest, "--content-matches", "--format", "json")
        self.assertEqual(p.returncode, 2)
        self.assertEqual(json.loads(p.stdout)["status"], "incomplete")
        self.assertNotIn("content_matches", json.loads(p.stdout))

    def test_subtree_impact_nested_type_changes_and_root_files(self):
        archive, swap = self.root / "Archive", self.root / "Swap"
        archive.mkdir()
        swap.mkdir()
        (archive / "a.bin").write_bytes(b"12345")
        (archive / "b.bin").write_bytes(b"123")
        (swap / "child").write_bytes(b"123456")
        (self.root / "OldRoot").write_bytes(b"12")
        self.create()
        (archive / "a.bin").unlink()
        (archive / "b.bin").write_bytes(b"12")
        (archive / "c.bin").write_bytes(b"1234")
        (swap / "child").unlink()
        swap.rmdir()
        swap.write_bytes(b"1234567")
        (self.root / "OldRoot").unlink()
        (self.root / "NewRoot").write_bytes(b"x")
        (self.root / "Zero").mkdir()
        p = self.run_cli("verify", self.root, self.manifest, "--subtree-impact",
                         "--format", "json", "--byte-impact")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["counts"], {"missing": 3, "unexpected": 3,
                                          "changed": 1, "type_changed": 1})
        impact = doc["subtree_impact"]
        self.assertEqual(impact["total_groups"], 5)
        self.assertEqual(impact["affected_entries"], 8)
        self.assertEqual(impact["affected_expected_file_bytes"], 16)
        self.assertEqual(impact["affected_actual_file_bytes"], 14)
        self.assertEqual(impact["affected_expected_file_bytes"],
                         doc["byte_impact"]["affected_expected_file_bytes"])
        self.assertEqual(impact["affected_actual_file_bytes"],
                         doc["byte_impact"]["affected_actual_file_bytes"])
        groups = impact["groups"]
        self.assertEqual([g["path_prefix"] for g in groups],
                         ["Archive", "Swap", "OldRoot", "NewRoot", "Zero"])
        self.assertEqual(groups[0], {
            "path_prefix": "Archive",
            "counts": {"missing": 1, "unexpected": 1, "changed": 1, "type_changed": 0},
            "affected_entries": 3, "affected_expected_file_bytes": 8,
            "affected_actual_file_bytes": 6})
        self.assertEqual(groups[1], {
            "path_prefix": "Swap",
            "counts": {"missing": 1, "unexpected": 0, "changed": 0, "type_changed": 1},
            "affected_entries": 2, "affected_expected_file_bytes": 6,
            "affected_actual_file_bytes": 7})

    def test_subtree_impact_limit_does_not_truncate_primary_comparison(self):
        for name, data in (("Largest", b"123456"), ("Middle", b"123"), ("Tiny", b"x")):
            (self.root / name).write_bytes(data)
        self.create()
        for path in self.root.iterdir():
            path.unlink()
        p = self.run_cli("verify", self.root, self.manifest, "--subtree-impact",
                         "--subtree-limit", "2", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        impact = doc["subtree_impact"]
        self.assertEqual(doc["changes"]["missing"], ["Largest", "Middle", "Tiny"])
        self.assertEqual(impact["listed_groups"], 2)
        self.assertEqual(impact["unlisted_groups"], 1)
        self.assertEqual(impact["total_groups"], 3)
        self.assertEqual(impact["affected_entries"], 3)
        self.assertEqual(impact["affected_expected_file_bytes"], 10)
        self.assertEqual([g["path_prefix"] for g in impact["groups"]],
                         ["Largest", "Middle"])

    def test_subtree_impact_ties_rank_deterministically(self):
        def file_row(n, sha="a"):
            return {"kind": "file", "size": n, "sha256": sha * 64}
        directory = {"kind": "directory"}
        # Root-level exact prefixes remain distinct; no normalization or
        # case-merging is done across the two validated inventories.
        expected = {"old-alpha": file_row(2), "b": file_row(2), "c": file_row(2),
                    "d": directory, "d/note": file_row(2), "e": file_row(2),
                    "f": directory, "f/old": file_row(2), "Path": file_row(1)}
        actual = {"old-alpha": file_row(3, "b"), "b": file_row(1, "b"),
                  "c": file_row(1, "b"), "e": file_row(1, "b"),
                  "f": directory, "f/new": file_row(1), "path": file_row(1)}
        report = app.subtree_impact(expected, actual, app.compare(expected, actual))
        self.assertEqual([x["path_prefix"] for x in report["groups"]],
                         ["old-alpha", "f", "b", "c", "e", "d", "Path", "path"])
        self.assertEqual(report["total_groups"], 8)

    def test_subtree_impact_summary_privacy_composes(self):
        (self.root / "Private-Folder").mkdir()
        (self.root / "Private-Folder" / "private-file").write_bytes(b"payload")
        self.create()
        (self.root / "Private-Folder").rename(self.root / "intermediate")
        (self.root / "intermediate").rename(self.root / "private-folder")
        for fmt in ("text", "json"):
            with self.subTest(fmt=fmt):
                p = self.run_cli("verify", self.root, self.manifest, "--subtree-impact",
                                 "--summary-only", "--portable-path-hints", "--content-matches",
                                 "--byte-impact", "--format", fmt)
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertNotIn("private-", (p.stdout + p.stderr).lower())
                self.assertNotIn(hashlib.sha256(b"payload").hexdigest(), p.stdout)
                if fmt == "json":
                    doc = json.loads(p.stdout)
                    self.assertNotIn("changes", doc)
                    self.assertNotIn("groups", doc["subtree_impact"])
                    self.assertNotIn("pairs", doc["portable_path_hints"])
                    self.assertNotIn("pairs", doc["content_matches"])
                    self.assertEqual(doc["subtree_impact"]["total_groups"], 2)
                    self.assertEqual(doc["subtree_impact"]["affected_entries"], 4)
                    self.assertEqual(doc["subtree_impact"]["listed_groups"], 0)
                    self.assertEqual(doc["subtree_impact"]["unlisted_groups"], 2)
                else:
                    self.assertIn("subtree_impact_total_groups: 2", p.stdout)
                    self.assertIn("subtree_impact_affected_entries: 4", p.stdout)
                    self.assertNotIn("subtree_group:", p.stdout)

    def test_subtree_impact_historical_pinned_no_tree(self):
        (self.root / "Folder").mkdir()
        (self.root / "Folder" / "note").write_bytes(b"old")
        self.create()
        candidate = self.base / "candidate.json"
        (self.root / "Folder" / "note").write_bytes(b"new!")
        self.assertEqual(self.run_cli("create", self.root, "-o", candidate).returncode, 0)
        (self.root / "Folder" / "note").unlink()
        (self.root / "Folder").rmdir()
        self.root.rmdir()
        original = (self.manifest.read_bytes(), candidate.read_bytes())
        p = self.run_cli("compare-manifests", self.manifest, candidate, "--subtree-impact",
                         "--format", "text", "--baseline-sha256",
                         hashlib.sha256(original[0]).hexdigest(), "--candidate-sha256",
                         hashlib.sha256(original[1]).hexdigest())
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertIn("subtree_impact_total_groups: 1", p.stdout)
        self.assertIn("subtree_group: 'Folder' (entries=1, expected_bytes=3, actual_bytes=4;",
                      p.stdout)
        self.assertEqual((self.manifest.read_bytes(), candidate.read_bytes()), original)

    def test_subtree_impact_clean_and_zero_byte_drift(self):
        self.create()
        p = self.run_cli("verify", self.root, self.manifest, "--subtree-impact",
                         "--format", "json")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["subtree_impact"], {
            "total_groups": 0, "affected_entries": 0, "affected_expected_file_bytes": 0,
            "affected_actual_file_bytes": 0, "listed_groups": 0, "unlisted_groups": 0,
            "groups": []})
        (self.root / "Empty").mkdir()
        p = self.run_cli("verify", self.root, self.manifest, "--subtree-impact",
                         "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        impact = json.loads(p.stdout)["subtree_impact"]
        self.assertEqual(impact["total_groups"], 1)
        self.assertEqual(impact["affected_entries"], 1)
        self.assertEqual(impact["affected_actual_file_bytes"], 0)
        default = self.run_cli("verify", self.root, self.manifest, "--format", "json")
        self.assertEqual(default.returncode, 1)
        self.assertNotIn("subtree_impact", json.loads(default.stdout))

    def test_subtree_impact_limit_invalid_before_inventory(self):
        # Missing baseline/root would give a different result if the utility
        # attempted any read before argument validation.
        for flags, reason in (
                (("--subtree-limit", "5"), "requires --subtree-impact"),
                (("--subtree-impact", "--subtree-limit", "0"), "between 1 and 100"),
                (("--subtree-impact", "--subtree-limit", "101"), "between 1 and 100")):
            with self.subTest(flags=flags):
                p = self.run_cli("verify", self.root / "missing", self.manifest,
                                 "--format", "json", *flags)
                self.assertEqual(p.returncode, 2, p.stderr)
                doc = json.loads(p.stdout)
                self.assertIn(reason, doc["reason"])
                self.assertNotIn("subtree_impact", doc)

    def test_subtree_impact_incomplete_no_partial_metrics(self):
        self.create()
        for argv in (("verify", self.root / "unavailable", self.manifest),
                     ("verify", self.root, self.manifest, "--manifest-sha256", "0" * 64),
                     ("compare-manifests", self.manifest, self.base / "missing.json")):
            with self.subTest(argv=argv):
                p = self.run_cli(*argv, "--subtree-impact", "--format", "json", "--summary-only")
                self.assertEqual(p.returncode, 2, p.stderr)
                doc = json.loads(p.stdout)
                self.assertEqual(doc["status"], "incomplete")
                self.assertNotIn("subtree_impact", doc)
                self.assertNotIn("counts", doc)

    def test_subtree_impact_bounded_default_and_full_totals(self):
        rows = {f"entry-{i:04d}": {"kind": "file", "size": i, "sha256": "a" * 64}
                for i in reversed(range(1000))}
        changes = app.compare(rows, {})
        impact = app.subtree_impact(rows, {}, changes)
        self.assertEqual(impact["total_groups"], 1000)
        self.assertEqual(impact["affected_entries"], 1000)
        self.assertEqual(impact["affected_expected_file_bytes"], sum(range(1000)))
        self.assertEqual(impact["listed_groups"], 10)
        self.assertEqual(impact["unlisted_groups"], 990)
        self.assertEqual([g["path_prefix"] for g in impact["groups"]],
                         [f"entry-{i:04d}" for i in range(999, 989, -1)])
        full = app.subtree_impact(rows, {}, changes, limit=100)
        self.assertEqual(len(full["groups"]), 100)
        with self.assertRaisesRegex(ValueError, "between 1 and 100"):
            app.subtree_impact(rows, {}, changes, limit=101)

    def test_portable_path_hints_case_rename_live_tree(self):
        (self.root / "Private-Report.txt").write_bytes(b"note")
        self.create()
        # A two-step rename works on case-insensitive Windows volumes too.
        (self.root / "Private-Report.txt").rename(self.root / "intermediate")
        (self.root / "intermediate").rename(self.root / "private-report.txt")
        p = self.run_cli("verify", self.root, self.manifest, "--portable-path-hints",
                         "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["status"], "different")
        self.assertEqual(doc["counts"], {"missing": 1, "unexpected": 1,
                                          "changed": 0, "type_changed": 0})
        self.assertEqual(doc["portable_path_hints"], {
            "total_pairs": 1,
            "counts": {"same_record": 1, "different_file": 0, "different_kind": 0},
            "pairs": [{"missing_path": "Private-Report.txt",
                       "unexpected_path": "private-report.txt", "comparison": "same_record"}]})
        self.assertNotIn(hashlib.sha256(b"note").hexdigest(), p.stdout)
        default = self.run_cli("verify", self.root, self.manifest, "--format", "json")
        self.assertEqual(default.returncode, 1)
        self.assertNotIn("portable_path_hints", json.loads(default.stdout))

    def test_portable_path_hints_directory_and_nested_paths(self):
        (self.root / "Archive").mkdir()
        (self.root / "Archive" / "Note.txt").write_bytes(b"abc")
        self.create()
        (self.root / "Archive").rename(self.root / "intermediate")
        (self.root / "intermediate").rename(self.root / "archive")
        p = self.run_cli("verify", self.root, self.manifest, "--portable-path-hints",
                         "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        report = json.loads(p.stdout)["portable_path_hints"]
        self.assertEqual(report["total_pairs"], 2)
        self.assertEqual(report["counts"]["same_record"], 2)
        self.assertEqual(report["pairs"], [
            {"missing_path": "Archive", "unexpected_path": "archive", "comparison": "same_record"},
            {"missing_path": "Archive/Note.txt", "unexpected_path": "archive/Note.txt",
             "comparison": "same_record"}])

    def test_portable_path_hints_unicode_historical_no_tree(self):
        # Do not depend on filesystem Unicode behavior. Valid manifest rows
        # model a canonical-equivalence and a Unicode casefold variation.
        sha = hashlib.sha256(b"x").hexdigest()
        row = {"kind": "file", "size": 1, "sha256": sha}
        candidate = self.base / "candidate.json"
        old = {"Caf\u00e9.txt": row, "Stra\u00dfe.txt": row}
        new = {"Cafe\u0301.txt": row, "STRASSE.txt": row}
        self.manifest.write_text(json.dumps({"schema": app.SCHEMA, "entries": old}),
                                 encoding="ascii")
        candidate.write_text(json.dumps({"schema": app.SCHEMA, "entries": new}), encoding="ascii")
        self.root.rmdir()
        original = (self.manifest.read_bytes(), candidate.read_bytes())
        p = self.run_cli("compare-manifests", self.manifest, candidate, "--portable-path-hints",
                         "--format", "json", "--baseline-sha256",
                         hashlib.sha256(original[0]).hexdigest(), "--candidate-sha256",
                         hashlib.sha256(original[1]).hexdigest())
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["portable_path_hints"]["counts"],
                         {"same_record": 2, "different_file": 0, "different_kind": 0})
        self.assertEqual(doc["portable_path_hints"]["pairs"], [
            {"missing_path": "Caf\u00e9.txt", "unexpected_path": "Cafe\u0301.txt",
             "comparison": "same_record"},
            {"missing_path": "Stra\u00dfe.txt", "unexpected_path": "STRASSE.txt",
             "comparison": "same_record"}])
        self.assertEqual((self.manifest.read_bytes(), candidate.read_bytes()), original)

    def test_portable_path_hints_distinguish_content_and_kind(self):
        def row(payload):
            return {"kind": "file", "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest()}
        old = {"A": row(b"before"), "B": {"kind": "directory"}, "C": row(b"old"),
               "exact-path": {"kind": "directory"}}
        new = {"a": row(b"after"), "b": row(b"file"), "c": {"kind": "directory"},
               "exact-path": row(b"new")}
        hints = app.portable_path_hints(old, new, app.compare(old, new))
        self.assertEqual(hints["total_pairs"], 3)
        self.assertEqual(hints["counts"],
                         {"same_record": 0, "different_file": 1, "different_kind": 2})
        self.assertEqual([p["comparison"] for p in hints["pairs"]],
                         ["different_file", "different_kind", "different_kind"])
        self.assertNotIn("exact-path", str(hints))

    def test_portable_path_hints_unrelated_identical_content_not_paired(self):
        (self.root / "before").write_bytes(b"identical")
        self.create()
        (self.root / "before").rename(self.root / "after")
        p = self.run_cli("verify", self.root, self.manifest, "--portable-path-hints",
                         "--content-matches", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["portable_path_hints"]["total_pairs"], 0)
        self.assertEqual(doc["portable_path_hints"]["pairs"], [])
        self.assertEqual(doc["content_matches"]["unique_pairs"], 1)

    def test_portable_path_hints_summary_composes_and_hides_paths(self):
        (self.root / "Private-Name").write_bytes(b"sample")
        self.create()
        (self.root / "Private-Name").rename(self.root / "intermediate")
        (self.root / "intermediate").rename(self.root / "private-name")
        for fmt in ("text", "json"):
            with self.subTest(fmt=fmt):
                p = self.run_cli("verify", self.root, self.manifest, "--format", fmt,
                                 "--summary-only", "--portable-path-hints",
                                 "--content-matches", "--byte-impact")
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertNotIn("private-name", (p.stdout + p.stderr).lower())
                self.assertNotIn(hashlib.sha256(b"sample").hexdigest(), p.stdout)
                if fmt == "json":
                    doc = json.loads(p.stdout)
                    self.assertNotIn("changes", doc)
                    self.assertNotIn("pairs", doc["content_matches"])
                    self.assertEqual(doc["portable_path_hints"], {
                        "total_pairs": 1, "counts": {"same_record": 1,
                        "different_file": 0, "different_kind": 0}})
                    self.assertEqual(doc["byte_impact"]["net_file_bytes"], 0)
                else:
                    self.assertIn("portable_path_hints_total_pairs: 1", p.stdout)
                    self.assertIn("portable_path_hints_same_record: 1", p.stdout)
                    self.assertNotIn("portable_path_hint:", p.stdout)

    def test_portable_path_hints_clean_and_incomplete(self):
        (self.root / "unchanged").write_bytes(b"x")
        self.create()
        p = self.run_cli("verify", self.root, self.manifest, "--portable-path-hints",
                         "--format", "json")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["portable_path_hints"], {
            "total_pairs": 0, "counts": {"same_record": 0, "different_file": 0,
            "different_kind": 0}, "pairs": []})
        p = self.run_cli("verify", self.root, self.manifest, "--portable-path-hints",
                         "--manifest-sha256", "0" * 64, "--format", "json")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertNotIn("portable_path_hints", json.loads(p.stdout))

    def test_portable_path_hints_reject_colliding_manifest(self):
        candidate = self.base / "candidate.json"
        self.create()
        candidate.write_text(json.dumps({"schema": app.SCHEMA, "entries": {
            "Private": {"kind": "directory"}, "private": {"kind": "directory"}}}), encoding="ascii")
        p = self.run_cli("compare-manifests", self.manifest, candidate, "--portable-path-hints",
                         "--format", "json", "--summary-only")
        self.assertEqual(p.returncode, 2, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["status"], "incomplete")
        self.assertNotIn("portable_path_hints", doc)
        self.assertNotIn("Private", p.stdout + p.stderr)

    def test_portable_path_hints_bounded_deterministic(self):
        row = {"kind": "directory"}
        before = {f"OLD-{i:04d}": row for i in reversed(range(1000))}
        after = {f"old-{i:04d}": row for i in range(1000)}
        hints = app.portable_path_hints(before, after, app.compare(before, after))
        self.assertEqual(hints["total_pairs"], 1000)
        self.assertEqual(hints["counts"]["same_record"], 1000)
        self.assertEqual(hints["pairs"][0]["missing_path"], "OLD-0000")
        self.assertEqual(hints["pairs"][-1]["unexpected_path"], "old-0999")

    def test_byte_impact_all_categories_and_nested_type_changes(self):
        (self.root / "private-dir").mkdir()
        (self.root / "private-dir" / "child").write_bytes(b"abc")
        values = {"private-kept": b"KEEP", "private-missing": b"old",
                  "private-changed": b"four", "private-same-size": b"ab",
                  "private-file": b"12345", "private-empty": b""}
        for name, data in values.items():
            (self.root / name).write_bytes(data)
        self.create()
        (self.root / "private-dir" / "child").unlink()
        (self.root / "private-dir").rmdir()
        (self.root / "private-dir").write_bytes(b"1234567")
        (self.root / "private-file").unlink()
        (self.root / "private-file").mkdir()
        (self.root / "private-file" / "new-child").write_bytes(b"12345678")
        (self.root / "private-missing").unlink()
        (self.root / "private-changed").write_bytes(b"xx")
        (self.root / "private-same-size").write_bytes(b"cd")
        (self.root / "private-empty").rename(self.root / "private-new-empty")
        (self.root / "private-new").write_bytes(b"x")
        p = self.run_cli("verify", self.root, self.manifest, "--byte-impact", "--format", "json")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["counts"], {"missing": 3, "unexpected": 3,
            "changed": 2, "type_changed": 2})
        self.assertEqual(doc["byte_impact"], {
            "expected_file_bytes": 21, "actual_file_bytes": 24, "net_file_bytes": 3,
            "affected_expected_file_bytes": 17, "affected_actual_file_bytes": 20,
            "by_category": {
                "missing": {"expected_file_bytes": 6, "actual_file_bytes": 0},
                "unexpected": {"expected_file_bytes": 0, "actual_file_bytes": 9},
                "changed": {"expected_file_bytes": 6, "actual_file_bytes": 4},
                "type_changed": {"expected_file_bytes": 5, "actual_file_bytes": 7},
            }})
        self.assertEqual(len(doc["changes"]["type_changed"]), 2)
        self.assertNotIn(hashlib.sha256(b"KEEP").hexdigest(), p.stdout)

    def test_byte_impact_clean_with_unchanged_content(self):
        (self.root / "private-kept").write_bytes(b"123456")
        self.create()
        p = self.run_cli("verify", self.root, self.manifest, "--byte-impact",
                         "--format", "json", "--summary-only")
        self.assertEqual(p.returncode, 0, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["status"], "match")
        impact = doc["byte_impact"]
        self.assertEqual(impact["expected_file_bytes"], 6)
        self.assertEqual(impact["actual_file_bytes"], 6)
        self.assertEqual(impact["net_file_bytes"], 0)
        self.assertEqual(impact["affected_expected_file_bytes"], 0)
        self.assertEqual(impact["affected_actual_file_bytes"], 0)
        self.assertTrue(all(v == {"expected_file_bytes": 0, "actual_file_bytes": 0}
                            for v in impact["by_category"].values()))

    def test_byte_impact_empty_tree_and_directory_only_drift(self):
        self.create()
        (self.root / "private-directory").mkdir()
        p = self.run_cli("verify", self.root, self.manifest, "--byte-impact",
                         "--format", "json", "--summary-only")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["counts"]["unexpected"], 1)
        impact = doc["byte_impact"]
        self.assertEqual(impact["net_file_bytes"], 0)
        self.assertEqual(impact["expected_file_bytes"], 0)
        self.assertEqual(impact["actual_file_bytes"], 0)
        self.assertEqual(impact["affected_actual_file_bytes"], 0)
        self.assertNotIn("private-directory", p.stdout + p.stderr)

    def test_byte_impact_signed_delta_and_summary_privacy(self):
        (self.root / "private-name").write_bytes(b"123456")
        self.create()
        (self.root / "private-name").write_bytes(b"12")
        for fmt in ("text", "json"):
            with self.subTest(fmt=fmt):
                p = self.run_cli("verify", self.root, self.manifest, "--format", fmt,
                                 "--byte-impact", "--summary-only")
                self.assertEqual(p.returncode, 1, p.stderr)
                self.assertNotIn("private-name", p.stdout + p.stderr)
                self.assertNotIn(hashlib.sha256(b"123456").hexdigest(), p.stdout)
                if fmt == "json":
                    doc = json.loads(p.stdout)
                    self.assertNotIn("changes", doc)
                    self.assertEqual(doc["byte_impact"]["net_file_bytes"], -4)
                else:
                    self.assertIn("byte_impact_net_file_bytes: -4", p.stdout)
                    self.assertIn("byte_impact_changed_expected_file_bytes: 6", p.stdout)
                    self.assertIn("byte_impact_changed_actual_file_bytes: 2", p.stdout)

    def test_byte_impact_composes_with_content_matches_and_defaults(self):
        (self.root / "private-old").write_bytes(b"payload")
        self.create()
        (self.root / "private-old").rename(self.root / "private-new")
        p = self.run_cli("verify", self.root, self.manifest, "--format", "json",
                         "--summary-only", "--content-matches", "--byte-impact")
        self.assertEqual(p.returncode, 1, p.stderr)
        doc = json.loads(p.stdout)
        self.assertEqual(doc["content_matches"]["unique_pairs"], 1)
        self.assertEqual(doc["byte_impact"]["affected_expected_file_bytes"], 7)
        self.assertEqual(doc["byte_impact"]["affected_actual_file_bytes"], 7)
        self.assertEqual(doc["byte_impact"]["net_file_bytes"], 0)
        self.assertNotIn("private-", p.stdout + p.stderr)
        self.assertNotIn("pairs", doc["content_matches"])
        baseline = self.run_cli("verify", self.root, self.manifest, "--format", "json")
        self.assertEqual(baseline.returncode, 1)
        self.assertNotIn("byte_impact", json.loads(baseline.stdout))

    def test_byte_impact_historical_pinned_comparison_without_backup_tree(self):
        (self.root / "private-one").write_bytes(b"12345")
        self.create()
        candidate = self.base / "candidate.json"
        (self.root / "private-one").write_bytes(b"123")
        self.assertEqual(self.run_cli("create", self.root, "-o", candidate).returncode, 0)
        (self.root / "private-one").unlink()
        self.root.rmdir()
        original = (self.manifest.read_bytes(), candidate.read_bytes())
        p = self.run_cli("compare-manifests", self.manifest, candidate, "--byte-impact",
                         "--summary-only", "--format", "json",
                         "--baseline-sha256", hashlib.sha256(original[0]).hexdigest(),
                         "--candidate-sha256", hashlib.sha256(original[1]).hexdigest())
        self.assertEqual(p.returncode, 1, p.stderr)
        impact = json.loads(p.stdout)["byte_impact"]
        self.assertEqual(impact["net_file_bytes"], -2)
        self.assertNotIn("private-one", p.stdout + p.stderr)
        self.assertEqual((self.manifest.read_bytes(), candidate.read_bytes()), original)

    def test_byte_impact_incomplete_never_emits_partial_metrics(self):
        self.create()
        for argv in (
                ("verify", self.root / "missing", self.manifest),
                ("compare-manifests", self.manifest, self.base / "missing.json"),
                ("verify", self.root, self.manifest, "--manifest-sha256", "0" * 64)):
            with self.subTest(argv=argv):
                p = self.run_cli(*argv, "--byte-impact", "--format", "json", "--summary-only")
                self.assertEqual(p.returncode, 2, p.stderr)
                doc = json.loads(p.stdout)
                self.assertEqual(doc["status"], "incomplete")
                self.assertNotIn("byte_impact", doc)
                self.assertNotIn("counts", doc)

    def test_byte_impact_exact_bounded_integer_totals(self):
        expected = {"large": {"kind": "file", "size": app.MAX_BYTES, "sha256": "a" * 64}}
        actual = {"large": {"kind": "file", "size": 0, "sha256": "b" * 64}}
        impact = app.byte_impact(expected, actual, app.compare(expected, actual))
        self.assertEqual(impact["expected_file_bytes"], app.MAX_BYTES)
        self.assertEqual(impact["actual_file_bytes"], 0)
        self.assertEqual(impact["net_file_bytes"], -app.MAX_BYTES)
        self.assertEqual(impact["by_category"]["changed"]["expected_file_bytes"], app.MAX_BYTES)

    def test_compare_manifests_without_backup_tree(self):
        (self.root / "private.txt").write_text("before")
        self.create()
        candidate = self.base / "candidate.json"
        (self.root / "private.txt").write_text("after")
        (self.root / "new.txt").touch()
        self.assertEqual(self.run_cli("create", self.root, "-o", candidate).returncode, 0)
        (self.root / "private.txt").unlink()
        (self.root / "new.txt").unlink()
        self.root.rmdir()
        original = (self.manifest.read_bytes(), candidate.read_bytes())
        p = self.run_cli("compare-manifests", self.manifest, candidate, "--format", "json")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(json.loads(p.stdout)["counts"],
                         {"changed": 1, "unexpected": 1, "missing": 0, "type_changed": 0})
        self.assertEqual((self.manifest.read_bytes(), candidate.read_bytes()), original)

    def test_compare_manifests_match_and_summary(self):
        (self.root / "private.txt").touch()
        self.create()
        p = self.run_cli("compare-manifests", self.manifest, self.manifest, "--format", "json", "--summary-only")
        self.assertEqual(p.returncode, 0)
        self.assertNotIn("changes", json.loads(p.stdout))
        self.assertNotIn("private.txt", p.stdout + p.stderr)
        p = self.run_cli("compare-manifests", self.manifest, self.manifest)
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "MATCH"))

    def test_compare_manifests_invalid_or_unavailable(self):
        self.create()
        candidate = self.base / "invalid.json"
        for payload in (None, '{"schema":"wrong","entries":{}}', '{"schema":"'+app.SCHEMA+'","entries":{"../bad":{"kind":"directory"}}}'):
            if payload is not None:
                candidate.write_text(payload)
            p = self.run_cli("compare-manifests", self.manifest, candidate, "--format", "json", "--summary-only")
            self.assertEqual(p.returncode, 2)
            self.assertEqual(json.loads(p.stdout)["status"], "incomplete")

    def test_compare_manifests_text_summary_drift(self):
        (self.root / "private.txt").write_text("before")
        self.create()
        candidate = self.base / "candidate.json"
        (self.root / "private.txt").unlink()
        self.assertEqual(self.run_cli("create", self.root, "-o", candidate).returncode, 0)
        p = self.run_cli("compare-manifests", self.manifest, candidate, "--summary-only")
        self.assertEqual(p.returncode, 1)
        self.assertIn("missing: 1", p.stdout)
        self.assertNotIn("private.txt", p.stdout + p.stderr)

    def test_summary_only_hides_filenames(self):
        (self.root / "private.txt").write_text("before")
        self.create()
        (self.root / "private.txt").write_text("after")
        (self.root / "another.txt").touch()
        for fmt in ("text", "json"):
            with self.subTest(fmt=fmt):
                p = self.run_cli("verify", self.root, self.manifest, "--format", fmt, "--summary-only")
                self.assertEqual(p.returncode, 1)
                self.assertNotIn(".txt", p.stdout + p.stderr)
                if fmt == "json":
                    report = json.loads(p.stdout)
                    self.assertNotIn("changes", report)
                    self.assertEqual(report["counts"], {"changed": 1, "unexpected": 1,
                                                         "missing": 0, "type_changed": 0})
                else:
                    self.assertIn("changed: 1", p.stdout)
                    self.assertIn("unexpected: 1", p.stdout)
        self.assertIn("private.txt", self.run_cli("verify", self.root, self.manifest).stdout)

    def test_manifest_depth_ignores_brackets_and_escaped_strings(self):
        (self.root / "a[{].txt").touch()
        self.create()
        self.assertEqual(self.verify()[0], 0)
        app.check_json_depth(json.dumps({"schema": 'escaped "[[[{', "entries": {}}).encode())

    def test_deep_manifest_is_rejected_before_json_decoding(self):
        self.manifest.write_text('{"schema":"' + app.SCHEMA + '","entries":' + "[" * 2000 + "]" * 2000 + "}")
        code, report = self.verify()
        self.assertEqual(code, 2)
        self.assertEqual(report["reason"], "manifest nesting limit exceeded")

    def test_manifest_disallows_nonintegers_and_oversized_integer_tokens(self):
        for token in ("1e3", "2.0", "NaN", "Infinity", "9" * 5000):
            with self.subTest(token=token[:8]):
                self.manifest.write_text(
                    '{"schema":"' + app.SCHEMA + '","entries":{"a":{"kind":"file","size":'
                    + token + ',"sha256":"' + "0" * 64 + '"}}}')
                code, report = self.verify()
                self.assertEqual(code, 2)
                self.assertIn("manifest", report["reason"])

    def test_file_output_is_silent_and_matches_stdout(self):
        (self.root / "café.txt").write_bytes(b"test")
        expected = self.run_cli("create", self.root)
        self.assertEqual(expected.returncode, 0, expected.stderr)
        result = self.run_cli("create", self.root, "-o", self.manifest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(self.manifest.read_bytes(), expected.stdout.encode("ascii"))
        self.assertEqual(self.verify()[0], 0)

    def test_no_overwrite_then_explicit_replace(self):
        self.manifest.write_bytes(b"previous baseline")
        result = self.run_cli("create", self.root, "-o", self.manifest)
        self.assertEqual(result.returncode, 2)
        self.assertIn("output exists", result.stderr)
        self.assertEqual(self.manifest.read_bytes(), b"previous baseline")
        result = self.run_cli("create", self.root, "-o", self.manifest, "--replace")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.verify()[0], 0)
        self.assertFalse(list(self.base.glob(".backup-integrity-*.tmp")))

    def test_failed_inventory_preserves_baseline(self):
        original = self.create().stdout
        result = self.run_cli("create", self.root / "missing", "-o", self.manifest, "--replace")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.manifest.read_text(encoding="ascii"), original)
        self.assertFalse(list(self.base.glob(".backup-integrity-*.tmp")))

    def test_output_inside_tree_and_missing_parent(self):
        folder = self.root / "nested"
        folder.mkdir()
        for target in (folder / "nested.json", self.base / "absent" / "baseline.json", self.root):
            with self.subTest(target=target):
                result = self.run_cli("create", self.root, "-o", target)
                self.assertEqual(result.returncode, 2)
        self.assertFalse((folder / "nested.json").exists())
        self.assertFalse((self.base / "absent").exists())

    def test_existing_directory_and_replace_without_output(self):
        self.manifest.mkdir()
        (self.manifest / "keep").touch()
        self.assertEqual(self.run_cli("create", self.root, "-o", self.manifest, "--replace").returncode, 2)
        self.assertTrue((self.manifest / "keep").is_file())
        self.assertEqual(self.run_cli("create", self.root, "--replace").returncode, 2)

    def test_output_symlinks_never_written(self):
        missing = self.base / "missing-target"
        try:
            self.manifest.symlink_to(missing)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        for populated in (False, True):
            if populated:
                missing.write_bytes(b"keep")
            self.assertEqual(self.run_cli("create", self.root, "-o", self.manifest, "--replace").returncode, 2)
            self.assertTrue(self.manifest.is_symlink())
            self.assertEqual(missing.exists(), populated)
            if populated:
                self.assertEqual(missing.read_bytes(), b"keep")

    def test_output_hardlink_never_replaced(self):
        target = self.base / "target"
        target.write_bytes(b"keep")
        try:
            os.link(target, self.manifest)
        except (OSError, NotImplementedError):
            self.skipTest("hard-link creation unavailable")
        self.assertEqual(self.run_cli("create", self.root, "-o", self.manifest, "--replace").returncode, 2)
        self.assertTrue(target.samefile(self.manifest))
        self.assertEqual(self.manifest.read_bytes(), b"keep")

    def test_fsync_failure_preserves_existing_file(self):
        self.manifest.write_bytes(b"old")
        with patch.object(app.os, "fsync", side_effect=OSError):
            with self.assertRaises(OSError):
                app.write_manifest(self.root, self.manifest, b"new", replace=True)
        self.assertEqual(self.manifest.read_bytes(), b"old")
        self.assertFalse(list(self.base.glob(".backup-integrity-*.tmp")))

    def test_no_clobber_race_preserves_other_writer(self):
        def first_writer_wins(_temp, final):
            final.write_bytes(b"other writer")
            raise FileExistsError
        with patch.object(app.os, "link", side_effect=first_writer_wins):
            with self.assertRaisesRegex(ValueError, "output exists"):
                app.write_manifest(self.root, self.manifest, b"new")
        self.assertEqual(self.manifest.read_bytes(), b"other writer")
        self.assertFalse(list(self.base.glob(".backup-integrity-*.tmp")))

    def test_version(self):
        result = self.run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "0.15.0")

    def test_deterministic_digest_and_match(self):
        (self.root / "data.txt").write_bytes(b"abc")
        (self.root / "empty").mkdir()
        first = self.create()
        self.assertEqual(first.stdout, self.create().stdout)
        rows = json.loads(first.stdout)["entries"]
        self.assertEqual(rows["data.txt"]["sha256"], hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(rows["empty"], {"kind": "directory"})
        code, result = self.verify()
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "match")

    def test_all_four_diff_categories(self):
        for name in ("gone", "modified", "replace"):
            (self.root / name).write_bytes(b"old")
        self.create()
        (self.root / "gone").unlink()
        (self.root / "modified").write_bytes(b"new")
        (self.root / "replace").unlink()
        (self.root / "replace").mkdir()
        (self.root / "new").touch()
        code, result = self.verify()
        self.assertEqual(code, 1)
        self.assertEqual(result["changes"], {"missing": ["gone"], "changed": ["modified"],
                                            "type_changed": ["replace"], "unexpected": ["new"]})

    def test_traversal_and_invalid_manifest(self):
        for data in ('{"schema":"ayamil.backup-integrity/v1","entries":{"../escape":{"kind":"directory"}}}',
                     '{"schema":"ayamil.backup-integrity/v1","entries":{},"entries":{}}',
                     '{bad json'):
            with self.subTest(data=data):
                self.manifest.write_text(data, encoding="ascii")
                self.assertEqual(self.verify()[0], 2)

    def test_entry_and_byte_bounds(self):
        (self.root / "big").write_bytes(b"12345")
        (self.root / "a").touch()
        with self.assertRaisesRegex(ValueError, "byte limit"):
            app.snapshot(self.root, max_bytes=1)
        with self.assertRaisesRegex(ValueError, "count limit"):
            app.snapshot(self.root, max_entries=1)

    def test_inside_tree_manifest_is_rejected(self):
        p = self.create()
        self.manifest = self.root / "baseline.json"
        self.manifest.write_text(p.stdout, encoding="ascii")
        self.assertEqual(self.verify()[0], 2)

    def test_symlink_is_rejected_if_supported(self):
        target = self.base / "outside"
        target.touch()
        try:
            (self.root / "link").symlink_to(target)
        except (NotImplementedError, OSError):
            self.skipTest("symlink creation unavailable")
        self.assertEqual(self.run_cli("create", self.root).returncode, 2)

    def test_hardlink_is_rejected_if_supported(self):
        source = self.base / "outside"
        source.touch()
        try:
            (self.root / "alias").hardlink_to(source)
        except (NotImplementedError, OSError):
            self.skipTest("hardlink creation unavailable")
        self.assertEqual(self.run_cli("create", self.root).returncode, 2)

    def test_duplicate_portable_names_rejected(self):
        self.manifest.write_text(json.dumps({"schema": app.SCHEMA, "entries": {
            "Report": {"kind": "directory"}, "report": {"kind": "directory"}}
        }), encoding="ascii")
        self.assertEqual(self.verify()[0], 2)

    def test_manifest_missing_parent_is_incomplete(self):
        self.manifest.write_text(json.dumps({"schema": app.SCHEMA,
            "entries": {"folder/empty": {"kind": "directory"}}}), encoding="ascii")
        self.assertEqual(self.verify()[0], 2)

    def test_nonportable_names_rejected(self):
        for path in ("/root", "dir/NUL.txt", "COM¹.log", "ends.", "dot/../escape"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                app.portable(path)

    def test_linked_ancestor_rejected_if_supported(self):
        alias = self.base / "alias"
        real = self.base / "real"
        real.mkdir()
        (real / "sub").mkdir()
        try:
            alias.symlink_to(real, target_is_directory=True)
        except (NotImplementedError, OSError):
            self.skipTest("directory symlink creation unavailable")
        self.assertEqual(self.run_cli("create", alias / "sub").returncode, 2)

    def test_boolean_size_rejected(self):
        self.manifest.write_text(json.dumps({"schema": app.SCHEMA, "entries": {
            "file": {"kind": "file", "size": True, "sha256": "a" * 64}
        }}), encoding="ascii")
        self.assertEqual(self.verify()[0], 2)


if __name__ == "__main__":
    unittest.main()
