"""hermaguard-sweep on small real repositories."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SCRIPT = ROOT / "tools/hermaguard-sweep/hermaguard-sweep.py"
import importlib.util
spec = importlib.util.spec_from_file_location("hermaguard_sweep", SCRIPT)
SWEEP = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SWEEP)


class Sweep(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name, "repo")
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@t")
        self.git("config", "user.name", "t")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, files):
        for name, text in files.items():
            path = self.repo / name
            if text is None:
                path.unlink()
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c")
        return self.git("rev-parse", "HEAD")

    def sweep(self, base, head="HEAD", **kw):
        return SWEEP.analyse(str(self.repo), base, head, **kw)

    def flagged(self, out):
        return {(c["file"], c["function"]) for c in out["candidates"]}

    def test_a_sibling_writer_without_the_new_guard_is_flagged(self):
        base = self.commit({"tags.py": "def save_tag(name, tag):\n    return store(name, tag)\n"
                                        "def save_tag_batch(name, tag):\n    return store(name, tag)\n"})
        head = self.commit({"tags.py": "def save_tag(name, tag):\n    if len(tag) > 2000:\n        raise ValueError('tag too long')\n    return store(name, tag)\n"
                                        "def save_tag_batch(name, tag):\n    return store(name, tag)\n"})
        out = self.sweep(base)
        self.assertIn(("tags.py", "save_tag_batch"), self.flagged(out))
        self.assertNotIn(("tags.py", "save_tag"), self.flagged(out))
        self.assertTrue(out["guard_lines"])

    def test_a_sibling_that_also_has_the_guard_is_not_flagged(self):
        base = self.commit({"tags.py": "def one(tag):\n    return store(tag)\n\ndef two(tag):\n    return store(tag)\n"})
        self.commit({"tags.py": "def one(tag):\n    if len(tag) > 2000:\n        raise ValueError('tag too long')\n    return store(tag)\n"
                                "def two(tag):\n    if len(tag) > 2000:\n        raise ValueError('tag too long')\n    return store(tag)\n"})
        self.assertEqual(self.sweep(base)["candidates"], [])

    def test_go_writer_without_the_check_is_flagged(self):
        base = self.commit({"handler.go": "func Create(w http.ResponseWriter, r *http.Request) {\n\tstore.Save(r.FormValue(\"tags\"))\n}\n",
                            "store.go": "func Save(tags string) {\n\tdb.Exec(\"UPDATE blocks SET tags = ?\", tags)\n}\n",
                            "other.go": "func Unrelated() {\n\tprintln(\"hello\")\n}\n"})
        self.commit({"handler.go": "func Create(w http.ResponseWriter, r *http.Request) {\n\ttags := r.FormValue(\"tags\")\n\tif len(tags) > MaxTagBytes {\n\t\treturn\n\t}\n\tstore.Save(tags)\n}\n"})
        out = self.sweep(base)
        self.assertIn(("store.go", "Save"), self.flagged(out))

    def test_a_change_without_a_guard_gives_no_candidates(self):
        base = self.commit({"a.py": "def f(x):\n    return x + 1\n"})
        self.commit({"a.py": "def f(x):\n    return x + 2\n"})
        out = self.sweep(base)
        self.assertEqual((out["guard_lines"], out["candidates"]), ([], []))

    def test_a_guard_token_keeps_the_changed_function_out(self):
        base = self.commit({"a.py": "def mint(tenant):\n    return create(tenant)\n"})
        self.commit({"a.py": "def mint(tenant):\n    if tenant.offboarding:\n        raise ValueError('offboarding')\n    return create(tenant)\n"})
        out = self.sweep(base)
        self.assertEqual(out["candidates"], [])

    def test_guard_call_arguments_anchor_the_sweep_and_writers_rank_first(self):
        base = self.commit({"mint.py": "def mint_key(conn, tenantID):\n    return insert_api_key(conn, tenantID)\n",
                            "reader.py": "def read_tenant(conn, tenantID):\n    return conn.execute(\"SELECT * FROM tenants\").fetchone()\n"})
        self.commit({"handler.py": "def create(conn, tenantID):\n    if not lock_assignable_tenant(conn, tenantID):\n        raise ValueError('offboarding')\n    return store(tenantID)\n"})
        out = self.sweep(base)
        names = [c["function"] for c in out["candidates"]]
        self.assertEqual(names[0], "mint_key")
        mint = next(c for c in out["candidates"] if c["function"] == "mint_key")
        self.assertTrue(mint["written"])
        if "read_tenant" in names:          # it executes SQL, but writes nothing of the tenant
            self.assertGreater(names.index("read_tenant"), names.index("mint_key"))

    def test_rust_and_javascript_functions_are_found(self):
        base = self.commit({"save.rs": "pub fn save_tags(tags: &str) {\n    db.insert(tags);\n}\n",
                            "app.js": "export function saveTags(tags) {\n  db.insert(tags);\n}\n",
                            "other.rs": "fn unrelated() {}\n"})
        self.commit({"handler.rs": "pub fn create(tags: &str) {\n    if tag_over_cap(tags) {\n        return;\n    }\n    db.insert(tags);\n}\n"})
        out = self.sweep(base)
        self.assertIn(("save.rs", "save_tags"), self.flagged(out))
        self.assertIn(("app.js", "saveTags"), self.flagged(out))
        self.assertNotIn(("handler.rs", "create"), self.flagged(out))

    def test_files_are_read_from_the_head_commit_not_the_checkout(self):
        base = self.commit({"save.py": "def a(tag):\n    return store(tag)\n"})
        head = self.commit({"save.py": "def a(tag):\n    if len(tag) > 5:\n        raise ValueError('too long')\n    return store(tag)\n",
                            "sib.py": "def b(tag):\n    return store(tag)\n"})
        self.git("checkout", "-q", "--detach", base)     # the checkout is at base now
        out = self.sweep(base, head)
        self.assertIn(("sib.py", "b"), self.flagged(out))
        out2 = self.sweep(base, "HEAD")                   # HEAD is base: nothing to report
        self.assertEqual(out2["candidates"], [])

    def test_one_guard_does_not_hide_a_missing_other_rule(self):
        base = self.commit({"w.py": "def save_both(tags, tenant):\n    return store(tags, tenant)\n"})
        self.commit({"h.py": "def create(tags, tenant):\n    if tag_over_cap(tags):\n        raise ValueError('tag')\n    if lock_tenant(tenant) is False:\n        raise ValueError('tenant')\n    return store(tags, tenant)\n"})
        out = self.sweep(base)
        cands = {c["function"]: c for c in out["candidates"]}
        self.assertIn("save_both", cands)
        self.assertEqual(set(cands["save_both"]["unmet"]), {"tags", "tenant"})

    def test_a_call_less_guard_still_adds_its_anchor(self):
        base = self.commit({"w.py": "def save_tenant(tenant):\n    return store(tenant)\n", "o.py": "def save_one(tags):\n    return store(tags)\n"})
        self.commit({"h.py": "def create(tags, tenant):\n    if tag_over_cap(tags):\n        raise ValueError('tag')\n    if tenant.blocked:\n        raise ValueError('blocked')\n    return store(tags, tenant)\n"})
        out = self.sweep(base)
        names = {c["function"] for c in out["candidates"]}
        self.assertIn("save_tenant", names)
        self.assertIn("save_one", names)

    def test_a_brace_in_a_string_does_not_end_a_javascript_function(self):
        base = self.commit({"s.js": 'function saveTags(tags) {\n  const s = "}";\n  return db.insert(tags);\n}\n'})
        self.commit({"handler.js": 'function create(tags) {\n  if (tagOverCap(tags)) { throw new Error("cap"); }\n  return db.insert(tags);\n}\n'})
        out = self.sweep(base)
        self.assertIn(("s.js", "saveTags"), self.flagged(out))

    def test_a_newline_in_a_filename_does_not_break_the_reader(self):
        base = self.commit({"save.py": "def a(tag):\n    return store(tag)\n"})
        self.commit({"save.py": "def a(tag):\n    if len(tag) > 5:\n        raise ValueError('too long')\n    return store(tag)\n",
                     "a\nb.py": "def weird(tag):\n    return store(tag)\n",
                     "sib.py": "def b(tag):\n    return store(tag)\n"})
        self.assertIn(("sib.py", "b"), self.flagged(self.sweep(base)))

    def test_each_assertion_is_its_own_guard(self):
        base = self.commit({"w.py": "def save_tags(tags):\n    return store(tags)\n\ndef save_tenant(tenant):\n    return store(tenant)\n"})
        self.commit({"h.py": "def f(tags, tenant):\n    assert valid_tags(tags)\n    assert tenant_active(tenant)\n    return store(tags, tenant)\n"})
        names = {c["function"] for c in self.sweep(base)["candidates"]}
        self.assertIn("save_tags", names)
        self.assertIn("save_tenant", names)

    def test_rust_lifetimes_do_not_swallow_the_function_block(self):
        base = self.commit({"a.rs": "pub fn save(tags: &'static str) -> bool {\n    db.insert(tags);\n}\n\n"
                                    "pub fn later(tags: &str) {\n    db.insert(tags);\n}\n"})
        self.commit({"h.rs": "pub fn create(tags: &str) {\n    if tag_over_cap(tags) {\n        return;\n    }\n    db.insert(tags);\n}\n"})
        flagged = self.flagged(self.sweep(base))
        self.assertIn(("a.rs", "save"), flagged)
        self.assertIn(("a.rs", "later"), flagged)

    def test_cli_json_and_exit_codes(self):
        base = self.commit({"a.py": "def f(tag):\n    return store(tag)\n\ndef g(tag):\n    return store(tag)\n"})
        self.commit({"a.py": "def f(tag):\n    if len(tag) > 10:\n        raise ValueError('too long')\n    return store(tag)\n\ndef g(tag):\n    return store(tag)\n"})
        out = Path(self.tmp.name, "o.json")
        done = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(self.repo), "--base", base, "--json", str(out)],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(out.read_text())
        self.assertEqual(data["tool"], "hermaguard-sweep")
        self.assertTrue(any(c.get("function") == "g" for c in data["candidates"]))
        bad = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(self.repo), "--base", "nope"],
                             capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
