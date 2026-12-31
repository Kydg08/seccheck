import contextlib
import base64
import email.message
import hashlib
import io
import json
import subprocess
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

from seccheck import cli, code_js, code_multi, code_py, deps, osvdb, quick, report, secrets, source, web
from seccheck.versions import match_affected, pep440_key, parse_constraints, semver_key, version_key

ADVISORIES = {
    "npm": [
        {
            "id": "GHSA-aaaa-aaaa-aaaa",
            "aliases": ["CVE-2020-0001"],
            "summary": "lodash 취약점",
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "lodash"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
                }
            ],
        },
        {
            "id": "GHSA-jjjj-jjjj-jjjj",
            "summary": "jquery XSS",
            "database_specific": {"severity": "MODERATE"},
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "jquery"},
                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "3.5.0"}]}],
                }
            ],
        },
        # 별칭으로 묶이지만 수정 버전이 다르고(1.1, 1.3), 1.3에는 새 취약점이 있어 1.4가 답이다.
        *(
            {
                "id": f"GHSA-{n}",
                "aliases": aliases,
                "summary": n,
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "chain"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": low}, {"fixed": high}]}],
                    }
                ],
            }
            for n, aliases, low, high in (
                ("one", ["GHSA-two"], "0", "1.1.0"),
                ("two", ["GHSA-one"], "0", "1.3.0"),
                ("new", [], "1.2.0", "1.4.0"),
            )
        ),
        {
            "id": "MAL-2024-1",
            "summary": "악성",
            "affected": [{"package": {"ecosystem": "npm", "name": "evil"}, "versions": ["1.0.0"]}],
        },
        {
            "id": "GHSA-wwww-wwww-wwww",
            "withdrawn": "2024-01-01T00:00:00Z",
            "affected": [{"package": {"ecosystem": "npm", "name": "safe"}, "versions": ["1.0.0"]}],
        },
    ],
    "PyPI": [
        {
            "id": "GHSA-bbbb-bbbb-bbbb",
            "aliases": ["CVE-2021-0002"],
            "summary": "flask 취약점",
            "database_specific": {"severity": "CRITICAL"},
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "Flask_Thing"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}],
                }
            ],
        },
        {
            "id": "PYSEC-2021-2",
            "aliases": ["CVE-2021-0002"],
            "details": "같은 취약점",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "flask-thing"}, "versions": ["1.0"]}],
        },
    ],
}


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.root = self.tmp / "target"
        self.root.mkdir()
        self.db = self.tmp / "osv.sqlite"
        for eco, records in ADVISORIES.items():
            archive = self.tmp / f"{eco}.zip"
            with zipfile.ZipFile(archive, "w") as z:
                for r in records:
                    z.writestr(f"{r['id']}.json", json.dumps(r))
            osvdb.import_zip(self.db, eco, archive)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def scan(self, **kw):
        return source.scan(self.root, self.db, **kw)


class Versions(unittest.TestCase):
    def test_order(self):
        py = ["1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.10", "1!0.1"]
        js = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0", "1.10.0"]
        self.assertEqual(py, sorted(reversed(py), key=pep440_key))
        self.assertEqual(js, sorted(reversed(js), key=semver_key))
        self.assertEqual(pep440_key("1.0"), pep440_key("1.0.0"))

    def test_order_other_ecosystems(self):
        cases = {
            "Maven": ["1.0-alpha1", "1.0-beta2", "1.0-M1", "1.0-RC1", "1.0-SNAPSHOT", "1.0", "1.0.sp1", "1.0.1", "1.10"],
            "RubyGems": ["1.0.a", "1.0.rc1", "1.0", "1.0.0.1", "1.0.1", "1.10"],
            "Packagist": ["1.0.0-dev", "1.0.0-alpha1", "1.0.0-beta.2", "1.0.0-RC1", "1.0.0", "1.0.0-p1", "1.0.0.1", "1.10.0"],
            "NuGet": ["1.0.0-alpha", "1.0.0-beta.2", "1.0.0-beta.10", "1.0.0", "1.0.0.1", "1.10"],
            "Go": ["0.0.0-20200101000000-abcdefabcdef", "0.0.0-20210101000000-aaaaaaaaaaaa", "1.0.0", "2.0.0+incompatible"],
        }
        for eco, ordered in cases.items():
            self.assertEqual(ordered, sorted(reversed(ordered), key=lambda v: version_key(eco, v)), eco)
        for eco, a, b in (("Maven", "1.0.0.Final", "1"), ("RubyGems", "1.0", "1"), ("Packagist", "v1.0", "1.0.0"), ("NuGet", "1.0", "1.0.0.0")):
            self.assertEqual(version_key(eco, a), version_key(eco, b), eco)

    def test_ranges(self):
        events = [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}, {"introduced": "2.0.0"}, {"last_affected": "2.3.0"}]
        aff = {"ranges": [{"events": events}]}
        expected = {"0.9.0": False, "1.0.0": True, "1.4.9": True, "1.5.0": False, "2.0.0": True, "2.3.0": True, "2.3.1": False}
        for version, hit in expected.items():
            self.assertEqual(match_affected("npm", version, aff)[0], hit, version)
        self.assertEqual(match_affected("npm", "1.2.0", aff), (True, "1.5.0"))

    def test_introduced_zero_covers_pseudo_versions(self):
        aff = {"ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.0.0-20210520170846-37e1c6afe023"}]}]}
        self.assertTrue(match_affected("Go", "0.0.0-20180101000000-aaaaaaaaaaaa", aff)[0])
        self.assertFalse(match_affected("Go", "0.0.0-20220101000000-aaaaaaaaaaaa", aff)[0])
        self.assertFalse(match_affected("Go", "0.7.0", aff)[0])

    def test_composer_constraints(self):
        aff = {"constraints": parse_constraints(">=1.0,<1.5|2.0.0 - 2.3.1||=3.0.0|>=4.0.0@RC <=4.1")}
        expected = {"0.9": False, "1.4.9": True, "1.5": False, "2.3.1": True, "2.3.2": False, "3.0.0": True, "3.0.1": False, "4.1.0": True}
        for version, hit in expected.items():
            self.assertEqual(match_affected("Packagist", version, aff)[0], hit, version)
        self.assertEqual(match_affected("Packagist", "1.2", aff), (True, "1.5"))

    def test_packagist_feed_merges_with_osv(self):
        feed = {"advisories": {"A/b": [{"advisoryId": "PKSA-1", "packageName": "A/b", "cve": "CVE-1", "title": "t",
                "affectedVersions": "<2.0", "severity": "high", "sources": [{"remoteId": "GHSA-x"}, {"remoteId": "a/b/x.yaml"}]}]}}  # fmt: skip
        ((name, entry),) = osvdb._packagist_entries(feed)
        self.assertEqual((name, entry["aliases"], entry["severity"]), ("a/b", ["CVE-1", "GHSA-x"], "high"))

    def test_last_known_upper_bound(self):
        aff = {"ranges": [{"events": [{"introduced": "0"}], "last_known": "<= 1.2.3"}]}
        self.assertTrue(match_affected("npm", "1.2.3", aff)[0])
        self.assertFalse(match_affected("npm", "1.2.4", aff)[0])

    def test_cvss(self):
        self.assertEqual(osvdb.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(osvdb.cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertIsNone(osvdb.cvss3_score("CVSS:4.0/AV:N"))


class Lockfiles(Base):
    def names(self, parsed):
        return sorted(f"{p.name}@{p.version}" for p in parsed.packages)

    def test_npm(self):
        v3 = {"packages": {"": {"version": "9.9.9"}, "node_modules/a": {"version": "1.0.0"},
                           "node_modules/a/node_modules/@s/b": {"version": "2.0.0"},
                           "node_modules/alias": {"name": "real", "version": "3.0.0"},
                           "node_modules/ws": {"link": True}, "packages/ws": {"version": "1.0.0"}}}  # fmt: skip
        self.assertEqual(self.names(deps.parse_package_lock(json.dumps(v3))), ["@s/b@2.0.0", "a@1.0.0", "real@3.0.0"])
        v1 = {"dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
                               "x": {"version": "npm:real@3.0.0"}}}  # fmt: skip
        self.assertEqual(self.names(deps.parse_package_lock(json.dumps(v1))), ["a@1.0.0", "b@2.0.0", "real@3.0.0"])

    def test_yarn(self):
        text = '''# yarn lockfile v1
"@s/a@^1.0.0", "@s/a@^1.1.0":
  version "1.2.0"
  dependencies:
    version "^9.0.0"
b@~2.0.0:
  version "2.0.1"
"c@npm:real@^3.0.0":
  version: 3.1.0
"d@npm:^4.0.0":
  version: 4.0.0
"mine@workspace:.":
  version: 0.0.0-use.local
'''
        self.assertEqual(self.names(deps.parse_yarn_lock(text)), ["@s/a@1.2.0", "b@2.0.1", "d@4.0.0", "real@3.1.0"])

    def test_pnpm(self):
        text = "importers:\n  .:\n    x: 1\npackages:\n  /a@1.0.0:\n    dev: true\n  '@s/b@2.0.0(peer@1.0.0)':\n    x: y\n" \
               "  /c/3.0.0_peer@1.0.0:\n    x: y\nsnapshots:\n  z@9.0.0: {}\n"  # fmt: skip
        self.assertEqual(self.names(deps.parse_pnpm_lock(text)), ["@s/b@2.0.0", "a@1.0.0", "c@3.0.0"])

    def test_python(self):
        self.write("base.txt", "Included==1.0\n")
        req = self.write("requirements.txt", "-r base.txt\n-r ../outside.txt\nA_b[x]==1.2 ; python_version>'3'\n"
                         "c==2.0 \\\n  --hash=sha256:abc\nd>=1\n# 주석\ne==1.*  # 끝\n-e .\n--index-url https://x\n")  # fmt: skip
        (self.tmp / "outside.txt").write_text("outside==1.0")
        parsed = deps.parse_requirements(req, self.root, set())
        self.assertEqual(self.names(parsed), ["A_b@1.2", "Included@1.0", "c@2.0"])
        self.assertEqual(parsed.unpinned, ["-r ../outside.txt", "d>=1", "e==1.*", "-e ."])
        uv = '[[package]]\nname="x"\nversion="1"\nsource={registry="r"}\n[[package]]\nname="me"\nversion="0"\nsource={editable="."}\n'
        self.assertEqual(self.names(deps.parse_toml_lock(uv)), ["x@1"])

    def test_php_go_ruby_rust(self):
        lock = {"packages": [{"name": "a/b", "version": "v1.2.3"}, {"name": "c/d", "version": "dev-main"}], "packages-dev": []}
        parsed = deps.parse_composer_lock(json.dumps(lock))
        self.assertEqual((self.names(parsed), parsed.unpinned), (["a/b@1.2.3"], ["c/d dev-main"]))
        go = "module x\n\ntoolchain go1.21.0\nrequire a.io/x v1.0.0\nrequire (\n\tb.io/y v2.0.0+incompatible // indirect\n" \
             "\tc.io/z v1.0.0\n\td.io/w v1.0.0\n)\nreplace c.io/z => ../z\nreplace d.io/w v1.0.0 => e.io/w v1.5.0\n"  # fmt: skip
        self.assertEqual(self.names(deps.parse_go_mod(go)),
                         ["a.io/x@1.0.0", "b.io/y@2.0.0+incompatible", "e.io/w@1.5.0", "stdlib@1.21.0"])  # fmt: skip
        gem = "PATH\n  specs:\n    mine (0.1)\nGEM\n  specs:\n    rack (2.0.1)\n      dep (>= 1)\n    noko (1.1.0-x86_64-linux)\n\nPLATFORMS\n  ruby\n"
        self.assertEqual(self.names(deps.parse_gemfile_lock(gem)), ["noko@1.1.0", "rack@2.0.1"])
        cargo = '[[package]]\nname="me"\nversion="0.1.0"\n[[package]]\nname="t"\nversion="0.1.43"\nsource="registry+https://x"\n'
        self.assertEqual(self.names(deps.parse_cargo_lock(cargo)), ["t@0.1.43"])
        bun = '{\n  "packages": {\n    "a": ["a@1.0.0", "", {}, "sha"],\n    "x/@s/b": ["@s/b@2.0.0", {}],\n  }\n}'
        self.assertEqual(self.names(deps.parse_bun_lock(bun)), ["@s/b@2.0.0", "a@1.0.0"])

    def test_java_dotnet(self):
        pom = """<project xmlns="http://maven.apache.org/POM/4.0.0"><version>9</version>
          <parent><groupId>p</groupId><artifactId>boot</artifactId><version>2.5.0</version></parent>
          <properties><log.v>2.14.1</log.v></properties><dependencies>
          <dependency><groupId>g</groupId><artifactId>log</artifactId><version>${log.v}</version></dependency>
          <dependency><groupId>g</groupId><artifactId>managed</artifactId></dependency></dependencies></project>"""
        parsed = deps.parse_pom(pom)
        self.assertEqual(self.names(parsed), ["g:log@2.14.1", "p:boot@2.5.0"])
        self.assertIn("g:managed", parsed.unpinned)
        with self.assertRaises(ValueError):
            deps.parse_pom('<!DOCTYPE x [<!ENTITY a "b">]><project/>')
        gradle = """implementation 'org.a:b:1.0'\n// implementation 'org.c:old:1.0'\napi("org.d:e:2.0.1")\nimplementation "org.f:g"
          implementation "org.h:i:$ver"\nmaven { url 'https://repo.x.org/a' }\nproject(':core')"""
        parsed = deps.parse_gradle(gradle)
        self.assertEqual((self.names(parsed), parsed.unpinned), (["org.a:b@1.0", "org.d:e@2.0.1"], ["org.f:g", "org.h:i"]))
        self.assertEqual(self.names(deps.parse_gradle("# c\norg.a:b:1.0=runtimeClasspath\nempty=x\n")), ["org.a:b@1.0"])
        catalog = '[versions]\nv="1.2"\n[libraries]\na={module="g:a",version.ref="v"}\nb="g:b:2.0"\nc={group="g",name="c"}\n'
        parsed = deps.parse_version_catalog(catalog)
        self.assertEqual((self.names(parsed), parsed.unpinned), (["g:a@1.2", "g:b@2.0"], ["g:c"]))
        csproj = '<Project><ItemGroup><PackageReference Include="A.B" Version="1.0.0"/><PackageReference Include="C"/></ItemGroup></Project>'
        parsed = deps.parse_dotnet_xml(csproj)
        self.assertEqual((self.names(parsed), parsed.unpinned), (["A.B@1.0.0"], ["C"]))

    def test_script_urls(self):
        cases = {
            "https://code.jquery.com/jquery-3.4.1.min.js": "jquery@3.4.1",
            "https://code.jquery.com/ui/1.12.1/jquery-ui.js": "jquery-ui@1.12.1",
            "https://cdn.jsdelivr.net/npm/@vue/shared@3.2.0/x.js": "@vue/shared@3.2.0",
            "https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.1.0/js/bootstrap.js": "bootstrap@4.1.0",
            "/js/jquery-1.12.4.min.js": "jquery@1.12.4",
            "https://cdn.jsdelivr.net/npm/vue@3": None,
            "/app.js": None,
        }
        for url, expected in cases.items():
            p = deps.package_from_script_url(url)
            self.assertEqual(p and f"{p.name}@{p.version}", expected, url)


class CodeRules(unittest.TestCase):
    def rules(self, scanner, text):
        return sorted({rule for rule, _ in scanner.scan(text)})

    def test_python_bad(self):
        cases = {
            "eval(x)": "eval",
            "import os\nos.system('ls ' + x)": "shell",
            "from subprocess import run as r\nr(cmd, shell=True)": "shell",
            "cur.execute(f'SELECT {x}')": "sql",
            "cur.execute('SELECT %s' % x)": "sql",
            "def f(x):\n q = 'SELECT ' + x\n cur.execute(q)": "sql",
            "import pickle\npickle.loads(x)": "pickle",
            "import yaml\nyaml.load(x)": "yaml",
            "import requests as rq\nrq.get(u, verify=False)": "tls",
            "app.run(debug=True)": "debug",
            "ALLOWED_HOSTS = ['*']": "hosts",
            "from flask import render_template_string\nrender_template_string(x)": "template",
            "import jwt\njwt.decode(t, options={'verify_signature': False})": "jwt",
            "import hashlib\nhashlib.md5(x)": "hash",
        }
        for text, rule in cases.items():
            self.assertEqual(self.rules(code_py, text), [rule], text)

    def test_python_good(self):
        for text in (
            "eval('1+1')",
            "import subprocess\nsubprocess.run(['ls', x])\nsubprocess.run('ls', shell=True)",
            "cur.execute('SELECT * FROM t WHERE id = %s', (x,))",
            "import yaml\nyaml.load(x, Loader=yaml.SafeLoader)\nyaml.safe_load(x)",
            "import hashlib\nhashlib.md5(x, usedforsecurity=False)\nhashlib.sha256(x)",
            "# eval(x)\ns = 'eval(x)'",
            "model.eval()\nre.compile(x)",
            "print(f'{x}')\nlog.text(f'{x}')",
        ):
            self.assertEqual(self.rules(code_py, text), [], text)

    def test_js_bad(self):
        cases = {
            "eval(x)": "eval",
            "new Function('a', body)": "eval",
            "exec(`ls ${x}`)": "shell",
            "child_process.execSync('ls ' + x)": "shell",
            "db.query(`SELECT * FROM t WHERE id=${id}`)": "sql",
            "db.query(\"SELECT * FROM t WHERE id='\" + id)": "sql",
            "el.innerHTML = x;": "html",
            "el.innerHTML = '<b>' + x;": "html",
            "el.innerHTML = `<b>${x}</b>`;": "html",
            "<div dangerouslySetInnerHTML={{__html: x}} />": "html",
            "https.request({rejectUnauthorized: false})": "tls",
            "app.use(cors())": "cors",
            "jwt.verify(t, k, {algorithms: ['none']})": "jwt",
            "res.cookie('s', v, {httpOnly: false})": "cookie",
        }
        for text, rule in cases.items():
            self.assertEqual(self.rules(code_js, text), [rule], text)

    def test_js_good(self):
        for text in (
            "// eval(x)\n/* el.innerHTML = x */",
            "el.innerHTML = '';",
            "el.innerHTML = '<b>hi</b>';",
            "el.innerHTML = `<b>hi</b>`;",
            "if (el.innerHTML === x) {}",
            "el.textContent = x",
            "db.query('SELECT * FROM t WHERE id = ?', [id])",
            "regex.exec(`a${x}`)",
            "execFile('ls', [x])",
            "app.use(cors({origin: 'https://a.example'}))",
        ):
            self.assertEqual(self.rules(code_js, text), [], text)

    def test_other_languages_bad(self):
        cases = [
            ("PHP", '$db->query("SELECT * FROM t WHERE id=$id");', "sql"),
            ("PHP", "$q = 'SELECT * FROM t WHERE id=' . $_GET['id'];", "sql"),
            ("PHP", "shell_exec('ls ' . $x);", "shell"),
            ("PHP", "include($_GET['page']);", "include"),
            ("PHP", "echo 'hi ' . $_GET['name'];", "html"),
            ("PHP", "unserialize($_COOKIE['x']);", "deserialize"),
            ("PHP", "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);", "tls"),
            ("Java", 'st.executeQuery("SELECT * FROM t WHERE id=" + id);', "sql"),
            ("Java", 'String sql = "SELECT * FROM t WHERE id=" + id;', "sql"),
            ("Java", 'Runtime.getRuntime().exec("ping " + host);', "shell"),
            ("Java", "new ObjectInputStream(in).readObject();", "deserialize"),
            ("Java", "http.csrf(csrf -> csrf.disable());", "csrf"),
            ("Kotlin", 'db.rawQuery("SELECT * FROM t WHERE id=$id", null)', "sql"),
            ("Go", 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE id=%s", id))', "sql"),
            ("Go", 'exec.Command("sh", "-c", cmd)', "shell"),
            ("Go", "&tls.Config{InsecureSkipVerify: true}", "tls"),
            ("Ruby", 'User.where("name = \'#{params[:n]}\'")', "sql"),
            ("Ruby", 'system("ls #{dir}")', "shell"),
            ("Ruby", "out = `ls #{dir}`", "shell"),
            ("Ruby", "http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "tls"),
            ("Ruby", "Marshal.load(data)", "deserialize"),
            ("C#", 'new SqlCommand("SELECT * FROM t WHERE id=" + id, c);', "sql"),
            ("C#", 'db.Users.FromSqlRaw($"SELECT * FROM t WHERE id={id}");', "sql"),
            ("C#", "new BinaryFormatter().Deserialize(s);", "deserialize"),
            ("C#", "@Html.Raw(Model.Body)", "html"),
        ]
        for language, text, rule in cases:
            self.assertEqual([r for r, _ in code_multi.scan(text, language)], [rule], f"{language}: {text}")

    def test_other_languages_good(self):
        cases = [
            ("PHP", '$db->prepare("SELECT * FROM t WHERE id = ?");'),
            ("PHP", "echo htmlspecialchars($_GET['name']);"),
            ("PHP", "# eval($x)\n// system($x)\n$pdo->exec($sql); $obj->eval($x);"),
            ("PHP", "shell_exec('ls ' . escapeshellarg($x));"),
            ("Java", 'conn.prepareStatement("SELECT * FROM t WHERE id = ?");'),
            ("Java", 'String sql = "SELECT * " + "FROM t";'),
            ("Go", 'db.Query("SELECT * FROM t WHERE id=$1", id)\nexec.Command("ls", dir)'),
            ("Ruby", 'User.where("name = ?", params[:n])\n# system("ls #{x}")\nYAML.safe_load(x)'),
            ("Ruby", 'raise "path `#{x}` missing"\nif mode != OpenSSL::SSL::VERIFY_NONE\nend'),
            ("C#", 'new SqlCommand("SELECT * FROM t WHERE id=@id", c);\ndb.Users.FromSqlInterpolated($"SELECT {id}");'),
        ]
        for language, text in cases:
            self.assertEqual(code_multi.scan(text, language), [], f"{language}: {text}")

    def test_sql_with_bound_values_is_medium(self):
        js = lambda t: [r for r, _ in code_js.scan(t)]  # noqa: E731
        py = lambda t: [r for r, _ in code_py.scan(t)]  # noqa: E731
        other = lambda lang: lambda t: [r for r, _ in code_multi.scan(t, lang)]  # noqa: E731
        bound = [
            (js, "db.query(`UPDATE t SET ${cols.join(', ')} WHERE id = ?`, [...vals, id])"),
            (js, "db.query(`SELECT * FROM t WHERE id IN (${ids.map(() => '?').join(',')})`, ids)"),
            (js, "db.query(`SELECT * FROM ${table} WHERE id = $1`, [id])"),
            (js, "db.query('SELECT * FROM ' + table + ' WHERE id = ?', [id])"),
            (py, "cur.execute(f'SELECT * FROM {table} WHERE id = ?', (x,))"),
            (py, "cur.execute(f'SELECT * FROM t WHERE id IN ({placeholders})', ids)"),
            (py, "q = 'UPDATE t SET {} WHERE id = ?'.format(cols)\ncur.execute(q, v)"),
            (other("Java"), 'st.executeQuery("SELECT * FROM " + table + " WHERE id = ?");'),
            (other("Go"), 'db.Query(fmt.Sprintf("SELECT * FROM %s WHERE id = ?", table), id)'),
            (other("PHP"), '$q = "UPDATE t SET $cols WHERE id = ?";'),
            (other("Ruby"), 'User.where("#{column} = ?", x)'),
            (other("C#"), 'new SqlCommand($"SELECT * FROM {table} WHERE id = @id", c);'),
        ]
        direct = [
            (js, "db.query(`SELECT * FROM t WHERE id = ? AND name = '${name}'`, [id])"),
            (js, "db.query('SELECT * FROM t WHERE a = ? AND id = ' + id, [a])"),
            (js, "db.query(`SELECT * FROM t WHERE id IN (${ids.join(',')}) AND a = ?`, [a])"),
            (js, "db.query(`SELECT * FROM t WHERE id = ${id ? id : 0}`)"),
            (js, "db.query(`SELECT * FROM ${table}`)"),
            (js, "db.query(`SELECT * FROM t WHERE a = ? LIMIT ${n}`, [a])"),
            (py, "cur.execute(f'SELECT * FROM t WHERE a = ? AND id = {x}', (a,))"),
            (py, "cur.execute('SELECT * FROM t WHERE a = ? AND id = %s' % x, (a,))"),
            (other("Java"), 'st.executeQuery("SELECT * FROM t WHERE a = ? AND id = " + id);'),
            (other("Go"), 'db.Query(fmt.Sprintf("SELECT * FROM t WHERE a = ? AND id = %s", id), a)'),
            (other("PHP"), '$q = "SELECT * FROM t WHERE a = ? AND id = $id";'),
            (other("Ruby"), 'User.where("a = ? AND name = \'#{n}\'", a)'),
            (other("C#"), 'new SqlCommand($"SELECT * FROM t WHERE a = @a AND id = {id}", c);'),
        ]
        for expected, cases in (("sql-bound", bound), ("sql", direct)):
            for scan, text in cases:
                self.assertEqual(scan(text), [expected], text)
        self.assertEqual(code_js.RULES["sql-bound"][0], "medium")
        self.assertEqual(code_js.RULES["sql"][0], "high")

    def test_line_numbers(self):
        self.assertEqual(code_js.scan("/* a\n b */\nconst u = 'http://x'; eval(y)"), [("eval", 3)])
        html = "<p>eval(x)</p>\n<script src='a.js'></script>\n<script>\nel.innerHTML = x;\n</script>"
        self.assertEqual(code_js.scan(code_js.script_only(html)), [("html", 4)])


class Secrets(unittest.TestCase):
    def test_found_and_masked(self):
        key = "AKIA" + "ABCDEFGHIJKLMNOP"
        self.assertEqual(secrets.scan(f"\nk = '{key}'")[0][:3], ("AWS 액세스 키", "critical", 2))
        self.assertNotIn(key, str(secrets.scan(f"k = '{key}'")))
        self.assertEqual(len(secrets.scan("db_password = 'hunter2hunter2'")), 1)
        self.assertNotIn("hunter2", str(secrets.scan("db_password = 'hunter2hunter2'")))
        self.assertEqual(len(secrets.scan("postgres://u:s3cretpw@db.internal/x")), 1)

    def test_discord_google_supabase(self):
        def jwt(role):
            body = base64.urlsafe_b64encode(json.dumps({"iss": "supabase", "role": role}).encode()).decode().rstrip("=")
            return "eyJ" + "hbGciOiJIUzI1NiJ9." + body + "." + "s" * 43

        cases = {
            "디스코드 봇 토큰": "M" + "T" * 25 + "." + "Gabcde" + "." + "x" * 38,
            "구글 로그인 Client Secret": "GOCSPX" + "-" + "a" * 28,
            "Supabase 비밀 키": "sb_" + "secret_" + "a1" * 15,
            "Supabase 비밀 키(service_role)": jwt("service_role"),
        }
        for kind, value in cases.items():
            for line in (f"const k = '{value}'", f"KEY={value}"):
                ((found, severity, _, masked),) = secrets.scan(line)
                self.assertEqual((found, severity), (kind, "critical"))
                self.assertNotIn(value, masked)
        # 브라우저에 공개해도 되는 키는 잡지 않는다.
        self.assertEqual(secrets.scan(f"const k = '{jwt('anon')}'"), [])
        self.assertEqual(secrets.scan("const k = 'sb_publishable_" + "a1" * 15 + "'"), [])

    def test_ignored(self):
        for text in ("password = 'changeme123'", "secret = os.environ['X']", "const password = 'passwordField'",
                     "postgres://user:password@localhost/x", "api_key: 'your-api-key-1'"):  # fmt: skip
            self.assertEqual(secrets.scan(text), [], text)


class SourceScan(Base):
    def test_dependencies(self):
        self.write("package-lock.json", json.dumps({"packages": {
            "node_modules/lodash": {"version": "4.17.20"}, "node_modules/evil": {"version": "1.0.0"},
            "node_modules/safe": {"version": "1.0.0"}}}))  # fmt: skip
        self.write("requirements.txt", "flask.thing==1.0\n")
        found = {f.title.split()[0]: f for f in self.scan().findings}
        self.assertEqual(set(found), {"lodash", "evil", "flask.thing"})
        self.assertIn("4.17.21", found["lodash"].fix)
        self.assertEqual(found["evil"].severity, "critical")
        # GHSA와 PYSEC에 중복 등록된 같은 CVE는 한 건이다.
        self.assertEqual([r["id"] for r in found["flask.thing"].refs], ["CVE-2021-0002"])

    def test_recommended_version_is_itself_safe(self):
        self.write("package.json", '{"dependencies": {"chain": "1.0.0"}}')
        (finding,) = self.scan().findings
        self.assertEqual(len(finding.refs), 1)
        self.assertEqual(finding.fix, "chain 1.4.0 이상으로 업데이트")

    def test_target_is_not_modified(self):
        self.write("app.py", "open('created_by_target', 'w')\neval(x)\n")
        self.write("package.json", '{"scripts": {"preinstall": "touch pwned"}, "dependencies": {"lodash": "4.17.20"}}')

        def snapshot():
            return {p.relative_to(self.root): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
                    for p in self.root.rglob("*") if p.is_file()}  # fmt: skip

        before = snapshot()
        self.assertEqual(len(self.scan().findings), 2)
        self.assertEqual(before, snapshot())

    def test_symlink_outside_is_not_read(self):
        outside = self.tmp / "outside.py"
        outside.write_text("eval(x)")
        (self.root / "link.py").symlink_to(outside)
        self.assertEqual(self.scan().findings, [])

    def test_missing_db_is_not_reported_as_safe(self):
        self.write("package-lock.json", json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.20"}}}))
        result = source.scan(self.root, self.tmp / "none.sqlite")
        self.assertTrue(result.errors)
        self.assertEqual(cli.exit_code([result], "high"), 2)

    def test_incomplete_inputs_are_reported(self):
        self.write("package-lock.json", "{broken")
        self.write("bad.py", "def (")
        self.write("mix.lock", "%{}")
        self.write("sub/requirements.txt", "django>=3\n")
        self.write("dist/a.js", "eval(x)")
        result = self.scan()
        self.assertEqual(len(result.errors), 2)
        self.assertTrue(any("mix.lock" in n for n in result.notices))
        self.assertTrue(any("django>=3" in n for n in result.notices))
        self.assertTrue(any("(dist)" in n for n in result.notices))

    def test_env_and_ignore_mark(self):
        self.write(".env", "API_KEY=abc")
        self.write("a.py", "eval(x)  # seccheck: ignore\n")
        result = self.scan()
        self.assertEqual([f.rule for f in result.findings], ["env-not-ignored"])
        self.assertTrue(any("1건을 제외" in n for n in result.notices))
        self.write(".gitignore", ".env*\n")
        self.assertEqual(self.scan().findings, [])

    def test_committed_env_is_found_even_if_ignored(self):
        def git(*args):
            subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

        self.write("app/.env", "API_KEY=abc")
        self.write("app/.env.local", "API_KEY=abc")
        for i in range(9):
            self.write(f"app/{'n' * i}.txt", "x")
        self.assertTrue(any("이미 커밋된" in n for n in self.scan().notices))  # Git 정보가 없으면 모른다고 알린다
        git("init", "-q")
        git("add", ".")
        git("rm", "-q", "--cached", "app/.env.local")
        self.write(".gitignore", ".env*\n")
        for version in ("2", "4"):
            git("update-index", "--index-version", version)
            found = [(f.rule, f.severity, f.location) for f in self.scan().findings]
            self.assertEqual(found, [("env-tracked", "high", "app/.env")], version)
        git("rm", "-q", "--cached", "app/.env")
        self.assertEqual(self.scan().findings, [])

    def test_reports_escape_content(self):
        self.write("a.js", "el.innerHTML = '<script>alert(1)</script>' + x; // \x1b[31m\n")
        result = self.scan()
        self.assertNotIn("<script>alert", report.to_html([result]))
        self.assertNotIn("\x1b", report.to_text([result]))
        self.assertEqual(len(json.loads(report.to_json([result]))["reports"][0]["findings"]), 1)

    def test_cli(self):
        self.write("a.py", "eval(x)\n")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["--db", str(self.db), "code", str(self.root)]), 1)
            self.assertEqual(cli.main(["--db", str(self.db), "code", str(self.root), "--fail-on", "critical"]), 0)
        self.assertIn("a.py:1", out.getvalue())


class Quick(Base):
    def test_classify_and_split(self):
        spaced = self.root / "내 프로젝트"
        spaced.mkdir()
        self.assertEqual(quick.classify(str(self.root)), self.root)
        for url in ("example.com", "example.com/a", "http://x", "localhost:3000"):
            self.assertEqual(quick.classify(url), url)
        for bad in ("./없음", "C:\\없음", "오타", "/no/such.dir", str(self.write("a.txt", ""))):
            with self.assertRaises(ValueError, msg=bad):
                quick.classify(bad)
        for line in (str(spaced), f'"{spaced}"', f"'{spaced}' "):
            self.assertEqual(quick.split_targets(line), [str(spaced)])
        self.assertEqual(quick.split_targets(str(spaced).replace(" ", "\\ ")), [str(spaced)])
        self.assertEqual(quick.split_targets(f'a.example "{spaced}"'), ["a.example", str(spaced)])
        self.assertEqual(quick.split_targets("  "), [])

    def test_downloads_only_what_is_missing_or_old(self):
        with mock.patch.object(osvdb, "update") as update:
            quick.prepare_db(self.db, ("npm",), lambda _: None)
            update.assert_not_called()
            quick.prepare_db(self.db, ("npm", "Go"), lambda _: None)
            self.assertEqual(update.call_args.args[1], ["Go"])
            with mock.patch.object(osvdb.Database, "age_days", return_value=osvdb.STALE_DAYS):
                quick.prepare_db(self.db, ("npm",), lambda _: None)
            self.assertEqual(update.call_args.args[1], ["npm"])
            update.side_effect = OSError("오프라인")
            quick.prepare_db(self.tmp / "none.sqlite", ("npm",), lambda _: None)  # 실패해도 멈추지 않는다

    def run_cli(self, *argv, answers=()):
        reports = self.tmp / "reports"
        with (
            mock.patch.object(quick, "REPORT_DIR", reports), mock.patch.object(quick, "prepare_db"),
            mock.patch.object(quick.webbrowser, "open") as browser, mock.patch("builtins.input", side_effect=answers),
            mock.patch.object(osvdb, "default_path", return_value=self.db),
            mock.patch.object(cli.sys, "stdin", mock.Mock(isatty=lambda: True)),
            contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()),
        ):  # fmt: skip
            return cli.main(list(argv)), list(reports.glob("*.html")), browser.call_count

    def test_folder_without_subcommand(self):
        self.write("a.py", "eval(x)")
        code, reports, opened = self.run_cli(str(self.root))
        self.assertEqual((code, len(reports), opened), (1, 1, 0))
        self.assertEqual([p.name for p in self.root.iterdir()], ["a.py"])  # 대상 폴더에는 쓰지 않는다
        self.assertEqual(self.run_cli("오타")[0], 2)

    def test_interactive(self):
        self.write("a.py", "x = 1")
        self.assertEqual(self.run_cli(answers=["오타", str(self.root)]), (0, mock.ANY, 1))
        self.assertEqual(self.run_cli(answers=[""])[2], 0)
        self.assertEqual(self.run_cli(answers=KeyboardInterrupt)[0], 0)


class Site(BaseHTTPRequestHandler):
    log: list = []
    secure = False
    fail: dict = {}  # {경로: 앞으로 실패할 횟수}

    def version_string(self):
        return "test"

    def do_GET(self):
        self.log.append((self.command, self.path))
        body, headers = b"<html>soft 404</html>", {}
        if self.fail.get(self.path, 0) > 0:
            self.fail[self.path] -= 1
            self.send_response(503)
            self.end_headers()
            return
        if self.path == "/away":
            self.send_response(302)
            self.send_header("Location", "http://other.example/")
            self.end_headers()
            return
        if self.path == "/":
            body = b'<script src="/js/app.js"></script><script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>'
            headers = {"Set-Cookie": "sessionid=1; Path=/", "X-Powered-By": "PHP/7.4.1"}
            if self.secure:
                headers = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
                           "Referrer-Policy": "no-referrer", "Set-Cookie": "a=1; Secure; HttpOnly; SameSite=Lax"}  # fmt: skip
                body = b"<p>ok</p>"
        elif self.path == "/js/app.js":
            body = b"/*! jQuery v1.12.4 */"
        elif self.path == "/.git/HEAD" and not self.secure:
            body = b"ref: refs/heads/main\n"
        self.send_response(200)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class WebScan(Base):
    def setUp(self):
        super().setUp()
        Site.log, Site.secure, Site.fail = [], False, {}
        server = HTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}"
        for name in ("DELAY", "RETRY_DELAY"):
            patch = mock.patch.object(web, name, 0)
            patch.start()
            self.addCleanup(patch.stop)

    def test_passive(self):
        result = web.scan(self.url + "/", self.db)
        rules = {f.rule for f in result.findings}
        self.assertEqual(rules, {"csp", "clickjacking", "nosniff", "referrer", "version-disclosure",
                                 "cookie", "sri", "known-vulnerability"})  # fmt: skip
        titles = " ".join(f.title for f in result.findings)
        self.assertIn("jquery 3.4.1", titles)
        self.assertIn("jquery 1.12.4", titles)
        # 페이지와 그 페이지의 스크립트 외에는 요청하지 않는다.
        self.assertEqual(Site.log, [("GET", "/"), ("GET", "/js/app.js")])

    def test_owned(self):
        result = web.scan(self.url, self.db, owned=True)
        self.assertEqual([f.location for f in result.findings if f.rule == "exposed-file"], [self.url + "/.git/HEAD"])
        self.assertTrue(all(method == "GET" for method, _ in Site.log))

    def test_secure_site(self):
        Site.secure = True
        self.assertEqual([f.rule for f in web.scan(self.url, self.db, owned=True).findings], [])

    def test_failed_checks_are_not_counted(self):
        Site.fail = {"/.env": 9}
        result = web.scan(self.url, self.db, owned=True)
        total = len(web.EXPOSED)
        self.assertIn(f"민감한 경로 {total}개 중 {total - 1}개의 노출 여부 확인 (1개는 확인 실패)", result.checked)
        self.assertTrue(any("/.env" in e for e in result.errors))

    def test_retries_once(self):
        Site.fail = {"/": 1}
        self.assertEqual(web.scan(self.url + "/", self.db).errors, [])
        self.assertEqual(Site.log.count(("GET", "/")), 2)
        with mock.patch.object(web, "_get_once", side_effect=web.WebError("x")) as once, self.assertRaises(web.WebError):
            web.get(self.url)
        self.assertEqual(once.call_count, 2)

    def test_korean_address(self):
        self.assertEqual(web._ascii_url("https://한글.kr:8443/소개?q=가"), "https://xn--bj0bj06e.kr:8443/%EC%86%8C%EA%B0%9C?q=%EA%B0%80")
        self.assertEqual(web._ascii_url("https://a.example/x%20y"), "https://a.example/x%20y")
        web.scan(self.url + "/", self.db, paths=["/소개"])
        self.assertIn(("GET", "/%EC%86%8C%EA%B0%9C"), Site.log)

    def test_extra_pages(self):
        result = web.scan(self.url + "/", self.db, paths=["/admin.html", "admin.html", "/away", "//evil.example/x"])
        self.assertIn(("GET", "/admin.html"), Site.log)
        self.assertIn(("GET", "/evil.example/x"), Site.log)
        (csp,) = [f for f in result.findings if f.rule == "csp"]  # 화면마다 반복하지 않는다
        self.assertIn("/admin.html", csp.location)
        self.assertEqual(len(result.errors), 1)
        self.assertIn("/away", result.errors[0])
        self.assertTrue(any(c.startswith("화면 3개") for c in result.checked))
        listing = self.tmp / "s.txt"
        listing.write_text("a.example /admin.html /x#y  # 메모\n", encoding="utf-8")
        self.assertEqual(cli._read_list(listing), [("a.example", ["/admin.html", "/x#y"])])

    def test_local_address_without_https_is_only_a_notice(self):
        result = web.scan(self.url, self.db)
        self.assertNotIn("no-https", {f.rule for f in result.findings})
        self.assertTrue(any("내부망" in n for n in result.notices))
        for host, local in {"192.168.0.10": True, "10.0.0.1": True, "nas.local": True, "localhost": True, "[::1]": True,
                            "example.com": False, "8.8.8.8": False, "172.32.0.1": False}.items():  # fmt: skip
            self.assertEqual(web._is_local(f"http://{host}/"), local, host)

    def header_rules(self, **headers):
        message = email.message.Message()
        strong = {"Strict-Transport-Security": "max-age=31536000", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                  "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'self'"}  # fmt: skip
        for name, value in {**strong, **{k.replace("_", "-"): v for k, v in headers.items()}}.items():
            message[name] = value
        result = report.Report("t")
        web.check_headers(web.Response("https://a.example/", 200, message, b""), "", result)
        return [(f.rule, f.severity) for f in result.findings]

    def test_weak_header_values(self):
        self.assertEqual(self.header_rules(), [])
        self.assertEqual(self.header_rules(Strict_Transport_Security="max-age=0; includeSubDomains"), [("hsts", "medium")])
        self.assertEqual(self.header_rules(Strict_Transport_Security="max-age=300"), [("hsts", "low")])
        self.assertEqual(self.header_rules(X_Frame_Options="ALLOWALL"), [("clickjacking", "medium")])
        self.assertEqual(self.header_rules(Referrer_Policy="unsafe-url"), [("referrer", "low")])
        for csp in ("img-src 'self'", "script-src 'self' 'unsafe-inline'", "default-src *"):
            self.assertEqual(self.header_rules(Content_Security_Policy=csp), [("csp-weak", "low")], csp)
        for csp in ("script-src 'nonce-abc' 'unsafe-inline'", "default-src 'none'; style-src 'unsafe-inline'"):
            self.assertEqual(self.header_rules(Content_Security_Policy=csp), [], csp)
        self.assertEqual(self.header_rules(Content_Security_Policy="default-src 'self'; frame-ancestors *"), [("clickjacking", "medium")])

    def test_many_sites(self):
        listing = self.tmp / "sites.txt"
        listing.write_text(f"# 목록\n{self.url}/\n\n{self.url}/away  # 실패하는 곳\n{self.url}/\n", encoding="utf-8")
        out = self.tmp / "r.json"
        with contextlib.redirect_stdout(io.StringIO()) as text:
            code = cli.main(["--db", str(self.db), "web", "--list", str(listing), "--json", str(out), "--html", str(self.tmp / "r.html")])
        self.assertEqual(code, 2)  # 높음은 없지만 한 곳을 점검하지 못했다
        data = json.loads(out.read_text(encoding="utf-8"))
        # 중복은 한 번만, 한 곳이 실패해도 나머지는 점검한다.
        self.assertEqual([r["target"] for r in data["reports"]], [self.url + "/", self.url + "/away"])
        self.assertTrue(data["reports"][0]["findings"])
        self.assertTrue(data["reports"][1]["errors"])
        self.assertFalse(data["complete"])
        self.assertIn("전체 요약 (2곳)", text.getvalue())

    def test_detects_technology(self):
        self.assertTrue(any("PHP" in c for c in web.scan(self.url, self.db).checked))

    def test_refuses_other_site(self):
        with self.assertRaises(web.WebError):
            web.scan(self.url + "/away", self.db)
        for bad in ("file:///etc/passwd", "https://", "https://u:p@a.example"):
            with self.assertRaises(web.WebError, msg=bad):
                web.scan(bad, self.db)


if __name__ == "__main__":
    unittest.main()
