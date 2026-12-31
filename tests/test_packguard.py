#!/usr/bin/env python3
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

# Add scripts directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from packguard import (
    CacheManager,
    levenshtein_distance,
    find_typosquat_candidate,
    parse_package_json,
    parse_requirements_txt,
    parse_pyproject_toml,
    scan_source_code_imports,
    verify_npm,
    verify_pypi,
    audit_directory,
    PYTHON_STDLIB,
    NODE_STDLIB,
    POPULAR_PYPI,
    POPULAR_NPM,
)

class TestPackGuard(unittest.TestCase):
    def setUp(self):
        self.fixtures_dir = Path(__file__).parent.parent / 'fixtures'

    def test_levenshtein_distance(self):
        self.assertEqual(levenshtein_distance("requests", "requests"), 0)
        self.assertEqual(levenshtein_distance("requests", "reqeusts"), 2)
        self.assertEqual(levenshtein_distance("colorama", "collorama"), 1)
        self.assertEqual(levenshtein_distance("react", "vue"), 5)

    def test_scoped_npm_packages_do_not_share_cache_entries(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            cache = CacheManager()
            cache.cache_dir = Path(directory)
            cache.set('npm_@scope/foo_bar', {'status': 'VERIFIED'})
            cache.set('npm_@scope_foo/bar', {'status': 'HALLUCINATED'})
            self.assertEqual(cache.get('npm_@scope/foo_bar')['status'], 'VERIFIED')
            self.assertEqual(cache.get('npm_@scope_foo/bar')['status'], 'HALLUCINATED')

    def test_typosquat_detection(self):
        # reqeusts is distance 2 to requests
        self.assertEqual(find_typosquat_candidate("reqeusts", POPULAR_PYPI), "requests")
        # collorama is distance 1 to colorama
        self.assertEqual(find_typosquat_candidate("collorama", POPULAR_PYPI), "colorama")
        # requests itself is not a typosquat
        self.assertIsNone(find_typosquat_candidate("requests", POPULAR_PYPI))

    def test_stdlib_whitelist(self):
        # Python standard library
        res_os = verify_pypi("os")
        self.assertEqual(res_os['status'], 'STDLIB')
        self.assertTrue(res_os['exists'])

        res_json = verify_pypi("json")
        self.assertEqual(res_json['status'], 'STDLIB')

        # Node.js built-ins
        res_fs = verify_npm("fs")
        self.assertEqual(res_fs['status'], 'STDLIB')
        self.assertTrue(res_fs['exists'])

        res_path = verify_npm("path")
        self.assertEqual(res_path['status'], 'STDLIB')

    def test_parse_package_json(self):
        pjson = self.fixtures_dir / 'hallucinated_package.json'
        deps = parse_package_json(pjson)
        pkg_names = [d[0] for d in deps]
        self.assertIn("react", pkg_names)
        self.assertIn("react-virtual-multiselect-fake", pkg_names)
        self.assertIn("typescript", pkg_names)

    def test_parse_requirements_txt(self):
        req_file = self.fixtures_dir / 'hallucinated_requirements.txt'
        deps = parse_requirements_txt(req_file)
        pkg_names = [d[0] for d in deps]
        self.assertIn("torch", pkg_names)
        self.assertIn("fastapi", pkg_names)
        self.assertIn("fastapi-jwt-auth-v2-hallucinated", pkg_names)
        self.assertIn("reqeusts", pkg_names)

    def test_nested_requirements_files_are_audited(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'requirements.txt').write_text('-r deps/base.txt\n')
            (root / 'deps').mkdir()
            (root / 'deps' / 'base.txt').write_text('--requirement=extra.txt\nrequests\n')
            (root / 'deps' / 'extra.txt').write_text('unknown-example-package-xyz\n')
            with patch('packguard.cache.get', return_value=None):
                result = audit_directory(directory, offline=True, scan_code=False)
            self.assertFalse(result['passed'])
            self.assertEqual({item['package'] for item in result['findings']},
                             {'requests', 'unknown-example-package-xyz'})

    def test_missing_and_cyclic_requirements_includes_fail_the_audit(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            requirements = root / 'requirements.txt'
            for include in ('-r missing.txt\n', '-r requirements.txt\n',
                            '-r https://example.invalid/deps.txt\n'):
                with self.subTest(include=include):
                    requirements.write_text(include)
                    result = audit_directory(directory, offline=True, scan_code=False)
                    self.assertFalse(result['passed'])
                    self.assertEqual(len(result['errors']), 1)

    def test_direct_and_editable_requirements_are_not_reported_as_verified(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            requirements = Path(directory) / 'requirements.txt'
            for dependency in ('-e ./local-project', 'git+https://example.invalid/repo',
                               'requests @ https://example.invalid/requests.whl'):
                with self.subTest(dependency=dependency):
                    requirements.write_text(dependency + '\n')
                    result = audit_directory(directory, offline=True, scan_code=False)
                    self.assertFalse(result['passed'])
                    self.assertIn('Unsupported direct dependency', result['errors'][0]['details'])

    def test_pyproject_direct_urls_are_not_reported_as_registry_packages(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'pyproject.toml'
            source.write_text('[project]\ndependencies = ["requests @ https://example.invalid/package.whl"]\n')
            result = audit_directory(directory, offline=True, scan_code=False)
            self.assertFalse(result['passed'])
            self.assertIn('Unsupported direct dependency', result['errors'][0]['details'])

    def test_non_registry_npm_sources_do_not_pass_audit(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / 'package.json'
            for version in ('file:../local', 'workspace:*', 'git+https://example.invalid/repo',
                            'github:owner/repo', 'npm:other-package@1.0.0', 42):
                with self.subTest(version=version):
                    manifest.write_text(json.dumps({'dependencies': {'react': version}}))
                    result = audit_directory(directory, offline=True, scan_code=False)
                    self.assertFalse(result['passed'])
                    self.assertEqual(result['errors'][0]['source'], 'package.json')

    def test_unsupported_source_errors_do_not_echo_url_credentials(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            secret = 'placeholder-credential'
            for name, content in (
                ('requirements.txt', f'-r https://{secret}@example.invalid/deps.txt\n'),
                ('requirements.txt', f'package @ https://{secret}@example.invalid/a.whl\n'),
                ('package.json', json.dumps({'dependencies': {
                    'example': f'git+https://{secret}@example.invalid/repo'}})),
            ):
                with self.subTest(name=name, content=content):
                    source = root / name
                    source.write_text(content)
                    result = audit_directory(directory, offline=True, scan_code=False)
                    self.assertFalse(result['passed'])
                    self.assertNotIn(secret, json.dumps(result))
                    source.unlink()

    def test_parse_pyproject_inline_and_multiline_dependencies(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'pyproject.toml'
            source.write_text('[project]\ndependencies = ["requests>=2", "fastapi[all]>=1"]\n'
                              'dev-dependencies = [\n  "pytest>=7",\n  "numpy"\n]\n')
            names = [item[0] for item in parse_pyproject_toml(source)]
            self.assertEqual(names, ['requests', 'fastapi', 'pytest', 'numpy'])

    def test_pyproject_optional_dependency_groups_are_audited(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'pyproject.toml'
            source.write_text('[project.optional-dependencies]\n'
                              'test = ["unknown-example-package-xyz"]\n'
                              '"build-docs" = ["requests>=2"]\n')
            names = [item[0] for item in parse_pyproject_toml(source)]
            self.assertEqual(names, ['unknown-example-package-xyz', 'requests'])
            result = audit_directory(directory, offline=True, scan_code=False)
            self.assertFalse(result['passed'])

    def test_pep735_groups_are_audited_including_referenced_groups(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'pyproject.toml'
            source.write_text('[dependency-groups]\n'
                              '"type_checks" = ["requests>=2"]\n'
                              'test = [{include-group = "type-checks"}, "unknown-example-package-xyz"]\n')
            names = [item[0] for item in parse_pyproject_toml(source)]
            self.assertEqual(names, ['requests', 'unknown-example-package-xyz'])
            result = audit_directory(directory, offline=True, scan_code=False)
            self.assertFalse(result['passed'])

    def test_pep735_invalid_groups_do_not_pass_silently(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'pyproject.toml'
            for declarations in (
                'test = [{include-group = "missing"}]\n',
                'test = [{include-group = "docs"}]\ndocs = [{include-group = "test"}]\n',
                'test = [{unknown = "value"}]\n',
                '"type-check" = []\ntype_check = []\n',
            ):
                with self.subTest(declarations=declarations):
                    source.write_text('[dependency-groups]\n' + declarations)
                    result = audit_directory(directory, offline=True, scan_code=False)
                    self.assertFalse(result['passed'])
                    self.assertTrue(result['errors'])

    def test_malformed_pyproject_dependency_arrays_fail_the_audit(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'pyproject.toml'
            for declaration in (
                'dependencies = ["requests"',
                'dependencies = ["requests]',
                'dependencies = ["requests" "numpy"]',
                'dependencies = [42]',
                'dependencies = "requests"',
            ):
                with self.subTest(declaration=declaration):
                    source.write_text('[project]\n' + declaration + '\n')
                    result = audit_directory(directory, offline=True, scan_code=False)
                    self.assertFalse(result['passed'])
                    self.assertEqual(len(result['errors']), 1)

    def test_pyproject_comments_are_not_treated_as_dependencies(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'pyproject.toml'
            source.write_text('[project]\ndependencies = [\n  "requests", # "fake-package"\n'
                              '  # "another-fake-package"\n  "fastapi"\n]\n')
            self.assertEqual([item[0] for item in parse_pyproject_toml(source)],
                             ['requests', 'fastapi'])

    def test_scan_source_code_imports(self):
        import tempfile
        # Test Python import scanner
        with tempfile.NamedTemporaryFile('w', suffix='.py', delete=False) as f:
            f.write("import os\nimport sys\nimport fastapi\nfrom pydantic import BaseModel\nfrom fake_ai_module import helper\n")
            py_path = Path(f.name)
        try:
            imports = scan_source_code_imports(py_path)
            pkgs = [i[0] for i in imports]
            self.assertNotIn("os", pkgs, "stdlib must not be flagged")
            self.assertNotIn("sys", pkgs, "stdlib must not be flagged")
            self.assertIn("fastapi", pkgs)
            self.assertIn("pydantic", pkgs)
            self.assertIn("fake_ai_module", pkgs)
        finally:
            os.remove(py_path)

        # Test JS/TS import scanner
        with tempfile.NamedTemporaryFile('w', suffix='.tsx', delete=False) as f:
            f.write("import React from 'react';\nimport { useState } from 'react';\nimport fs from 'fs';\nimport fakePackage from 'fake-npm-ai-package';\n")
            ts_path = Path(f.name)
        try:
            ts_imports = scan_source_code_imports(ts_path)
            ts_pkgs = [i[0] for i in ts_imports]
            self.assertNotIn("fs", ts_pkgs, "Node stdlib must not be flagged")
            self.assertIn("react", ts_pkgs)
            self.assertIn("fake-npm-ai-package", ts_pkgs)
        finally:
            os.remove(ts_path)

    def test_python_imports_cover_multiple_and_multiline_statements(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'example.py'
            source.write_text('from __future__ import annotations\n'
                              'import os, requests, fastapi as api\n'
                              'from pydantic import (\n    BaseModel,\n)\n'
                              'from .internal import helper\n'
                              '# import not_a_real_dependency\n')
            imports = scan_source_code_imports(source)
            self.assertEqual({(name, line) for name, _, line in imports},
                             {('requests', 2), ('fastapi', 2), ('pydantic', 3)})

    def test_python_syntax_errors_fail_the_audit(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'broken.py').write_text('def invalid(:\n')
            result = audit_directory(directory, offline=True)
            self.assertFalse(result['passed'])
            self.assertEqual(result['errors'][0]['source'], 'broken.py')

    def test_javascript_side_effect_dynamic_and_export_imports_are_scanned(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'source.mjs').write_text(
                "import 'missing-side-effect-xyz';\n"
                "const value = import('@scope/missing-dynamic');\n"
                "export { thing } from 'missing-export-xyz';\n"
                "import fs from 'node:fs';\n"
                "require('another-missing-xyz'); require('yet-another-missing-xyz');\n"
                "// require('commented-out-package');\n"
            )
            with patch('packguard.cache.get', return_value=None):
                result = audit_directory(directory, offline=True)
            self.assertFalse(result['passed'])
            self.assertEqual({item['package'] for item in result['findings']},
                             {'missing-side-effect-xyz', '@scope/missing-dynamic',
                              'missing-export-xyz', 'another-missing-xyz',
                              'yet-another-missing-xyz'})

    def test_verified_manifest_audit(self):
        import tempfile, shutil
        # Create a temp directory with verified files
        temp_dir = tempfile.mkdtemp()
        try:
            shutil.copy(self.fixtures_dir / 'verified_package.json', Path(temp_dir) / 'package.json')
            shutil.copy(self.fixtures_dir / 'verified_requirements.txt', Path(temp_dir) / 'requirements.txt')

            res = audit_directory(temp_dir, offline=True, scan_code=False)
            self.assertTrue(res['passed'])
            self.assertEqual(res['hallucinated'], 0)
            self.assertEqual(res['typosquats'], 0)
            self.assertGreater(res['verified'], 0)
        finally:
            shutil.rmtree(temp_dir)

    def test_hallucinated_manifest_audit(self):
        import tempfile, shutil
        temp_dir = tempfile.mkdtemp()
        try:
            shutil.copy(self.fixtures_dir / 'hallucinated_package.json', Path(temp_dir) / 'package.json')
            shutil.copy(self.fixtures_dir / 'hallucinated_requirements.txt', Path(temp_dir) / 'requirements.txt')

            with patch('packguard.cache.get', return_value=None):
                res = audit_directory(temp_dir, offline=True, scan_code=False)
            self.assertFalse(res['passed'])
            self.assertEqual(res['hallucinated'], 0)
            self.assertGreater(res['unverified'], 0)
            self.assertGreater(res['typosquats'], 0)
        finally:
            shutil.rmtree(temp_dir)

    def test_unverified_package_does_not_pass_offline(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / 'requirements.txt').write_text('unlisted-example-dependency-xyz\n')
            with patch('packguard.cache.get', return_value=None):
                result = audit_directory(directory, offline=True, scan_code=False)
            self.assertFalse(result['passed'])
            self.assertEqual(result['unverified'], 1)
            self.assertEqual(result['hallucinated'], 0)
            self.assertEqual(result['findings'][0]['status'], 'UNKNOWN_OFFLINE')

    def test_manifest_dependencies_are_not_whitelisted_as_builtins(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'requirements.txt').write_text('json\n')
            (root / 'package.json').write_text('{"dependencies": {"path": "*"}}')
            with patch('packguard.cache.get', return_value=None):
                result = audit_directory(directory, offline=True, scan_code=False)
            self.assertFalse(result['passed'])
            self.assertEqual(result['unverified'], 2)
            self.assertEqual({item['status'] for item in result['findings']}, {'UNKNOWN_OFFLINE'})

    def test_builtin_named_manifest_dependencies_are_looked_up_online(self):
        import io
        import tempfile
        import urllib.error
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'requirements.txt').write_text('json\n')
            (root / 'package.json').write_text('{"dependencies": {"path": "*"}}')
            error = urllib.error.HTTPError('https://example.invalid/', 404, 'Not found', None, io.BytesIO())
            self.addCleanup(error.close)
            with patch('packguard.cache.get', return_value=None), \
                 patch('packguard.cache.set'), \
                 patch('packguard.urllib.request.urlopen', side_effect=error) as lookup:
                result = audit_directory(directory, scan_code=False)
            self.assertEqual(lookup.call_count, 2)
            self.assertEqual(result['hallucinated'], 2)
            self.assertFalse(result['passed'])

    def test_explicit_package_check_does_not_treat_builtins_as_verified(self):
        import io
        from contextlib import redirect_stdout
        from packguard import main
        with patch.object(sys, 'argv', ['packguard', 'check', 'json', '--pypi', '--offline']), \
             patch('packguard.cache.get', return_value=None), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                main()
        self.assertEqual(result.exception.code, 1)

    def test_explicit_package_check_fails_for_verified_typosquat_candidates(self):
        import io
        from contextlib import redirect_stdout
        from packguard import main
        finding = {'status': 'VERIFIED', 'exists': True, 'typosquat_target': 'react'}
        with patch.object(sys, 'argv', ['packguard', 'check', 'reaact', '--npm']), \
             patch('packguard.verify_npm', return_value=finding), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                main()
        self.assertEqual(result.exception.code, 1)

    def test_registry_error_does_not_verify_popular_packages(self):
        import urllib.error
        with patch('packguard.cache.get', return_value=None), \
             patch('packguard.urllib.request.urlopen', side_effect=urllib.error.URLError('offline')):
            for verify, name in ((verify_pypi, 'requests'), (verify_npm, 'react')):
                with self.subTest(name=name):
                    result = verify(name)
                    self.assertEqual(result['status'], 'TIMEOUT')
                    self.assertFalse(result['exists'])

    def test_registry_404_is_distinct_from_an_unverified_lookup(self):
        import io
        import urllib.error
        error = urllib.error.HTTPError('https://pypi.org/', 404, 'Not found', None, io.BytesIO())
        self.addCleanup(error.close)
        with patch('packguard.cache.get', return_value=None), \
             patch('packguard.cache.set'), \
             patch('packguard.urllib.request.urlopen', side_effect=error):
            result = verify_pypi('unlisted-example-dependency-xyz')
        self.assertEqual(result['status'], 'HALLUCINATED')

    def test_missing_audit_directory_is_an_error(self):
        with self.assertRaises(ValueError):
            audit_directory('/path/that/does/not/exist', offline=True)

    def test_invalid_manifest_does_not_pass_or_stop_other_checks(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'package.json').write_text('{invalid json')
            (root / 'requirements.txt').write_text('requests\n')
            with patch('packguard.cache.get', return_value=None):
                result = audit_directory(directory, offline=True, scan_code=False)
            self.assertFalse(result['passed'])
            self.assertEqual(result['errors'][0]['source'], 'package.json')
            self.assertEqual(result['verified'], 1)

    def test_generated_and_environment_directories_are_ignored_for_all_scans(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'requirements.txt').write_text('requests\n')
            for name in ('node_modules', '.venv', 'venv', 'build', 'dist', 'out'):
                generated = root / name
                generated.mkdir()
                (generated / 'package.json').write_text('{invalid json')
                (generated / 'requirements.txt').write_text('-r missing.txt\n')
                (generated / 'pyproject.toml').write_text('dependencies = ["unknown-generated-xyz"]\n')
                (generated / 'broken.py').write_text('def invalid(:\n')
            with patch('packguard.cache.get', return_value=None):
                result = audit_directory(directory, offline=True)
            self.assertTrue(result['passed'])
            self.assertEqual([item['package'] for item in result['findings']], ['requests'])

    def test_unreadable_source_does_not_produce_a_clean_audit(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'bad.py').write_bytes(b'\xff')
            (root / 'good.py').write_text('import requests\n')
            with patch('packguard.cache.get', return_value=None):
                result = audit_directory(directory, offline=True)
            self.assertFalse(result['passed'])
            self.assertEqual(result['errors'][0]['source'], 'bad.py')
            self.assertEqual(result['verified'], 1)

    def test_hook_installation_preserves_existing_hook(self):
        import tempfile
        from packguard import install_hook
        with tempfile.TemporaryDirectory() as directory:
            hooks = Path(directory) / '.git' / 'hooks'
            hooks.mkdir(parents=True)
            self.assertTrue(install_hook(directory))
            hook = hooks / 'pre-commit'
            original = hook.read_text()
            self.assertIn(os.path.abspath(__import__('packguard').__file__), original)
            self.assertFalse(install_hook(directory))
            self.assertEqual(hook.read_text(), original)

if __name__ == '__main__':
    unittest.main()
