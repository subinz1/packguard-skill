#!/usr/bin/env python3
import os
import sys
import unittest
from pathlib import Path

# Add scripts directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from packguard import (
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

    def test_parse_pyproject_inline_and_multiline_dependencies(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'pyproject.toml'
            source.write_text('[project]\ndependencies = ["requests>=2", "fastapi[all]>=1"]\n'
                              'dev-dependencies = [\n  "pytest>=7",\n  "numpy"\n]\n')
            names = [item[0] for item in parse_pyproject_toml(source)]
            self.assertEqual(names, ['requests', 'fastapi', 'pytest', 'numpy'])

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

            res = audit_directory(temp_dir, offline=True, scan_code=False)
            self.assertFalse(res['passed'])
            self.assertGreater(res['hallucinated'], 0)
            self.assertGreater(res['typosquats'], 0)
        finally:
            shutil.rmtree(temp_dir)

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
