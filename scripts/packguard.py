#!/usr/bin/env python3
"""
PackGuard - Pre-flight package hallucination and slopsquatting registry verifier.
Audits npm and PyPI dependencies in AI-generated code before installation or execution.
"""

import ast
import os
import sys
import json
import re
import time
import urllib.request
import urllib.error
import urllib.parse
import argparse
import shlex
from pathlib import Path
from typing import Dict, List, Set, Tuple, Optional, Any

# Python Standard Library Modules (Python 3.8 - 3.13)
PYTHON_STDLIB = {
    'abc', 'aifc', 'argparse', 'array', 'ast', 'asynchat', 'asyncio', 'asyncore',
    'atexit', 'audioop', 'base64', 'bdb', 'binascii', 'binhex', 'bisect', 'builtins',
    'bz2', 'cProfile', 'calendar', 'cgi', 'cgitb', 'chunk', 'cmath', 'cmd', 'code',
    'codecs', 'codeop', 'collections', 'colorsys', 'compileall', 'concurrent',
    'configparser', 'contextlib', 'contextvars', 'copy', 'copyreg', 'crypt', 'csv',
    'ctypes', 'curses', 'dataclasses', 'datetime', 'dbm', 'decimal', 'difflib', 'dis',
    'distutils', 'doctest', 'email', 'encodings', 'ensurepip', 'enum', 'errno',
    'faulthandler', 'fcntl', 'filecmp', 'fileinput', 'fnmatch', 'fractions', 'ftplib',
    'functools', 'gc', 'getopt', 'getpass', 'gettext', 'glob', 'grp', 'gzip', 'hashlib',
    'heapq', 'hmac', 'html', 'http', 'idlelib', 'imaplib', 'imghdr', 'imp', 'importlib',
    'inspect', 'io', 'ipaddress', 'itertools', 'json', 'keyword', 'lib2to3', 'linecache',
    'locale', 'logging', 'lzma', 'mailbox', 'mailcap', 'marshal', 'math', 'mimetypes',
    'mmap', 'modulefinder', 'msilib', 'msvcrt', 'multiprocessing', 'netrc', 'nis',
    'nntplib', 'numbers', 'operator', 'optparse', 'os', 'ossaudiodev', 'parser',
    'pathlib', 'pdb', 'pickle', 'pickletools', 'pipes', 'pkgutil', 'platform', 'plistlib',
    'poplib', 'posix', 'posixpath', 'pprint', 'profile', 'pstats', 'pty', 'pwd', 'py_compile',
    'pyclbr', 'pydoc', 'queue', 'quopri', 'random', 're', 'readline', 'reprlib',
    'resource', 'rlcompleter', 'runpy', 'sched', 'secrets', 'select', 'selectors',
    'shelve', 'shlex', 'shutil', 'signal', 'site', 'smtpd', 'smtplib', 'sndhdr',
    'socket', 'socketserver', 'spwd', 'sqlite3', 'ssl', 'stat', 'statistics', 'string',
    'stringprep', 'struct', 'subprocess', 'sunau', 'symbol', 'symtable', 'sys',
    'sysconfig', 'syslog', 'tabnanny', 'tarfile', 'telnetlib', 'tempfile', 'termios',
    'test', 'textwrap', 'threading', 'time', 'timeit', 'tkinter', 'token', 'tokenize',
    'tomllib', 'trace', 'traceback', 'tracemalloc', 'tty', 'turtle', 'turtledemo',
    'types', 'typing', 'unicodedata', 'unittest', 'urllib', 'uu', 'uuid', 'venv',
    'warnings', 'wave', 'weakref', 'webbrowser', 'winreg', 'winsound', 'wsgiref',
    'xdrlib', 'xml', 'xmlrpc', 'zipapp', 'zipfile', 'zipimport', 'zlib', 'zoneinfo'
}

# Node.js Built-in Modules
NODE_STDLIB = {
    'assert', 'async_hooks', 'buffer', 'child_process', 'cluster', 'console',
    'constants', 'crypto', 'dgram', 'diagnostics_channel', 'dns', 'domain', 'events',
    'fs', 'fs/promises', 'http', 'http2', 'https', 'inspector', 'module', 'net',
    'os', 'path', 'path/posix', 'path/win32', 'perf_hooks', 'process', 'punycode',
    'querystring', 'readline', 'repl', 'stream', 'stream/promises', 'stream/consumers',
    'stream/web', 'string_decoder', 'test', 'timers', 'timers/promises', 'tls',
    'trace_events', 'tty', 'url', 'util', 'util/types', 'v8', 'vm', 'wasi', 'worker_threads',
    'zlib'
}

# Top popular packages for offline check and typosquatting detection
POPULAR_PYPI = {
    'requests', 'numpy', 'pandas', 'torch', 'scipy', 'matplotlib', 'urllib3',
    'six', 'setuptools', 'pytest', 'wheel', 'boto3', 'botocore', 'pip', 'pyyaml',
    'certifi', 'python-dateutil', 'pydantic', 'typing-extensions', 'idna', 'charset-normalizer',
    's3transfer', 'click', 'packaging', 'tqdm', 'rsa', 'jmespath', 'importlib-metadata',
    'attrs', 'zipp', 'protobuf', 'pillow', 'fastapi', 'uvicorn', 'jinja2', 'colorama',
    'markupsafe', 'scikit-learn', 'pluggy', 'iniconfig', 'cryptography', 'cffi',
    'pycparser', 'google-api-core', 'psutil', 'pytz', 'pyasn1', 'aiohttp', 'yarl',
    'multidict', 'frozenlist', 'aiosignal', 'async-timeout', 'websockets', 'starlette',
    'httpx', 'sqlalchemy', 'alembic', 'celery', 'redis', 'flask', 'django', 'rich',
    'transformers', 'accelerate', 'datasets', 'openai', 'anthropic', 'langchain',
    'einops', 'safetensors', 'tokenizers', 'huggingface-hub', 'peft', 'bitsandbytes'
}

POPULAR_NPM = {
    'react', 'react-dom', 'lodash', 'chalk', 'express', 'tslib', 'commander',
    'debug', 'axios', 'moment', 'async', 'dotenv', 'webpack', 'typescript', 'rxjs',
    'next', 'vue', 'prop-types', 'uuid', 'bluebird', 'fs-extra', 'glob', 'minimist',
    'yargs', 'semver', 'winston', 'core-js', 'body-parser', 'mkdirp', 'inquirer',
    'styled-components', 'cors', 'nodemon', 'mongoose', 'socket.io', 'prettier',
    'eslint', 'babel-core', 'colors', 'rimraf', 'classnames', 'zone.js', 'zone',
    'zod', 'tailwind-merge', 'clsx', 'lucide-react', 'radix-ui', '@tanstack/react-query',
    '@types/node', '@types/react', '@types/react-dom', 'postcss', 'tailwindcss',
    'vite', 'vitest', 'jest', 'esbuild', 'rollup', 'turbo', 'remix', 'zustand'
}

IGNORED_AUDIT_DIRS = {'node_modules', '.git', '.venv', 'venv', 'dist', 'out', 'build'}

def levenshtein_distance(s1: str, s2: str) -> int:
    """Compute standard Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

class CacheManager:
    """Fast file-based cache in ~/.cache/packguard/ with 24h TTL."""
    def __init__(self, ttl_seconds: int = 86400):
        self.cache_dir = Path.home() / '.cache' / 'packguard'
        self.ttl = ttl_seconds
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass

    def get(self, key: str) -> Optional[dict]:
        safe_key = urllib.parse.quote(key, safe='')
        path = self.cache_dir / f"{safe_key}.json"
        if not path.exists():
            return None
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if time.time() - data.get('_cached_at', 0) < self.ttl:
                return data.get('payload')
        except Exception:
            pass
        return None

    def set(self, key: str, payload: dict):
        safe_key = urllib.parse.quote(key, safe='')
        path = self.cache_dir / f"{safe_key}.json"
        try:
            with open(path, 'w', encoding='utf-8') as f:
                json.dump({'_cached_at': time.time(), 'payload': payload}, f)
        except Exception:
            pass

cache = CacheManager()

def find_typosquat_candidate(name: str, popular_set: Set[str]) -> Optional[str]:
    """Flag if name is suspiciously close (Levenshtein 1 or 2) to a popular package."""
    name_lower = name.lower()
    if name_lower in popular_set:
        return None
    for popular in popular_set:
        if len(popular) >= 4 and abs(len(name_lower) - len(popular)) <= 2:
            dist = levenshtein_distance(name_lower, popular)
            if 0 < dist <= 2:
                return popular
    return None

def verify_npm(package_name: str, offline: bool = False, *, allow_stdlib: bool = True) -> Dict[str, Any]:
    """Verify package existence against official npm registry."""
    full_name = package_name.strip()

    if allow_stdlib and full_name in NODE_STDLIB:
        return {'status': 'STDLIB', 'exists': True, 'ecosystem': 'npm', 'details': 'Node.js runtime built-in'}

    typo = find_typosquat_candidate(full_name, POPULAR_NPM)

    cached = cache.get(f"npm_{full_name}")
    if cached:
        res = cached.copy()
        if typo:
            res['typosquat_target'] = typo
        return res

    if offline:
        exists = full_name.lower() in POPULAR_NPM
        return {
            'status': 'VERIFIED' if exists else 'UNKNOWN_OFFLINE',
            'exists': exists,
            'ecosystem': 'npm',
            'details': 'Local catalog check' if exists else 'Offline check',
            'typosquat_target': typo
        }

    url = f"https://registry.npmjs.org/{urllib.parse.quote(full_name, safe='@')}"
    req = urllib.request.Request(url, headers={'User-Agent': 'PackGuard-Skill/1.0', 'Accept': 'application/json'})

    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode('utf-8'))
                versions = data.get('versions', {})
                res = {
                    'status': 'VERIFIED',
                    'exists': True,
                    'ecosystem': 'npm',
                    'latest_version': data.get('dist-tags', {}).get('latest', 'unknown'),
                    'total_versions': len(versions),
                    'typosquat_target': typo
                }
                cache.set(f"npm_{full_name}", res)
                return res
    except urllib.error.HTTPError as e:
        if e.code == 404:
            res = {
                'status': 'HALLUCINATED',
                'exists': False,
                'ecosystem': 'npm',
                'details': '404 Not Found on registry.npmjs.org',
                'typosquat_target': typo
            }
            cache.set(f"npm_{full_name}", res)
            return res
    except Exception:
        pass

    return {
        'status': 'TIMEOUT',
        'exists': False,
        'ecosystem': 'npm',
        'details': 'Registry lookup failed',
        'typosquat_target': typo
    }
def verify_pypi(package_name: str, offline: bool = False, *, allow_stdlib: bool = True) -> Dict[str, Any]:
    """Verify package existence against official PyPI registry."""
    clean_name = re.split(r'[=><~!]', package_name)[0].strip()
    norm_name = re.sub(r'[-_.]+', '-', clean_name).lower()

    if allow_stdlib and (norm_name in PYTHON_STDLIB or clean_name in PYTHON_STDLIB):
        return {'status': 'STDLIB', 'exists': True, 'ecosystem': 'pypi', 'details': 'Python Standard Library module'}

    typo = find_typosquat_candidate(norm_name, POPULAR_PYPI)

    cached = cache.get(f"pypi_{norm_name}")
    if cached:
        res = cached.copy()
        if typo:
            res['typosquat_target'] = typo
        return res

    if offline:
        exists = norm_name in POPULAR_PYPI or clean_name.lower() in POPULAR_PYPI
        return {
            'status': 'VERIFIED' if exists else 'UNKNOWN_OFFLINE',
            'exists': exists,
            'ecosystem': 'pypi',
            'details': 'Local catalog check' if exists else 'Offline check',
            'typosquat_target': typo
        }

    url = f"https://pypi.org/pypi/{norm_name}/json"
    req = urllib.request.Request(url, headers={'User-Agent': 'PackGuard-Skill/1.0', 'Accept': 'application/json'})

    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode('utf-8'))
                info = data.get('info', {})
                res = {
                    'status': 'VERIFIED',
                    'exists': True,
                    'ecosystem': 'pypi',
                    'version': info.get('version', 'unknown'),
                    'summary': (info.get('summary') or '')[:80],
                    'typosquat_target': typo
                }
                cache.set(f"pypi_{norm_name}", res)
                return res
    except urllib.error.HTTPError as e:
        if e.code == 404:
            res = {
                'status': 'HALLUCINATED',
                'exists': False,
                'ecosystem': 'pypi',
                'details': '404 Not Found on pypi.org',
                'typosquat_target': typo
            }
            cache.set(f"pypi_{norm_name}", res)
            return res
    except Exception:
        pass

    return {
        'status': 'TIMEOUT',
        'exists': False,
        'ecosystem': 'pypi',
        'details': 'Registry lookup failed',
        'typosquat_target': typo
    }

def parse_package_json(filepath: Path) -> List[Tuple[str, str, str]]:
    """Extract dependencies from package.json -> list of (package, version, dep_type)."""
    deps = []
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError('package.json must contain an object')
        for dtype in ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']:
            group = data.get(dtype, {})
            if not isinstance(group, dict):
                raise ValueError(f'{dtype} must contain an object')
            for pkg, ver in group.items():
                if not isinstance(ver, str):
                    raise ValueError(f'{dtype}.{pkg} must be a string')
                if (ver.startswith(('file:', 'link:', 'workspace:', 'git', 'http:', 'https:',
                                    'github:', 'gitlab:', 'bitbucket:', 'npm:'))
                        or '/' in ver):
                    raise ValueError(f'{dtype}.{pkg} uses an unsupported dependency source')
                deps.append((pkg, ver, dtype))
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError(f'Cannot read {filepath}: {exc}') from exc
    return deps

def parse_requirements_txt(filepath: Path) -> List[Tuple[str, str, str]]:
    """Extract packages, including those in nested local requirements files."""
    deps = []
    active = set()
    visited = set()

    def visit(path: Path):
        path = path.resolve()
        if path in active:
            raise ValueError(f'Cyclic requirements include: {path}')
        if path in visited:
            return
        active.add(path)
        try:
            with open(path, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    tokens = shlex.split(line, comments=True)
                    if not tokens:
                        continue
                    option = tokens[0]
                    if option in ('-r', '--requirement'):
                        if len(tokens) != 2:
                            raise ValueError(f'Invalid requirements include in {path}')
                        include = tokens[1]
                    elif option.startswith('--requirement='):
                        include = option.split('=', 1)[1]
                    elif option.startswith('-r') and len(option) > 2:
                        include = option[2:]
                    else:
                        include = None
                    if include is not None:
                        if not include or '://' in include:
                            raise ValueError(f'Unsupported requirements include in {path}')
                        visit(path.parent / include)
                        continue
                    if (option in ('-e', '--editable') or option.startswith('--editable=')
                            or (option.startswith('-e') and not option.startswith('--'))
                            or re.search(r'\s@\s', line)
                            or option.startswith(('http://', 'https://', 'git+', 'file:', './', '../', '/'))):
                        raise ValueError(f'Unsupported direct dependency in {path}')
                    if line.startswith('-'):
                        continue
                    match = re.match(r'^([a-zA-Z0-9_\-\.]+)(.*)$', line)
                    if match:
                        deps.append((match.group(1), match.group(2).strip(), path.name))
        except (OSError, UnicodeError) as exc:
            raise ValueError(f'Cannot read {path}: {exc}') from exc
        finally:
            active.remove(path)
        visited.add(path)

    visit(filepath)
    return deps

def parse_pyproject_toml(filepath: Path) -> List[Tuple[str, str, str]]:
    """Extract packages from pyproject.toml."""
    deps = []
    groups = {}
    active_group = None

    def group_name(name: str) -> str:
        return re.sub(r'[-_.]+', '-', name).lower()

    def parse_quoted(raw: str) -> str:
        return json.loads(raw) if raw.startswith('"') else raw[1:-1]

    def without_comment(line: str) -> str:
        quote = None
        escaped = False
        for index, char in enumerate(line):
            if escaped:
                escaped = False
            elif quote == '"' and char == '\\':
                escaped = True
            elif quote and char == quote:
                quote = None
            elif not quote and char in ('"', "'"):
                quote = char
            elif not quote and char == '#':
                return line[:index]
        return line

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        in_deps = False
        section = ''
        expecting_value = True
        for line in content.splitlines():
            line = without_comment(line).strip()
            if not in_deps:
                header = re.fullmatch(r'\[([^\]]+)\]', line)
                if header:
                    section = header.group(1).strip()
                    continue
                key = (r'(?:[A-Za-z0-9_-]+|"[^"]+"|\'[^\']+\')'
                       if section in ('project.optional-dependencies', 'dependency-groups')
                       else r'(?:dependencies|dev-dependencies|optional-dependencies)')
                start = re.match(r'^(' + key + r')\s*=\s*', line)
                if not start:
                    continue
                active_group = None
                if section == 'dependency-groups':
                    raw_name = start.group(1)
                    name = parse_quoted(raw_name) if raw_name[0] in ('"', "'") else raw_name
                    active_group = group_name(name)
                    if active_group in groups:
                        raise ValueError(f'Duplicate dependency group in {filepath}')
                    groups[active_group] = []
                line = line[start.end():]
                if not line.startswith('['):
                    raise ValueError(f'Unsupported dependency declaration in {filepath}')
                in_deps = True
                expecting_value = True
                line = line[1:]
            while in_deps and line.strip():
                line = line.lstrip()
                if line.startswith(']'):
                    in_deps = False
                    if line[1:].strip():
                        raise ValueError(f'Invalid dependency array in {filepath}')
                    break
                if not expecting_value:
                    if not line.startswith(','):
                        raise ValueError(f'Invalid dependency array in {filepath}')
                    expecting_value = True
                    line = line[1:]
                    continue
                if active_group is not None and line.startswith('{'):
                    include = re.match(r'''\{\s*(?:include-group|"include-group"|'include-group')\s*=\s*("(?:\\.|[^"\\])*"|'[^']*')\s*\}''', line)
                    if not include:
                        raise ValueError(f'Unsupported dependency group item in {filepath}')
                    try:
                        groups[active_group].append(group_name(parse_quoted(include.group(1))))
                    except ValueError as exc:
                        raise ValueError(f'Invalid dependency group include in {filepath}') from exc
                    expecting_value = False
                    line = line[include.end():]
                    continue
                token = re.match(r'''"(?:\\.|[^"\\])*"|'[^']*' ''', line, re.VERBOSE)
                if not token:
                    raise ValueError(f'Invalid dependency array in {filepath}')
                raw = token.group()
                try:
                    requirement = json.loads(raw) if raw.startswith('"') else raw[1:-1]
                except ValueError as exc:
                    raise ValueError(f'Invalid dependency string in {filepath}') from exc
                match = re.match(r'^([a-zA-Z0-9_\-\.]+)(.*)$', requirement)
                if not match:
                    raise ValueError(f'Invalid dependency string in {filepath}')
                if re.search(r'\s@\s', match.group(2)):
                    raise ValueError(f'Unsupported direct dependency in {filepath}')
                deps.append((match.group(1), match.group(2), 'pyproject.toml'))
                expecting_value = False
                line = line[token.end():]
        if in_deps:
            raise ValueError(f'Unterminated dependency array in {filepath}')
        visited = set()
        visiting = set()

        def visit_group(name: str) -> None:
            if name in visiting:
                raise ValueError(f'Cyclic dependency group include in {filepath}')
            if name in visited:
                return
            if name not in groups:
                raise ValueError(f'Missing dependency group in {filepath}')
            visiting.add(name)
            for included in groups[name]:
                visit_group(included)
            visiting.remove(name)
            visited.add(name)

        for name in groups:
            visit_group(name)
    except (OSError, UnicodeError) as exc:
        raise ValueError(f'Cannot read {filepath}: {exc}') from exc
    return deps

def scan_source_code_imports(filepath: Path) -> List[Tuple[str, str, int]]:
    """Scan code files for external imports -> list of (pkg, ecosystem, lineno)."""
    imports = []
    ext = filepath.suffix.lower()
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except (OSError, UnicodeError) as exc:
        raise ValueError(f'Cannot read {filepath}: {exc}') from exc

    if ext in ['.py']:
        try:
            tree = ast.parse(''.join(lines), filename=str(filepath))
        except SyntaxError as exc:
            raise ValueError(f'Cannot parse {filepath}: {exc}') from exc
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                pkg = name.split('.')[0]
                if pkg != '__future__' and pkg not in PYTHON_STDLIB:
                    imports.append((pkg, 'pypi', node.lineno))
    elif ext in ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']:
        for i, line in enumerate(lines, 1):
            if line.lstrip().startswith('//'):
                continue
            matches = re.finditer(
                r'''(?:\bimport\s+(?:.*?\s+from\s+)?|\bexport\s+.*?\s+from\s+|\b(?:require|import)\s*\(\s*)['"](@?[a-zA-Z0-9_\-\.\/:]+)['"]''',
                line,
            )
            for match in matches:
                spec = match.group(1)
                if not spec.startswith(('.', 'node:')):
                    pkg = spec.split('/')[0] if not spec.startswith('@') else '/'.join(spec.split('/')[:2])
                    if pkg not in NODE_STDLIB:
                        imports.append((pkg, 'npm', i))
    return imports

class Style:
    RESET = '\033[0m'
    BOLD = '\033[1m'
    RED = '\033[31m'
    GREEN = '\033[32m'
    YELLOW = '\033[33m'
    CYAN = '\033[36m'
    GRAY = '\033[90m'

def color(text: str, *styles: str, enabled: bool = True) -> str:
    if not enabled:
        return text
    return "".join(styles) + text + Style.RESET

def audit_directory(root_dir: str, offline: bool = False, scan_code: bool = True) -> Dict[str, Any]:
    """Audit all manifests and code imports in target directory."""
    root = Path(root_dir)
    if not root.is_dir():
        raise ValueError(f"Audit path is not a directory: {root_dir}")
    findings = []
    errors = []
    verified_count = 0
    hallucinated_count = 0
    typosquat_count = 0
    unverified_count = 0

    checked_pkgs = set()

    def ignored(path: Path) -> bool:
        return any(part in IGNORED_AUDIT_DIRS for part in path.relative_to(root).parts[:-1])

    def process_pkg(pkg_name: str, eco: str, source_file: str, lineno: Optional[int] = None, *, manifest: bool = False):
        key = f"{eco}:{pkg_name}"
        if key in checked_pkgs:
            return
        checked_pkgs.add(key)

        verify = verify_npm if eco == 'npm' else verify_pypi
        res = verify(pkg_name, offline, allow_stdlib=not manifest)

        item = {
            'package': pkg_name,
            'ecosystem': eco,
            'status': res.get('status'),
            'source': source_file,
            'line': lineno,
            'typosquat_target': res.get('typosquat_target'),
            'details': res.get('details') or res.get('summary') or ''
        }
        findings.append(item)

    def process_manifest(path: Path, parser, eco: str):
        source = str(path.relative_to(root))
        try:
            dependencies = parser(path)
        except ValueError as exc:
            errors.append({'source': source, 'details': str(exc)})
            return
        for pkg, _, _ in dependencies:
            process_pkg(pkg, eco, source, manifest=True)

    # 1. Scan package.json
    for pjson in root.glob('**/package.json'):
        if ignored(pjson): continue
        process_manifest(pjson, parse_package_json, 'npm')

    # 2. Scan requirements.txt
    for req in root.glob('**/requirements*.txt'):
        if ignored(req): continue
        process_manifest(req, parse_requirements_txt, 'pypi')

    # 3. Scan pyproject.toml
    for pyproj in root.glob('**/pyproject.toml'):
        if ignored(pyproj): continue
        process_manifest(pyproj, parse_pyproject_toml, 'pypi')

    # 4. Scan source code imports if requested
    if scan_code:
        for ext in ['*.py', '*.ts', '*.tsx', '*.js', '*.jsx', '*.mjs', '*.cjs']:
            for src_file in root.glob(f'**/{ext}'):
                if ignored(src_file):
                    continue
                source = str(src_file.relative_to(root))
                try:
                    imports = scan_source_code_imports(src_file)
                except ValueError as exc:
                    errors.append({'source': source, 'details': str(exc)})
                    continue
                for pkg, eco, line in imports:
                    process_pkg(pkg, eco, source, line)

    for f in findings:
        st = f['status']
        if st in ['VERIFIED', 'STDLIB']:
            verified_count += 1
        elif st == 'HALLUCINATED':
            hallucinated_count += 1
        else:
            unverified_count += 1
        if f.get('typosquat_target'):
            typosquat_count += 1

    return {
        'root': str(root.resolve()),
        'total_dependencies': len(findings),
        'verified': verified_count,
        'hallucinated': hallucinated_count,
        'typosquats': typosquat_count,
        'unverified': unverified_count,
        'errors': errors,
        'findings': findings,
        'passed': hallucinated_count == 0 and typosquat_count == 0 and unverified_count == 0 and not errors
    }

def print_audit_report(result: Dict[str, Any], use_color: bool = True):
    passed = result['passed']
    status_str = color("PASSED", Style.BOLD, Style.GREEN, enabled=use_color) if passed else color("FAILED", Style.BOLD, Style.RED, enabled=use_color)

    print("\n" + "=" * 70)
    print(f"📦 PackGuard Pre-Flight Registry Audit : {status_str}")
    print(f"   Target: {result['root']}")
    print(f"   Packages: {result['total_dependencies']} total | {result['verified']} verified | {result['hallucinated']} hallucinated | {result['unverified']} unverified | {result['typosquats']} typosquat risks")
    print("=" * 70 + "\n")

    for error in result['errors']:
        print(color(f"❌ {error['source']}: {error['details']}", Style.RED, enabled=use_color))

    if not result['findings']:
        if not result['errors']:
            print(color("No dependencies or package manifests detected.", Style.GRAY, enabled=use_color))
        return

    for item in result['findings']:
        st = item['status']
        pkg = item['package']
        eco = item['ecosystem']
        src = item['source']
        line_info = f":{item['line']}" if item.get('line') else ""

        if st == 'HALLUCINATED':
            tag = color("🚨 HALLUCINATED", Style.BOLD, Style.RED, enabled=use_color)
            detail = color("Does not exist on official registry (Potential AI Slop)", Style.RED, enabled=use_color)
        elif item.get('typosquat_target'):
            tag = color("⚠️  TYPOSQUAT ", Style.BOLD, Style.YELLOW, enabled=use_color)
            detail = color(f"Suspiciously close to popular package '{item['typosquat_target']}'", Style.YELLOW, enabled=use_color)
        elif st == 'STDLIB':
            tag = color("📘 STDLIB     ", Style.BOLD, Style.CYAN, enabled=use_color)
            detail = color("Standard runtime library", Style.GRAY, enabled=use_color)
        elif st in ('UNKNOWN_OFFLINE', 'TIMEOUT'):
            tag = color("❔ UNVERIFIED ", Style.BOLD, Style.YELLOW, enabled=use_color)
            detail = color(item.get('details') or 'Registry lookup did not complete', Style.YELLOW, enabled=use_color)
        else:
            tag = color("✅ VERIFIED   ", Style.BOLD, Style.GREEN, enabled=use_color)
            detail = color(item.get('details') or 'Available on registry', Style.GRAY, enabled=use_color)

        print(f"  {tag}  [{eco}] {pkg:<25} ({src}{line_info})")
        if st in ('HALLUCINATED', 'UNKNOWN_OFFLINE', 'TIMEOUT') or item.get('typosquat_target'):
            print(f"      └─ {detail}")
    print()

def install_hook(repo_dir: str = '.'):
    hook_dir = Path(repo_dir) / '.git' / 'hooks'
    if not hook_dir.is_dir():
        print("❌ Error: Not inside a git repository root.")
        return False
    hook_path = hook_dir / 'pre-commit'
    hook_script = f"""#!/bin/sh
# PackGuard Pre-commit Hook: Verify dependencies before committing
echo "📦 PackGuard: Checking for package hallucinations & typosquats..."
python3 {shlex.quote(os.path.abspath(__file__))} audit --offline
if [ $? -ne 0 ]; then
  echo "\\n❌ PackGuard: Hallucinated or risky dependencies detected. Check manifests."
  exit 1
fi
"""
    try:
        with open(hook_path, 'x', encoding='utf-8') as f:
            f.write(hook_script)
    except FileExistsError:
        print(f"Error: '{hook_path}' already exists; leaving it unchanged.")
        return False
    os.chmod(hook_path, 0o755)
    print(f"✅ PackGuard: Successfully installed git pre-commit hook to '{hook_path}'")
    return True

def main():
    parser = argparse.ArgumentParser(description="PackGuard - Pre-flight package hallucination and slopsquatting verifier")
    subparsers = parser.add_subparsers(dest="command")

    audit_parser = subparsers.add_parser("audit", help="Audit directory manifests and imports")
    audit_parser.add_argument("path", nargs="?", default=".", help="Directory to audit (default: .)")
    audit_parser.add_argument("--json", action="store_true", help="Output in machine-readable JSON format")
    audit_parser.add_argument("--offline", action="store_true", help="Use local cache and popular catalog only")
    audit_parser.add_argument("--no-code", action="store_true", help="Skip scanning source code imports")

    check_parser = subparsers.add_parser("check", help="Verify a single package on npm or PyPI")
    check_parser.add_argument("package", help="Name of package to verify")
    check_parser.add_argument("--npm", action="store_true", help="Check npm registry")
    check_parser.add_argument("--pypi", action="store_true", help="Check PyPI registry")
    check_parser.add_argument("--offline", action="store_true", help="Use local catalog only")

    parser.add_argument("--install-hook", action="store_true", help="Install git pre-commit hook")

    args = parser.parse_args()

    if args.install_hook:
        sys.exit(0 if install_hook() else 1)

    if args.command == "check":
        eco = "npm" if args.npm else "pypi"
        verify = verify_npm if eco == "npm" else verify_pypi
        res = verify(args.package, args.offline, allow_stdlib=False)
        print(json.dumps(res, indent=2))
        sys.exit(0 if res.get('exists') and not res.get('typosquat_target') else 1)

    # Default to audit
    target_path = getattr(args, 'path', '.') or '.'
    is_json = getattr(args, 'json', False)
    is_offline = getattr(args, 'offline', False)
    scan_code = not getattr(args, 'no_code', False)

    try:
        res = audit_directory(target_path, offline=is_offline, scan_code=scan_code)
    except ValueError as exc:
        parser.error(str(exc))

    if is_json:
        print(json.dumps(res, indent=2))
    else:
        print_audit_report(res)

    sys.exit(0 if res['passed'] else 1)

if __name__ == '__main__':
    main()

