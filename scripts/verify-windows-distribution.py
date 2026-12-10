#!/usr/bin/env python3
"""Install the Windows ZIP into isolated folders and exercise the real executables.

Nothing is installed into the user's profile: every path lives under a new
attempt directory, the app always gets an explicit --config, no tray or
scheduled task is started, and no real account or key is used.
"""
import argparse, datetime, hashlib, json, os, pathlib, platform, re, secrets, shutil, socket, subprocess, sys, time, urllib.error, urllib.request, zipfile

project = pathlib.Path(__file__).resolve().parent.parent
checks = []


def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def tree(root):
    root = pathlib.Path(root)
    return [{'path': p.relative_to(root).as_posix(), 'bytes': p.stat().st_size, 'sha256': sha256(p)}
            for p in sorted(root.rglob('*')) if p.is_file()]


class Run:
    def __init__(self, logs):
        self.logs = logs
        self.count = 0

    def __call__(self, check_id, args, expect_ok=True, env=None, timeout=120, cwd=None):
        self.count += 1
        log = self.logs / f'{self.count:02d}-{check_id}.log'
        try:
            result = subprocess.run([str(a) for a in args], capture_output=True, timeout=timeout,
                                    env=env, cwd=cwd, stdin=subprocess.DEVNULL)
            code, out, err = result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired as error:
            code, out, err = None, error.stdout or b'', (error.stderr or b'') + b'\nTIMEOUT'
        log.write_bytes(b'$ ' + ' '.join(map(str, args)).encode() + f'\nexit={code}\n--- stdout\n'.encode()
                        + out + b'\n--- stderr\n' + err)
        ok = code == 0 if expect_ok else (code is not None and code != 0)
        return code, out.decode('utf-8', 'replace'), ok, log


def record(check_id, ok, code=None, logs=(), detail=None):
    checks.append({'id': check_id, 'status': 'PASS' if ok else 'FAIL', 'exit_code': code,
                   'log_paths': [str(p) for p in logs], **({'detail': detail} if detail else {})})
    print(('PASS ' if ok else 'FAIL ') + check_id + (f' — {detail}' if detail and not ok else ''), flush=True)
    return ok


def tool(args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=30).stdout.strip().splitlines()[0]
    except Exception as error:
        return f'unavailable: {error}'


def probe_http_server(exe, config):
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    secrets_payload = json.dumps({
        'version': 1,
        'registration_secret': '11' * 32,
        'token_secret': '22' * 32,
        'passcode': 'ABCD-2345',
    })
    server = subprocess.Popen(
        [str(exe), 'serve-http', '--config', str(config),
         '--public-url', 'https://qa.tailnet.ts.net', '--port', str(port), '--secrets-stdin'],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    try:
        server.stdin.write(secrets_payload)
        server.stdin.close()
        deadline = time.monotonic() + 5.0
        health_data = None
        while time.monotonic() < deadline:
            if server.poll() is not None:
                return False, f'serve-http exited early: {server.stderr.read()}'
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=0.5) as resp:
                    if resp.status == 200:
                        health_data = json.loads(resp.read().decode('utf-8'))
                        break
            except Exception:
                time.sleep(0.05)
        if health_data != {'ok': True, 'service': 'gemini-local-mcp'}:
            return False, f'Unexpected /healthz: {health_data}'
        req = urllib.request.Request(
            f'http://127.0.0.1:{port}/mcp',
            data=b'{}',
            headers={'Host': 'qa.tailnet.ts.net', 'Content-Type': 'application/json'},
            method='POST',
        )
        try:
            urllib.request.urlopen(req, timeout=2.0)
            return False, 'Unauthenticated /mcp succeeded'
        except urllib.error.HTTPError as err:
            if err.code != 401 or 'resource_metadata=' not in err.headers.get('WWW-Authenticate', ''):
                return False, f'Unexpected /mcp status {err.code}'
        return True, None
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('zip')
    parser.add_argument('--output-root', required=True)
    args = parser.parse_args()
    if sys.platform != 'win32' or platform.machine().lower() not in ('amd64', 'x86_64'):
        raise SystemExit('Native Windows x64 is required')
    archive = pathlib.Path(args.zip).resolve()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    attempt = pathlib.Path(args.output_root).resolve() / f'{stamp}-{secrets.token_hex(4)}'
    attempt.mkdir(parents=True)  # never reuse or overwrite earlier evidence
    logs = attempt / 'logs'
    logs.mkdir()
    run = Run(logs)
    digest = sha256(archive)
    sidecar = archive.with_name(archive.name + '.sha256')
    expected = sidecar.read_text(encoding='ascii').split() if sidecar.exists() else []
    record('sidecar-sha256', expected == [digest, archive.name], detail=f'{digest} vs {expected}')

    # Safe extraction: reject absolute, traversal, drive and stream names.
    work = attempt / "QA Program's Files Тест"
    extracted = work / 'extracted'
    with zipfile.ZipFile(archive) as bundle:
        names = bundle.namelist()
        unsafe = [n for n in names if n.startswith(('/', '\\')) or ':' in n or '..' in pathlib.PurePosixPath(n).parts]
        record('zip-members-safe', not unsafe, detail=str(unsafe))
        if unsafe:
            return finish(attempt, archive, digest, [])
        bundle.extractall(extracted)
    layout = {
        'local-files-installer.exe',
        'Read Me.txt',
        'payload/local-files.exe',
        'payload/licenses/LICENSE.txt',
        'payload/install-manifest.json',
    }
    record('zip-layout', layout <= set(names) and 'payload/tunnel-client.exe' not in set(names),
           detail=str(sorted(layout - set(names))))
    installer = extracted / 'local-files-installer.exe'

    code, out, ok, log = run('installer-check', [installer, '--check'])
    record('installer-check', ok and 'verified' in out, code, [log])

    target = work / 'Programs' / 'Gemini Local MCP'
    code, _, ok, log = run('install-clean', [installer, '--install-to', target, '--no-launch'])
    record('install-clean', ok and (target / 'local-files.exe').is_file()
           and not (target / 'tunnel-client.exe').exists(), code, [log])
    installed = tree(target) if target.exists() else []
    payload = {e['path']: e for e in tree(extracted / 'payload')}
    record('installed-matches-payload', {e['path']: e for e in installed} == payload)
    exe = target / 'local-files.exe'

    cargo_text = (project / 'Cargo.toml').read_text(encoding='utf-8')
    m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_text, re.M)
    if not m:
        raise SystemExit('Malformed or missing version in Cargo.toml')
    expected_version = m[1]
    expected_app_version = f'Gemini Local MCP {expected_version}'
    manifest_file = extracted / 'payload' / 'install-manifest.json'
    manifest_version = json.loads(manifest_file.read_text(encoding='utf-8')).get('version') if manifest_file.is_file() else None
    readme = extracted / 'Read Me.txt'
    readme_first_line = readme.read_text(encoding='utf-8').splitlines()[0].strip() if readme.is_file() else ''

    code, out, ok, log = run('app-version', [exe, '--version'])
    record('app-version', ok and out.strip() == expected_app_version and manifest_version == expected_version and readme_first_line == expected_app_version,
           code, [log], detail=f'exe={out.strip()!r}, manifest={manifest_version!r}, readme={readme_first_line!r}, expected={expected_version!r}')
    settings = work / 'Настройки пользователя'
    config = settings / 'folders.json'
    code, _, ok, log = run('app-init', [exe, 'init', '--config', config])
    roots = json.loads(config.read_text(encoding='utf-8')).get('roots') if config.exists() else None
    record('app-init-shares-nothing', ok and roots == [], code, [log])
    code, out, ok, log = run('app-check', [exe, 'check', '--config', config])
    record('app-check', ok and '0 folders' in out, code, [log])
    code, out, ok, log = run('app-status', [exe, 'status', '--config', config])
    try:
        status = json.loads(out)
    except ValueError:
        status = {}
    record('app-status-not-connected', ok and status.get('connected') is False, code, [log])

    # Update: settings outside the app folder stay byte-identical, old app goes to backup.
    connection = settings / 'connection.json'
    connection.write_text(json.dumps({
        'version': 1,
        'public_url': 'https://qa.tailnet.ts.net',
        'port': 8787,
        'credential_id': 'gemini-qa-synthetic',
    }), encoding='utf-8')
    before = {p.name: sha256(p) for p in (config, connection)}
    marker = target / 'local-files.exe'
    old_digest = sha256(marker)
    code, _, ok, log = run('reinstall', [installer, '--install-to', target, '--no-launch'])
    backups = [p for p in target.parent.iterdir() if p.name.startswith('Gemini Local MCP backup ')]
    backup_ok = len(backups) == 1 and sha256(backups[0] / target.name / 'local-files.exe') == old_digest
    after = {p.name: sha256(p) for p in (config, connection)}
    record('reinstall-keeps-settings-and-backup', ok and backup_ok and before == after
           and {e['path']: e for e in tree(target)} == payload, code, [log])

    # Busy application: a running installed binary must block replacement.
    worker = subprocess.Popen([str(exe), 'serve', '--config', str(config)], stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        snapshot = tree(target)
        code, out, ok, log = run('reject-busy', [installer, '--install-to', target, '--no-launch'],
                                 expect_ok=False)
        record('reject-busy-unchanged', ok and tree(target) == snapshot and worker.poll() is None
               and len([p for p in target.parent.iterdir() if p.name.startswith('Gemini Local MCP backup ')]) == 1,
               code, [log])
    finally:
        worker.stdin.close()
        try:
            worker.wait(10)
        except subprocess.TimeoutExpired:
            worker.kill()

    foreign = work / 'Foreign'
    foreign.mkdir()
    (foreign / 'notes.txt').write_text('keep', encoding='utf-8')
    code, _, ok, log = run('reject-foreign', [installer, '--install-to', foreign, '--no-launch'], expect_ok=False)
    record('reject-foreign-unchanged', ok and [p.name for p in foreign.iterdir()] == ['notes.txt'], code, [log])

    real = work / 'junction-target'
    real.mkdir()
    link = work / 'junction'
    made = subprocess.run(['cmd', '/c', 'mklink', '/J', str(link), str(real)], capture_output=True)
    if made.returncode == 0:
        code, _, ok, log = run('reject-reparse', [installer, '--install-to', link / 'App', '--no-launch'],
                               expect_ok=False)
        record('reject-reparse-ancestor', ok and not any(real.iterdir()), code, [log])
        os.rmdir(link)
    else:
        record('reject-reparse-ancestor', False, detail='could not create junction fixture')

    corrupt = work / 'corrupt'
    shutil.copytree(extracted, corrupt)
    corrupt_bin = corrupt / 'payload' / 'local-files.exe'
    data = bytearray(corrupt_bin.read_bytes())
    data[-1] ^= 0xFF
    corrupt_bin.write_bytes(bytes(data))
    code, _, ok, log = run('reject-corrupt-check', [corrupt / 'local-files-installer.exe', '--check'], expect_ok=False)
    record('reject-corrupt-check', ok, code, [log])
    fresh = work / 'Corrupt Install'
    code, _, ok, log = run('reject-corrupt-install',
                           [corrupt / 'local-files-installer.exe', '--install-to', fresh, '--no-launch'], expect_ok=False)
    record('reject-corrupt-install', ok and not fresh.exists(), code, [log])
    (corrupt / 'payload' / 'extra.dll').write_bytes(b'x')
    corrupt_bin.write_bytes((extracted / 'payload' / 'local-files.exe').read_bytes())
    code, _, ok, log = run('reject-extra-file', [corrupt / 'local-files-installer.exe', '--check'], expect_ok=False)
    record('reject-extra-file', ok, code, [log])

    env = dict(os.environ, NATIVE_BINARY=str(exe), NATIVE_WORKER='1')
    code, out, ok, log = run('installed-worker-mcp', ['node', '--test', 'test/native.test.mjs'],
                             env=env, timeout=300, cwd=project)
    record('installed-worker-mcp', ok, code, [log],
           detail='symlink privilege missing (enable Developer Mode)' if 'EPERM' in log.read_text('utf-8', 'replace') else None)

    http_ok, http_detail = probe_http_server(exe, config)
    record('packaged-http-oauth-probe', http_ok, 0 if http_ok else 1, detail=http_detail)
    return finish(attempt, archive, digest, tree(target) if target.exists() else [])


def finish(attempt, archive, digest, installed):
    git = lambda *a: subprocess.run(['git', *a], cwd=project, capture_output=True, text=True).stdout.strip()
    report = {
        'schema_version': 1,
        'artifact': {'path': str(archive), 'bytes': archive.stat().st_size, 'sha256': digest},
        'source': {'git_head': git('rev-parse', 'HEAD'), 'dirty': bool(git('status', '--porcelain'))},
        'platform': {'os': platform.platform(), 'arch': platform.machine()},
        'tools': {'python': platform.python_version(), 'node': tool(['node', '--version']),
                  'cargo': tool(['cargo', '--version']), 'rustc': tool(['rustc', '--version'])},
        'checks': checks,
        'installed_files': installed,
        'user_settings_changed': False,
        'gui_interaction': 'NOT_RUN', 'external_account': 'NOT_RUN', 'system_autostart': 'NOT_RUN',
        'signed': False,
    }
    (attempt / 'verification.json').write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    failed = [c['id'] for c in checks if c['status'] != 'PASS']
    print(json.dumps({'verification': str(attempt / 'verification.json'), 'sha256': digest, 'failed': failed},
                     ensure_ascii=False))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
