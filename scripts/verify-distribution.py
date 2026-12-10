#!/usr/bin/env python3
"""Verify a mounted macOS DMG installer and clean/update installations without touching live services."""
import hashlib, json, os, pathlib, plistlib, re, socket, subprocess, sys, tempfile, time, urllib.error, urllib.request

USER_FILES = {
    'folders.json',
    'connection.json',
    'tunnel.json',
    'health.url',
    'welcome.seen',
    'folders.tray.lock',
}

image = pathlib.Path(sys.argv[1]).resolve()
project = pathlib.Path(__file__).resolve().parent.parent


def run(*args, expect_ok=True, **kwargs):
    res = subprocess.run([str(x) for x in args], capture_output=True, text=True, **kwargs)
    if expect_ok and res.returncode != 0:
        raise SystemExit(f'Command failed ({res.returncode}): {args}\n{res.stdout}\n{res.stderr}')
    if not expect_ok and res.returncode == 0:
        raise SystemExit(f'Expected failure but succeeded: {args}')
    return res


def probe_http_and_stdio(exe, config, env):
    # 1. Stdio MCP smoke test (works regardless of Node version).
    p = subprocess.Popen(
        [str(exe), 'serve', '--config', str(config)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
    )
    try:
        def rpc(msg):
            p.stdin.write(json.dumps(msg) + '\n')
            p.stdin.flush()
            return json.loads(p.stdout.readline())

        init = rpc({
            'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
            'params': {'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'verify', 'version': '1'}},
        })
        assert init['result']['serverInfo']['name'] == 'gemini-local-mcp', init
        p.stdin.write(json.dumps({'jsonrpc': '2.0', 'method': 'notifications/initialized'}) + '\n')
        p.stdin.flush()
        tools = rpc({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}})
        assert any(t['name'] == 'read_document' for t in tools['result']['tools'])
        roots = rpc({'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {'name': 'list_roots', 'arguments': {}}})
        assert 'Мои документы' in json.dumps(roots, ensure_ascii=False), roots
    finally:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)

    # 2. Live serve-http --secrets-stdin probe on an ephemeral loopback port.
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    secrets = json.dumps({
        'version': 1,
        'registration_secret': '11' * 32,
        'token_secret': '22' * 32,
        'passcode': 'ABCD-2345',
    })
    server = subprocess.Popen(
        [str(exe), 'serve-http', '--config', str(config),
         '--public-url', 'https://verify-dist.ts.net', '--port', str(port), '--secrets-stdin'],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env,
    )
    try:
        server.stdin.write(secrets)
        server.stdin.close()
        deadline = time.monotonic() + 5.0
        health_data = None
        while time.monotonic() < deadline:
            assert server.poll() is None, f'serve-http exited early: {server.stderr.read()}'
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=0.5) as resp:
                    if resp.status == 200:
                        health_data = json.loads(resp.read().decode('utf-8'))
                        break
            except Exception:
                time.sleep(0.05)
        assert health_data == {'ok': True, 'service': 'gemini-local-mcp'}, health_data
        req = urllib.request.Request(
            f'http://127.0.0.1:{port}/mcp',
            data=b'{}',
            headers={'Host': 'verify-dist.ts.net', 'Content-Type': 'application/json'},
            method='POST',
        )
        try:
            urllib.request.urlopen(req, timeout=2.0)
            raise AssertionError('Unauthenticated /mcp unexpectedly succeeded')
        except urllib.error.HTTPError as err:
            assert err.code == 401, err.code
            assert 'resource_metadata=' in err.headers.get('WWW-Authenticate', '')
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


def node_major_version():
    try:
        out = subprocess.run(['node', '--version'], capture_output=True, text=True, check=True).stdout.strip()
        return int(out.lstrip('v').split('.')[0])
    except Exception:
        return 0


with tempfile.TemporaryDirectory(prefix='gemini-local-mcp-distribution-') as temp:
    root = pathlib.Path(temp)
    mount = root / 'mount'
    mount.mkdir()
    run('/usr/bin/hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', mount, image)
    try:
        installer = mount / 'Install Gemini Local MCP.app/Contents/MacOS/local-files-installer'
        run(installer, '--check')
        destination = root / 'Customer Mac/Applications/Gemini Local MCP.app'
        settings = root / 'customer-settings'
        env = {**os.environ, 'LOCAL_FILES_DATA_DIR': str(settings)}
        run(installer, '--install-to', destination, '--no-launch', env=env)
        exe = destination / 'Contents/MacOS/local-files'
        info = plistlib.loads((destination / 'Contents/Info.plist').read_bytes())
        assert info['CFBundleName'] == info['CFBundleDisplayName'] == 'Gemini Local MCP'
        assert info['CFBundleIdentifier'] == 'app.localfiles.gemini.desktop'
        assert (destination / 'Contents/Resources/LICENSE.txt').is_file()
        assert not (destination / 'Contents/Resources/tunnel-client').exists()

        m = re.search(r'^version\s*=\s*"([^"]+)"', (project / 'Cargo.toml').read_text(encoding='utf-8'), re.M)
        if not m:
            raise SystemExit('Malformed or missing version in Cargo.toml')
        expected_version = m[1]
        assert info.get('CFBundleShortVersionString') == info.get('CFBundleVersion') == expected_version
        assert run(exe, '--version', env=env).stdout.strip() == f'Gemini Local MCP {expected_version}'
        readme = mount / 'Read Me.txt' if (mount / 'Read Me.txt').exists() else destination / 'Contents/Resources/Read Me.txt'
        assert readme.read_text(encoding='utf-8').splitlines()[0].strip() == f'Gemini Local MCP {expected_version}'

        # Clean init shares nothing.
        run(exe, 'init', env=env)
        config = settings / 'folders.json'
        data = json.loads(config.read_text(encoding='utf-8'))
        assert data['roots'] == []
        assert not (settings / 'connection.json').exists()
        state = json.loads(run(exe, 'status', env=env).stdout)
        assert state['connected'] is False and state['live'] is False

        # Reinstall preserves settings and creates a backup; sibling Strigov Local MCP.app stays untouched.
        documents = root / 'Documents'
        documents.mkdir()
        (documents / 'sample.txt').write_text('distribution fixture', encoding='utf-8')
        data['roots'] = [{'id': 'folder_1', 'path': str(documents), 'nickname': 'Мои документы'}]
        config.write_text(json.dumps(data), encoding='utf-8')
        before = config.read_bytes()
        connection = settings / 'connection.json'
        connection.write_text(json.dumps({
            'version': 1,
            'public_url': 'https://verify-dist.ts.net',
            'port': 8787,
            'credential_id': 'gemini-distribution-test',
        }), encoding='utf-8')
        connection_before = connection.read_bytes()

        sibling = destination.with_name('Strigov Local MCP.app')
        (sibling / 'Contents').mkdir(parents=True)
        sibling_plist = plistlib.dumps({'CFBundleIdentifier': 'app.localfiles.desktop'})
        (sibling / 'Contents/Info.plist').write_bytes(sibling_plist)

        run(installer, '--install-to', destination, '--no-launch', env=env)
        run(exe, 'init', env=env)
        assert config.read_bytes() == before, 'Update changed folder settings'
        assert connection.read_bytes() == connection_before, 'Update changed connection settings'
        assert len(list(destination.parent.glob('Gemini Local MCP backup *'))) == 1
        assert (sibling / 'Contents/Info.plist').read_bytes() == sibling_plist

        # Attempting to install over a foreign bundle or folder must fail without modifying it.
        run(installer, '--install-to', sibling, '--no-launch', env=env, expect_ok=False)
        assert (sibling / 'Contents/Info.plist').read_bytes() == sibling_plist
        foreign = root / 'Foreign'
        foreign.mkdir()
        (foreign / 'keep.txt').write_text('keep', encoding='utf-8')
        run(installer, '--install-to', foreign, '--no-launch', env=env, expect_ok=False)
        assert [p.name for p in foreign.iterdir()] == ['keep.txt']

        run('/usr/bin/codesign', '--verify', '--strict', '--deep', destination)
        for path in destination.rglob('*'):
            if path.is_file():
                assert path.name not in USER_FILES and not path.name.startswith('.env'), str(path)
                blob = path.read_bytes()
                assert str(pathlib.Path.home()).encode() not in blob, str(path)
                assert str(project).encode() not in blob, str(path)

        probe_http_and_stdio(exe, config, env)

        node_tests = 'SKIPPED_NODE_LT_22_OR_NO_MODULES'
        if node_major_version() >= 22 and (project / 'node_modules').is_dir():
            test_env = {**env, 'NATIVE_BINARY': str(exe), 'NATIVE_WORKER': '1'}
            tests = run('node', '--test', 'test/native.test.mjs', cwd=project, env=test_env)
            print(tests.stdout)
            node_tests = True

        sidecar = image.with_name(image.name + '.sha256')
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        assert sidecar.read_text(encoding='ascii').strip().split() == [digest, image.name]

        report = {
            'image': image.name,
            'sha256': digest,
            'bytes': image.stat().st_size,
            'clean_install': True,
            'empty_initial_roots': True,
            'settings_preserved_on_update': True,
            'backup_created': True,
            'sibling_upstream_app_untouched': True,
            'foreign_target_rejected': True,
            'codesign_verified': True,
            'mit_license_bundled': True,
            'display_name': 'Gemini Local MCP',
            'connection_settings_preserved': True,
            'packaged_stdio_mcp_probe': True,
            'packaged_http_oauth_probe': True,
            'packaged_node_mcp_tests': node_tests,
            'live_user_settings_changed': False,
            'notarized': False,
        }
        (image.with_suffix('.verification.json')).write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
        print(json.dumps(report, indent=2))
    finally:
        run('/usr/bin/hdiutil', 'detach', mount)
