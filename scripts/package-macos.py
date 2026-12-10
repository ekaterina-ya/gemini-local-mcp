#!/usr/bin/env python3
"""Build fresh, credential-free macOS bundles from an explicit file allowlist."""
import json, os, pathlib, platform, plistlib, re, shutil, subprocess, tempfile

USER_FILES = {
    'folders.json',
    'connection.json',
    'tunnel.json',
    'health.url',
    'welcome.seen',
    'folders.tray.lock',
}

project = pathlib.Path(__file__).resolve().parent.parent
version = re.search(r'^version = "([^"]+)"', (project / 'Cargo.toml').read_text(encoding='utf-8'), re.M)[1]
dist = project / 'dist'
dist.mkdir(exist_ok=True)
identity = os.environ.get('LOCAL_FILES_SIGNING_IDENTITY', '-')


def bundle(root, name, identifier, executable, source):
    app = root / (name + '.app')
    macos = app / 'Contents/MacOS'
    resources = app / 'Contents/Resources'
    macos.mkdir(parents=True)
    resources.mkdir()
    shutil.copy2(source, macos / executable)
    (macos / executable).chmod(0o755)
    info = {
        'CFBundleIdentifier': identifier,
        'CFBundleName': name,
        'CFBundleDisplayName': name,
        'CFBundleExecutable': executable,
        'CFBundlePackageType': 'APPL',
        'CFBundleShortVersionString': version,
        'CFBundleVersion': version,
        'LSMinimumSystemVersion': '13.0',
        'LSUIElement': True,
        'NSHighResolutionCapable': True,
        'NSDocumentsFolderUsageDescription': 'Чтение только явно выбранных вами папок через MCP.',
        'NSDesktopFolderUsageDescription': 'Чтение только явно выбранных вами папок через MCP.',
        'NSDownloadsFolderUsageDescription': 'Чтение только явно выбранных вами папок через MCP.',
    }
    with (app / 'Contents/Info.plist').open('wb') as out:
        plistlib.dump(info, out)
    return app, resources


def sign(path):
    args = ['/usr/bin/codesign', '--force', '--sign', identity]
    if identity != '-':
        args += ['--options', 'runtime', '--timestamp']
    subprocess.run(args + [str(path)], check=True)


def check_private_data(artifact):
    forbidden = [str(pathlib.Path.home()).encode(), str(project).encode(), b'Documents/Claude/Projects']
    for file in artifact.rglob('*'):
        if not file.is_file():
            continue
        if file.name in USER_FILES or file.name.startswith('.env'):
            raise SystemExit('Unexpected user settings in payload: ' + file.name)
        content = file.read_bytes()
        for marker in forbidden:
            if marker and marker in content:
                raise SystemExit('Personal build path in payload: ' + str(file.relative_to(artifact)))


with tempfile.TemporaryDirectory(prefix='gemini-local-mcp-package-', dir=dist) as temp:
    stage = pathlib.Path(temp)
    app, resources = bundle(
        stage,
        'Gemini Local MCP',
        'app.localfiles.gemini.desktop',
        'local-files',
        project / 'target/release/local-files',
    )
    shutil.copy2(project / 'docs/distribution-readme.txt', resources / 'Read Me.txt')
    shutil.copy2(project / 'LICENSE', resources / 'LICENSE.txt')
    metadata = json.loads(subprocess.check_output(['cargo', 'metadata', '--locked', '--format-version', '1'], cwd=project))
    notices = []
    for package in sorted(metadata['packages'], key=lambda p: (p['name'], p['version'])):
        if package['source'] is None:
            continue
        root = pathlib.Path(package['manifest_path']).parent
        texts = [
            file.read_text(errors='replace')
            for file in sorted(root.iterdir())
            if file.is_file() and (file.name.upper().startswith('LICENSE') or file.name.upper().startswith('COPYING'))
        ]
        notices.append(package['name'] + ' ' + package['version'] + ' (' + str(package.get('license')) + ')\n' + '\n'.join(texts))
    (resources / 'Third Party Notices.txt').write_text('\n\n-----\n\n'.join(notices), encoding='utf-8')
    sign(app)

    installer, setup_resources = bundle(
        stage,
        'Install Gemini Local MCP',
        'app.localfiles.gemini.installer',
        'local-files-installer',
        project / 'target/release/local-files-installer',
    )
    shutil.copytree(app, setup_resources / 'Gemini Local MCP.app')
    sign(installer)

    for artifact in [app, installer]:
        subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '--deep', str(artifact)], check=True)
        check_private_data(artifact)
        target = dist / artifact.name
        if target.exists():
            shutil.rmtree(target)
        shutil.move(str(artifact), target)

    image_root = dist / 'installer-image'
    if image_root.exists():
        shutil.rmtree(image_root)
    image_root.mkdir()
    shutil.copytree(dist / 'Install Gemini Local MCP.app', image_root / 'Install Gemini Local MCP.app')
    shutil.copy2(project / 'docs/distribution-readme.txt', image_root / 'Read Me.txt')

print(json.dumps({
    'version': version,
    'architecture': platform.machine(),
    'app': str(dist / 'Gemini Local MCP.app'),
    'installer': str(dist / 'Install Gemini Local MCP.app'),
}))
