#!/usr/bin/env python3
"""Real Ubuntu host only. Deploy one unstripped Phase 2 artifact; never start it."""

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import sys

sys.dont_write_bytecode = True
TOOLS = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


controlled = load('phase2c_controlled', TOOLS / 'controlled-simulation.py')
dev = load('phase2c_dev', TOOLS / 'dev.py')


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def approve(phrase):
    with open('/dev/tty', 'r+b', buffering=0) as terminal:
        require(terminal.isatty(), 'explicit owner approval requires a terminal')
        terminal.write(('Guest state changes requested. Type exactly: ' + phrase + '\n> ').encode())
        require(terminal.readline().decode().strip() == phrase, 'owner did not approve')


def guest(text):
    try:
        code, output = dev.exec_guest(text)
    except Exception as exc:
        raise RuntimeError(
            'authenticated guest command: ' + type(exc).__name__ + ': ' + str(exc)
        ) from exc
    require(
        code == 0,
        'authenticated guest command: guest exit '
        + str(code)
        + '; output: '
        + (output[-2000:] or '<empty>'),
    )
    return output


def precheck():
    metadata = controlled.prepared()
    data = (controlled.BUILD / controlled.BINARY).read_bytes()
    require(
        data[:6] == b'\x7fELF\x02\x01'
        and int.from_bytes(data[18:20], 'little') == 62
        and b'ldqnx-64.so' in data,
        'expected QNX x86-64 ELF',
    )
    require(b'--zero-output-validation' in data, 'rebuild Phase 2C simulation artifact first')
    # This must succeed before approval, upload, mkdir, key creation or startup.
    require(
        guest('true; uname -s; uname -r; uname -p').strip().splitlines()
        == ['QNX', '8.0.0', 'x86_64'],
        'guest channel/identity not verified',
    )
    return metadata


def destination(digest):
    require(re.fullmatch('[0-9a-f]{64}', digest), 'invalid artifact hash')
    return 'neuroshield-dev/simulation-phase2c-' + digest + '/neuroshield_qnx_transport'


def verify(path, digest, command=guest):
    q = shlex.quote(path)
    output = command(
        'test -f ' + q + ' && test ! -L ' + q + ' && '
        '{ if command -v sha256sum >/dev/null 2>&1; then sha256sum '
        + q
        + '; elif command -v sha256 >/dev/null 2>&1; then sha256 -q '
        + q
        + '; else printf "NS_BINARY_BASE64\\n"; base64 < '
        + q
        + '; fi; }'
    )
    if output.startswith('NS_BINARY_BASE64\n'):
        # QSTI provides base64 but need not provide a SHA-256 utility. Hash the
        # actual guest bytes read back through the authenticated serial channel.
        encoded = ''.join(output.split('\n', 1)[1].split())
        data = base64.b64decode(encoded, validate=True)
        actual = [hashlib.sha256(data).hexdigest()]
    else:
        actual = re.findall(r'(?im)^([0-9a-f]{64})(?:\s|$)', output)
    require(
        actual == [digest],
        'guest SHA-256 mismatch: expected ' + digest + ', observed ' + repr(actual),
    )


def deploy_artifact(channel, digest, target, data, report):
    """One transfer only. Existing stages and mismatched destinations survive."""

    def command(text, stage='guest command', allowed=(0,)):
        report['stage'] = stage
        report['command'] = text
        try:
            code, output = dev.command(channel, text)
        except Exception as exc:
            raise RuntimeError(stage + ': ' + type(exc).__name__ + ': ' + str(exc)) from exc
        report['guest_exit'] = code
        report['guest_output'] = output[-2000:] if code not in allowed else ''
        report.setdefault('operations', []).append(
            {'stage': stage, 'command': text, 'guest_exit': code}
        )
        if code not in allowed:
            raise RuntimeError(
                stage + ': guest exit ' + str(code) + '; output: ' + (output[-2000:] or '<empty>')
            )
        return code, output

    def exists(path):
        code, _ = command(
            'test -e ' + shlex.quote(path) + ' || test -L ' + shlex.quote(path),
            'inspect path ' + path,
            allowed=(0, 1),
        )
        return code == 0

    parent = str(Path(target).parent)
    try:
        command(
            'test -d neuroshield-dev && test ! -L neuroshield-dev && test -O neuroshield-dev',
            'verify deployment root ownership',
        )
        if exists(parent):
            command(
                'test -d '
                + shlex.quote(parent)
                + ' && test ! -L '
                + shlex.quote(parent)
                + ' && test -O '
                + shlex.quote(parent),
                'verify existing destination directory',
            )
        else:
            command('mkdir -m 700 ' + shlex.quote(parent), 'create destination directory')
        if exists(target):
            verify(
                target, digest, lambda text: command(text, 'verify existing destination SHA-256')[1]
            )
            return
        # A prior failed upload may have left this directory and random stages.
        # Leave all of them untouched; upload to a new exclusively named stage.
        stage = target + '.upload-' + secrets.token_hex(12)
        report['guest_stage_path'] = stage
        command(
            'test ! -e ' + shlex.quote(stage) + ' && test ! -L ' + shlex.quote(stage),
            'verify new staging path is absent',
        )
        report['stage'] = 'upload simulation binary'
        report['command'] = 'dev.upload -> ' + stage
        dev.upload(channel, base64.encodebytes(data).decode(), stage)
        verify(stage, digest, lambda text: command(text, 'verify staged binary SHA-256')[1])
        command('chmod 700 ' + shlex.quote(stage), 'set staged binary permissions')
        command(
            'ln ' + shlex.quote(stage) + ' ' + shlex.quote(target),
            'publish destination without replacement',
        )
        verify(target, digest, lambda text: command(text, 'verify deployed binary SHA-256')[1])
        command('rm ' + shlex.quote(stage), 'remove this successful run staging link')
    except Exception as exc:
        # Include upload/hash-decoding exceptions as well as guest command exits.
        if not str(exc).startswith(report['stage'] + ':'):
            raise RuntimeError(
                report['stage'] + ': ' + type(exc).__name__ + ': ' + str(exc)
            ) from exc
        raise


def deploy():
    metadata = precheck()
    digest = metadata['binary_sha256']
    target = destination(digest)
    print('Verified host SHA-256:', digest, '\nGuest destination:', target, flush=True)
    approve('DEPLOY SIM')
    evidence = dev.STATE / 'phase2c-deploy' / ('run-' + secrets.token_hex(12))
    evidence.mkdir(parents=True, mode=0o700)
    report = {
        'status': 'FAIL',
        'binary_sha256': digest,
        'host_binary': str(controlled.BUILD / controlled.BINARY),
        'guest_binary': target,
        'stage': 'open authenticated console',
    }
    print('Deployment evidence:', evidence, flush=True)
    try:
        with dev.console() as channel:
            report['stage'] = 'verify guest identity'
            dev.identity(channel)
            data = (controlled.BUILD / controlled.BINARY).read_bytes()
            require(
                hashlib.sha256(data).hexdigest() == digest, 'host binary changed after preparation'
            )
            deploy_artifact(channel, digest, target, data, report)
        report['status'] = 'PASS'
    except Exception as exc:
        report['error_type'] = type(exc).__name__
        report['error'] = str(exc)
        report['cause'] = repr(exc.__cause__) if exc.__cause__ is not None else None
        raise
    finally:
        (evidence / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('PASS dormant deployment; no process started; original artifacts preserved')
    print(json.dumps({'binary_sha256': digest, 'guest_binary': target}))


if __name__ == '__main__':
    try:
        require(len(sys.argv) == 1, 'usage: python3 -B QNX/tools/phase2c-deploy.py')
        deploy()
    except Exception as exc:
        print('NO-GO:', type(exc).__name__, str(exc), file=sys.stderr)
        sys.exit(1)
