"""Exercise a locally built image. All network bindings are host loopback."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess as sp
import time

ROOT = Path(__file__).resolve().parents[1]


def require(value, message):
    if not value:
        raise RuntimeError(message)


def free():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def verify_upgrade(original, candidate, restored):
    for build in (original, candidate, restored):
        require(re.fullmatch(r'pinghubd [^\r\n]+', build), 'Unexpected daemon version output')
    require(original != candidate, 'The clone reused the original daemon build')
    require(restored == original, 'Rollback used a different daemon build')
    print(f'PASS owner login on upgraded clone and restored original ({original} → {candidate} → {restored})')


def run(engine, image, backend, old):
    project = 'phlab' + secrets.token_hex(5)
    ports = set()
    while len(ports) < 3:
        ports.add(free())
    http_port, tls, admin = ports
    env = dict(os.environ, PINGHUB_IMAGE=image, PINGHUB_ADMIN_PORT=str(admin),
               PINGHUB_HTTP_PORT=str(http_port), PINGHUB_HTTPS_PORT=str(tls))
    compose = ['compose', '-f', str(ROOT / 'deploy/compose.release.yaml'), '-p', project]
    password = secrets.token_urlsafe(30)

    def cmd(*args, data=None, check=True, as_bytes=False):
        p = sp.run([engine, *args], env=env, input=data, capture_output=True, timeout=90)
        if check and p.returncode:
            msg = re.sub(r'[a-f0-9]{64}', '[redacted]', p.stderr.decode(errors='replace')[-700:])
            raise RuntimeError(f'{engine} {args[0]} failed {msg}')
        return p.stdout if as_bytes else p.stdout.decode().strip()

    def request(path, data=None, status=200, port=admin):
        c = http.client.HTTPConnection('127.0.0.1', port, timeout=4)
        try:
            c.request('GET' if data is None else 'POST', path,
                      None if data is None else json.dumps(data),
                      {'Content-Type': 'application/json'})
            response = c.getresponse()
            body = response.read()
            require(response.status in status if isinstance(status, tuple) else response.status == status,
                    f'{path} returned {response.status}')
            if response.status == 200 and path.startswith('/api/'):
                return json.loads(body)
        finally:
            c.close()

    def ready(cid, setup):
        for _ in range(60):
            try:
                s = request('/api/session')
                require(s['setup'] == setup and not s['authenticated'], 'Unexpected owner state')
                return
            except OSError:
                time.sleep(.25)
        raise RuntimeError('Console unavailable ' + cmd('inspect', '--format', '{{.State.Status}}', cid))

    def enroll(cid):
        matches = re.findall('setup code +([0-9a-f]{64})', cmd('logs', cid))
        require(matches, 'Expected a setup code')
        request('/api/setup', dict(user='operator', token=matches[-1], password=password))

    def login():
        s = request('/api/login', dict(user='operator', password=password))
        require(s['authenticated'], 'Login failed')

    def start(setup):
        cmd(*compose, 'up', '-d')
        cid = cmd(*compose, 'ps', '-q').splitlines()[-1]
        ready(cid, setup)
        # Probe from inside the network namespace, just like Compose. The
        # management endpoint may already be serving while TLS initializes.
        probe = ['exec', cid, 'curl', '-q', '--noproxy', '*', '--silent', '--max-time', '2',
                 '-o', '/dev/null', '-w', '%{http_code}', 'http://127.0.0.1:9080/api/session?ready=1']
        deadline = time.monotonic() + 15
        while True:
            status = cmd(*probe)
            if status == '204':
                break
            require(status == '503' and time.monotonic() < deadline,
                    'Listener readiness failed with HTTP ' + status)
            time.sleep(.2)
        require(cmd('exec', cid, 'id', '-u') == '10001', 'Unexpected user')
        info = json.loads(cmd('inspect', cid))[0]
        require(info['RestartCount'] == 0, 'Unexpected container restart')
        health = info['Config']['Healthcheck']['Test']
        require(health[0] == 'CMD' and '--fail' in health and health[-1] == probe[-1],
                'Compose must fail closed on listener errors')
        cmd('exec', cid, *health[1:])
        print('PASS loopback readiness, Compose health command and no restarts')
        opts = info['HostConfig']
        require(opts['ReadonlyRootfs'] and any('no-new-privileges' in s for s in opts['SecurityOpt']),
                'Check read-only filesystem and no-new-privileges')
        require(all('sock' not in v['Destination'] for v in info['Mounts']), 'Socket mount')
        for port in ('80/tcp', '443/tcp', '443/udp', '9080/tcp'):
            require('127.0.0.1:' in cmd('port', cid, port), 'Host exposure ' + port)
        request('/api/config', status=401)
        request('/metrics', status=401)
        request('/', status=(301, 308), port=http_port)
        return cid, info

    def stop_cleanly(cid, *, standalone=False):
        if standalone:
            cmd('stop', '-t', '60', cid)
        else:
            cmd(*compose, 'stop')
        state = json.loads(cmd('inspect', cid))[0]['State']
        require(not state['Running'] and state['ExitCode'] == 0,
                f"Unclean shutdown (exit {state['ExitCode']})")
        print('PASS clean shutdown (exit 0)')

    def https(ca):
        context = ssl.create_default_context(cadata=ca)
        c = http.client.HTTPSConnection('localhost', tls, context=context, timeout=5)
        try:
            c.request('GET', '/', headers={'Host': 'localhost'})
            res = c.getresponse()
            require(res.status == 200 and res.read() == b'pinghub-fixture', 'HTTPS routing')
        finally:
            c.close()

    peer = project + '-backend'
    previous = project + '-previous'
    helper = ['run', '--rm', '--network', 'none', '--read-only', '--entrypoint', 'sh']

    def archive(name, data=None):
        # Use the lab fixture's tar, not an archive reader shipped with the proxy.
        mount = ['-v', name + ':/app/data']
        if data is not None:
            cmd(*helper, *mount, image, '-c', 'test -w /app/data')
        return cmd(*helper, '--pull=never', '--cap-drop=ALL', '--user=10001:10001',
                   '-i', *mount, backend, '-c',
                   'tar cf - -C /app/data .' if data is None else 'tar xf - -C /app/data',
                   data=data, as_bytes=True)

    try:
        cid, info = start(True)
        enroll(cid)
        cmd('exec', '-i', cid, 'sh', '-ec',
            'read -r PINGHUB_ADMIN_PASSWORD; export PINGHUB_ADMIN_PASSWORD PINGHUB_ADMIN_USER=operator; '
            'exec pinghubctl migrate list', data=(password + '\n').encode())
        print('PASS in-container CLI authentication and HTTP client')
        print('PASS fresh owner, loopback TCP/UDP, UID, read-only, no socket, redirect, gated config and metrics')
        volume = next(m['Name'] for m in info['Mounts'] if m['Destination'] == '/app/data')
        network, = info['NetworkSettings']['Networks']
        cmd('run', '-d', '--pull=never', '--name', peer, '--network', network, '--network-alias', 'whoami',
            '--user=1000:1000', '--read-only', '--cap-drop=ALL', backend, 'node', '-e',
            'require("http").createServer((q,r)=>r.end("pinghub-fixture")).listen(3000,"0.0.0.0")')
        config = (ROOT / 'deploy/config.demo.yaml').read_text().replace('whoami:80', 'whoami:3000')
        cmd('exec', '-i', cid, 'sh', '-c', 'cat > /app/data/config.yaml', data=config.encode())
        stop_cleanly(cid)
        cmd('rm', cid)
        cid, info = start(False)
        login()
        ca = cmd('exec', cid, 'cat', '/app/data/certs/ca.pem')
        https(ca)
        require(cmd('exec', cid, 'curl', '-q', '--silent', '--show-error', '--fail',
                    '--noproxy', '*', '--max-time', '5', '--cacert', '/app/data/certs/ca.pem',
                    '--resolve', 'localhost:443:127.0.0.1', 'https://localhost/') == 'pinghub-fixture',
                'HTTPS client routing')
        print('PASS client TLS with explicit CA and hostname verification')
        print('PASS recreated with persisted owner, login, trusted TLS and real upstream')
        stop_cleanly(cid)
        mount = ['-v', volume + ':/app/data']
        state = archive(volume)
        require(len(state) > 1024, 'Empty backup')
        cmd(*helper, *mount, image, '-c', 'printf "broken: [" > /app/data/config.yaml')
        archive(volume, state)
        cid, _ = start(False)
        login()
        https(ca)
        print('PASS restored configuration, owner and TLS identity')
        stop_cleanly(cid)
        if old:
            prior = project + '-original'

            def daemon_build():
                return cmd('exec', previous, '/usr/local/bin/pinghubd', '--version')

            def prior_boot(setup):
                cmd('run', '--name', previous, '-d', '--pull=never', '--read-only',
                    '--cap-drop=ALL', '--cap-add=NET_BIND_SERVICE', '-v', prior + ':/app/data',
                    '-v', str(old.resolve()) + ':/usr/local/bin/pinghubd:ro',
                    '-p', '127.0.0.1:' + str(admin) + ':9080', image)
                ready(previous, setup)
                build = daemon_build()
                if setup:
                    enroll(previous)
                else:
                    login()
                stop_cleanly(previous, standalone=True)
                cmd('rm', previous)
                return build

            original = prior_boot(True)
            backup = archive(prior)
            # Use a new clone for the upgrade, keeping the old volume untouched.
            clone = project + '-clone'
            archive(clone, backup)
            cmd('run', '--name', previous, '-d', '--pull=never', '-v', clone + ':/app/data',
                '-p', '127.0.0.1:' + str(admin) + ':9080', image)
            ready(previous, False)
            candidate = daemon_build()
            login()
            stop_cleanly(previous, standalone=True)
            cmd('rm', previous)
            restored = prior_boot(False)
            verify_upgrade(original, candidate, restored)
    finally:
        for name in (peer, previous):
            cmd('rm', '-f', name, check=False)
        cmd(*compose, 'down', '-v', check=False)
        for suffix in ('-original', '-clone'):
            cmd('volume', 'rm', project + suffix, check=False)
        print('Cleanup scope', project)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('engine', choices=['docker', 'podman'])
    p.add_argument('image')
    p.add_argument('backend', help='Local Node image')
    p.add_argument('--old-daemon', type=Path)
    args = p.parse_args()
    run(args.engine, args.image, args.backend, args.old_daemon)
