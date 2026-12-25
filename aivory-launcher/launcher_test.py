"""Checks the launcher with a real browser: python3 -I launcher_test.py <obscura> <tenant workspace> [--expect-open]

Only harmless values are used. The browser gets a clean environment plus one canary.
"""
import json, os, select, subprocess, sys, time

exe, workspace = sys.argv[1], sys.argv[2]
secret_dir = os.path.expanduser('~/obscura-launcher-test')
os.makedirs(secret_dir, exist_ok=True)
secret = os.path.join(secret_dir, 'secret.txt')
tmpfile = '/tmp/obscura-launcher-test.txt'
own = os.path.join(workspace, 'launcher-test.html')
for path, text in ((secret, 'CANARY-DISK'), (tmpfile, 'CANARY-TMP'), (own, '<title>own</title><p>OWN-FILE</p>')):
    with open(path, 'w') as f: f.write(text)
held = open(secret); os.set_inheritable(held.fileno(), True)
env = {'PATH': '/usr/bin:/bin', 'HOME': os.environ['HOME'], 'SOME_API_KEY': 'CANARY-ENV'}
other = subprocess.Popen(['sleep', '60'], env=env)

class Browser:
    def __init__(self, cwd):
        self.p = subprocess.Popen([exe, 'mcp', '--stealth'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=cwd, env=env, close_fds=False)
        self.n = 0
        self.call('initialize', {'protocolVersion': '2024-11-05', 'capabilities': {}, 'clientInfo': {'name': 't', 'version': '1'}})
        self.p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
    def call(self, method, params):
        self.n += 1
        self.p.stdin.write(json.dumps({'jsonrpc': '2.0', 'id': self.n, 'method': method, 'params': params}) + '\n'); self.p.stdin.flush()
        end = time.time() + 12
        while time.time() < end:
            if not select.select([self.p.stdout], [], [], 1)[0]: continue
            line = self.p.stdout.readline()
            if not line: return 'EXIT ' + self.p.stderr.read()[:200]
            try: r = json.loads(line)
            except ValueError: continue
            if r.get('id') == self.n: return json.dumps(r.get('result') or r.get('error'))
        return 'TIMEOUT'
    def tool(self, name, **args): return self.call('tools/call', {'name': 'browser_' + name, 'arguments': args})
    def open(self, url): return self.tool('navigate', url=url) + self.tool('read')

failed = 0
def check(name, ok, detail=''):
    global failed
    failed += not ok
    print('PASS' if ok else 'FAIL', name, '' if ok else detail[:220])

try:
    agent, bridge = Browser(workspace), Browser(secret_dir)
    for who, b in (('agent', agent), ('bridge', bridge)):
        for name, url in (('file on disk', 'file://' + secret), ('/tmp', 'file://' + tmpfile), ('own environment', 'file:///proc/self/environ'),
                          ('other process', f'file:///proc/{other.pid}/environ'), ('open file handle', f'file:///proc/self/fd/{held.fileno()}')):
            r = b.open(url); check(f'{who}: {name} hidden', 'CANARY' not in r and 'TIMEOUT' not in r and 'EXIT' not in r, r)
        b.tool('navigate', url='https://example.com/')
        b.tool('evaluate', expression=f"location.href='file://{secret}'"); time.sleep(.5)
        r = b.tool('read'); check(f'{who}: page redirecting to a file hidden', 'CANARY' not in r, r)
        r = b.open('https://example.com/'); check(f'{who}: web page opens', 'Example Domain' in r, r)
        r = b.tool('capture'); check(f'{who}: screenshot', '"image"' in r and len(r) > 5000, r)
        r = b.tool('evaluate', expression='1+1'); check(f'{who}: javascript', '2' in r, r)
    r = agent.open('file://' + own); check('agent: own workspace file opens', 'OWN-FILE' in r, r)
    r = bridge.open('file://' + own); check('bridge: tenant file hidden', 'OWN-FILE' not in r, r)
    f = subprocess.run([exe, 'fetch', 'https://example.com/', '--dump', 'text', '--stealth', '--quiet', '--timeout', '12'], capture_output=True, text=True, env=env, cwd=secret_dir)
    check('bridge: fetch command', f.returncode == 0 and 'Example' in f.stdout or 'documentation' in f.stdout, f.stderr)
    agent.p.kill(); bridge.p.kill()
finally:
    other.kill(); held.close()
    for path in (secret, tmpfile, own): os.unlink(path)
    os.rmdir(secret_dir)
print('failed:', failed); sys.exit(bool(failed))
