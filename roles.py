"""Public test authority. Two independent signing environments, no production authority."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.request import build_opener, HTTPRedirectHandler, Request

PACKAGE = 'cogniflow.package-statement.v1'
SNAPSHOT = 'cogniflow.admission-snapshot.v1'
BATCH = 'cf.hub.delegated-batch.v1'
CLIENT = 'cf-service-client'
PROJECT = {'publisher': ('GeRe87/cf-release-publisher', '1519475274'),
           'admission': ('GeRe87/cf-release-admission', '1519475332')}


def require(ok):
    if not ok:
        raise ValueError('Release test failed its authority check')


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def read_inputs():
    raw = Path('inputs.json').read_bytes()
    item = json.loads(raw)
    require(item['schema'] == 'cf.public-test.v1' and canonical(item) == raw)
    require(item['cfg'] == {r: v[0] for r, v in PROJECT.items()})
    require(len(item['policies']) == 2 and list(item['keys']) == ['cf-test-root'])
    names = set()
    for doc, policy in item['policies'].items():
        p = policy['payload']
        require(p['profile']['profile_sha256'] == doc and p['key_id'] == 'cf-test-root')
        require(list(p['publishers']) == ['cf-test-publisher']
                and list(p['admission']) == ['cf-test-admission'])
        require(p['issued_at'] <= int(time.time()) < p['expires_at'])
        names.add(p['profile']['profile'])
    require(names == {'urn:cf:profile:standard', 'urn:cf:profile:offset-exchange'})
    return item


def snapshot(p, inputs, issued):
    check = inputs['validation_sha256']
    info = dict(semantic_snapshot=inputs['semantic_snapshot'], validation_sha256=check,
                checker=p['checker_sha256'], package=digest(inputs['package']))
    fixed = {name: dict(package_sha256=sha, report_sha256=digest(p))
             for name, sha in p['fixed'].items()}
    fixed[CLIENT] = dict(package_sha256=info['package'], report_sha256=digest(info))
    return dict(schema=SNAPSHOT, key_id='cf-test-admission', issued_at=issued,
                expires_at=min(issued+36*3600, *(q['payload']['expires_at']
                    for q in inputs['policies'].values())), sequence=issued,
                checker_sha256=p['checker_sha256'], policy_sha256=digest(p),
                admitted=fixed, revoked=[])


def package(inputs):
    return dict(schema=PACKAGE, key_id='cf-test-publisher', package=inputs['package'])


def assemble(inputs, role, statement, issued):
    if role == 'publisher':
        require(statement is None)
        return package(inputs)
    require(role == 'admission' and set(statement) == {'payload', 'signature'})
    require(canonical(statement['payload']) == canonical(package(inputs)))
    require(re.fullmatch('[a-f0-9]{768}', statement['signature']))
    snapshots = {doc: snapshot(env['payload'], inputs, issued)
                 for doc, env in inputs['policies'].items()}
    return dict(schema=BATCH, policies=inputs['policies'], statement=statement,
                validation_sha256=inputs['validation_sha256'], snapshots=snapshots)


def seal(inputs, role, draft, sign):
    # Reconstruct the entire allowed payload. No caller-chosen signing bytes.
    issued = None
    if role == 'admission':
        issued = next(iter(draft['snapshots'].values()))['issued_at']
        require(type(issued) is int and 0 <= time.time()-issued < 900)
    expected = assemble(inputs, role, draft.get('statement'), issued)
    require(canonical(expected) == canonical(draft))

    def envelope(payload):
        domain = PACKAGE if role == 'publisher' else SNAPSHOT
        require(payload['schema'] == domain and payload['key_id'] == 'cf-test-'+role)
        return dict(payload=payload, signature=sign(domain.encode()+b'\0'+canonical(payload)).hex())

    if role == 'publisher':
        return envelope(expected)
    return dict(expected, snapshots={k: envelope(v) for k, v in expected['snapshots'].items()})


def sign_with_environment(inputs, role, draft):
    # Anonymous Linux descriptor, never persists key bytes in checkout or artifacts.
    data = os.environ.pop('CF_TEST_SIGNING_KEY').encode()
    fd = os.memfd_create('test-key')
    try:
        require(os.write(fd, data) == len(data))
        source = '/proc/self/fd/'+str(fd)
        def openssl(command, message=b''):
            os.lseek(fd, 0, os.SEEK_SET)
            return subprocess.run(['/usr/bin/openssl', *command], input=message, env={},
                                  pass_fds=(fd,), capture_output=True, check=True).stdout
        modulus = openssl(['rsa', '-in', source, '-noout', '-modulus']).decode().strip()
        require(modulus.startswith('Modulus='))
        for p in inputs['policies'].values():
            keyset = p['payload']['publishers' if role == 'publisher' else 'admission']
            require(modulus[8:].lower() == keyset['cf-test-'+role])
        return seal(inputs, role, draft,
                    lambda raw: openssl(['dgst', '-sha256', '-sign', source], raw))
    finally:
        os.close(fd)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def publish(inputs, role, result):
    repo = PROJECT[role][0]
    pin = inputs['package']['wheels'][0]['sha256']
    require(re.fullmatch('[a-f0-9]{64}', pin))
    path = 'batch.json' if role == 'admission' else 'statements/'+pin+'.json'
    url = 'https://api.github.com/repos/'+repo+'/contents/'+path
    branch = 'signed-v1'
    raw = canonical(result)
    headers = {'Authorization': 'Bearer '+os.environ.pop('GH_TOKEN'),
               'Accept': 'application/vnd.github+json'}
    client = build_opener(NoRedirect)
    request = dict(message='Publish verified test '+role+' evidence',
                   content=base64.b64encode(raw).decode(), branch=branch)
    def read():
        with client.open(Request(url+'?ref='+branch, headers=headers), timeout=30) as resp:
            obj = json.loads(resp.read(262144))
        return obj['sha'], base64.b64decode(obj['content'])
    from urllib.error import HTTPError
    try:
        previous, data = read()
    except HTTPError as exc:
        if exc.code != 404:
            raise
    else:
        if raw == data:
            return
        require(role == 'admission')
        sequence = min(v['payload']['sequence'] for v in result['snapshots'].values())
        require(all(v['payload']['sequence'] < sequence
                    for v in json.loads(data)['snapshots'].values()))
        request['sha'] = previous
    with client.open(Request(url, data=canonical(request), headers=headers, method='PUT'), timeout=30) as resp:
        require(resp.status in (200, 201))
    require(read()[1] == raw)


def decode(name):
    raw = base64.b64decode(os.environ[name], validate=True)
    parsed = json.loads(raw)
    require(len(raw) <= 81920 and raw == canonical(parsed))
    return parsed


def main():
    role, task = sys.argv[1:]
    require(PROJECT[role] == (os.environ['GITHUB_REPOSITORY'], os.environ['GITHUB_REPOSITORY_ID']))
    require(os.environ['GITHUB_REF'] == 'refs/heads/main'
            and os.environ['GITHUB_EVENT_NAME'] in ('workflow_dispatch', 'schedule'))
    inputs = read_inputs()
    if task == 'check':
        from test_gate import verify_live
        manifest, statement = verify_live(inputs, role)
        entry, = [r for r in manifest['modules'] if r['distribution'] == CLIENT]
        artifact, = entry['artifacts']
        require(entry['version'] == inputs['package']['distribution']['version'])
        require(artifact['artifact_sha256'] == inputs['package']['wheels'][0]['sha256']
                and artifact['snapshot_sha256'] == inputs['semantic_snapshot'])
        value = assemble(inputs, role, statement, int(time.time()))
    elif task == 'sign':
        value = sign_with_environment(inputs, role, decode('CF_REQUEST'))
    else:
        require(task == 'publish')
        publish(inputs, role, decode('CF_RESULT'))
        return
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='ascii') as out:
        print('data='+base64.b64encode(canonical(value)).decode(), file=out)


if __name__ == '__main__':
    main()
