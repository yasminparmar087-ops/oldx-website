"""Offline review only. Never reopen the build or produce an executable approval."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile

HERE = Path(__file__).resolve().parent
COMPILER = '89c28bbf7dd438f90df43f7026eff4ad1a69cec87ad2d0245a71a3cba426e027'
JOB = '14877bee-e02c-471c-bc20-db78a48c7405'
RECEIPT = 'fdd2227f950974b147ba0d1cbc7ea797db11ef5807d5b95ddc6661e14141ecca'
CLOSED = '8a153357734d3cb15614f11d66c35373848e60d9fee4d695c27f4e195008fecc'
PACKET = '91bf57be5b2dce7feb3facbebbdc30bfb1710a96ff432781829008edb362f5c2'
PHASE3 = 'd656814cfe0699aca83be65357387e15bd1883ba2d3a4f378ca482a65933f8f8'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok):
    if not ok:
        raise ValueError('HOLD')


def project(p, release, receipt, build):
    target = release['pinned']
    require(target['project']==p['P'] and target['number']==p['N'] and
            set(target['uids'])=={'mediator','gateway','backend','reader','client','publisher'} and
            len(set(target['uids'].values()))==6 and
            sha(json.dumps(target,sort_keys=True,separators=(',',':')).encode())==release['targetSha256'])
    require(build['id']==receipt['job']==JOB and build['status']=='SUCCESS')
    subjects = {tag:'sha256:'+row['manifest'] for tag,row in receipt['subjects'].items()}
    images = build['results']['images']
    require(len(images)==len(subjects)==4 and
            {row['name']:row['digest'] for row in images}==subjects)
    # The replacement changed tags only. Preserve actual signed tags separately.
    by_name = {tag.rsplit(':',1)[0]:digest for tag,digest in subjects.items()}
    require(len(by_name)==4)
    original = {tag:by_name[tag.rsplit(':',1)[0]] for tag in release['build']['images']}
    return p['attachments'](release,original)


def prepare(home,p):
    pin,bound = p['pin'],p['bound']
    receipt_path, = home.glob('step05-review-*/retrospective-'+JOB+'.json')
    root = receipt_path.parent
    journal = root/'build-7674783913-7710136757'
    require(not root.is_symlink() and not journal.is_symlink())
    r = bound(receipt_path,RECEIPT)
    require(r['retrospective'] is True and r['executionAllowed'] is False and
            r['deploymentAllowed'] is False and r['closure']==CLOSED and r['packet']==PACKET)
    for name,digest in r['inputs'].items():
        path = journal/name
        require(path.resolve()==path and path.is_relative_to(journal) and pin(path)==digest)
    closed = bound(journal/'closed.json',CLOSED)
    require(closed['unlink']==pin(journal/'billing/unlinked') and closed['executionAllowed'] is False)
    packet = bound(journal/'packet.json',PACKET)
    proposal_path, = [f for f in root.glob('phase4-review-*/proposal.json') if pin(f)==packet['proposal']]
    proposal = bound(proposal_path,p['PROPOSAL'])
    phase3 = root/'setup/continue-7668508242/phase3-7669645204/acceptance.json'
    require(pin(phase3)==proposal['accepted']==PHASE3 and proposal['release']==packet['release'])
    release = bound(proposal_path.parent/'release.json',packet['release'])
    require(release['archiveSha256']==packet['source']==r['archive']==r['inputs']['source.tgz'])
    build = bound(journal/'build.json',r['inputs']['build.json'])
    services = project(p,release,r,build)
    return root,dict(status='HOLD',executionAllowed=False,deploymentAllowed=False,
        activationAllowed=False,job=JOB,receipt=RECEIPT,closure=CLOSED,phase3=PHASE3,
        packet=PACKET,proposal=p['PROPOSAL'],release=packet['release'],archive=r['archive'],
        subjects=r['subjects'],target=release['pinned'],targetSha256=release['targetSha256'],
        sourceSha256=release['sourceSha256'],privateOff=services,
        recoveryLimit=packet['expiry'],budget=packet['budget'],inverseBilling=packet['inverseBilling'],
        decision=pin(HERE.parent/'docs/STEP05_HOSTED_ADMISSION.md'),compiler=COMPILER,review=pin(Path(__file__)))


if __name__=='__main__':
    os.umask(0o077)
    try:
        compiler = HERE/'step05-mvp-packet.py'
        require(sha(compiler.read_bytes())==COMPILER)
        root,record = prepare(Path.home(),runpy.run_path(str(compiler)))
        raw = json.dumps(record,sort_keys=True,separators=(',',':')).encode()
        with tempfile.NamedTemporaryFile(dir=root,prefix='hosted-HOLD-',suffix='.json',delete=False) as f:
            f.write(raw)
        print('OFFLINE HOLD 4 images / 6 UIDs',Path(f.name).name,'SHA256',sha(raw))
    except Exception as exc:
        import traceback
        sys.exit('HOLD '+type(exc).__name__+' '+str([(x.name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]))
