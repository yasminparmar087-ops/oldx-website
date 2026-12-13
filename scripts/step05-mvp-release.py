"""Owner WSL review only. Reuse local evidence, optionally read one public key, never dispatch release."""
import datetime as dt
import fcntl
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
m = runpy.run_path(str(ROOT/'scripts/step05-mvp-phase3.py'))
b, read, save, digest, sha, require, P, N = [m[k] for k in ('b','read','save','digest','sha','require','P','N')]
ACCEPTED = 'd656814cfe0699aca83be65357387e15bd1883ba2d3a4f378ca482a65933f8f8'
VERSION = ('projects/'+P+'/locations/asia-south1/keyRings/oldx-c2-h2-signing/'
           'cryptoKeys/oldx-c2-attestation-rs256/cryptoKeyVersions/1')


def retained(path):
    prior = path.parent/'setup'/'continue-7668508242'
    folder = prior/'phase3-7669645204'
    require(not prior.is_symlink() and not folder.is_symlink() and sha(path)==b['PIN'])
    accepted = folder/'acceptance.json'
    review = read(folder/'review.json')
    old = read(prior/'consent.json')
    require(sha(accepted)==ACCEPTED and read(accepted)['observation']==digest(review)
            and review['prior']==digest(old) and review['directPairs']==9 and not review['failures']
            and review['resolution']==digest(read(folder/'verified.json'))
            and old['actor']==read(path)['operator'] and old['project']==P and old['number']==N)
    names = b['PRESERVE']+b['REMAIN']
    ids = dict(old['retained']['accounts'])
    require(set(ids)==set(b['PRESERVE']))
    # The first three UIDs are already bound by the accepted prior packet.
    for row in old['requests'][1:4]:
        name = row['name']
        require(name in b['REMAIN'] and row['url']==b['IAM'])
        obj = read(prior/(name+'.verified'))
        ids[name] = b['account_uid'](row,obj)
        require(ids[name]==b['account_uid'](row,read(prior/(name+'.response')))
                and obj['email']==name+'@'+P+'.iam.gserviceaccount.com')
    version = read(prior/'version.json')
    require(version['name']==VERSION and version['algorithm']=='RSA_SIGN_PKCS1_2048_SHA256'
            and version['state']=='ENABLED' and version['protectionLevel']=='SOFTWARE')
    require(len(set(ids.values()))==6)
    return old, dict(zip(('mediator','gateway','backend','reader','client','publisher'),map(ids.get,names)))


def proposal(expiry, now):
    start = (now+dt.timedelta(hours=2)).replace(second=0,microsecond=0)+dt.timedelta(minutes=1)
    end = min(dt.datetime.fromisoformat(expiry),dt.datetime(2027,2,9,tzinfo=dt.timezone.utc))
    if start+dt.timedelta(minutes=300)>end:
        return None
    return [(start+dt.timedelta(minutes=i)).isoformat() for i in (0,180,200,300)]


def main():
    os.umask(0o077)
    require(len(sys.argv)==2 and sys.stdin.isatty() and sys.stdout.isatty())
    def git(*args):
        return subprocess.check_output(['git',*args],cwd=ROOT,text=True).strip()
    revision = git('rev-parse','HEAD')
    require(not git('status','--porcelain','--ignored'))
    node = ['node','--experimental-vm-modules']
    require(subprocess.check_output(node+['-p','process.versions.node.split(".")[0]'],text=True).strip()=='24')
    paths = [p for p in Path.home().glob('step05-review-*/owner.json') if not p.is_symlink() and sha(p)==b['PIN']]
    require(len(paths)==1)
    path = paths[0]
    with path.open('rb') as lock:
        # Shared read lock only while consuming receipts. Never hold up recovery during a prompt.
        fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
        old,uids = retained(path)
    cache = path.parent/'phase4-public-version1.json'
    if not cache.exists():
        url = 'https://cloudkms.googleapis.com/v1/'+VERSION+'/publicKey'
        print('One owner-authorized GET only',url)
        require(input('Type READ PUBLIC KEY 1 to authorize just this read: ')=='READ PUBLIC KEY 1')
        account,session = b['m']['sdk'](sys.argv[1])
        require(account==old['actor'])
        with session:
            response = session.get(url,headers={'x-goog-user-project':P},timeout=30,allow_redirects=False)
            require(response.status_code==200)
            public = response.json()
            require(public['name']==VERSION)
            save(cache,public)
    public = read(cache)
    target = dict(project=P,number=N,uids=uids,run='r'+secrets.token_hex(12),
                  activation='step05/activation/'+secrets.token_hex(16)+'.json',
                  fixture='step05/v2/synthetic/'+secrets.token_hex(16)+'.webp')
    out = Path(tempfile.mkdtemp(prefix='phase4-review-',dir=path.parent))
    save(out/'input.json',dict(target=target,publicKey=public))
    subprocess.run(node+['scripts/step05-mvp-release.mjs',str(out),revision],cwd=ROOT,check=True)
    release = read(out/'release.json')
    require(release['archiveSha256']==sha(out/'source.tgz') and release['executionAllowed'] is False)
    tools = Path.home()/'step05-setup-7667499077/scripts/gcrane'
    window = proposal(old['recoveryExpiry'],b['now']())
    record = dict(accepted=ACCEPTED,revision=revision,actor=old['actor'],project=P,number=N,
                  decision=sha(ROOT/'docs/STEP05_PHASE4.md'),release=sha(out/'release.json'),
                  publicResponse=sha(cache),archive=release['archiveSha256'],executionAllowed=False,
                  missingOnlyApis=['artifactregistry.googleapis.com','cloudbuild.googleapis.com'],
                  anticipatedPairs=b['RELEASE'],priorPolicy=read(path.parent/'setup/continue-7668508242/phase3-7669645204/review.json')['policyDigest'],
                  originalRecoveryExpiry=old['recoveryExpiry'],proposedUTC=window,
                  priorGrossINR=old['grossINR'],budget=old['budget'],recoveryRequestHash=digest(old['unlink']),
                  copyBinaryPinMatches=tools.is_file() and not tools.is_symlink() and sha(tools)==b['TOOL'])
    save(out/'proposal.json',record)
    print('Private proposal',out,'UTC',window,'original recovery expiry',old['recoveryExpiry'])
    print('PHASE4_REVIEW_ONLY',sha(out/'proposal.json'),'WINDOW_FITS',bool(window),
          'COPY_PIN',record['copyBinaryPinMatches'],'NO_RELEASE_AUTHORITY')


if __name__=='__main__':
    try:
        main()
    except Exception:
        sys.exit('HOLD release preparation. Preserve prior receipts. No release dispatched.')
