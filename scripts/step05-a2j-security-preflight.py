#!/usr/bin/env python3
"""Bajuto Step05 A2J read-only private journal gate; no scans or writes."""
import json, os, re, shutil, stat
from pathlib import Path

expected = {
 "mediator": "sha256:11b258e2ccabf5982dec192830cd6f168f70c269aabd7700112f987b704749d0",
 "gateway": "sha256:ca9dbf5fa1b27507ca5ad4110e7e3f3ad11000346c00fe502c5644d0afb55478",
 "backend": "sha256:86dbc6eb814cce9ecd31780767026aefcc89c712efe50182cac9c27d6707f5ea",
 "reader": "sha256:d0a60f94215234070eae1240fefe8f743492c5398e4a329695e7c0127bb3de7e",
}
p = Path('/root/.oldx-step05-a2j-retained-publication-once-20261202')
try:
 assert os.geteuid() == 0
 st = p.lstat()
 assert stat.S_ISREG(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o600
 raw = p.read_bytes()
 assert 0 < len(raw) <= 30000
 records = [json.loads(x) for x in raw.splitlines() if x.strip()]
 assert len(records) == 10
 assert records[0].get('outcome') == 'CONSUMED'
 assert records[0].get('sourceRevision') == 'ce36252695a94b06322d087255a8709d953f59b5'
 assert re.fullmatch(r'a2j-ce36252695a9-[0-9a-f]{24}', records[0].get('tag',''))
 assert records[-1].get('outcome') == 'FOUR_PUBLISHED_SECURITY_HOLD'
 assert records[-1].get('digests') == expected
 for i, (role, digest) in enumerate(expected.items()):
  a, b = records[1 + 2*i:3 + 2*i]
  assert a.get('outcome') == 'ABOUT_TO_PUSH' and a.get('role') == role
  assert b.get('outcome') == 'DIGEST_AND_CONFIG_BOUND' and b.get('role') == role
  assert a.get('ref','').endswith(':' + records[0]['tag'])
  assert b.get('image','').endswith('@' + digest)
  assert re.fullmatch(r'sha256:[a-f0-9]{64}', b.get('localImageId',''))
  assert re.fullmatch(r'sha256:[a-f0-9]{64}', b.get('configDigest',''))
 print('A2J_JOURNAL_EXACT_FOUR_AND_SOURCE=PASS')
 for name in ('docker','grype','syft'):
  print(name.upper() + '_INSTALLED=' + ('YES' if shutil.which(name) else 'NO'))
 print('NEXT_STEP=NEW_DIGEST_ONLY_SECURITY_PLAN')
 print('CLOUD_MUTATION=NONE PRODUCTION=OFF')
except (AssertionError, OSError, ValueError, TypeError, KeyError) as ex:
 print('STOP_READ_ONLY_JOURNAL_UNVERIFIED=' + type(ex).__name__)
 raise SystemExit(2)
