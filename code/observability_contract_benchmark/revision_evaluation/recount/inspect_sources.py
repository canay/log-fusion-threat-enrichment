"""Search only members of the four verified source archives, without extraction."""
import tarfile, argparse
from common import *

def archive(which):
    register_lists()
    path=next(p for p in EXPECTED if p.endswith('.tar.gz') and which in p)
    return path,tarfile.open(fileobj=io.BytesIO(read(path)),mode='r:gz')

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('archive');ap.add_argument('member');ap.add_argument('pattern',nargs='?');ap.add_argument('--range',nargs=2,type=int)
    a=ap.parse_args();path,t=archive(a.archive)
    for m in t.getmembers():
        if not m.isfile() or not re.search(a.member,m.name):continue
        lines=t.extractfile(m).read().decode('utf-8',errors='replace').splitlines()
        for i,line in enumerate(lines,1):
            if (a.range and a.range[0]<=i<=a.range[1]) or (not a.range and (not a.pattern or re.search(a.pattern,line))):print(f'{m.name}:{i}: {line}')
