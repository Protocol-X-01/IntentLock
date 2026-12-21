# Copyright 2026 Protocol-X. Check the join using an alternative shingle ordering.
import prepare
import zlib
from pathlib import Path
from functools import lru_cache
from collections import defaultdict

@lru_cache(maxsize=200000)
def rank(s):
    return zlib.crc32(s.encode()),s
class Alternate(prepare.Index):
    def prefix(self,k):
        return sorted(k,key=rank)[:len(k)//5+1]
    def near(self,k):
        if not k: return True
        lengths=defaultdict(list)
        for key in self.prefix(k):
            for i in self.d[key]:
                lengths[i]=1
        for i in lengths:
            v=self.sets[i]
            if 5*min(len(v),len(k))>=4*max(len(v),len(k)) and len(v&k)/len(v|k)>=.8:
                return True
        return False
if __name__=='__main__':
    prepare.Index=Alternate
    prepare.base=Path('bin/g1/recheck')
    prepare.main()
