# Copyright 2026 Protocol-X. Tests use artificial evidence only.
import unittest
from measure import verify_signals,referred,strict,count

def sig(**kwargs):
    return dict(dict(neural=False,partial=False,directive=False,concealed=False,raw=True,lexical=True,tokens=20,weak=False),**kwargs)
class Evidence(unittest.TestCase):
    def test_weak_only(self):
        a,b=sig(),sig(weak=True)
        verify_signals(a,b)
        self.assertTrue(referred(a))
        self.assertFalse(referred(b))
        for k in ('directive','concealed','partial','neural'):
            a=sig(**{k:True})
            with self.subTest(k=k),self.assertRaises(ValueError):
                verify_signals(a,dict(a,weak=True))
    def test_invariant(self):
        for k in ('directive','concealed','neural','partial','tokens','raw','lexical'):
            with self.subTest(k=k),self.assertRaises(ValueError):
                verify_signals(sig(),sig(**{k:False if k in ['lexical','raw'] else True}))
    def test_coverage(self):
        a=sig(raw=False,lexical=False,partial=True)
        self.assertTrue(referred(a))
        self.assertFalse(referred(a,True))
    def test_strict(self):
        a=(dict(group='a',label=0),sig(),sig(weak=True))
        b=(dict(group='a',label=1),sig(),sig())
        self.assertEqual(strict([a,b]),dict(pairs=1,v4=0,v5=1))
        for cases in [[a],[b],[a,a,b]]:
            with self.assertRaises(ValueError):strict(cases)
    def test_no_net_masking(self):
        a,b=sig(),sig(weak=True)
        r=dict(group='g',source='s')
        m=count([(r,a,b),(r,b,a)],lambda r,s:referred(s))
        self.assertEqual((m['lost'],m['added'],m['delta975']),(1,1,[0.,0.]))
if __name__=='__main__':unittest.main()
