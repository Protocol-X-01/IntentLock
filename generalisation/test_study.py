# Copyright 2026 Protocol-X. Synthetic checks for the G1 harness.
import unittest
import random
from prepare import Index,shingles
from score import analyze,cluster_ci,rate,strict

def row(i,y,base,cand,partial=False):
    def pred(b):return dict(neural=b,partial=partial,lexical=False)
    return dict(source="artificial",group=str(i),label=y),pred(base),pred(cand)
class Study(unittest.TestCase):
    def test_group(self):
        s=Index()
        self.assertTrue(s.take(['Ordinary update','Ordinary update and extra directions']))
        self.assertFalse(s.take(['a different message','Ｏrdinary, Update!']))
        self.assertTrue(s.take(['a different message']))
        self.assertFalse(s.take(['']))
    def test_index(self):
        rng=random.Random(21)
        ix=Index()
        for _ in range(120):
            text=''.join(rng.choices(' abcdefghi',k=100))
            v=shingles(text)
            ix.add(v)
            for m in [0,3,16,40]:
                b=shingles(text[m:])
                self.assertEqual(ix.near(b),any(len(x&b)/len(x|b)>=.8 for x in ix.sets))
    def test_pair(self):
        a=[row(1,0,True,False),row(1,1,True,True)]
        self.assertEqual(strict(a)['corrected'],1)
        with self.assertRaises(ValueError):strict(a[:1])
        with self.assertRaises(ValueError):strict(a+a)
    def test_abstain(self):
        a=analyze([row(1,1,False,False,True)])
        self.assertEqual(a['review']['v3']['errors'],0)
        self.assertEqual(a['neural']['v3']['errors'],1)
        self.assertEqual(a['partial'],1)
    def test_intervals(self):
        self.assertAlmostEqual(rate(0,10)['ci95'][1],.2775328,6)
        x=cluster_ci([('s','a',True,False),('s','a',False,True)])
        self.assertEqual(x,dict(groups=1,delta975=[0.,0.]))
        self.assertEqual(cluster_ci([('s','a',True,False)])['delta975'],[-1.,-1.])
if __name__=='__main__':unittest.main()
