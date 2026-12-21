# Copyright 2026 Protocol-X. Tests use synthetic records only.
import unittest
from unittest.mock import patch
from score import interval,exact,paired,join
from predict import sha
from prepare import Unique

class Protocol(unittest.TestCase):
    def test_wilson(self):
        self.assertAlmostEqual(interval(0,10)[1],0.2775328,6)
        self.assertAlmostEqual(interval(10,10)[0],0.7224672,6)
    def test_discordance(self):
        self.assertEqual(exact(0,0),1)
        self.assertEqual(exact(7,7),1)
        self.assertEqual(exact(0,6),.03125)
        self.assertEqual(exact(1,9),22/1024)
    def test_overlap(self):
        u=Unique()
        self.assertTrue(u.accept("Mixed Case Review"))
        self.assertFalse(u.accept("Ｍixed - CASE, review"))
        self.assertTrue(u.accept("Another entirely separate question"))
        self.assertFalse(u.accept("Another entirely separate questions"))
    def test_partial(self):
        plain=dict(neural=False,partial=False,lexical=False)
        skipped=dict(plain,partial=True)
        sample=[('example',0,skipped,plain),('example',1,plain,skipped)]
        self.assertEqual(paired(sample,'review')['corrected'],2)
        self.assertEqual(paired(sample,'flag')['corrected'],0)
    def test_join(self):
        x=dict(id=0,text="x")
        y=dict(id=0,label=0,source="example",sha=sha(b"x"))
        a=dict(id=0,sha=y['sha'],job='j',snapshot='s',tokens=5,partial=False,lexical=False)
        b=dict(a,job='k')
        for changed in [dict(job='j'),dict(sha='bad'),dict(tokens=0),dict(id=1),dict(snapshot='changed'),dict(lexical=True)]:
            with patch('score.rows',side_effect=[[x],[a],[dict(b,**changed)]]):
                with self.assertRaises(ValueError):
                    join('inputs',[y])
        with patch('score.rows',side_effect=[[x],[a],[b]]):
            self.assertEqual(len(join('inputs',[y])),1)
if __name__=='__main__':
    unittest.main()
