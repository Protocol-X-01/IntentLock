# Copyright 2026 Protocol-X. Synthetic controls only.
import unittest
from results import pair,tally
class Evidence(unittest.TestCase):
    def setUp(self):
        self.x=dict(id=0,sha='x',snapshot='s',tokens=20,windows=1,request=dict(semantic_windows=1,semantic_tokens=5),neural=True,
                    directive=False,concealed=False,weak=False,lexical=False,raw=False,partial=False,risk='review',trial='')
        self.y=dict(self.x,risk='inspection_only',trial='description_consistent')
    def test_positive_is_counted(self):
        item=pair(self.x,self.y)
        self.assertEqual(tally([dict(item,group=1)])['lowered'],1)
    def test_drift(self):
        for k in ['sha','snapshot','raw','tokens','neural','partial','request','trial','risk']:
            with self.subTest(k=k), self.assertRaises(ValueError):pair(self.x,dict(self.y,**{k:None}))
    def test_boundaries(self):
        for k,v in [('partial',True),('lexical',True),('windows',2),('neural',False)]:
            with self.subTest(k=k), self.assertRaises(ValueError):pair(dict(self.x,**{k:v}),dict(self.y,**{k:v}))
    def test_retained(self):
        r=pair(self.x,dict(self.x,trial='retain_review'))
        self.assertEqual((r['before'],r['after'],r['trials']),(1,1,1))
if __name__=='__main__':unittest.main()
