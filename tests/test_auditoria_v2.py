import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import pandas as pd
import numpy as np
from src.auditoria_v2 import normalize,valid_original,verify,weights,auc,analyze,DOMAIN_FEATURES
from src.features import FEATURE_NAMES
from src.domain_groups import domain_group
from src.validacao_externa import segmento,sha

class AuditTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize(' HTTPS://EXAMPLE.TEST/A?ID=1 '),'https://example.test/A?ID=1')
        self.assertTrue(valid_original('https://example.test/A'))
        self.assertFalse(valid_original('https://example.test/a b'))
    def test_hash(self):
        with TemporaryDirectory() as t:
            p=Path(t)/'test'; p.write_text('ok'); verify(p,sha(p))
            with self.assertRaises(ValueError): verify(p,'bad')
    def test_groups(self):
        d=pd.DataFrame({'URL':['a','b','c'],'target_phishing':[0,0,1],'grupo_dominio':['g','g','h']})
        np.testing.assert_allclose(weights(d),[.5,.5,1])
    def test_auc(self):
        self.assertEqual(auc([0,1],[0,1]),1)
        self.assertEqual(auc([0,1],[1,0]),0)
        self.assertIsNone(auc([0,0],[0,1]))
    def test_aggregate(self):
        u=['https://a.example.test/','https://b.example.test/x','https://other.test/?page=2']
        d=pd.DataFrame({'URL':u,'target_phishing':[0,0,1],'grupo_dominio':[domain_group(v) for v in u],'segmento':[segmento(v) for v in u]})
        p,a,s=analyze({'ambas':d,'legit':d.iloc[:2]})
        self.assertEqual(len(a),86); self.assertEqual(len(p),129)
        self.assertTrue(a.loc[a.base=='legit','auc'].isna().all())
        self.assertTrue(set(DOMAIN_FEATURES)<=set(FEATURE_NAMES))
        self.assertNotIn('URL',p.columns); self.assertNotIn('URL',a.columns)
if __name__=='__main__': unittest.main()
