import tempfile
import unittest
from pathlib import Path
import zipfile
import json
import numpy as np
import pandas as pd
from src.features import FEATURE_NAMES
from src.treinamento_v2 import (sample_weights, source_folds, select_threshold, train, cached_scores, atomic_npz)


def fixture():
    rng = np.random.default_rng(42)
    s = np.repeat(['uci','externo'], 120)
    y = np.tile(np.repeat([0,1],60),2)
    g = np.array([f'g{i//2}' for i in range(len(y))])
    x = pd.DataFrame(rng.normal(size=(len(y),len(FEATURE_NAMES))),columns=FEATURE_NAMES)
    x['DomainLength'] += 3*y
    return x,y,g,s


class TestV2(unittest.TestCase):
    def test_weights(self):
        y=np.array([0,0,0,1,0,1,1]); g=np.array(['a','a','b','c','d','e','e']); s=np.array(['uci']*4+['externo']*3)
        w=sample_weights(y,g,s)
        self.assertAlmostEqual(w.mean(),1)
        for src in ['uci','externo']:
            for label in [0,1]: self.assertAlmostEqual(w[(s==src)&(y==label)].sum(),len(y)/4)
        self.assertAlmostEqual(w[:2].sum(),w[2])

    def test_folds(self):
        _,y,g,s=fixture(); folds=source_folds(y,g,s)
        self.assertEqual(len(folds),3)
        self.assertEqual(len(np.unique(np.concatenate([va for _,va in folds]))),len(y))
        for tr,va in folds:
            self.assertFalse(set(g[tr])&set(g[va]))
            for z in [tr,va]:
                for src in ['uci','externo']: self.assertEqual(set(y[z][s[z]==src]),{0,1})

    def test_threshold(self):
        y=np.array([0,0,1,1]*2); s=np.repeat(['uci','externo'],4)
        t,ok,m=select_threshold(y,np.array([.1,.2,.7,.8,.2,.3,.8,.9]),s)
        self.assertTrue(ok); self.assertTrue(.3<t<=.7)
        self.assertEqual(m['externo']['fpr'],0)
        _,ok,m=select_threshold(y,np.ones(8)*.5,s)
        self.assertFalse(ok); self.assertEqual(m['externo']['acuracia_balanceada'],.5)

    def test_threshold_boundary(self):
        y=np.tile(np.repeat([0,1],20),2); s=np.repeat(['uci','externo'],40)
        p=np.tile(np.r_[np.full(19,.3),.8,np.full(2,.2),np.full(18,.7)],2)
        t,ok,m=select_threshold(y,p,s)
        self.assertTrue(ok)
        self.assertEqual(m['externo']['recall'],.9)
        self.assertEqual(m['externo']['fpr'],.05)

    def test_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'fold.npz'; a=np.array([.1,.2]); ix=np.array([1,3]); atomic_npz(p,a,ix)
            np.testing.assert_array_equal(cached_scores(p,ix),a)
            self.assertIsNone(cached_scores(p,np.array([2,3])))
            p.write_bytes(b'invalido'); self.assertIsNone(cached_scores(p,ix))

    def test_all_five_models_synthetic(self):
        x,y,g,s=fixture()
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            r=train(x,y,g,s,out,{'teste_sintetico':True},threads=1)
            self.assertEqual(r['configuracoes'],15); self.assertEqual(r['folds_avaliados'],45)
            self.assertEqual(len(r['modelos']),5); self.assertFalse(r['reserva_externa_classificada'])
            with zipfile.ZipFile(out/'modelos_fase062c_v2.zip') as z:
                self.assertIsNone(z.testzip()); self.assertEqual(len(z.namelist()),9)
                meta=json.loads(z.read('models_v2/metadata.json')); self.assertEqual(meta['campeao_provisorio'],r['campeao_provisorio'])
            with zipfile.ZipFile(out/'resultados_fase062c_publicos.zip') as z:
                self.assertEqual(len(z.namelist()),3); self.assertIsNone(z.testzip())
            with self.assertRaises(ValueError): train(x,y,g,s,out,{},threads=1)

if __name__=='__main__': unittest.main()
