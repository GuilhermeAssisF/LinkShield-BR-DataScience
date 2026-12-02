import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
import numpy as np
import pandas as pd
import joblib
from sklearn.linear_model import LogisticRegression
from src import avaliacao_v2 as a


class TestAvaliacaoV2(unittest.TestCase):
    def test_metricas(self):
        m,p=a.score_metrics([0,0,1,1],[.1,.8,.2,.9],.5)
        self.assertEqual((m['vn'],m['fp'],m['fn'],m['vp']),(1,1,1,1))
        self.assertEqual(m['acuracia_balanceada'],.5)
        self.assertEqual(m['cobertura'],1.)
        self.assertEqual(p.tolist(),[0,1,0,1])

    def test_sem_cobertura(self):
        with self.assertRaises(ValueError):
            a.score_metrics([0,1],[.1,np.nan],.5)

    def test_pareada(self):
        self.assertEqual(a.compare_pair([0,0,1,1],[1,0,0,1],[0,1,1,0]),
                         dict(fp_evitados=1,novos_fp=1,fraudes_recuperadas=1,fraudes_perdidas=1))

    def test_reserva_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'reserva.zip'
            with zipfile.ZipFile(p,'w') as z:
                z.writestr('teste_externo.csv','id_externo,target_phishing\n1,0\n')
            self.assertEqual(len(a.read_reserved(p,a.sha(p))),1)
            with self.assertRaises(ValueError): a.read_reserved(p,'0'*64)

    def test_modelos_e_hash(self):
        x=pd.DataFrame(np.arange(8*43).reshape(8,43),columns=a.FEATURE_NAMES)
        m=LogisticRegression(max_iter=2000).fit(x,[0,0,0,0,1,1,1,1])
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp); infos={}
            for name in a.MODELOS:
                f=folder/(name+'.joblib'); joblib.dump(m,f)
                infos[name]=dict(arquivo=f.name,features=list(a.FEATURE_NAMES),limiar=.5,sha256=a.sha(f),bytes=f.stat().st_size)
            s=dict(fingerprint='teste',versoes={},identidade={},modelos=infos,campeao_provisorio='xgboost')
            meta=dict(s,versions={},classe_positiva=1)
            (folder/'metadata.json').write_text(json.dumps(meta),encoding='utf-8')
            self.assertEqual(set(a.load_v2(folder,s)),set(a.MODELOS))
            (folder/'xgboost.joblib').write_bytes(b'alterado')
            with patch.object(a.joblib,'load',side_effect=AssertionError('nao desserializar')):
                with self.assertRaises(ValueError): a.load_v2(folder,s)

    def test_fluxo_pareado(self):
        urls=['https://example.org','https://example.org/docs','https://example.net/about',
              'https://example.com','https://example.test/a','https://example.test/b?x=1',
              'http://192.0.2.1/login','https://example.test/conta']
        y=[0,0,0,0,1,1,1,1]
        d=pd.DataFrame(dict(URL=urls,target_phishing=y,id_externo=range(len(urls)),segmento=[a.segmento(u) for u in urls]))
        x=a.vectors(d)
        m=LogisticRegression(max_iter=2000).fit(x,y)
        models={name:m for name in a.MODELOS}
        summary={'modelos':{name:{'features':list(a.FEATURE_NAMES),'limiar':.5} for name in a.MODELOS}}
        # V1 e motor reais; V2 sintética apenas para testar fluxo.
        rows,segments,roc,pr,pairs=a.evaluate_both(d,'sintetico',models,summary)
        self.assertEqual(len(rows),12)
        self.assertEqual(len(pairs),5)
        self.assertTrue(all(r['n']==8 and r['cobertura']==1 for r in rows))
        self.assertTrue(segments and roc and pr)


if __name__=='__main__': unittest.main()
