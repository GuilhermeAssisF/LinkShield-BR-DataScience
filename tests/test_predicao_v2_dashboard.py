from pathlib import Path
from functools import lru_cache
import unittest
import json
import numpy as np
from src.predicao import NOMES_ANALISE, carregar_modelo, predizer, csv_seguro
ROOT=Path(__file__).resolve().parents[1]
URLS=['https://example.test','http://192.0.2.1:8080/','https://example.test/login?ref=123','invalida','']
@lru_cache
def load(n):
    return carregar_modelo(ROOT,n)
class DashboardV2(unittest.TestCase):
    def test_metodos(self):
        self.assertEqual(len(NOMES_ANALISE),12)
        for metodo in NOMES_ANALISE:
            with self.subTest(metodo=metodo):
                r,a=predizer(ROOT,URLS,metodo,load)
                self.assertEqual(r.status.tolist(),['ok','ok','ok','indeterminado','indeterminado'])
                self.assertEqual(len(a),3)
                self.assertTrue(r.iloc[:3].escore.notna().all())
                self.assertNotIn('example.test',csv_seguro(r).decode('utf-8-sig'))
    def test_limiares_congelados(self):
        final=json.loads((ROOT/'results/publico/final/resumo_etapa_062d.json').read_text(encoding='utf-8'))
        for r in final['metricas']:
            if r['base']!='externo_reserva': continue
            name=('v2:' if r['versao']=='V2' else '')+r['modelo']
            result,_=predizer(ROOT,[URLS[0]],name,load)
            self.assertAlmostEqual(result.iloc[0].limiar,r['limiar'],places=12)
    def test_hibrido_preservado(self):
        a,_=predizer(ROOT,URLS,'lightgbm',load)
        b,_=predizer(ROOT,URLS,'heuristica',load)
        c,_=predizer(ROOT,URLS,'hibrido_exploratorio',load)
        np.testing.assert_allclose(c.escore[:3],.5*a.escore[:3]+.5*b.escore[:3]/100)
    def test_integridade_tabelas(self):
        final=json.loads((ROOT/'results/publico/final/resumo_etapa_062d.json').read_text(encoding='utf-8'))
        self.assertEqual(len(final['metricas']),24)
        for r in final['metricas']:
            self.assertEqual(sum(r[k] for k in ('vn','fp','fn','vp')),r['n'])
            self.assertEqual(r['cobertura'],1)
if __name__=='__main__': unittest.main()
