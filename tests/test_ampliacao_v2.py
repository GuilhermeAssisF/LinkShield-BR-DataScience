import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import urllib.error

import pandas as pd
from src import ampliacao_v2 as a

class TestAmpliacao(unittest.TestCase):
    def test_public_parameters(self):
        self.assertTrue(a.public_candidate('https://example.org/news?articleid=123&page=2'))
        self.assertTrue(a.public_candidate('https://example.org/news?lang=pt-br'))
        for u in ['https://example.org/?token=secret','https://example.org/?id=12345678901',
                  'https://example.org/?email=a%40b.com','https://example.org/login?id=1',
                  'https://example.org/?action=edit','https://example.org/?id=1#frag',
                  'https://u:p@example.org/?page=1','http://example.org/?page=1']:
            self.assertFalse(a.public_candidate(u),u)

    def test_observed_only(self):
        h='<a href="/news?articleid=123&amp;page=2">a</a><a href="https://other.org/news?page=3">b</a><a href="/private?token=abc">c</a>'
        self.assertEqual(a.observed_links(h,'https://example.org/',{'example.org'}),
                         {'https://example.org/','https://example.org/news?articleid=123&page=2'})
        self.assertEqual(a.observed_links('<base href="https://other.org/"><a href="/x">x</a>', 'https://example.org/',{'example.org'}),set())

    def test_never_fetch_links(self):
        calls=[]
        def fetch(host,path):
            calls.append((host,path))
            return (b'User-agent: *\nAllow: /' if path=='/robots.txt' else b'<a href="/news?id=5">x</a>', 'utf-8')
        rows,status=a.collect_host('example.org',fetch)
        self.assertEqual(calls,[('example.org','/robots.txt'),('example.org','/')])
        self.assertEqual(len(rows),2); self.assertEqual(status['raiz_ok'],1)

    def test_robots_disallow(self):
        calls=[]
        def fetch(host,path):
            calls.append(path); return b'User-agent: *\nDisallow: /','utf-8'
        rows,status=a.collect_host('example.org',fetch)
        self.assertEqual(calls,['/robots.txt']); self.assertFalse(rows)
        self.assertEqual(status['robots_bloqueio'],1)

    def test_robots_failure(self):
        calls=[]
        def fetch(host,path):
            calls.append(path); raise urllib.error.HTTPError('https://example.org/robots.txt',503,'',{},None)
        rows,status=a.collect_host('example.org',fetch)
        self.assertFalse(rows); self.assertEqual(calls,['/robots.txt'])

    def test_cap_and_block(self):
        def row(u):
            return dict(URL=u,target_phishing=0,fonte='test',data_observacao='2026-01-01',evidencia='test',coleta_utc='2026-01-01')
        rows=[row('https://example.org/?page='+str(i)) for i in range(80)]+[row('https://example.org/path'),row('https://example.org/path'),row('https://example.net/path')]
        d,c=a.filter_rows(rows,{'domain:example.net'})
        self.assertEqual(len(d),50); self.assertEqual(c['grupos_excluidos'],1); self.assertEqual(c['duplicadas'],1)
        self.assertEqual(set(d.segmento),{'caminho','parametros'})
        self.assertEqual(len(a.filter_rows([row('https://example.net/')],{'domain:example.net'})[0]),0)

    def test_lock_hash_failure(self):
        with tempfile.TemporaryDirectory() as t:
            b=Path(t); (b/'diagnostico_privado.csv').write_text('x'); (b/'teste_selado_privado.zip').write_text('y')
            with self.assertRaisesRegex(ValueError,'Hashes'):
                a.locked_groups(b,b/'uci.zip')

    def test_lock_groups_only(self):
        with tempfile.TemporaryDirectory() as t:
            b=Path(t); d=b/'diagnostico_privado.csv'; s=b/'teste_selado_privado.zip'
            g1=[f'domain:dev{i}.org' for i in range(1857)]; g2=[f'domain:seal{i}.org' for i in range(1231)]
            pd.DataFrame({'grupo_dominio':(g1*2)[:3598]}).to_csv(d,index=False)
            with zipfile.ZipFile(s,'w') as z: z.writestr('teste_externo.csv',pd.DataFrame({'grupo_dominio':(g2*2)[:2400]}).to_csv(index=False))
            ds,ss=a.sha(d),a.sha(s)
            (b/'manifesto_coleta.json').write_text(json.dumps({'sha256_diagnostico':ds,'sha256_reserva':ss,'sha256_uci':a.UCI_SHA}))
            with patch.object(a,'DIAG_SHA',ds),patch.object(a,'SEAL_SHA',ss),patch.object(a,'original_groups',return_value={'domain:uci.org'}):
                blocked,info=a.locked_groups(b,b/'uci.zip')
            self.assertTrue(set(g2)<=blocked); self.assertEqual(info['grupos_reserva'],1231)

if __name__=='__main__': unittest.main()
