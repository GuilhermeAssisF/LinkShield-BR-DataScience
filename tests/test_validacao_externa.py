import json
from pathlib import Path
from datetime import datetime,timezone
import numpy as np
import pandas as pd
from src.validacao_externa import (safe_public_url,segmento,cc_rows,phishtank_rows,prepare,split_external,describe,evaluate,ROOT,utc,check_contract,domain_group,manual_rows)


def row(u,y):
    return dict(URL=u,target_phishing=y,fonte='fixture',data_observacao='2026-01-01T00:00:00+00:00',evidencia='teste sintético',coleta_utc='2026-02-01T00:00:00+00:00')

def fixture():
    rows=[]
    for i in range(25):
        for j in range(5):
            rows.append(row(f'https://legit{i}.test/page/{j}?page={j}',0))
            rows.append(row(f'https://suspicious{i}.test/path/{j}',1))
    return rows

def test_contract():
    check_contract()

def test_public_privacy():
    assert safe_public_url('https://example.test/guide?page=3&lang=pt-br')
    for u in ['https://example.test/?token=secret','https://example.test/reset/a','https://user@example.test','https://example.test/?q=alice','https://example.test/?page=123456789012','https://example.test/#account','https://example.test:443/']:
        assert not safe_public_url(u)
    assert segmento('https://example.test/')=='simples'
    assert segmento('https://example.test/guide')=='caminho'
    assert segmento('https://example.test/?page=2')=='parametros'

def test_cc_observed_only():
    data=[{'url':'https://example.test/guide?page=2','timestamp':'20260101000000','status':'200','mime':'text/html'}, {'url':'https://other.test/','timestamp':'20260101000000','status':'200','mime':'text/html'}, {'url':'https://example.test/old','timestamp':'20230101000000','status':'200','mime':'text/html'}, {'url':'https://example.test/','timestamp':'20260101000000','status':'404','mime':'text/html'}]
    out,rejected=cc_rows('\n'.join(map(json.dumps,data)).encode(),'example.test','CC-MAIN-2026-05','2026-02-01T00:00:00+00:00')
    assert len(out)==1 and rejected==3 and out[0]['URL']==data[0]['url'] and out[0]['target_phishing']==0

def test_phishtank_verified(tmp_path):
    p=tmp_path/'sample.csv'
    pd.DataFrame([dict(url='https://example.test/a',phish_id='1',verified='yes',online='yes',submission_time='2026-01-01T00:00:00Z',verification_time='2026-01-02T00:00:00Z'),dict(url='https://example.test/b',phish_id='2',verified='no',online='yes',submission_time='2026-01-01T00:00:00Z',verification_time='2026-01-02T00:00:00Z'),dict(url='https://example.test/c',phish_id='3',verified='yes',online='yes',submission_time='2024-01-01T00:00:00Z',verification_time='2026-01-02T00:00:00Z')]).to_csv(p,index=False)
    out,info=phishtank_rows(p,'2026-02-01T00:00:00+00:00')
    assert len(out)==1 and out[0]['target_phishing']==1 and info['linhas']==3

def test_split_and_filter():
    rows=fixture()+[row('https://www.gov.br/pt-br/servicos',0),row('https://sub.legit0.test/x',0),row('https://conflict.test/a',0),row('https://conflict.test/b',1),row('https://legit1.test/page/0?page=0',0)]
    d,counts=prepare(rows,{'domain:legit0.test'})
    assert not set(d.grupo_dominio)&{'domain:gov.br','domain:legit0.test','domain:conflict.test'}
    assert counts['grupos_mistos']==1 and counts['duplicadas']==1
    a,b=split_external(d)
    assert not set(a.grupo_dominio)&set(b.grupo_dominio)
    assert len(a)+len(b)==len(d) and set(a.target_phishing)==set(b.target_phishing)=={0,1}
    a2,b2=split_external(d); assert a.id_externo.tolist()==a2.id_externo.tolist()

def test_real_models_synthetic_inputs():
    # Teste de integração: dados fictícios, modelos V1 reais, não mede generalização.
    d,_=prepare(fixture(),set()); a,_=split_external(d)
    met,seg,pred=evaluate(a,ROOT)
    assert len(met)==7 and (met.total==len(a)).all() and (met.cobertura==1).all()
    assert len(seg)>0 and len(pred)==len(a) and 'URL' not in pred
    assert np.all(met.vn+met.fp+met.fn+met.vp==met.n)


def test_end_to_end_private_and_sealed(tmp_path,monkeypatch):
    import argparse,zipfile
    import src.validacao_externa as v
    # Source fixtures only; original models and source code are real.
    monkeypatch.setattr(v,'PRIV',tmp_path/'privado')
    monkeypatch.setattr(v,'original_groups',lambda _:set())
    # Output path for test must be under root for relative path printing.
    import tempfile
    with tempfile.TemporaryDirectory(dir=ROOT) as td:
        base=Path(td); monkeypatch.setattr(v,'PRIV',base)
        uci=base/'mock_uci.zip'; uci.write_bytes(b'fixture')
        phish=base/'mock_phish.csv'; legit=base/'mock_legit.csv'
        rows=fixture()
        pd.DataFrame([dict(url=r['URL'],phish_id=str(i+1),verified='yes',online='yes',submission_time='2026-01-01T00:00:00Z',verification_time='2026-01-02T00:00:00Z') for i,r in enumerate(rows) if r['target_phishing']==1]).to_csv(phish,index=False)
        pd.DataFrame([dict(URL=r['URL'],fonte='fixture',data_observacao='2026-01-01T00:00:00Z',evidencia='fixture') for r in rows if r['target_phishing']==0]).to_csv(legit,index=False)
        args=argparse.Namespace(lote='teste',phishing=str(phish),uci=str(uci),registry=None,n_registry=0,legitimas=str(legit),sem_indice=True)
        v.collect(args)
        sealed=base/'teste/teste_selado_privado.zip'; before=v.sha(sealed)
        v.diagnose(args)
        assert v.sha(sealed)==before
        out=base/'teste/resultados'
        report=json.loads((out/'resumo_etapa_061.json').read_text(encoding='utf-8'))
        assert report['teste_reservado_avaliado'] is False and report['modelos_retreinados'] is False
        with zipfile.ZipFile(out/'resultados_fase061_publicos.zip') as z:
            assert set(z.namelist())=={'metricas_diagnostico.csv','erros_segmentados.csv','resumo_etapa_061.json'}
            for n in z.namelist(): assert b'https://legit' not in z.read(n) and b'https://suspicious' not in z.read(n)
