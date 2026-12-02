from pathlib import Path
import pandas as pd
import pytest
from src.heuristica import avaliar_lote, verificar_motor
from src.avaliacao import metricas_binarias
ROOT=Path(__file__).resolve().parents[1]


def test_integridade():
    assert len(verificar_motor(ROOT))==10


def test_motor():
    meta=pd.DataFrame({'URL':['https://www.itau.com.br/','https://bit.ly/3xYz','http://192.0.2.1/','not-a-url','ftp://example.test/']},index=[5,3,7,2,9])
    r,t=avaliar_lote(meta,ROOT)
    assert list(r.index)==[5,3,7,2,9]
    assert list(r.loc[[5,3,7],'predicao'])==[0,1,1]
    assert r.loc[3,'nivel']=='atencao'
    assert r.loc[[2,9],'status'].eq('invalida_motor').all()
    assert r.loc[[2,9],'predicao'].isna().all()
    assert t['tempo_lote_s']>0
    assert all('evidencia' not in f for f in r.loc[3,'fatores'])


def test_metricas():
    m=metricas_binarias([0,0,1,1],[0,1,0,1],[0,30,20,90])
    assert [m[k] for k in ['vn','fp','fn','vp']]==[1,1,1,1]
    assert m['recall']==m['fpr']==m['f1']==0.5
    assert m['roc_auc']==0.75


def test_sem_classes():
    with pytest.raises(ValueError): metricas_binarias([0],[0],[0])
