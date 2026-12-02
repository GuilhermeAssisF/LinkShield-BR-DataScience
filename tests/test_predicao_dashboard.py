from pathlib import Path
from functools import lru_cache
import numpy as np
import pytest
from src.predicao import NOMES, carregar_modelo, predizer, csv_seguro
ROOT=Path(__file__).resolve().parents[1]
URLS=["https://example.test","http://192.0.2.1:8080/","https://example.test/login?ref=123","invalida",""]

@lru_cache
def load(n):
    return carregar_modelo(ROOT,n)

@pytest.mark.parametrize("metodo",list(NOMES))
def test_metodos(metodo):
    r,a=predizer(ROOT,URLS,metodo,load)
    assert r.status.tolist()==["ok","ok","ok","indeterminado","indeterminado"]
    assert len(a)==3 and r.iloc[:3].escore.notna().all()
    assert "example.test" not in csv_seguro(r).decode("utf-8-sig")

def test_hibrido():
    a,_=predizer(ROOT,URLS,"lightgbm",load)
    b,_=predizer(ROOT,URLS,"heuristica",load)
    c,_=predizer(ROOT,URLS,"hibrido_exploratorio",load)
    np.testing.assert_allclose(c.escore[:3],0.5*a.escore[:3]+0.5*b.escore[:3]/100)

def test_limites():
    with pytest.raises(ValueError): predizer(ROOT,["https://example.test"]*1001,"lightgbm",load)
