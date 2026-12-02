import json
import math
from pathlib import Path
import pytest
from src.features import extract_features, FEATURE_NAMES, FEATURE_SETS
from src.domain_groups import domain_group
from src.dataset_split import split_indices
ROOT=Path(__file__).resolve().parents[1]
CASES=json.loads((ROOT/'tests/feature_cases.json').read_text(encoding='utf-8'))
@pytest.mark.parametrize('case', CASES['valid'])
def test_valid(case):
    x=extract_features(case['url'])
    assert tuple(x)==FEATURE_NAMES
    assert all(math.isfinite(v) for v in x.values())
    for k,v in case['expected'].items(): assert x[k]==pytest.approx(v), k
    assert sum(x[k] for k in FEATURE_NAMES if k.startswith('faixa_url_'))==1
@pytest.mark.parametrize('url', CASES['invalid'])
def test_invalid(url):
    with pytest.raises(ValueError): extract_features(url)

def test_groups():
    assert domain_group('https://a.example.com.br/a')==domain_group('https://b.example.com.br/b')=='domain:example.com.br'
    assert domain_group('https://café.test/')==domain_group('https://xn--caf-dma.test/')
    assert domain_group('http://[2001:0db8::1]/')==domain_group('http://[2001:db8::1]/')
    assert domain_group('https://a.b.ck/')=='domain:a.b.ck'
    assert domain_group('https://a.www.ck/')=='domain:www.ck'
    assert domain_group('https://a.github.io/')==domain_group('https://b.github.io/')

def test_split():
    groups=[f'domain:{i}' for i in range(40) for j in range(4)]
    y=[i%2 for i in range(40) for j in range(4)]
    a,b=split_indices(y,groups); c,d=split_indices(y,groups)
    assert list(a)==list(c) and list(b)==list(d)
    assert not set(groups[i] for i in a)&set(groups[i] for i in b)
