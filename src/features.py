"""Extrator determinístico de sinais textuais. Não acessa rede ou destino."""
import math
import re
import ipaddress
import json
from collections import Counter
from pathlib import Path
SCHEMA = json.loads(Path(__file__).with_name('feature_schema.json').read_text(encoding='utf-8'))
FEATURE_NAMES = tuple(f['name'] for f in SCHEMA['features'])
FEATURE_SETS = SCHEMA['sets']
TERMS = tuple(SCHEMA['sensitive_terms'])
# Política lexical compartilhada; não é um validador completo de URLs WHATWG.
FORBIDDEN = re.compile(r'[\x00-\x20\x7f-\x9f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff\\]')
PATTERN = re.compile(r'^(https?)://([^/?#]+)([^?#]*)(?:\?([^#]*))?(?:#(.*))?$', re.I | re.ASCII)

def ascii_lower(s):
    return s.translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz'))

def parse_url(url):
    if not isinstance(url, str) or not url or FORBIDDEN.search(url):
        raise ValueError('URL vazia, espaço/controle ou barra invertida')
    m = PATTERN.fullmatch(url)
    if not m: raise ValueError('URL HTTP(S) absoluta exigida')
    scheme, authority, path, query, fragment = m.groups()
    userinfo, sep, hp = authority.rpartition('@')
    if not sep: hp = authority
    port = None
    ip = None
    if hp.startswith('['):
        m6 = re.fullmatch(r'\[([0-9a-fA-F:.]+)\](?::([0-9]+))?', hp)
        if not m6: raise ValueError('IPv6/porta inválido')
        host, p = m6.groups()
        ip = ipaddress.IPv6Address(host)
    else:
        m4 = re.fullmatch(r'([^:\[\]%]+)(?::([0-9]+))?', hp)
        if not m4: raise ValueError('Hostname/porta inválido')
        host, p = m4.groups()
        try: ip = ipaddress.IPv4Address(host)
        except ValueError: pass
    if p is not None:
        p = p.lstrip('0') or '0'
        if len(p)>5 or int(p)>65535: raise ValueError('Porta inválida')
        port = int(p)
    return dict(url=url, scheme=ascii_lower(scheme), host=ascii_lower(host), path=path,
                query=query or '', fragment=fragment or '', has_fragment=fragment is not None,
                port=port, is_ip=ip is not None, userinfo=bool(sep))

def entropy(s):
    if not s: return 0.0
    n = len(s)
    return -sum((v/n)*math.log2(v/n) for v in Counter(s).values())

def extract_features(url):
    p = parse_url(url)
    h, path, q, f = (p[k] for k in ('host','path','query','fragment'))
    n, nh = len(url), len(h)
    count = lambda s, pat: len(re.findall(pat,s))
    digits, hd = count(url,r'[0-9]'), count(h,r'[0-9]')
    labels = [] if p['is_ip'] else [v for v in h.rstrip('.').split('.') if v]
    low = ascii_lower(url)
    d = dict(URLLength=n, DomainLength=nh, IsDomainIP=int(p['is_ip']), IsHTTPS=int(p['scheme']=='https'),
        URLLength_log1p=math.log1p(n), DomainLength_log1p=math.log1p(nh), razao_dominio_url=nh/n,
        profundidade_caminho=len(path.strip('/').split('/')) if path.strip('/') else 0,
        tem_query=int(bool(q)), qtd_digitos_url=digits, proporcao_digitos_url=digits/n,
        faixa_url_curta=int(n<=25), faixa_url_media=int(25<n<=50), faixa_url_longa=int(50<n<=100), faixa_url_muito_longa=int(n>100),
        comprimento_caminho=len(path), comprimento_query=len(q), comprimento_fragmento=len(f),
        qtd_rotulos_host=len(labels), qtd_pontos_host=h.count('.'), qtd_hifens_host=h.count('-'),
        qtd_barras_caminho=path.count('/'), qtd_arrobas=url.count('@'), qtd_percentuais=url.count('%'),
        qtd_iguais=url.count('='), qtd_e_comercial=url.count('&'), qtd_underscores=url.count('_'), qtd_interrogacoes=url.count('?'),
        qtd_letras_ascii=count(url,r'[A-Za-z]'), proporcao_simbolos=count(url,r'[^A-Za-z0-9]')/n,
        qtd_digitos_host=hd, proporcao_digitos_host=hd/nh,
        porta_incomum=int(p['port'] is not None and p['port'] != (443 if p['scheme']=='https' else 80)),
        qtd_parametros=sum(bool(x) for x in q.split('&')), tem_fragmento=int(p['has_fragment']),
        tem_punycode=int(any(x.startswith('xn--') for x in labels)), qtd_escapes_percentuais=count(url,r'%[0-9a-fA-F]{2}'),
        entropia_url=entropy(url), entropia_host=entropy(h), qtd_termos_sensiveis=sum(t in low for t in TERMS),
        tem_url_em_query=int(bool(re.search(r'https?(?:://|%3a%2f%2f)',ascii_lower(q)))),
        tem_userinfo=int(p['userinfo']), qtd_subdominios_aprox=max(0,len(labels)-2))
    return {k:d[k] for k in FEATURE_NAMES}

def feature_vector(url, feature_set='C_expandido'):
    d=extract_features(url)
    return [d[k] for k in FEATURE_SETS[feature_set]]
