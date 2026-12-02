"""Fase 06.2B: auditoria descritiva, somente em dados de desenvolvimento."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit
import zipfile

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score
from src.features import FEATURE_NAMES, extract_features
from src.domain_groups import domain_group
from src.dataset_split import split_indices
from src.validacao_externa import PRIV, ROOT, UCI_SHA, check_contract, sha, dump, utc, segmento
from src.ampliacao_v2 import DIAG_SHA, SEAL_SHA

NEW_SHA = '8a87ac420831bbd4e7495d0cca88ae18c633e2851b606bc67b35e5a7108a4c2b'
DOMAIN_FEATURES = ['DomainLength','IsDomainIP','IsHTTPS','DomainLength_log1p','qtd_rotulos_host','qtd_pontos_host','qtd_hifens_host','qtd_digitos_host','proporcao_digitos_host','porta_incomum','tem_punycode','entropia_host','tem_userinfo','qtd_subdominios_aprox']


def normalize(u):
    def sub(m):
        pre, sep, host = m.group(2).rpartition('@')
        return m.group(1).lower() + (pre+sep+host.lower() if sep else m.group(2).lower())
    return re.sub(r'^(https?://)([^/?#]+)',sub,str(u).strip(),count=1,flags=re.I)


def valid_original(u):
    try:
        p=urlsplit(u); _=p.port
        return bool(u and p.scheme.lower() in ('http','https') and p.hostname and not re.search(r'[\s\x00-\x1f\x7f]',u) and '\\' not in p.netloc)
    except (ValueError,UnicodeError): return False


def verify(path, expected):
    if not path.is_file() or sha(path)!=expected:
        raise ValueError(f'Arquivo ausente ou hash divergente: {path.name}')


def original_dev(path, approved):
    verify(path,UCI_SHA)
    with zipfile.ZipFile(path) as z:
        names=[n for n in z.namelist() if n.lower().endswith('.csv')]
        if len(names)!=1: raise ValueError('Estrutura UCI inesperada')
        with z.open(names[0]) as f: d=pd.read_csv(f,usecols=['URL','label'])
    if len(d)!=235795 or d.URL.isna().any() or not d.label.isin([0,1]).all(): raise ValueError('UCI divergente')
    d.URL=d.URL.map(normalize)
    if not d.URL.map(valid_original).all() or d.groupby('URL').label.nunique().gt(1).any(): raise ValueError('Limpeza original divergente')
    d=d.drop_duplicates('URL').copy(); d.index.name='id_linha'
    d['target_phishing']=1-d.label.astype(int)
    d['grupo_dominio']=d.URL.map(domain_group)
    if len(d)!=235370 or d.grupo_dominio.nunique()!=175506: raise ValueError('Dimensão original divergente')
    tr,te=split_indices(d.target_phishing,d.grupo_dominio)
    part=pd.DataFrame({'split':'desenvolvimento'},index=d.index); part.iloc[te,0]='teste'
    digest=hashlib.sha256(part.to_csv(lineterminator='\n').encode()).hexdigest()
    if digest!=approved['sha256_particao']: raise ValueError('Partição original não reproduzida. Não prossiga.')
    result=d.iloc[tr][['URL','target_phishing','grupo_dominio']].copy()
    if (len(result),int(result.target_phishing.sum()),result.grupo_dominio.nunique())!=(188296,80416,140405): raise ValueError('Desenvolvimento original divergente')
    # Apenas o desenvolvimento segue para extração dos atributos.
    return result,digest,set(d.grupo_dominio)


def external_frame(path, digest, n, phishing):
    verify(path,digest)
    d=pd.read_csv(path,usecols=['URL','target_phishing','grupo_dominio','segmento'],keep_default_na=False)
    if len(d)!=n or not d.target_phishing.isin([0,1]).all() or int(d.target_phishing.sum())!=phishing or d.URL.duplicated().any(): raise ValueError('Dimensões/rótulos externos divergentes')
    if not d.URL.map(domain_group).eq(d.grupo_dominio).all() or not d.URL.map(segmento).eq(d.segmento).all(): raise ValueError('Domínio ou segmento externo divergente')
    return d


def vectors(d):
    x=pd.DataFrame.from_records([extract_features(u) for u in d.URL],columns=FEATURE_NAMES)
    if not np.isfinite(x.to_numpy()).all(): raise ValueError('Atributos não finitos')
    return x


def weights(d):
    # Cada grupo dentro de uma classe tem peso total 1.
    return 1/d.groupby(['target_phishing','grupo_dominio']).URL.transform('size').to_numpy(float)


def auc(y,x,w=None):
    if len(set(y))!=2: return None
    return float(roc_auc_score(y,x,sample_weight=w))


def analyze(frames):
    profiles=[]; signals=[]; segments=[]
    for name,d in frames.items():
        x=vectors(d); y=d.target_phishing.to_numpy(); w=weights(d)
        for f in FEATURE_NAMES:
            a=x[f].to_numpy()
            signals.append(dict(base=name,atributo=f,auc=auc(y,a),auc_peso_grupo=auc(y,a,w)))
            for label in sorted(set(y)):
                idx=y==label; v=a[idx]
                profiles.append(dict(base=name,classe=int(label),atributo=f,n=len(v),media=float(v.mean()),mediana=float(np.median(v)),p05=float(np.quantile(v,.05)),p95=float(np.quantile(v,.95)),proporcao_zero=float((v==0).mean())))
        for (label,s),g in d.groupby(['target_phishing','segmento']):
            segments.append(dict(base=name,classe=int(label),segmento=s,n=len(g),grupos=g.grupo_dominio.nunique()))
    return pd.DataFrame(profiles),pd.DataFrame(signals),pd.DataFrame(segments)


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--ampliacao',choices=['ampliacao01'],default='ampliacao01'); a=p.parse_args()
    check_contract(); base=PRIV/'lote02'; amp=PRIV/'fase062'/a.ampliacao
    approved=json.loads((ROOT/'heuristica/particao_aprovada.json').read_text(encoding='utf-8'))
    verify(ROOT/'src/features.py',approved['sha256_extrator_python']); verify(base/'teste_selado_privado.zip',SEAL_SHA)
    # Apenas hash da reserva, sem abrir seu conteúdo.
    diag=external_frame(base/'diagnostico_privado.csv',DIAG_SHA,3598,3000)
    new=external_frame(amp/'legitimas_desenvolvimento_privado.csv',NEW_SHA,928,0)
    if set(diag.grupo_dominio)&set(new.grupo_dominio): raise ValueError('Sobreposição de desenvolvimento externo')
    print('Reconstruindo partição original aprovada...',flush=True)
    orig,digest,all_groups=original_dev(PRIV/'phiusiil_original.zip',approved)
    if all_groups & (set(diag.grupo_dominio)|set(new.grupo_dominio)): raise ValueError('Sobreposição com UCI')
    orig['segmento']=orig.URL.map(segmento)
    ext=pd.concat([diag,new],ignore_index=True)
    print('Auditando 43 atributos apenas em desenvolvimento...',flush=True)
    profiles,signals,segments=analyze({'uci_dev':orig,'externo_diag':diag,'externo_ampliado':ext,'ampliacao':new})
    pivot=signals.pivot(index='atributo',columns='base',values='auc_peso_grupo')
    comparison=pd.DataFrame({'atributo':pivot.index,'auc_uci':pivot['uci_dev'].values,'auc_externo':pivot['externo_ampliado'].values})
    comparison['delta_abs']=(comparison.auc_uci-comparison.auc_externo).abs()
    comparison['inversao_direcao']=(comparison.auc_uci-.5)*(comparison.auc_externo-.5)<0
    comparison=comparison.sort_values('delta_abs',ascending=False)
    out=PRIV/'fase062'/'auditoria01'; out.mkdir(parents=True,exist_ok=True)
    for name,df in [('perfil_atributos',profiles),('auc_univariada',signals),('segmentos',segments),('mudanca_sinais',comparison)]: df.to_csv(out/(name+'.csv'),index=False,encoding='utf-8')
    result={'fase':'06.2b_auditoria_descritiva','execucao_utc':utc(),'sha256_particao_uci':digest,'sha256_diagnostico':DIAG_SHA,'sha256_reserva':SEAL_SHA,'sha256_ampliacao':NEW_SHA,'n_uci_dev':len(orig),'n_externo_dev':len(ext),'atributos':len(FEATURE_NAMES),'candidato_dominio':DOMAIN_FEATURES,'mudancas_maiores':comparison.head(10).to_dict('records'),'segmentos':segments.to_dict('records'),'modelos_retreinados':False,'reserva_classificada':False,'limitacoes':['AUC univariada descreve associação, não contribuição causal ou desempenho multivariado.','Amostra externa institucional e com poucos parâmetros legítimos; não representa a internet.','Conjunto de atributos de domínio é hipótese de ablação, não seleção final.','Nenhum rótulo ou atributo do teste externo foi lido nesta auditoria.']}
    dump(out/'resumo_etapa_062b.json',result)
    with zipfile.ZipFile(out/'resultados_fase062b_publicos.zip','w',zipfile.ZIP_DEFLATED) as z:
        for name in ['perfil_atributos.csv','auc_univariada.csv','segmentos.csv','mudanca_sinais.csv','resumo_etapa_062b.json']: z.write(out/name,name)
    print(comparison.head(10).to_string(index=False)); print('Resultados agregados:',out)

if __name__=='__main__':
    try: main()
    except (ValueError,OSError,KeyError,zipfile.BadZipFile) as e: raise SystemExit(f'Auditoria interrompida: {type(e).__name__}: {e}') from None
