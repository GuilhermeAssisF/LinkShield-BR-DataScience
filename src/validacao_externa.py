"""Fase 06.1: coleta e diagnóstico externos; nunca abre destinos de URLs.
Executar a partir da raiz do projeto (python -m src.validacao_externa ...).
"""
import argparse
import platform
from importlib.metadata import version
from collections import Counter
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

import idna
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold
from src.features import extract_features, parse_url, FEATURE_NAMES
from src.domain_groups import domain_group, PSL_SHA256
from src.predicao import carregar_metadados, carregar_modelo
from src.heuristica import avaliar_lote, verificar_motor
from src.avaliacao import metricas_binarias

ROOT = Path(__file__).resolve().parents[1]
PRIV = ROOT / 'data/externa_privado'
UCI_URL = 'https://archive.ics.uci.edu/static/public/967/phiusiil%2Bphishing%2Burl%2Bdataset.zip'
UCI_SHA = '0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a'
PSL_SHA = '921f7ab81ce97fdcc05ca277c88d42f8bcb5187786a3f0ef7734bdfa61bee35a'
FINGERPRINT = 'c19c0d47eda2f988eb2e2d55829c2ba20fe2adb72f440c2d83365eee37b47447'
ADAPTER_SHA = '60c12329f4c42d04e3b84665ff1e13248d72a8e8e085370ee363d0209f7388eb'
APPROVED_SHA = {4:'54c9c7ced822fc3605d123a5a825c68e6b720ec33268010ab245e89522a956e7',5:'c5cb8e7ab7176ddc9318aeb37530708c6c9e9c2572db69f331b0c155b6ab6ec4',6:'52c7a18bbae3046df16878164ff779605775cd3459391695bda5a4a3a421e283'}
CC = 'https://index.commoncrawl.org/'
CUTOFF = '2025-01-01'
SEED = 42
QUOTAS = {'simples':1000, 'caminho':2000, 'parametros':2000, 'phishing':5000}
CAP_GRUPO = 100
COLUMNS = ['URL','target_phishing','fonte','data_observacao','evidencia','coleta_utc']
METHODS = ('heuristica','logistic_regression','decision_tree','random_forest','xgboost','lightgbm','hibrido_exploratorio')
# Endereços institucionais candidatos, não uma lista de exceções do classificador.
# Apenas o índice é consultado. A lista está sujeita a revisão humana.
HOSTS = tuple('''www.ifsuldeminas.edu.br www.ufu.br www.ufla.br www.ufmg.br www.unifei.edu.br
www.ufv.br www.unifal-mg.edu.br www.unesp.br www.unicamp.br www.usp.br
www.ufpr.br www.ufsc.br www.ufrgs.br www.ufpe.br www.ufba.br www.ufc.br
www.ibge.gov.br www.fiocruz.br www.embrapa.br www.camara.leg.br www.senado.leg.br
www.bcb.gov.br www.tse.jus.br www.stj.jus.br www.cnj.jus.br
www.who.int www.unesco.org www.ilo.org www.fao.org www.oecd.org www.un.org
www.nasa.gov www.noaa.gov www.usgs.gov www.loc.gov www.census.gov
www.esa.int www.ebi.ac.uk www.cern.ch www.eff.org www.w3.org
www.python.org docs.python.org www.r-project.org www.apache.org
www.postgresql.org www.debian.org www.gnu.org www.kernel.org
www.mozilla.org developer.mozilla.org www.libreoffice.org
www.openstreetmap.org www.wikidata.org en.wikipedia.org pt.wikipedia.org
www.khanacademy.org www.britannica.com www.metmuseum.org www.si.edu'''.split())


def utc(): return datetime.now(timezone.utc).isoformat()
def sha(p):
    with Path(p).open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def stable(s): return hashlib.sha256(f'{SEED}|{s}'.encode('utf-8')).hexdigest()
def dump(path, obj):
    Path(path).write_text(json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False), encoding='utf-8')

def check_contract():
    if idna.__version__ != '3.17' or PSL_SHA256 != PSL_SHA:
        raise ValueError('Use idna==3.17 e a PSL original para reproduzir os grupos.')

def segmento(url):
    p=parse_url(url)
    return 'parametros' if p['query'] else 'caminho' if p['path'].strip('/') else 'simples'

def safe_public_url(u):
    """Filtro conservador de privacidade para candidatos legítimos; não altera a URL."""
    try:
        if not isinstance(u,str) or len(u)>10000: return False
        p=parse_url(u)
        if p['userinfo'] or p['is_ip'] or p['fragment'] or p['port'] is not None: return False
        decoded=urllib.parse.unquote(p['path'])
        if re.search(r'@|\b\d{11,}\b|[A-Za-z0-9_-]{48,}',decoded): return False
        if re.search(r'(?i)(?:^|/)(?:login|signin|account|oauth|auth|reset|token|session|checkout|profile|password|conta|senha)(?:/|$)',decoded): return False
        # Somente parâmetros públicos, valores numéricos curtos ou enumerações simples.
        if p['query']:
            for k,v in urllib.parse.parse_qsl(p['query'],keep_blank_values=True,strict_parsing=True,max_num_fields=12):
                k=k.lower()
                if k in {'page','p','id','year','month','day','offset','limit','start','end','oldid','diff','curid','section'}:
                    if not re.fullmatch(r'\d{1,9}',v): return False
                elif k in {'lang','language','hl','locale'}:
                    if not re.fullmatch(r'[a-zA-Z]{2,3}(?:[-_][a-zA-Z]{2,4})?',v): return False
                elif k in {'sort','order','format','view','print','action','type'}:
                    if v.lower() not in {'asc','desc','html','pdf','list','grid','yes','no','0','1','view','print','edit','all'}: return False
                else: return False
        return True
    except (ValueError,TypeError,OverflowError): return False

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None


def fetch(url, limit):
    """Só provedores de dados fixos. Sem seguir redirecionamentos ou consultar destinos."""
    p=urllib.parse.urlsplit(url)
    if p.scheme!='https' or p.netloc not in {'index.commoncrawl.org','archive.ics.uci.edu'}:
        raise ValueError('Provedor de dados não autorizado.')
    req=urllib.request.Request(url,headers={'User-Agent':'LinkShieldBR-academic-validation/1.0','Accept-Encoding':'identity'})
    with urllib.request.build_opener(NoRedirect).open(req,timeout=90) as r:
        b=r.read(limit+1)
    if len(b)>limit: raise ValueError('Resposta excede limite de segurança.')
    return b


def original_groups(arquivo):
    check_contract()
    arquivo=Path(arquivo)
    if sha(arquivo)!=UCI_SHA: raise ValueError('O ZIP UCI não corresponde à base original aprovada.')
    with zipfile.ZipFile(arquivo) as z:
        files=[n for n in z.namelist() if n.lower().endswith('.csv')]
        if len(files)!=1: raise ValueError('Estrutura da UCI inesperada.')
        df=pd.read_csv(z.open(files[0]),usecols=['URL'],dtype=str,keep_default_na=False)
    if len(df)!=235795: raise ValueError('Número de registros da UCI divergente.')
    grupos=set()
    for u in df.URL:
        # Qualquer falha inesperada impede a afirmação de independência por domínio.
        grupos.add(domain_group(u))
    return grupos


def phishtank_rows(path, collected):
    df=pd.read_csv(path,dtype=str,keep_default_na=False,compression='infer',encoding='utf-8-sig')

    if df.empty:
        raise ValueError(
            'CSV PhishTank vazio: o arquivo contém somente o cabeçalho.'
        )

    cols={'url','phish_id','verified','online','verification_time','submission_time'}
    if not cols<=set(df): raise ValueError('CSV PhishTank sem colunas de verificação necessárias.')
    verified=pd.to_datetime(df.verification_time,utc=True,errors='coerce')
    submitted=pd.to_datetime(df.submission_time,utc=True,errors='coerce')
    cut=pd.Timestamp(CUTOFF,tz='UTC'); now=pd.Timestamp(collected)
    ok=(df.verified.str.lower().eq('yes') & df.online.str.lower().eq('yes') & verified.ge(cut) & submitted.ge(cut) & verified.ge(submitted) & verified.le(now) & df.phish_id.str.fullmatch(r'\d+'))
    rows=[dict(URL=u,target_phishing=1,fonte='PhishTank_verificado_online',data_observacao=t.isoformat(),evidencia='phish_id='+i,coleta_utc=collected) for u,t,i in zip(df.loc[ok,'url'],verified[ok],df.loc[ok,'phish_id'])]
    return rows, {'linhas':len(df),'elegiveis_verificacao':int(ok.sum()),'sha256':sha(path)}


def cc_rows(blob,host,collection,collected):
    rows=[]; rejected=0
    hosts={host}
    if host.startswith('www.'): hosts.add(host[4:])
    elif host.endswith('.gov') and host.count('.')==1: hosts.add('www.'+host)
    for line in blob.splitlines():
        if not line.strip(): continue
        try:
            r=json.loads(line); u=r['url']; stamp=r['timestamp']
            date=datetime.strptime(stamp,'%Y%m%d%H%M%S').replace(tzinfo=timezone.utc)
            if (str(r['status'])!='200' or not str(r.get('mime','')).startswith('text/html') or date < datetime.fromisoformat(CUTOFF).replace(tzinfo=timezone.utc) or date > datetime.fromisoformat(collected) or not safe_public_url(u) or parse_url(u)['host'] not in hosts):
                rejected+=1; continue
            rows.append(dict(URL=u,target_phishing=0,fonte='Common_Crawl_proxy_institucional',data_observacao=date.isoformat(),evidencia=f'{collection}:{stamp}:{host}',coleta_utc=collected))
        except (ValueError,KeyError,TypeError,OverflowError): rejected+=1
    return rows,rejected


def registry_hosts(path):
    # CSV baixado pelo usuário da fonte oficial get.gov. Só o nome de domínio é lido.
    df=pd.read_csv(path,dtype=str,keep_default_na=False,encoding='utf-8-sig')
    col=next((c for c in df if c.strip().lower()=='domain name'),None)
    if col is None: raise ValueError('Lista get.gov sem coluna Domain name.')
    return sorted({s.strip().lower() for s in df[col] if re.fullmatch(r'[a-z0-9-]+\.gov',s.strip().lower())},key=stable)


def collect_cc(pasta, seen, registry=None, n_registry=40):
    pasta.mkdir(parents=True,exist_ok=True)
    info_path=pasta/'coleta.json'
    hosts=list(HOSTS)
    if registry:
        unseen=[h for h in registry_hosts(registry) if domain_group('https://'+h) not in seen]
        hosts+=unseen[:n_registry]
    hosts=sorted({h for h in hosts if domain_group('https://'+h) not in seen},key=stable)
    if not info_path.exists():
        colls=json.loads(fetch(CC+'collinfo.json',2_000_000))
        collection=next(c['id'] for c in colls if re.fullmatch(r'CC-MAIN-\d{4}-\d{2}',c.get('id','')) and c['id']>='CC-MAIN-2025-01')
        dump(info_path,{'collection':collection,'coleta_utc':utc(),'hosts':hosts,'registry_sha256':sha(registry) if registry else None})
    info=json.loads(info_path.read_text(encoding='utf-8'))
    if info['hosts']!=hosts or info['registry_sha256']!=(sha(registry) if registry else None): raise ValueError('Coleta existente com lista de domínios diferente; use uma nova pasta de execução.')
    collection=info['collection']
    if not re.fullmatch(r'CC-MAIN-\d{4}-\d{2}',collection): raise ValueError('Identificador de índice inválido.')
    rows=[]; status=Counter(); rejected=0; snapshots={}; consecutive_failures=0
    for i,h in enumerate(hosts,1):
        path=pasta/(h+'.jsonl')
        try:
            if not path.exists():
                params=urllib.parse.urlencode([('url',h+'/*'),('output','json'),('filter','status:200'),('filter','mime:text/html'),('page','0'),('pageSize','1')])
                try: b=fetch(CC+collection+'-index?'+params,8_000_000)
                except urllib.error.HTTPError as e:
                    if e.code==404: b=b''
                    elif e.code in (429,503): raise RuntimeError('Índice temporariamente indisponível ou limitado; execute novamente mais tarde para retomar os snapshots.') from None
                    else: raise
                path.write_bytes(b); time.sleep(5)
            a,b=cc_rows(path.read_bytes(),h,collection,utc()); rows.extend(a); rejected+=b; status['consultas_ok']+=1; snapshots[h]=sha(path); consecutive_failures=0
        except (OSError,ValueError,urllib.error.URLError) as erro:
            print(f'Falha no índice: {type(erro).__name__}' + (f' HTTP {erro.code}' if isinstance(erro,urllib.error.HTTPError) else ''), flush=True)
            status['consultas_falhas']+=1; consecutive_failures+=1
            if consecutive_failures>=3: raise RuntimeError('Três falhas consecutivas no índice; confira a conexão ou use CSV legítimo revisado.')
            # Não insistir automaticamente em um serviço que impõe limites.
            time.sleep(2)
        print(f'Índice institucional: {i}/{len(hosts)}; candidatos acumulados: {len(rows)}',flush=True)
    return rows, {'collection':collection,'coleta_utc_inicio':info['coleta_utc'],'n_hosts':len(hosts),'status':dict(status),'rejeicoes_indice':rejected,'snapshots_sha256':snapshots,'registry_sha256':info['registry_sha256']}


def manual_rows(path,collected):
    df=pd.read_csv(path,dtype=str,keep_default_na=False,encoding='utf-8-sig')
    required={'URL','fonte','data_observacao','evidencia'}
    if not required<=set(df): raise ValueError('CSV legítimo revisado precisa de URL,fonte,data_observacao,evidencia.')
    rows=[]
    for r in df[list(required)].to_dict('records'):
        d=pd.to_datetime(r['data_observacao'],utc=True,errors='coerce')
        if pd.isna(d) or d < pd.Timestamp(CUTOFF,tz='UTC') or d>pd.Timestamp(collected) or not r['fonte'].strip() or not r['evidencia'].strip() or not safe_public_url(r['URL']): continue
        rows.append(dict(URL=r['URL'],target_phishing=0,fonte='revisao_manual:'+r['fonte'],data_observacao=d.isoformat(),evidencia=r['evidencia'],coleta_utc=collected))
    return rows,{'sha256':sha(path),'linhas':len(df),'elegiveis':len(rows)}


def prepare(rows,seen):
    counts=Counter(); eligible=[]
    seen=set(seen)|{domain_group('https://www.gov.br')}
    for r in rows:
        u=r['URL']; counts['recebidas']+=1
        try:
            if not isinstance(u,str) or len(u)>10000: raise ValueError()
            f=extract_features(u); g=domain_group(u)
            if not all(np.isfinite(v) for v in f.values()): raise ValueError()
        except (ValueError,TypeError,OverflowError): counts['invalidas']+=1; continue
        if g in seen: counts['dominio_original_ou_caso_motivador']+=1; continue
        if g.startswith(('host:','numeric-host:')): counts['grupo_ambiguo']+=1; continue
        eligible.append(dict(r,grupo_dominio=g,segmento=segmento(u),ordem=stable(u)))
    if not eligible: raise ValueError('Nenhum registro elegível após a exclusão de domínios.')
    d=pd.DataFrame(eligible)
    # Grupo com rótulos mistos é descartado conservadoramente; registrar o viés.
    mixed=set(d.groupby('grupo_dominio').target_phishing.nunique().loc[lambda s:s>1].index)
    counts['grupos_mistos']=len(mixed); counts['registros_grupos_mistos']=int(d.grupo_dominio.isin(mixed).sum())
    d=d[~d.grupo_dominio.isin(mixed)].sort_values(['ordem','fonte','data_observacao'])
    counts['duplicadas']=int(d.URL.duplicated().sum()); d=d.drop_duplicates('URL')
    # Limitar domínio sem favorecer caminhos simples: round-robin por segmento.
    d['rank_segmento']=d.groupby(['grupo_dominio','segmento']).cumcount()
    d=d.sort_values(['rank_segmento','ordem']); before=len(d)
    d=d.groupby('grupo_dominio',sort=False).head(CAP_GRUPO); counts['cap_dominio']=before-len(d)
    d['cota']=np.where(d.target_phishing.eq(1),'phishing',d.segmento)
    d=d.sort_values('ordem'); before=len(d)
    d=pd.concat([d[d.cota.eq(k)].head(v) for k,v in QUOTAS.items()],ignore_index=True); counts['cap_cotas']=before-len(d)
    d=d.sort_values('ordem').drop(columns=['rank_segmento','ordem','cota']).reset_index(drop=True)
    d.insert(0,'id_externo',np.arange(1,len(d)+1))
    return d,dict(counts)


def split_external(d):
    # 60% diagnóstico / 40% reserva; escolher os dois primeiros folds fixos, sem métrica de modelo.
    if d.groupby('target_phishing').size().reindex([0,1],fill_value=0).min()<50 or d.groupby('target_phishing').grupo_dominio.nunique().reindex([0,1],fill_value=0).min()<5:
        raise ValueError('Coleta insuficiente: mínimo 50 URLs e 5 grupos por classe; amplie as fontes.')
    splitter=StratifiedGroupKFold(n_splits=5,shuffle=True,random_state=SEED)
    folds=[test for _,test in splitter.split(d,d.target_phishing,d.grupo_dominio)]
    idx=np.concatenate(folds[:2]); mask=np.zeros(len(d),bool); mask[idx]=True
    dev=d.loc[~mask].copy(); seal=d.loc[mask].copy()
    for part in (dev,seal):
        if part.groupby('target_phishing').size().reindex([0,1],fill_value=0).min()<20 or part.groupby('target_phishing').grupo_dominio.nunique().reindex([0,1],fill_value=0).min()<2:
            raise ValueError('Partição insuficiente por classe/grupo; amplie a coleta, não escolha por desempenho.')
    if set(dev.grupo_dominio)&set(seal.grupo_dominio) or len(dev)+len(seal)!=len(d): raise ValueError('Falha na partição.')
    return dev,seal


def describe(d):
    return {'n':len(d),'grupos':int(d.grupo_dominio.nunique()),'legitimas':int(d.target_phishing.eq(0).sum()),'phishing':int(d.target_phishing.eq(1).sum()),'segmentos_por_classe':[{ 'classe':int(y),'segmento':s,'n':int(n)} for (y,s),n in d.groupby(['target_phishing','segmento']).size().items()], 'legitimas_por_tipo_fonte':{str(k):int(v) for k,v in d.loc[d.target_phishing.eq(0),'fonte'].str.split(':').str[0].value_counts().items()}}


def collect(args):
    check_contract(); base=PRIV/args.lote; base.mkdir(parents=True,exist_ok=True)
    if (base/'manifesto_coleta.json').exists(): raise ValueError('Lote já congelado. Não sobrescreva; use outro identificador.')
    uci=Path(args.uci) if args.uci else PRIV/'phiusiil_original.zip'
    if not uci.exists():
        if args.uci: raise ValueError('ZIP UCI indicado não encontrado.')
        print('Obtendo a base original para excluir todos os seus domínios...',flush=True)
        uci.write_bytes(fetch(UCI_URL,120_000_000))
    seen=original_groups(uci); print(f'Grupos da base original: {len(seen)}',flush=True)
    collected=utc(); p=Path(args.phishing)
    if not p.is_file(): raise ValueError('Informe o CSV verificado do PhishTank em --phishing.')
    rows,ph_info=phishtank_rows(p,collected)
    raw=base/'snapshots'; raw.mkdir(exist_ok=True)
    pcopy=raw/('phishtank.csv'+(''.join(p.suffixes[-1:]) if p.suffix.lower() in {'.gz','.bz2','.xz'} else ''))
    shutil.copyfile(p,pcopy)
    if args.registry: shutil.copyfile(args.registry,raw/'getgov.csv')
    cc_info=None; man_info=None; sitemap_info=None
    if getattr(args,'sitemaps',False):
        from src.coleta_sitemaps import collect_sitemaps
        hosts=list(HOSTS)
        if args.registry:
            unseen=[h for h in registry_hosts(args.registry) if domain_group('https://'+h) not in seen]
            hosts+=unseen[:args.n_registry]
        hosts=sorted({h for h in hosts if domain_group('https://'+h) not in seen and domain_group('https://'+h)!=domain_group('https://www.gov.br')},key=stable)
        sm,sitemap_info=collect_sitemaps(raw/'sitemaps',hosts,safe_public_url=safe_public_url,parse_url=parse_url,segmento=segmento,stable=stable)
        sitemap_info['registry_sha256']=sha(args.registry) if args.registry else None
        rows.extend(sm)
    elif not args.sem_indice:
        cc,cc_info=collect_cc(raw/'commoncrawl',seen,args.registry,args.n_registry); rows.extend(cc)
    if args.legitimas:
        man,man_info=manual_rows(args.legitimas,utc()); rows.extend(man); shutil.copyfile(args.legitimas,raw/'legitimas_revisadas.csv')
    d,counts=prepare(rows,seen)
    pre={'fase':'coleta_externa','coleta_utc':collected,'sha256_uci':UCI_SHA,'psl_sha256':PSL_SHA,'seed':SEED,'cutoff':CUTOFF,'cotas':QUOTAS,'cap_grupo':CAP_GRUPO,'phishtank':ph_info,'commoncrawl':cc_info,'sitemaps':sitemap_info,'revisao_manual':man_info,'filtros':counts,'coleta_elegivel':describe(d),'rotulos_legitimos':'proxies institucionais de índice ou sitemap; revisão manual quando fornecida'}
    # Snapshots, hosts e dados de coleta detalhados permanecem privados.
    dump(base/'coleta_previa_privada.json',pre)
    print(json.dumps(pre['coleta_elegivel'],ensure_ascii=False,indent=2),flush=True)
    try: dev,seal=split_external(d)
    except ValueError:
        d.to_csv(base/'candidatos_insuficientes_privado.csv',index=False,encoding='utf-8')
        raise
    diag=base/'diagnostico_privado.csv'; reserved=base/'teste_selado_privado.zip'
    dev.to_csv(diag,index=False,encoding='utf-8')
    with zipfile.ZipFile(reserved,'w',compression=zipfile.ZIP_DEFLATED) as z: z.writestr('teste_externo.csv',seal.to_csv(index=False).encode('utf-8'))
    pre.update({'diagnostico':describe(dev),'reserva_teste':describe(seal),'grupos_intersecao':0,'sha256_diagnostico':sha(diag),'sha256_reserva':sha(reserved),'sha256_coletor':sha(__file__),'sha256_coletor_sitemaps':sha(ROOT/'src/coleta_sitemaps.py') if sitemap_info is not None else None})
    dump(base/'manifesto_coleta.json',pre)
    print(f'Lote congelado: {len(dev)} diagnóstico; {len(seal)} reserva. Nenhum modelo executado.',flush=True)


def evaluate(d,root):
    root=Path(root)
    for fase,expected in APPROVED_SHA.items():
        if sha(root/f'results/publico/resumo_etapa_0{fase}.json')!=expected: raise ValueError('Resumo científico aprovado divergente.')
    approved=carregar_metadados(root)
    if approved['fingerprint']!=FINGERPRINT: raise ValueError('Modelos não correspondem à V1 aprovada.')
    base06=json.loads((root/'results/publico/resumo_etapa_06.json').read_text(encoding='utf-8'))
    if base06['fingerprint_fase05']!=FINGERPRINT or base06['identidade']['sha256_dataset']!=UCI_SHA: raise ValueError('Referência da fase 06 divergente.')
    if verificar_motor(root)!=json.loads((root/'results/publico/resumo_etapa_04.json').read_text(encoding='utf-8'))['sha256_motor'] or sha(root/'heuristica/adapter.js')!=ADAPTER_SHA: raise ValueError('Motor heurístico divergente.')
    X=pd.DataFrame([extract_features(u) for u in d.URL],index=d.index,columns=FEATURE_NAMES)
    if not np.isfinite(X.to_numpy()).all(): raise ValueError('Atributos inválidos.')
    h,_=avaliar_lote(d[['URL']],root)
    scores={'heuristica':(h.pontuacao.astype(float) if 'pontuacao' in h else pd.Series(np.nan,index=d.index))}; thresholds={'heuristica':25.0}
    for nome in METHODS[1:-1]:
        model,info=carregar_modelo(root,nome)
        scores[nome]=pd.Series(model.predict_proba(X[info['features']])[:,1],index=d.index,dtype=float)
        thresholds[nome]=float(info['limiar'])
    config=base06['hibrido']
    scores[METHODS[-1]]=config['peso_ml']*scores[config['modelo_ml']]+config['peso_heuristica']*scores['heuristica']/100
    thresholds[METHODS[-1]]=float(config['limiar'])
    metrics=[]; segments=[]; preds=pd.DataFrame({'id_externo':d.id_externo,'target_phishing':d.target_phishing,'segmento':d.segmento},index=d.index)
    for m in METHODS:
        s=scores[m]; valid=s.notna() & np.isfinite(s); p=pd.Series(pd.NA,index=d.index,dtype='Int64'); p.loc[valid]=(s.loc[valid]>=thresholds[m]).astype(int)
        y=d.target_phishing; count=int(valid.sum())
        if set(y[valid])!={0,1}: raise ValueError(f'{m}: sem cobertura válida para as duas classes.')
        met=metricas_binarias(y[valid],p[valid].astype(int),s[valid]); met.update({'modelo':m,'limiar':thresholds[m],'total':len(d),'cobertura':count/len(d),'abstencoes_legitimas':int((~valid & y.eq(0)).sum()),'abstencoes_phishing':int((~valid & y.eq(1)).sum()),'recall_conservador':met['vp']/int(y.eq(1).sum()),'fpr_max_com_abstencoes':(met['fp']+int((~valid & y.eq(0)).sum()))/int(y.eq(0).sum())})
        metrics.append(met); preds[m+'_score']=s; preds[m+'_pred']=p
        for (cl,seg),part in d.groupby(['target_phishing','segmento']):
            ix=part.index; n=len(ix); v=valid.loc[ix]; pp=p.loc[ix]; errors=int(pp.eq(1-int(cl)).sum()); abst=int((~v).sum())
            segments.append({'modelo':m,'classe':int(cl),'segmento':seg,'n':n,'validas':n-abst,'abstencoes':abst,'erros':errors,'taxa_erro_validas':errors/(n-abst) if n>abst else None})
    return pd.DataFrame(metrics),pd.DataFrame(segments),preds


def diagnose(args):
    check_contract(); base=PRIV/args.lote
    manifest=json.loads((base/'manifesto_coleta.json').read_text(encoding='utf-8')); diag=base/'diagnostico_privado.csv'
    if manifest['sha256_diagnostico']!=sha(diag) or manifest['sha256_uci']!=UCI_SHA or manifest['psl_sha256']!=PSL_SHA or manifest['sha256_coletor']!=sha(__file__): raise ValueError('Diagnóstico ou coletor alterado após congelamento.')
    if manifest.get('sha256_coletor_sitemaps') and manifest['sha256_coletor_sitemaps']!=sha(ROOT/'src/coleta_sitemaps.py'): raise ValueError('Diagnóstico ou coletor de sitemaps alterado após congelamento.')
    # Não abrir, nem calcular predições para o teste reservado nesta fase.
    d=pd.read_csv(diag,encoding='utf-8',keep_default_na=False)
    if describe(d)!=manifest['diagnostico'] or not d.id_externo.is_unique or not d.URL.is_unique: raise ValueError('Diagnóstico divergente do manifesto.')
    if not np.array_equal(d.grupo_dominio.to_numpy(),d.URL.map(domain_group).to_numpy()): raise ValueError('Grupos divergentes.')
    versions={'python':platform.python_version(), **{k:version(p) for k,p in [('numpy','numpy'),('pandas','pandas'),('sklearn','scikit-learn'),('xgboost','xgboost'),('lightgbm','lightgbm'),('joblib','joblib'),('idna','idna')]}}
    trained=carregar_metadados(ROOT)['versions']
    if versions['python'].split('.')[:2]!=trained['python'].split('.')[:2] or any(versions[k]!=trained[k] for k in trained if k not in ('python','numpy')):
        raise ValueError('Versões das bibliotecas divergem do ambiente V1. Use requirements.txt.')
    met,seg,pred=evaluate(d,ROOT)
    out=base/'resultados'; out.mkdir(exist_ok=True)
    met.to_csv(out/'metricas_diagnostico.csv',index=False); seg.to_csv(out/'erros_segmentados.csv',index=False); pred.to_csv(out/'predicoes_diagnostico_privado.csv',index=False)
    summary={'fase':'06.1_diagnostico_externo_v1','execucao_utc':utc(),'fingerprint_v1':FINGERPRINT,'versoes':versions,'diferencas_versoes':{k:{'v1':v,'atual':versions[k]} for k,v in trained.items() if v!=versions[k]},'sha256_uci':UCI_SHA,'sha256_diagnostico':manifest['sha256_diagnostico'],'sha256_reserva':manifest['sha256_reserva'],'teste_reservado_avaliado':False,'modelos_retreinados':False,'cotas':QUOTAS,'coleta_elegivel':manifest['coleta_elegivel'],'filtros':manifest['filtros'],'diagnostico':manifest['diagnostico'],'reserva_teste':manifest['reserva_teste'],'fontes':{'phishtank':manifest['phishtank'],'commoncrawl':{k:v for k,v in (manifest['commoncrawl'] or {}).items() if k!='snapshots_sha256'},'sitemaps':{k:v for k,v in (manifest.get('sitemaps') or {}).items() if k!='snapshots_sha256'},'revisao_manual':manifest['revisao_manual']},'metricas':met.to_dict('records'),'segmentos':json.loads(seg.to_json(orient='records')),'limitacoes':['Rótulos legítimos institucionais são proxies; status 200 ou publicação em sitemap não garantem legitimidade de uma página. Sitemaps não confirmam disponibilidade ou data de criação das URLs.','Amostragem intencional, teto por domínio, exclusão de grupos mistos e de domínios UCI; não representa prevalência real.','PhishTank restringe fraudes verificadas e online no snapshot.','Avaliação diagnóstica: reserva externa não utilizada; não ajustar V1 com ela.','Escores não calibrados.']}
    dump(out/'resumo_etapa_061.json',summary)
    with zipfile.ZipFile(out/'resultados_fase061_publicos.zip','w',compression=zipfile.ZIP_DEFLATED) as z:
        for name in ('metricas_diagnostico.csv','erros_segmentados.csv','resumo_etapa_061.json'): z.write(out/name,name)
    print(met[['modelo','n','acuracia','precisao','recall','f1','fpr','cobertura']].round(4).to_string(index=False)); print('Resultados agregados:',out.relative_to(ROOT))


def main():
    parser=argparse.ArgumentParser(description=__doc__); sub=parser.add_subparsers(dest='acao',required=True)
    c=sub.add_parser('coletar'); c.add_argument('--lote',default='lote01'); c.add_argument('--phishing',required=True); c.add_argument('--uci'); c.add_argument('--registry'); c.add_argument('--n-registry',type=int,default=40); c.add_argument('--legitimas'); c.add_argument('--sem-indice',action='store_true'); c.add_argument('--sitemaps',action='store_true',help='Usa sitemaps institucionais no lugar do Common Crawl.')
    e=sub.add_parser('diagnosticar'); e.add_argument('--lote',default='lote01')
    args=parser.parse_args()
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,40}',args.lote): parser.error('Identificador de lote inválido.')
    if args.acao=='coletar' and not 0<=args.n_registry<=80: parser.error('Limite de domínios extras: 0 a 80.')
    try: (collect if args.acao=='coletar' else diagnose)(args)
    except (ValueError,OSError,RuntimeError) as ex:
        # Nunca imprimir exceções de parsers, que podem conter URLs privadas.
        print('Execução interrompida. Verifique requisitos, arquivos de entrada e se a coleta foi suficiente. Tipo:',type(ex).__name__)
        # Mensagens internas controladas, sem valores vindos de URLs.
        msg=str(ex)
        if msg.startswith(('Use idna','O ZIP UCI','Estrutura da UCI','Número de registros','CSV PhishTank','CSV legítimo','Lista get.gov','Coleta existente','Nenhum registro','Coleta insuficiente','Partição insuficiente','Lote já congelado','ZIP UCI indicado','Informe o CSV','Diagnóstico ou coletor','Diagnóstico divergente','Grupos divergentes','Modelos não correspondem','Referência da fase','Motor heurístico divergente','Provedor de dados','Resposta excede','Índice temporariamente','Três falhas','Versões das bibliotecas','Resumo científico')): print(msg)
        raise SystemExit(1)

if __name__=='__main__': main()
