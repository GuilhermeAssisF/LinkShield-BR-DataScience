"""Fase 06.2D: avaliação final pareada, sem fit, sem seleção e sem reajuste de limiares."""
import argparse
import io
import json
import hashlib
import zipfile
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
from src.auditoria_v2 import normalize, valid_original, verify, external_frame, vectors, NEW_SHA
from src.ampliacao_v2 import DIAG_SHA, SEAL_SHA
from src.validacao_externa import ROOT, PRIV, UCI_SHA, check_contract, sha, utc, segmento, evaluate, describe
from src.domain_groups import domain_group
from src.dataset_split import split_indices
from src.treinamento import MODELOS, probability, versions, atomic_json
from src.avaliacao import metricas_binarias, curvas
from src.features import FEATURE_NAMES
from src.predicao import carregar_metadados, carregar_modelo
from src.heuristica import verificar_motor
from src.validacao_externa import APPROVED_SHA, ADAPTER_SHA, FINGERPRINT

APPROVED_V2_SHA = '97a968c5cc4d7cb109c4e24bcb113a0e156f30aed0e5841d1c9b5d9ae2d36cd4'
PARTITION_SHA = '8a9d3b444933ea0a0a16ec8e42f2b0bae5ceb6198f34324f4fe64c35d7a5b941'
V2_FINGERPRINT = 'c0accdd74f12db44c6485cac0b0f00afae5e02f1e5177121750cb393741e030c'


def original_test(path, approved):
    verify(path, UCI_SHA)
    with zipfile.ZipFile(path) as z:
        names=[n for n in z.namelist() if n.lower().endswith('.csv')]
        if len(names)!=1: raise ValueError('Estrutura UCI divergente')
        with z.open(names[0]) as f:
            d=pd.read_csv(f,usecols=['URL','label'])
    if len(d)!=235795 or d.URL.isna().any() or not d.label.isin([0,1]).all():
        raise ValueError('Dimensão UCI divergente')
    d.URL=d.URL.map(normalize)
    if not d.URL.map(valid_original).all() or d.groupby('URL').label.nunique().gt(1).any():
        raise ValueError('Limpeza UCI divergente')
    d=d.drop_duplicates('URL').copy(); d.index.name='id_linha'
    d['target_phishing']=1-d.label.astype(int)
    d['grupo_dominio']=d.URL.map(domain_group)
    if len(d)!=235370 or d.grupo_dominio.nunique()!=175506:
        raise ValueError('Grupos UCI divergentes')
    tr,te=split_indices(d.target_phishing,d.grupo_dominio)
    part=pd.DataFrame({'split':'desenvolvimento'},index=d.index); part.iloc[te,0]='teste'
    digest=hashlib.sha256(part.to_csv(lineterminator='\n').encode()).hexdigest()
    if digest!=approved['sha256_particao'] or digest!=PARTITION_SHA:
        raise ValueError('Partição original divergente')
    test=d.iloc[te][['URL','target_phishing','grupo_dominio']].copy()
    if (len(test),int(test.target_phishing.sum()),test.grupo_dominio.nunique())!=(47074,20104,35101):
        raise ValueError('Teste UCI divergente')
    if set(test.grupo_dominio)&set(d.iloc[tr].grupo_dominio):
        raise ValueError('Sobreposição de domínios UCI')
    test['segmento']=test.URL.map(segmento)
    test['id_externo']=test.index
    return test, set(d.grupo_dominio)


def read_reserved(path, expected=SEAL_SHA):
    verify(path, expected)
    with zipfile.ZipFile(path) as z:
        if z.namelist()!=['teste_externo.csv'] or z.getinfo('teste_externo.csv').file_size>50_000_000:
            raise ValueError('Estrutura da reserva divergente')
        with z.open('teste_externo.csv') as f:
            return pd.read_csv(f,keep_default_na=False)


def validate_reserved(d, manifest, blocked):
    if (len(d),int(d.target_phishing.sum()),d.grupo_dominio.nunique())!=(2400,2000,1231):
        raise ValueError('Dimensão da reserva divergente')
    if not d.target_phishing.isin([0,1]).all() or not d.id_externo.is_unique or not d.URL.is_unique:
        raise ValueError('Rótulos ou identificadores da reserva divergentes')
    if not d.URL.map(domain_group).eq(d.grupo_dominio).all() or not d.URL.map(segmento).eq(d.segmento).all():
        raise ValueError('Grupos ou segmentos da reserva divergentes')
    if describe(d)!=manifest['reserva_teste'] or set(d.grupo_dominio)&blocked:
        raise ValueError('Manifesto ou independência da reserva divergente')


def load_v2(folder, summary):
    folder=Path(folder)
    meta=json.loads((folder/'metadata.json').read_text(encoding='utf-8'))
    if (meta['fingerprint']!=summary['fingerprint'] or meta['classe_positiva']!=1
        or meta['versions']!=summary['versoes'] or meta['identidade']!=summary['identidade']
        or meta['modelos']!=summary['modelos'] or meta['campeao_provisorio']!=summary['campeao_provisorio']):
        raise ValueError('Metadados V2 divergentes')
    if set(summary['modelos'])!=set(MODELOS): raise ValueError('Modelos V2 incompletos')
    models={}
    # Conferir todos os hashes antes de desserializar os artefatos locais próprios.
    for name, info in summary['modelos'].items():
        if info['arquivo']!=name+'.joblib' or info['features']!=list(FEATURE_NAMES):
            raise ValueError('Contrato de atributos V2 divergente')
        file=folder/info['arquivo']
        verify(file,info['sha256'])
        if file.stat().st_size!=info['bytes'] or not 0<=float(info['limiar'])<=1:
            raise ValueError('Artefato ou limiar V2 divergente')
    for name,info in summary['modelos'].items():
        model=joblib.load(folder/info['arquivo'])
        if list(model.classes_)!=[0,1] or list(model.feature_names_in_)!=info['features']:
            raise ValueError('Ordem de classes ou atributos V2 divergente')
        models[name]=model
    return models


def score_metrics(y, score, threshold):
    y=np.asarray(y,dtype=int); s=np.asarray(score,dtype=float)
    if not np.isfinite(s).all(): raise ValueError('Cobertura incompleta; avaliação interrompida')
    pred=(s>=threshold).astype(int)
    m=metricas_binarias(y,pred,s)
    m['acuracia_balanceada']=(m['recall']+m['especificidade'])/2
    m['cobertura']=1.0
    return m,pred


def compare_pair(y,p1,p2):
    y,p1,p2=map(np.asarray,(y,p1,p2))
    return {'fp_evitados':int(((y==0)&(p1==1)&(p2==0)).sum()),
            'novos_fp':int(((y==0)&(p1==0)&(p2==1)).sum()),
            'fraudes_recuperadas':int(((y==1)&(p1==0)&(p2==1)).sum()),
            'fraudes_perdidas':int(((y==1)&(p1==1)&(p2==0)).sum())}


def evaluate_both(d, source, models, summary, root=ROOT):
    # Mesmo conjunto, mesmo extrator, mesmo motor e limiares V1 históricos.
    d=d.reset_index(drop=True)
    v1, _, pred1=evaluate(d,root)
    x=vectors(d)
    y=d.target_phishing.to_numpy(int)
    scores={}; limits={}
    for row in v1.to_dict('records'):
        name=row['modelo']
        version='referencia' if name=='heuristica' else 'V1'
        scores[(version,name)]=pred1[name+'_score'].to_numpy(float)
        limits[(version,name)]=float(row['limiar'])
    for name,model in models.items():
        info=summary['modelos'][name]
        scores[('V2',name)]=probability(model,x[info['features']])
        limits[('V2',name)]=float(info['limiar'])
    rows=[]; segments=[]; roc=[]; pr=[]; pred={}
    for (version,name),s in scores.items():
        t=limits[(version,name)]; m,p=score_metrics(y,s,t)
        pred[(version,name)]=p
        base={'base':source,'versao':version,'modelo':name}
        rows.append({**base,'limiar':t,**m})
        for (cl,seg),sub in d.groupby(['target_phishing','segmento']):
            n=len(sub); errors=int((p[sub.index.to_numpy()]!=cl).sum())
            segments.append({**base,'classe':int(cl),'segmento':seg,'n':n,'erros':errors,'taxa_erro':errors/n})
        for kind,output in [('roc',roc),('pr',pr)]:
            a,b,_=curvas(y,s)[kind]
            ix=np.unique(np.linspace(0,len(a)-1,min(1000,len(a)),dtype=int))
            output.extend({**base,'x':float(a[i]),'y':float(b[i])} for i in ix)
    pairs=[{'base':source,'modelo':name,**compare_pair(y,pred[('V1',name)],pred[('V2',name)])} for name in MODELOS]
    return rows,segments,roc,pr,pairs


def preflight():
    check_contract()
    for fase,expected in APPROVED_SHA.items():
        verify(ROOT/f'results/publico/resumo_etapa_0{fase}.json',expected)
    if carregar_metadados(ROOT)['fingerprint']!=FINGERPRINT:
        raise ValueError('V1 divergente')
    verify(ROOT/'heuristica/adapter.js',ADAPTER_SHA)
    verificar_motor(ROOT)
    approved=json.loads((ROOT/'heuristica/particao_aprovada.json').read_text(encoding='utf-8'))
    verify(ROOT/'src/features.py',approved['sha256_extrator_python'])
    folder=PRIV/'fase062/treinamento01'
    file=folder/'resumo_etapa_062c.json'
    verify(file,APPROVED_V2_SHA)
    summary=json.loads(file.read_text(encoding='utf-8'))
    ident=summary['identidade']
    if (summary['fingerprint']!=V2_FINGERPRINT or summary['campeao_provisorio']!='xgboost'
        or summary['teste_original_classificado'] is not False or summary['reserva_externa_classificada'] is not False
        or ident!={'sha256_particao_uci':PARTITION_SHA,'sha256_diagnostico':DIAG_SHA,'sha256_ampliacao':NEW_SHA,
                    'sha256_reserva':SEAL_SHA,'sha256_extrator':approved['sha256_extrator_python'],'n_uci':188296,'n_externo':4526}):
        raise ValueError('Identidade V2 divergente')
    v=versions()
    if v['python'].split('.')[:2]!=summary['versoes']['python'].split('.')[:2] or any(v[k]!=val for k,val in summary['versoes'].items() if k!='python'):
        raise ValueError('Versões divergentes do treinamento V2')
    # Conferir V1 antes de abrir a reserva. Somente modelos próprios locais.
    for name in MODELOS: carregar_modelo(ROOT,name)
    models=load_v2(folder/'models_v2',summary)
    return approved,summary,models


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    out=PRIV/'fase062/avaliacao01'
    if (out/'resumo_etapa_062d.json').exists():
        raise ValueError('Avaliação final já concluída; não sobrescrever')
    approved,summary,models=preflight()
    base=PRIV/'lote02'; amp=PRIV/'fase062/ampliacao01'
    diag=external_frame(base/'diagnostico_privado.csv',DIAG_SHA,3598,3000)
    new=external_frame(amp/'legitimas_desenvolvimento_privado.csv',NEW_SHA,928,0)
    manifest=json.loads((base/'manifesto_coleta.json').read_text(encoding='utf-8'))
    if manifest['sha256_reserva']!=SEAL_SHA or manifest['sha256_diagnostico']!=DIAG_SHA:
        raise ValueError('Manifesto externo divergente')
    print('Reconstruindo o teste original aprovado...',flush=True)
    original,all_groups=original_test(PRIV/'phiusiil_original.zip',approved)
    blocked=set(diag.grupo_dominio)|set(new.grupo_dominio)
    if blocked&all_groups or set(diag.grupo_dominio)&set(new.grupo_dominio):
        raise ValueError('Sobreposição de desenvolvimento')
    # Toda a configuração foi verificada antes de abrir a reserva.
    reserved=read_reserved(base/'teste_selado_privado.zip')
    validate_reserved(reserved,manifest,blocked|all_groups)
    results=[[],[],[],[],[]]
    for source,frame in [('uci_teste',original),('externo_reserva',reserved)]:
        print(f'Avaliando {source}: {len(frame)} URLs; 12 métodos/versões...',flush=True)
        for target,chunk in zip(results,evaluate_both(frame,source,models,summary)):
            target.extend(chunk)
    # Comparar reprodução V1 UCI aos números históricos; registrar discrepâncias, não ajustar.
    hist=json.loads((ROOT/'results/publico/resumo_etapa_06.json').read_text(encoding='utf-8'))
    old={r['modelo']:r for r in hist['metricas']}
    differences=[]
    for row in results[0]:
        if row['base']=='uci_teste' and row['versao']!='V2':
            for k in ('vn','fp','fn','vp'):
                if row[k]!=old[row['modelo']][k]:
                    differences.append({'modelo':row['modelo'],'indicador':k,'historico':old[row['modelo']][k],'atual':row[k]})
    out.mkdir(parents=True,exist_ok=True)
    names=['metricas_teste_final.csv','erros_segmentados_final.csv','curvas_roc_final.csv','curvas_pr_final.csv','comparacao_pareada_v1_v2.csv']
    for name,rows in zip(names,results): pd.DataFrame(rows).to_csv(out/name,index=False)
    final={'fase':'06.2d_avaliacao_final','execucao_utc':utc(),'fingerprint_v1':FINGERPRINT,'fingerprint_v2':V2_FINGERPRINT,
           'identidade':summary['identidade'],'versoes':versions(),'campeao_preselecionado_v2':'xgboost',
           'modelo_retreinado':False,'limiares_reajustados':False,'selecao_no_teste':False,'reserva_avaliada':True,
           'particoes':{'uci_teste':{'n':len(original),'legitimas':26970,'phishing':20104,'grupos':35101},
                        'externo_reserva':{'n':len(reserved),'legitimas':400,'phishing':2000,'grupos':1231}},
           'metricas':results[0],'segmentos':results[1],'comparacao_pareada':results[4],
           'divergencias_contagens_v1_uci':differences,
           'metas_predefinidas':{'recall_min':.90,'fpr_max':.05},
           'limitacoes':['Reserva externa institucional proxy, somente 400 negativas, nenhuma negativa com parâmetros; amostra intencional não estima prevalência real.',
                         'Teste UCI já avaliado pela V1 antes desta fase; não é uma reserva inédita para o projeto.',
                         'Reserva externa preservada até esta avaliação; não reajustar modelos após observar resultados.',
                         'Escores não calibrados; nenhuma versão autoriza bloqueio ou garantia de segurança.',
                         'Híbrido V1 mantido; não foi desenvolvido híbrido V2.']}
    temp_summary=out/'resumo_etapa_062d_preparacao.json'
    atomic_json(temp_summary,final)
    temp_zip=out/'resultados_fase062d_publicos.zip.tmp'
    with zipfile.ZipFile(temp_zip,'w',zipfile.ZIP_DEFLATED) as z:
        for n in names: z.write(out/n,n)
        z.write(temp_summary,'resumo_etapa_062d.json')
    temp_zip.replace(out/'resultados_fase062d_publicos.zip')
    temp_summary.replace(out/'resumo_etapa_062d.json')
    print(pd.DataFrame(results[0])[['base','versao','modelo','recall','fpr','acuracia_balanceada','roc_auc']].round(4).to_string(index=False))
    print('Resultados agregados:',out,flush=True)


if __name__=='__main__':
    try: main()
    except (ValueError,OSError,KeyError,AssertionError,RuntimeError,zipfile.BadZipFile) as exc:
        print('Avaliação interrompida:',type(exc).__name__, '— verifique hashes, arquivos e versões. Nenhum novo treinamento realizado.')
        # Mensagens internas controladas; não imprimir dados de URLs.
        if str(exc).startswith(('Arquivo ausente ou hash divergente:', 'Avaliação final já concluída','Versões divergentes','Partição original divergente','Dimensão','Estrutura','Metadados','Contrato','Ordem','Sobreposição','Manifesto','Cobertura','Identidade','Artefato','Grupos','V1 divergente','Teste UCI')):
            print(str(exc))
        raise SystemExit(1) from None
