"""Avaliação independente; não treina nem altera modelos. Classe positiva: phishing."""
import json, hashlib, time, zipfile, shutil, platform
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
from sklearn.inspection import permutation_importance
from .treinamento import MODELOS, versions, probability, threshold, atomic_json
from .avaliacao import metricas_binarias, curvas
from .features import extract_features, FEATURE_NAMES, SCHEMA
from .heuristica import avaliar_lote


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def carregar_fase05(arquivo, destino, aprovado, identidade):
    """Somente pacote próprio de confiança, conferido contra resumo aprovado antes de desserializar."""
    if aprovado['identidade'] != identidade or aprovado['teste_usado_na_selecao'] is not False:
        raise ValueError('Identidade do treinamento divergente')
    atual = versions()
    # Mesmo ambiente de bibliotecas; permitir apenas revisão patch de Python.
    if atual['python'].split('.')[:2] != aprovado['versoes']['python'].split('.')[:2] or any(atual[k]!=v for k,v in aprovado['versoes'].items() if k!='python'):
        raise ValueError(f'Versões divergentes. Treinamento: {aprovado["versoes"]}; ambiente: {atual}. Reproduza o ambiente aprovado antes de carregar Joblib.')
    destino = Path(destino); destino.mkdir(parents=True,exist_ok=True)
    permitidos = {'resumo_etapa_05.json','models/metadata.json','baseline_cv.csv','configuracoes_cv.csv','folds_cv.csv','modelos_selecionados_oof.csv','oof_privado.csv','comparacao_atributos_cv.png','metricas_oof.png'} | {f'models/{m}.joblib' for m in MODELOS}
    obrigatorios = permitidos - {'comparacao_atributos_cv.png','metricas_oof.png'}
    with zipfile.ZipFile(arquivo) as z:
        nomes=[i.filename for i in z.infolist() if not i.is_dir()]
        if len(nomes)!=len(set(nomes)) or not obrigatorios<=set(nomes)<=permitidos or sum(i.file_size for i in z.infolist())>300_000_000:
            raise ValueError('Conteúdo inesperado no pacote da Fase 05')
        if json.loads(z.read('resumo_etapa_05.json')) != aprovado:
            raise ValueError('Resumo do pacote diferente do aprovado')
        met=json.loads(z.read('models/metadata.json'))
        if met['fingerprint']!=aprovado['fingerprint'] or met['versions']!=aprovado['versoes'] or met['modelos']!=aprovado['modelos'] or met['classe_positiva']!=1 or met['campeao_provisorio']!=aprovado['campeao_provisorio']:
            raise ValueError('Metadados divergentes')
        for m in MODELOS:
            info=aprovado['modelos'][m]; nome=f'models/{m}.joblib'
            b=z.read(nome)
            if info['arquivo']!=f'{m}.joblib' or len(b)!=info['bytes'] or hashlib.sha256(b).hexdigest()!=info['sha256']:
                raise ValueError(f'Modelo divergente: {m}')
        for nome in nomes:
            p=destino/nome; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(z.read(nome))
    return aprovado


def validar_oof(oof, dev, resumo):
    if not oof.index.is_unique or not oof.index.equals(dev.index) or not np.array_equal(oof.target_phishing,dev.target_phishing):
        raise ValueError('OOF não corresponde ao desenvolvimento aprovado')
    for nome in MODELOS:
        p=oof[f'{nome}_score'].to_numpy(float); pred=oof[f'{nome}_pred'].to_numpy(int); info=resumo['modelos'][nome]
        if not np.isfinite(p).all() or ((p<0)|(p>1)).any() or not np.array_equal(pred,(p>=info['limiar']).astype(int)):
            raise ValueError(f'OOF inválido: {nome}')
        recal=metricas_binarias(dev.target_phishing,pred,p)
        for k,v in info['metricas_oof'].items():
            if not np.isclose(recal[k],v,atol=1e-9,rtol=1e-8): raise ValueError(f'OOF divergente: {nome}/{k}')


def avaliar_final(X, dev, teste, heur, resumo05, pasta05, root, output, resumo04, aprovado04, hibrido=True, n_lat=200, n_importancia=3000):
    output=Path(output); output.mkdir(parents=True,exist_ok=True)
    public=output/'publico'; public.mkdir(exist_ok=True)
    private=output/'privado'; private.mkdir(exist_ok=True)
    pasta05=Path(pasta05); root=Path(root)
    if set(dev.index)&set(teste.index) or set(dev.grupo_dominio)&set(teste.grupo_dominio): raise ValueError('Vazamento de grupos')
    if not teste.index.equals(heur.index) or not heur.status.eq('ok').all() or not np.array_equal(heur.target_phishing,teste.target_phishing): raise ValueError('Heurística sem cobertura/alinhamento integral')
    for k in ('sha256_dataset','sha256_particao','sha256_motor','sha256_adapter','total_teste','metricas_validas','limiares'):
        if resumo04[k]!=aprovado04[k]: raise ValueError(f'Referência heurística divergente: {k}')
    if resumo04['google_safe_browsing'] or resumo04['contexto_formulario']: raise ValueError('Experimento deve ser offline')
    y=teste.target_phishing.to_numpy(int); yd=dev.target_phishing.to_numpy(int)
    oof=pd.read_csv(pasta05/'oof_privado.csv',index_col='id_linha',float_precision='round_trip')
    validar_oof(oof,dev,resumo05)
    # Híbrido exploratório: pesos fixos iguais, limiar escolhido só no desenvolvimento.
    # O candidato ML foi selecionado antes de usar o teste.
    campeao=resumo05['campeao_provisorio']; info_h=None
    if hibrido:
        print('Híbrido exploratório: executando heurística no desenvolvimento...',flush=True)
        hd,_=avaliar_lote(dev,root,timeout=1800)
        if not hd.index.equals(dev.index) or not hd.status.eq('ok').all(): raise ValueError('Falha no desenvolvimento heurístico')
        sd=.5*oof[f'{campeao}_score'].to_numpy(float)+.5*hd.pontuacao.to_numpy(float)/100
        lh,met=threshold(yd,sd)
        info_h={'modelo_ml':campeao,'peso_ml':.5,'peso_heuristica':.5,'limiar':lh,'restricoes_desenvolvimento':met,'metricas_desenvolvimento':metricas_binarias(yd,(sd>=lh).astype(int),sd),'exploratorio':True}
    scores={'heuristica':heur.pontuacao.to_numpy(float)}
    preds={'heuristica':heur.predicao.to_numpy(int)}
    lims={'heuristica':25}; lat=[]; imp=[]; models={}
    # Amostras fixas para latência e importância; importância é descritiva in-sample.
    rng=np.random.default_rng(42)
    lat_ids=rng.choice(teste.index.to_numpy(),size=min(n_lat,len(teste)),replace=False)
    imp_ids=rng.choice(dev.index.to_numpy(),size=min(n_importancia,len(dev)),replace=False)
    for nome in MODELOS:
        info=resumo05['modelos'][nome]; cols=info['features']; path=pasta05/'models'/info['arquivo']
        if sha(path)!=info['sha256']: raise ValueError(f'Hash divergente: {nome}')
        if not set(cols)<=set(FEATURE_NAMES) or len(cols)!=len(set(cols)): raise ValueError('Contrato inválido')
        m=joblib.load(path); models[nome]=m
        if list(m.feature_names_in_)!=cols: raise ValueError(f'Ordem de atributos divergente: {nome}')
        t=time.perf_counter(); scores[nome]=probability(m,X.loc[teste.index,cols]); batch=time.perf_counter()-t
        lims[nome]=info['limiar']; preds[nome]=(scores[nome]>=lims[nome]).astype(int)
        # Uma predição de aquecimento; mede extração, criação do DataFrame e inferência.
        def inferir(url):
            vec=extract_features(str(url)); frame=pd.DataFrame([vec],columns=FEATURE_NAMES)
            frame=frame.astype({f['name']:f['dtype'] for f in SCHEMA['features']})
            return probability(m,frame.loc[:,cols])[0]>=lims[nome]
        inferir(teste.loc[lat_ids[0],'URL']); tempos=[]
        for i in lat_ids:
            t=time.perf_counter(); inferir(teste.loc[i,'URL']); tempos.append((time.perf_counter()-t)*1000)
        lat.append({'modelo':nome,'n_amostra':len(tempos),'media_ms':float(np.mean(tempos)),'mediana_ms':float(np.median(tempos)),'p95_ms':float(np.quantile(tempos,.95)),'lote_s':batch,'lote_ms_por_url':batch*1000/len(teste),'meta_media_100ms_atendida':float(np.mean(tempos))<=100,'escopo_lote':'inferência com atributos pré-calculados','escopo_individual':'extração + dataframe + inferência Python aquecido'})
        p=permutation_importance(m,X.loc[imp_ids,cols],dev.loc[imp_ids,'target_phishing'],scoring='average_precision',n_repeats=3,random_state=42,n_jobs=1)
        imp.extend({'modelo':nome,'atributo':c,'importancia_media':float(a),'importancia_dp':float(b),'n_amostra':len(imp_ids),'escopo':'desenvolvimento in-sample; descritivo'} for c,a,b in zip(cols,p.importances_mean,p.importances_std))
        print('Avaliado:',nome,flush=True)
    if info_h:
        scores['hibrido_exploratorio']=.5*scores[campeao]+.5*scores['heuristica']/100
        lims['hibrido_exploratorio']=info_h['limiar']; preds['hibrido_exploratorio']=(scores['hibrido_exploratorio']>=lims['hibrido_exploratorio']).astype(int)
    rows=[]; rocs=[]; prs=[]; erros=[]; compar=[]
    pred_priv=pd.DataFrame({'target_phishing':y},index=teste.index)
    recall_ref=metricas_binarias(y,preds['heuristica'],scores['heuristica'])['recall']
    for nome,s in scores.items():
        pred=preds[nome]; r=metricas_binarias(y,pred,s)
        rows.append({'modelo':nome,'limiar':lims[nome],**r,'metas_classificacao_atendidas':r['precisao']>=.90 and r['fpr']<=.02,'recall_superior_heuristica':r['recall']>recall_ref,'exploratorio':nome=='hibrido_exploratorio'})
        pred_priv[f'{nome}_score']=s; pred_priv[f'{nome}_pred']=pred
        cv=curvas(y,s)
        for tipo,colecao in [('roc',rocs),('pr',prs)]:
            a,b,l=cv[tipo]; ix=np.unique(np.linspace(0,len(a)-1,min(2000,len(a)),dtype=int))
            colecao.append(pd.DataFrame({'modelo':nome,('fpr' if tipo=='roc' else 'recall'):a[ix],('tpr' if tipo=='roc' else 'precision'):b[ix],'limiar':np.where(np.isfinite(l[ix]),l[ix],np.nan)}))
        for atributo in ('faixa_url_curta','faixa_url_media','faixa_url_longa','faixa_url_muito_longa','IsHTTPS','tem_query','IsDomainIP'):
            mask=X.loc[teste.index,atributo].to_numpy()==1
            erros.append({'modelo':nome,'segmento':atributo,'n':int(mask.sum()),'legitimas':int((mask&(y==0)).sum()),'phishing':int((mask&(y==1)).sum()),'fp':int((mask&(y==0)&(pred==1)).sum()),'fn':int((mask&(y==1)&(pred==0)).sum())})
        if nome!='heuristica':
            h=preds['heuristica']; compar.append({'modelo':nome,'fraudes_recuperadas':int(((y==1)&(h==0)&(pred==1)).sum()),'fraudes_perdidas_vs_heuristica':int(((y==1)&(h==1)&(pred==0)).sum()),'fp_evitados':int(((y==0)&(h==1)&(pred==0)).sum()),'novos_fp':int(((y==0)&(h==0)&(pred==1)).sum())})
    df=pd.DataFrame(rows); df.to_csv(public/'metricas_teste.csv',index=False)
    pd.concat(rocs,ignore_index=True).to_csv(public/'curvas_roc.csv',index=False)
    pd.concat(prs,ignore_index=True).to_csv(public/'curvas_pr.csv',index=False)
    pd.DataFrame(erros).to_csv(public/'erros_segmentados.csv',index=False)
    pd.DataFrame(compar).to_csv(public/'comparacao_pareada.csv',index=False)
    pd.DataFrame(imp).to_csv(public/'importancia_atributos.csv',index=False)
    pd.DataFrame(lat).to_csv(public/'latencia_modelos.csv',index=False)
    pred_priv.to_csv(private/'predicoes_teste_privado.csv',index=True)
    for nome in ['baseline_cv.csv','configuracoes_cv.csv','folds_cv.csv','modelos_selecionados_oof.csv']:
        shutil.copy2(pasta05/nome,public/nome)
    sumario={'fase':'avaliacao_independente','identidade':resumo05['identidade'],'fingerprint_fase05':resumo05['fingerprint'],'versoes':versions(),'ambiente':{'sistema':platform.platform(),'cpu_logicas':__import__('os').cpu_count()},'n_teste':len(teste),'legitimas':int((y==0).sum()),'phishing':int(y.sum()),'campeao_preselecionado':campeao,'modelo_retreinado':False,'limiares_reajustados_no_teste':False,'metricas':rows,'comparacao_pareada':compar,'latencia_modelos':lat,'latencia_heuristica':resumo04['tempos'],'hibrido':info_h,'sha256_predicoes_privadas':sha(private/'predicoes_teste_privado.csv'),'curvas_exportadas_max_pontos':2000,'observacoes':['Teste da mesma fonte, não validação externa.','Híbrido exploratório proposto após a avaliação histórica da heurística; não selecionado pelo teste.','Importância por permutação descritiva sobre desenvolvimento usado no ajuste final.','Latência do motor heurístico e inferência individual Python têm escopos diferentes.','Escores não são probabilidades calibradas.']}
    atomic_json(public/'resumo_etapa_06.json',sumario)
    return sumario
