"""Fase 05: seleção exclusivamente no desenvolvimento, com checkpoints por fold."""
import hashlib
import json
import os
import platform
import time
from pathlib import Path
import numpy as np
import pandas as pd
import sklearn
import xgboost
import lightgbm
import joblib
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.model_selection import StratifiedGroupKFold, ParameterSampler
from sklearn.metrics import average_precision_score
from .avaliacao import metricas_binarias

SEED = 42
MODELOS = ['logistic_regression','decision_tree','random_forest','xgboost','lightgbm']
BASE = {
 'logistic_regression': {'C':1.0,'class_weight':None},
 'decision_tree': {'max_depth':12,'min_samples_leaf':5,'criterion':'gini','class_weight':None},
 'random_forest': {'n_estimators':80,'max_depth':16,'min_samples_leaf':3,'max_features':'sqrt','class_weight':None},
 'xgboost': {'n_estimators':100,'max_depth':5,'learning_rate':0.1,'subsample':1.0,'colsample_bytree':1.0,'reg_lambda':1.0},
 'lightgbm': {'n_estimators':100,'num_leaves':31,'max_depth':-1,'learning_rate':0.1,'min_child_samples':20,'colsample_bytree':1.0,'class_weight':None},
}
BUSCA = {
 'logistic_regression': {'C':[0.01,0.1,0.5,2.0,10.0,50.0], 'class_weight':[None,'balanced']},
 'decision_tree': {'max_depth':[6,10,16,24,None],'min_samples_leaf':[2,10,25,50],'criterion':['gini','entropy'],'class_weight':[None,'balanced']},
 'random_forest': {'n_estimators':[60,100,150],'max_depth':[10,16,24],'min_samples_leaf':[2,5,10],'max_features':['sqrt',0.5],'class_weight':[None,'balanced']},
 'xgboost': {'n_estimators':[80,140,200],'max_depth':[3,5,7],'learning_rate':[0.03,0.08,0.15],'subsample':[0.8,1.0],'colsample_bytree':[0.7,1.0],'reg_lambda':[1.0,5.0]},
 'lightgbm': {'n_estimators':[80,140,200],'num_leaves':[15,31,63],'max_depth':[6,10,-1],'learning_rate':[0.03,0.08,0.15],'min_child_samples':[20,50,100],'colsample_bytree':[0.7,1.0],'class_weight':[None,'balanced']},
}

def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',',':'))

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def atomic_json(path,obj):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(path.suffix+'.tmp'); tmp.write_text(json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False),encoding='utf-8'); os.replace(tmp,path)

def versions():
    return {'python':platform.python_version(),'numpy':np.__version__,'pandas':pd.__version__,'sklearn':sklearn.__version__,'xgboost':xgboost.__version__,'lightgbm':lightgbm.__version__,'joblib':joblib.__version__}

def make_model(name,params,threads=2):
    if name=='logistic_regression':
        est=LogisticRegression(max_iter=1500,solver='lbfgs',random_state=SEED,**params)
        return Pipeline([('scale',StandardScaler()),('clf',est)])
    if name=='decision_tree': est=DecisionTreeClassifier(random_state=SEED,**params)
    elif name=='random_forest': est=RandomForestClassifier(random_state=SEED,n_jobs=threads,**params)
    elif name=='xgboost': est=xgboost.XGBClassifier(random_state=SEED,n_jobs=threads,tree_method='hist',objective='binary:logistic',eval_metric='logloss',**params)
    elif name=='lightgbm': est=lightgbm.LGBMClassifier(random_state=SEED,n_jobs=threads,verbosity=-1,deterministic=True,force_col_wise=True,**params)
    else: raise ValueError(name)
    return Pipeline([('clf',est)])

def probability(model,x):
    assert list(model.classes_)==[0,1]
    p=np.asarray(model.predict_proba(x)[:,1],dtype=np.float64)
    if not np.isfinite(p).all() or ((p<0)|(p>1)).any(): raise ValueError('Escore inválido')
    return p

def threshold(y,p):
    """Max recall sob restrições; fallback max F1 entre limiares com predições positivas."""
    y=np.asarray(y,dtype=int); p=np.asarray(p,dtype=float)
    if set(np.unique(y))!={0,1} or len(y)!=len(p) or not np.isfinite(p).all(): raise ValueError('Vetores inválidos')
    ix=np.argsort(-p,kind='stable'); yy=y[ix]; pp=p[ix]
    ends=np.r_[np.flatnonzero(pp[:-1]!=pp[1:]),len(pp)-1]
    tp=np.cumsum(yy)[ends]; fp=ends+1-tp
    prec=tp/(tp+fp); rec=tp/y.sum(); fpr=fp/(len(y)-y.sum()); f1=2*tp/(y.sum()+tp+fp)
    feasible=np.flatnonzero((prec>=.90)&(fpr<=.02)&(tp>0))
    if len(feasible):
        i=max(feasible,key=lambda j:(rec[j],prec[j],-fpr[j],pp[ends[j]])); met=True
    else:
        i=max(range(len(ends)),key=lambda j:(f1[j],prec[j],-fpr[j],rec[j],pp[ends[j]])); met=False
    return float(pp[ends[i]]),met

def build_folds(y,groups,n_splits=5):
    y=np.asarray(y); groups=np.asarray(groups)
    folds=list(StratifiedGroupKFold(n_splits=n_splits,shuffle=True,random_state=SEED).split(np.zeros(len(y)),y,groups))
    count=np.zeros(len(y),int)
    for tr,va in folds:
        assert not set(groups[tr])&set(groups[va]) and not np.intersect1d(tr,va).size
        assert set(np.unique(y[tr]))==set(np.unique(y[va]))=={0,1}
        count[va]+=1
    assert (count==1).all()
    return folds

def train_development(x, y, groups, feature_sets, checkpoint_root, output, identity, n_iter=10,n_splits=5,threads=2):
    """Recebe APENAS dados de desenvolvimento. Não carrega teste nem resultados heurísticos."""
    if not x.index.is_unique or not x.index.equals(y.index) or not x.index.equals(groups.index): raise ValueError('Índices não alinhados')
    if not np.isfinite(x.to_numpy()).all() or set(y.unique())!={0,1}: raise ValueError('Dados inválidos')
    if set(feature_sets)!={'A_basico','B_transformado','C_expandido'}: raise ValueError('Conjuntos inesperados')
    yv=y.to_numpy(dtype=int); gv=groups.to_numpy(); folds=build_folds(yv,gv,n_splits)
    datahash=hashlib.sha256()
    for obj in [x,y,groups]: datahash.update(pd.util.hash_pandas_object(obj,index=True).to_numpy().tobytes())
    descriptor={'identity':identity,'data_sha256':datahash.hexdigest(),'feature_sets':feature_sets,'dtypes':x.dtypes.astype(str).to_dict(),'versions':versions(),'seed':SEED,'n_splits':n_splits,'n_iter':n_iter,'threads':threads,'base':BASE,'busca':BUSCA,'code':{p.name:sha(p) for p in [Path(__file__),Path(__file__).with_name('avaliacao.py')]},'folds':[hashlib.sha256(np.asarray(va,dtype='<i8').tobytes()).hexdigest() for _,va in folds]}
    fingerprint=hashlib.sha256(canonical(descriptor).encode()).hexdigest()
    cache=Path(checkpoint_root)/fingerprint; cache.mkdir(parents=True,exist_ok=True); atomic_json(cache/'manifest.json',descriptor)
    output=Path(output); output.mkdir(parents=True,exist_ok=True); models=output/'models'; models.mkdir(exist_ok=True)
    rows=[]; fold_rows=[]; cache_hits=0; trained=0
    def evaluate(name,fs,params,stage):
        nonlocal cache_hits,trained
        cols=feature_sets[fs]; xx=x.loc[:,cols]
        cid=hashlib.sha256(canonical([name,fs,params]).encode()).hexdigest()[:24]
        oof=np.full(len(y),np.nan); fold_ap=[]
        for j,(tr,va) in enumerate(folds):
            cp=cache/f'{cid}_fold{j}.npz'
            p=None
            if cp.exists():
                try:
                    with np.load(cp,allow_pickle=False) as d:
                        cand=d['p']; elapsed=float(d['elapsed']); ix=d['va']; digest=str(d['sha256'].item())
                    if np.array_equal(ix,va) and cand.shape==(len(va),) and np.isfinite(cand).all() and ((cand>=0)&(cand<=1)).all() and np.isfinite(elapsed) and elapsed>=0 and digest==hashlib.sha256(cand.tobytes()+ix.tobytes()+np.float64(elapsed).tobytes()).hexdigest(): p=cand; cache_hits+=1
                except Exception: pass
            if p is None:
                m=make_model(name,params,threads); start=time.perf_counter(); m.fit(xx.iloc[tr],yv[tr]); elapsed=time.perf_counter()-start
                p=probability(m,xx.iloc[va]); trained+=1
                tmp=cp.with_suffix('.tmp'); digest=hashlib.sha256(p.tobytes()+va.tobytes()+np.float64(elapsed).tobytes()).hexdigest()
                with tmp.open('wb') as f: np.savez_compressed(f,p=p,va=va,elapsed=elapsed,sha256=digest)
                os.replace(tmp,cp); del m
            oof[va]=p
            ap=float(average_precision_score(yv[va],p)); fold_ap.append(ap)
            fold_rows.append({'modelo':name,'conjunto':fs,'config_id':cid,'etapa':stage,'fold':j+1,'n_treino':len(tr),'n_validacao':len(va),'tempo_treino_s':elapsed,**metricas_binarias(yv[va],(p>=.5).astype(int),p)})
        assert np.isfinite(oof).all()
        met=metricas_binarias(yv,(oof>=.5).astype(int),oof)
        row={'modelo':name,'conjunto':fs,'config_id':cid,'etapa':stage,'parametros':canonical(params),'ap_cv_media':float(np.mean(fold_ap)),'ap_cv_dp':float(np.std(fold_ap,ddof=1)),**met}
        rows.append(row)
        # Incremental aggregate files (no raw URLs).
        pd.DataFrame(rows).to_csv(output/'configuracoes_cv.csv',index=False)
        pd.DataFrame(fold_rows).to_csv(output/'folds_cv.csv',index=False)
        print(f'{len(rows):02d} | {name} | {fs} | {stage} | AP CV={row["ap_cv_media"]:.5f}',flush=True)
        return row,oof,params
    winners={}; baseline_rows=[]
    for name in MODELOS:
        candidates=[evaluate(name,fs,BASE[name],'baseline') for fs in feature_sets]
        baseline_rows.extend(c[0] for c in candidates)
        rank=lambda c:(c[0]['ap_cv_media'],-len(feature_sets[c[0]['conjunto']]),-c[0]['ap_cv_dp'])
        best=max(candidates,key=rank); fs=best[0]['conjunto']
        sampled=list(ParameterSampler(BUSCA[name],n_iter=n_iter,random_state=SEED)) if n_iter else []
        candidates=[best]+[evaluate(name,fs,p,'busca') for p in sampled if p!=BASE[name]]
        winners[name]=max(candidates,key=rank)
    selected={}; oof_frame=pd.DataFrame({'target_phishing':yv},index=x.index)
    for name,(row,p,params) in winners.items():
        fs=row['conjunto']; cols=feature_sets[fs]; lim,met=threshold(yv,p)
        pred=(p>=lim).astype(int); metrics=metricas_binarias(yv,pred,p)
        model=make_model(name,params,threads); start=time.perf_counter(); model.fit(x.loc[:,cols],yv); seconds=time.perf_counter()-start
        path=models/f'{name}.joblib'; tmp=path.with_suffix('.tmp'); joblib.dump(model,tmp,compress=3); os.replace(tmp,path)
        selected[name]={'modelo':name,'conjunto':fs,'features':cols,'parametros':params,'config_id':row['config_id'],'ap_cv_media':row['ap_cv_media'],'limiar':lim,'restricoes_oof_atendidas':met,'metricas_oof':metrics,'tempo_treino_final_s':seconds,'arquivo':path.name,'sha256':sha(path),'bytes':path.stat().st_size}
        oof_frame[f'{name}_score']=p; oof_frame[f'{name}_pred']=pred
        atomic_json(models/'metadata.json',{'fingerprint':fingerprint,'versions':versions(),'classe_positiva':1,'modelos':selected})
    def rank_model(name):
        m=selected[name]; r=m['metricas_oof']
        return (int(m['restricoes_oof_atendidas']),r['recall'] if m['restricoes_oof_atendidas'] else r['f1'],r['precisao'],-r['fpr'],m['ap_cv_media'])
    champion=max(MODELOS,key=rank_model)
    oof_frame.to_csv(output/'oof_privado.csv',index=True)
    pd.DataFrame([{**{k:v for k,v in m.items() if k not in ['metricas_oof','features','parametros']},**m['metricas_oof']} for m in selected.values()]).to_csv(output/'modelos_selecionados_oof.csv',index=False)
    pd.DataFrame(baseline_rows).to_csv(output/'baseline_cv.csv',index=False)
    summary={'fase':'modelagem_otimizacao_desenvolvimento','fingerprint':fingerprint,'identidade':identity,'versoes':versions(),'registros_desenvolvimento':len(x),'grupos_desenvolvimento':int(groups.nunique()),'seed':SEED,'n_splits':n_splits,'n_iter_busca':n_iter,'configuracoes_avaliadas':len(rows),'folds_avaliados':len(fold_rows),'folds_treinados_nesta_execucao':trained,'folds_recuperados':cache_hits,'teste_usado_na_selecao':False,'campeao_provisorio':champion,'modelos':selected,'criterio_configuracao':'maior average precision média nos folds; desempate menor conjunto e menor desvio','criterio_limiar':'max recall sob precisão >= 0.90 e FPR <= 0.02; fallback max F1','criterio_campeao':'restrições OOF, recall se atendidas senão F1, precisão, menor FPR, AP CV'}
    atomic_json(output/'resumo_etapa_05.json',summary)
    atomic_json(models/'metadata.json',{'fingerprint':fingerprint,'versions':versions(),'classe_positiva':1,'campeao_provisorio':champion,'modelos':selected})
    return summary
