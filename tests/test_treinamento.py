import numpy as np
import pandas as pd
from src.treinamento import threshold, build_folds, train_development, MODELOS, sha
from src.features import FEATURE_SETS, FEATURE_NAMES
import joblib

def test_threshold_constraints_and_ties():
    y=np.array([1,1,0,0]); p=np.array([.9,.8,.8,.1])
    lim,ok=threshold(y,p); assert ok and lim==.9
    lim,ok=threshold(y,np.full(4,.4)); assert not ok and lim==.4

def test_groups():
    y=np.tile([0,1],20); g=np.repeat(np.arange(20),2)
    assert len(build_folds(y,g,5))==5

def test_all_models_and_resume(tmp_path):
    rng=np.random.default_rng(42); y=pd.Series(np.tile([0,1],30)); g=pd.Series(np.repeat(np.arange(30),2)); x=pd.DataFrame(rng.normal(size=(60,len(FEATURE_NAMES))),columns=FEATURE_NAMES)
    x.iloc[:,0]=y*3+rng.normal(size=len(y))
    args=(x,y,g,FEATURE_SETS,tmp_path/'cache',tmp_path/'out',{'synthetic':True})
    s=train_development(*args,n_iter=1,n_splits=2,threads=1)
    assert set(s['modelos'])==set(MODELOS) and s['configuracoes_avaliadas']==20 and s['folds_treinados_nesta_execucao']==40
    for m in s['modelos'].values():
        p=tmp_path/'out/models'/m['arquivo']; assert sha(p)==m['sha256']; assert joblib.load(p).predict_proba(x[m['features']]).shape==(60,2)
    s2=train_development(*args,n_iter=1,n_splits=2,threads=1)
    assert s2['fingerprint']==s['fingerprint'] and s2['folds_recuperados']==40 and s2['folds_treinados_nesta_execucao']==0
    assert s2['campeao_provisorio']==s['campeao_provisorio']
