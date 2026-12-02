"""Partição única, determinística, com isolamento de domínios."""
import numpy as np
from sklearn.model_selection import StratifiedGroupKFold
SEED=42
N_SPLITS=5

def split_indices(y, groups):
    y=np.asarray(y); groups=np.asarray(groups)
    if set(np.unique(y))!={0,1}: raise ValueError('As duas classes são necessárias')
    train,test=next(StratifiedGroupKFold(n_splits=N_SPLITS, shuffle=True, random_state=SEED).split(np.zeros(len(y)), y, groups))
    assert len(train)+len(test)==len(y)
    assert len(np.intersect1d(train,test))==0
    assert not set(groups[train]) & set(groups[test])
    assert set(y[train])==set(y[test])=={0,1}, 'Partição sem as duas classes'
    return train,test
