"""Métricas de classificação binária: 1=phishing; escores maiores indicam risco."""
import numpy as np
from sklearn.metrics import (confusion_matrix, accuracy_score, precision_score, recall_score,
 f1_score, roc_auc_score, average_precision_score, roc_curve, precision_recall_curve, auc)


def metricas_binarias(y, pred, score):
    y,pred,score=map(np.asarray,(y,pred,score))
    if not (len(y)==len(pred)==len(score) and len(y)>0 and set(np.unique(y))=={0,1} and set(np.unique(pred))<={0,1} and np.isfinite(score).all()):
        raise ValueError('Vetores inválidos ou sem ambas as classes reais')
    vn,fp,fn,vp=map(int,confusion_matrix(y,pred,labels=[0,1]).ravel())
    p,r,_=precision_recall_curve(y,score)
    return {'n':len(y),'vn':vn,'fp':fp,'fn':fn,'vp':vp,
      'acuracia':float(accuracy_score(y,pred)), 'precisao':float(precision_score(y,pred,zero_division=0)),
      'recall':float(recall_score(y,pred)), 'f1':float(f1_score(y,pred,zero_division=0)),
      'especificidade':vn/(vn+fp),'fpr':fp/(vn+fp),'fnr':fn/(fn+vp),
      'roc_auc':float(roc_auc_score(y,score)), 'pr_auc_trapezoidal':float(auc(r,p)),
      'average_precision':float(average_precision_score(y,score))}


def curvas(y,score):
    fpr,tpr,lim=roc_curve(y,score,drop_intermediate=False)
    p,r,lp=precision_recall_curve(y,score)
    return {'roc':(fpr,tpr,lim),'pr':(r,p,np.r_[lp,np.nan])}
