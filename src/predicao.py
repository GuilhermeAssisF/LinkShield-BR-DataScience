"""Inferência offline; carrega apenas artefatos locais confiáveis e conferidos."""
import hashlib
import json
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
from src.features import FEATURE_NAMES, extract_features
from src.heuristica import avaliar_lote

NOMES = {"heuristica":"Heurística original", "logistic_regression":"Regressão Logística",
"decision_tree":"Árvore de Decisão", "random_forest":"Random Forest", "xgboost":"XGBoost",
"lightgbm":"LightGBM", "hibrido_exploratorio":"Híbrido experimental"}
NOMES_ANALISE = {**NOMES, **{f"v2:{n}": f"{NOMES[n]} — V2" for n in ("logistic_regression", "decision_tree", "random_forest", "xgboost", "lightgbm")}}
for _n in ("logistic_regression", "decision_tree", "random_forest", "xgboost", "lightgbm"):
    NOMES_ANALISE[_n] = f"{NOMES[_n]} — V1"
MAX_URL = 10000
MAX_LOTE = 1000

def carregar_metadados(root):
    root=Path(root)
    m=json.loads((root/"models/metadata.json").read_text(encoding="utf-8"))
    a=json.loads((root/"results/publico/resumo_etapa_05.json").read_text(encoding="utf-8"))
    if m["fingerprint"]!=a["fingerprint"] or m["classe_positiva"]!=1 or m["modelos"]!=a["modelos"]:
        raise ValueError("Metadados divergentes da fase aprovada.")
    if hashlib.sha256((root/"src/features.py").read_bytes()).hexdigest()!=a["identidade"]["sha256_extrator_python"]:
        raise ValueError("Extrator divergente.")
    if hashlib.sha256((root/"src/feature_schema.json").read_bytes()).hexdigest()!=a["identidade"]["sha256_schema"]:
        raise ValueError("Contrato divergente.")
    return m

def carregar_modelo(root, nome):
    root=Path(root)
    if nome.startswith("v2:"):
        nome = nome.split(":", 1)[1]
        meta = json.loads((root/"models_v2/metadata.json").read_text(encoding="utf-8"))
        treino = json.loads((root/"results/publico/final/resumo_etapa_062c.json").read_text(encoding="utf-8"))
        final = json.loads((root/"results/publico/final/resumo_etapa_062d.json").read_text(encoding="utf-8"))
        if (meta["fingerprint"] != treino["fingerprint"] or meta["fingerprint"] != final["fingerprint_v2"]
            or meta["classe_positiva"] != 1 or meta["modelos"] != treino["modelos"]
            or meta["identidade"] != final["identidade"] or meta["identidade"] != treino["identidade"]):
            raise ValueError("Metadados V2 divergentes.")
        if hashlib.sha256((root/"src/features.py").read_bytes()).hexdigest() != meta["identidade"]["sha256_extrator"]:
            raise ValueError("Extrator V2 divergente.")
        info = meta["modelos"][nome]
        p = root/"models_v2"/info["arquivo"]
    else:
        info=carregar_metadados(root)["modelos"][nome]
        p=root/"models"/info["arquivo"]
    if hashlib.sha256(p.read_bytes()).hexdigest()!=info["sha256"]:
        raise ValueError("Modelo com hash divergente.")
    if not set(info["features"]).issubset(FEATURE_NAMES):
        raise ValueError("Características incompatíveis.")
    modelo=joblib.load(p)
    if list(modelo.classes_)!=[0,1]:
        raise ValueError("Ordem de classes incompatível.")
    return modelo,info

def preparar(urls):
    if not 1<=len(urls)<=MAX_LOTE:
        raise ValueError("Quantidade de linhas fora do limite.")
    attrs={}
    erros={}
    for i,u in enumerate(urls):
        try:
            if not isinstance(u,str) or len(u)>MAX_URL:
                raise ValueError("Entrada inválida")
            attrs[i]=extract_features(u)
        except (ValueError,TypeError,OverflowError):
            erros[i]="URL fora do contrato HTTP(S)"
    return pd.DataFrame.from_dict(attrs,orient="index",columns=FEATURE_NAMES),erros

def predizer(root, urls, metodo, carregador=None):
    root=Path(root)
    if metodo not in NOMES_ANALISE: raise ValueError("Método desconhecido.")
    attrs,erros=preparar(urls)
    saida=pd.DataFrame({"linha":range(1,len(urls)+1),"status":"indeterminado",
        "escore":np.nan,"limiar":np.nan,"classificacao":"Indeterminada","motivo":""})
    for i,e in erros.items(): saida.loc[i,"motivo"]=e
    if attrs.empty: return saida,attrs
    idx=attrs.index
    if metodo!="heuristica":
        nome="lightgbm" if metodo=="hibrido_exploratorio" else metodo
        model,info=(carregador or (lambda n:carregar_modelo(root,n)))(nome)
        scores=pd.Series(model.predict_proba(attrs[info["features"]])[:,1],index=idx)
        limiar=float(info["limiar"])
    if metodo in ("heuristica","hibrido_exploratorio"):
        try:
            h,_=avaliar_lote(pd.DataFrame({"URL":[urls[i] for i in idx]},index=idx),root,timeout=120)
        except Exception:
            saida.loc[idx,"motivo"]="Motor heurístico indisponível ou falha de execução"
            return saida,attrs
        falhas=h.index[h.status!="ok"]
        saida.loc[falhas,"motivo"]="Motor heurístico não classificou a entrada"
        idx=h.index[h.status=="ok"]
        if metodo=="heuristica":
            scores=h.loc[idx,"pontuacao"].astype(float)
            limiar=25.0
        else:
            config=json.loads((root/"results/publico/resumo_etapa_06.json").read_text(encoding="utf-8"))["hibrido"]
            scores=config["peso_ml"]*scores.loc[idx]+config["peso_heuristica"]*h.loc[idx,"pontuacao"]/100
            limiar=float(config["limiar"])
    scores=scores.loc[idx]
    idx=scores.index[np.isfinite(scores)]
    saida.loc[idx,"status"]="ok"
    saida.loc[idx,"escore"]=scores.loc[idx]
    saida.loc[idx,"limiar"]=limiar
    saida.loc[idx,"classificacao"]=np.where(scores.loc[idx]>=limiar,"Phishing","Legítima")
    return saida,attrs

def csv_seguro(df):
    # As exportações não contêm URLs: apenas número da linha e resultado.
    return df.to_csv(index=False).encode("utf-8-sig")
