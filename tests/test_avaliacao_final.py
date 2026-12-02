import json, zipfile, hashlib
from pathlib import Path
import numpy as np
import pandas as pd
import pytest
import joblib
from src.features import FEATURE_NAMES, SCHEMA, extract_features
from src.treinamento import MODELOS, make_model, probability, threshold, versions
from src.avaliacao import metricas_binarias
from src.avaliacao_final import carregar_fase05, avaliar_final, validar_oof
from src.heuristica import avaliar_lote

ROOT=Path(__file__).resolve().parents[1]

@pytest.fixture
def artefatos(tmp_path):
    # Domínios .test reservados, dados exclusivamente sintéticos.
    urls=[f'https://site{i}.test'+('/path?id=987' if i%2 else '') for i in range(80)]
    X=pd.DataFrame([extract_features(u) for u in urls],columns=FEATURE_NAMES,index=pd.Index(range(80),name='id_linha')).astype({f['name']:f['dtype'] for f in SCHEMA['features']})
    meta=pd.DataFrame({'URL':urls,'target_phishing':np.arange(80)%2,'grupo_dominio':[f'site{i}.test' for i in range(80)]},index=X.index)
    dev=meta.iloc[:60]; teste=meta.iloc[60:]; y=dev.target_phishing
    p=tmp_path/'original'; (p/'models').mkdir(parents=True)
    resumo={'identidade':{'teste':'sintetico'},'fingerprint':'sintetico','versoes':versions(),'modelos':{},'campeao_provisorio':'lightgbm','teste_usado_na_selecao':False}
    oof=pd.DataFrame({'target_phishing':y},index=dev.index)
    for nome in MODELOS:
        params={'n_estimators':3} if nome in ['random_forest','xgboost','lightgbm'] else {}
        m=make_model(nome,params,threads=1); m.fit(X.loc[dev.index],y)
        # Simula escores de validação para testar contrato, não é um experimento CV.
        score=probability(m,X.loc[dev.index]); lim,met=threshold(y,score); pred=(score>=lim).astype(int)
        path=p/'models'/f'{nome}.joblib'; joblib.dump(m,path)
        resumo['modelos'][nome]={'arquivo':path.name,'bytes':path.stat().st_size,'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'features':list(FEATURE_NAMES),'limiar':lim,'metricas_oof':metricas_binarias(y,pred,score)}
        oof[f'{nome}_score']=score; oof[f'{nome}_pred']=pred
    oof.to_csv(p/'oof_privado.csv')
    for nome in ['baseline_cv.csv','configuracoes_cv.csv','folds_cv.csv','modelos_selecionados_oof.csv']: (p/nome).write_text('modelo\nlightgbm\n')
    (p/'resumo_etapa_05.json').write_text(json.dumps(resumo))
    (p/'models/metadata.json').write_text(json.dumps({'fingerprint':resumo['fingerprint'],'versions':resumo['versoes'],'modelos':resumo['modelos'],'classe_positiva':1,'campeao_provisorio':'lightgbm'}))
    pacote=tmp_path/'artefatos.zip'
    with zipfile.ZipFile(pacote,'w') as z:
        for f in p.rglob('*'):
            if f.is_file(): z.write(f,f.relative_to(p))
    return X,dev,teste,resumo,pacote,oof


def test_recuperar_e_avaliar(tmp_path,artefatos,monkeypatch):
    X,dev,teste,resumo,pacote,oof=artefatos
    destino=tmp_path/'recuperado'
    assert carregar_fase05(pacote,destino,resumo,resumo['identidade'])==resumo
    heur,_=avaliar_lote(teste,ROOT); heur=heur.join(teste[['target_phishing']]); assert heur.status.eq('ok').all()
    r04={k:'sintetico' for k in ['sha256_dataset','sha256_particao','sha256_motor','sha256_adapter','total_teste','metricas_validas','limiares']}; r04.update(google_safe_browsing=False,contexto_formulario=False,tempos={})
    res=avaliar_final(X,dev,teste,heur,resumo,destino,ROOT,tmp_path/'saida',r04,r04,hibrido=True,n_lat=2,n_importancia=10)
    assert len(res['metricas'])==7 and all(r['n']==20 for r in res['metricas'])
    assert res['modelo_retreinado'] is False and res['hibrido']['exploratorio']
    assert not res['limiares_reajustados_no_teste']
    assert (tmp_path/'saida/publico/curvas_roc.csv').exists()
    assert (tmp_path/'saida/privado/predicoes_teste_privado.csv').exists()


def test_rejeita_identidade_e_oof(tmp_path,artefatos):
    _,dev,_,resumo,pacote,oof=artefatos
    with pytest.raises(ValueError,match='Identidade'):
        carregar_fase05(pacote,tmp_path/'bad',resumo,{})
    validar_oof(oof,dev,resumo)
    with pytest.raises(ValueError,match='OOF'):
        validar_oof(oof.iloc[::-1],dev,resumo)
    mod=oof.copy(); mod.iloc[0,mod.columns.get_loc('lightgbm_pred')]=1-int(mod.iloc[0]['lightgbm_pred'])
    with pytest.raises(ValueError,match='OOF'):
        validar_oof(mod,dev,resumo)


def test_rejeita_modelo_alterado(tmp_path,artefatos):
    _,_,_,resumo,pacote,_=artefatos
    bad=tmp_path/'alterado.zip'
    with zipfile.ZipFile(pacote) as zin, zipfile.ZipFile(bad,'w') as zout:
        for nome in zin.namelist():
            b=zin.read(nome); zout.writestr(nome,b+b'X' if nome=='models/lightgbm.joblib' else b)
    with pytest.raises(ValueError,match='Modelo divergente'):
        carregar_fase05(bad,tmp_path/'bad',resumo,resumo['identidade'])
