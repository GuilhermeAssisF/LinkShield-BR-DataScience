"""Fase 06.2C: última rodada de treino, sem usar os testes para ajuste."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import time
import zipfile

import joblib
import numpy as np
import pandas as pd
from src.auditoria_v2 import (DOMAIN_FEATURES, NEW_SHA, verify, original_dev,
                              external_frame, vectors)
from src.ampliacao_v2 import DIAG_SHA, SEAL_SHA
from src.validacao_externa import PRIV, ROOT, check_contract, segmento, sha, utc
from src.features import FEATURE_NAMES
from src.treinamento import BASE, MODELOS, make_model, probability, build_folds, versions, canonical, atomic_json
from src.avaliacao import metricas_binarias

CONFIGS = {
    'A_dominio14': (DOMAIN_FEATURES, False),
    'B_completo43': (FEATURE_NAMES, False),
    'C_completo43_ponderado': (FEATURE_NAMES, True),
}
SOURCES = ('uci', 'externo')
N_FOLDS = 3
TARGET_RECALL = .90
TARGET_FPR = .05


def sample_weights(y, groups, sources):
    """Massa igual por origem/classe, depois por grupo; média global igual a 1."""
    d = pd.DataFrame({'y': y, 'g': groups, 's': sources})
    cell = d.groupby(['s', 'y'])
    if cell.ngroups != 4:
        raise ValueError('Ponderação requer duas classes nas duas origens')
    n_groups = cell.g.transform('nunique').to_numpy(float)
    n_rows = d.groupby(['s', 'y', 'g']).g.transform('size').to_numpy(float)
    w = 1 / (n_groups * n_rows)
    return w / w.mean()


def source_folds(y, groups, sources):
    if set(sources) != set(SOURCES):
        raise ValueError('Origens inválidas')
    parts = []
    for source in SOURCES:
        ix = np.flatnonzero(sources == source)
        parts.append([(ix[tr], ix[va]) for tr, va in build_folds(y[ix], groups[ix], N_FOLDS)])
    folds = []
    coverage = np.zeros(len(y), dtype=int)
    for pair in zip(*parts):
        tr = np.concatenate([p[0] for p in pair]); va = np.concatenate([p[1] for p in pair])
        if set(groups[tr]) & set(groups[va]) or len(tr) + len(va) != len(y):
            raise ValueError('Vazamento de domínio na validação cruzada')
        coverage[va] += 1
        folds.append((tr, va))
    if not np.all(coverage == 1):
        raise ValueError('Cobertura OOF inválida')
    return folds


def fit_model(name, cols, weighted, x, y, groups, sources, threads):
    m = make_model(name, BASE[name], threads)
    kwargs = {}
    if weighted:
        w = sample_weights(y, groups, sources)
        kwargs['clf__sample_weight'] = w
        if name == 'logistic_regression':
            kwargs['scale__sample_weight'] = w
    m.fit(x.loc[:, cols], y, **kwargs)
    return m


def metrics(y, p, threshold):
    m = metricas_binarias(y, (p >= threshold).astype(int), p)
    m['acuracia_balanceada'] = (m['recall'] + m['especificidade']) / 2
    return m


def select_threshold(y, p, sources):
    """Limiar OOF comum. Meta em AMBAS as origens; fallback maximin BA."""
    if not np.isfinite(p).all() or np.any((p < 0) | (p > 1)):
        raise ValueError('Escores inválidos')
    # Inclui extremos: zero e um valor imediatamente superior ao maior escore.
    thresholds = np.unique(np.r_[0., p, np.nextafter(p.max(), np.inf)])
    rec, fpr, ba = [], [], []
    for source in SOURCES:
        pos = np.sort(p[(sources == source) & (y == 1)])
        neg = np.sort(p[(sources == source) & (y == 0)])
        if not len(pos) or not len(neg):
            raise ValueError('Classe ausente na origem')
        r = (len(pos) - np.searchsorted(pos, thresholds, side='left')) / len(pos)
        f = (len(neg) - np.searchsorted(neg, thresholds, side='left')) / len(neg)
        rec.append(r); fpr.append(f); ba.append((r + 1 - f) / 2)
    eligible = np.logical_and.reduce([r >= TARGET_RECALL for r in rec] + [f <= TARGET_FPR for f in fpr])
    worst = np.minimum(*ba); avg = np.mean(ba, axis=0)
    # Ordem primária: restrições, pior BA, BA média, menor pior FPR, limiar maior.
    ix = np.lexsort((thresholds, -np.maximum(*fpr), avg, worst, eligible.astype(int)))[-1]
    t = float(thresholds[ix]); by = {s: metrics(y[sources == s], p[sources == s], t) for s in SOURCES}
    return t, bool(eligible[ix]), by


def ranking(row):
    u, e = (row['metricas_oof'][s] for s in SOURCES)
    return (int(row['metas_oof_atendidas']), min(u['acuracia_balanceada'], e['acuracia_balanceada']),
            (u['acuracia_balanceada'] + e['acuracia_balanceada']) / 2,
            min(u['roc_auc'], e['roc_auc']), -max(u['fpr'], e['fpr']), -len(row['features']))


def atomic_npz(path, p, va):
    tmp = path.with_suffix('.tmp')
    with tmp.open('wb') as f:
        np.savez_compressed(f, p=p, va=va, digest=hashlib.sha256(p.tobytes()+va.tobytes()).hexdigest())
    os.replace(tmp, path)


def cached_scores(path, va):
    try:
        with np.load(path, allow_pickle=False) as d:
            p, ix, digest = d['p'], d['va'], str(d['digest'].item())
        if (np.array_equal(ix, va) and p.shape == va.shape and np.isfinite(p).all()
                and np.all((p >= 0) & (p <= 1)) and digest == hashlib.sha256(p.tobytes()+ix.tobytes()).hexdigest()):
            return p
    except (OSError, ValueError, KeyError, EOFError, zipfile.BadZipFile):
        pass
    return None


def train(x, y, groups, sources, out, identity, threads=2):
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    if (out/'resumo_etapa_062c.json').exists():
        raise ValueError('Treinamento já congelado; não sobrescreva esta execução')
    y, groups, sources = np.asarray(y), np.asarray(groups), np.asarray(sources)
    if len(x) != len(y) or len(y) != len(groups) or len(groups) != len(sources) or not np.isfinite(x.to_numpy()).all():
        raise ValueError('Dados desalinhados ou inválidos')
    folds = source_folds(y, groups, sources)
    hashes = hashlib.sha256()
    for obj in (x, pd.Series(y), pd.Series(groups), pd.Series(sources)):
        hashes.update(pd.util.hash_pandas_object(obj, index=True).to_numpy().tobytes())
    descriptor = {'identity': identity, 'data_hash': hashes.hexdigest(), 'versions': versions(),
                  'configs': CONFIGS, 'params': BASE, 'threads': threads, 'n_folds': N_FOLDS,
                  'seed': 42, 'targets': [TARGET_RECALL, TARGET_FPR],
                  'code': {name: sha(ROOT/'src'/name) for name in ('treinamento_v2.py','treinamento.py','avaliacao.py','dataset_split.py','features.py','auditoria_v2.py')},
                  'fold_hashes': [hashlib.sha256(va.tobytes()).hexdigest() for _, va in folds]}
    fingerprint = hashlib.sha256(canonical(descriptor).encode()).hexdigest()
    cache = out/'checkpoints_privado'/fingerprint; cache.mkdir(parents=True, exist_ok=True)
    atomic_json(cache/'manifest.json', descriptor)
    rows = []; fold_rows = []; selected = {}; trained = hits = 0
    models = out/'models_v2'; models.mkdir(exist_ok=True)
    for name in MODELOS:
        candidates = []
        for config, (cols, weighted) in CONFIGS.items():
            p = np.full(len(y), np.nan)
            for j, (tr, va) in enumerate(folds, 1):
                cp = cache/f'{name}_{config}_{j}.npz'; v = cached_scores(cp, va)
                if v is None:
                    m = fit_model(name, cols, weighted, x.iloc[tr], y[tr], groups[tr], sources[tr], threads)
                    v = probability(m, x.iloc[va].loc[:, cols]); atomic_npz(cp, v, va); trained += 1
                    del m
                else:
                    hits += 1
                p[va] = v
                print(f'{name} | {config} | fold {j}/{N_FOLDS} ({trained+hits}/45)', flush=True)
                # Métricas de fold com limiar fixo de referência, sem seleção no fold.
                for s in SOURCES:
                    z = sources[va] == s
                    fold_rows.append({'modelo': name, 'configuracao': config, 'fold': j, 'origem': s,
                                      'limiar': .5, **metrics(y[va][z], v[z], .5)})
            t, feasible, by = select_threshold(y, p, sources)
            row = {'modelo': name, 'configuracao': config, 'features': list(cols), 'ponderado': weighted,
                   'parametros': BASE[name], 'limiar': t, 'metas_oof_atendidas': feasible, 'metricas_oof': by}
            candidates.append(row); rows.append(row)
            print(f'  BA OOF UCI={by["uci"]["acuracia_balanceada"]:.4f} externa={by["externo"]["acuracia_balanceada"]:.4f}; FPR externa={by["externo"]["fpr"]:.4f}', flush=True)
        best = max(candidates, key=ranking)
        m = fit_model(name, best['features'], best['ponderado'], x, y, groups, sources, threads)
        file = models/f'{name}.joblib'; temp = file.with_suffix('.tmp')
        joblib.dump(m, temp, compress=3); os.replace(temp, file)
        selected[name] = {**best, 'arquivo': file.name, 'sha256': sha(file), 'bytes': file.stat().st_size}
        print(f'  Selecionado: {name} / {best["configuracao"]}', flush=True)
    champion = max(selected, key=lambda name: ranking(selected[name]))
    flat = [{**{k:r[k] for k in ('modelo','configuracao','ponderado','limiar','metas_oof_atendidas')},
             'atributos': len(r['features']), 'origem': s, **m} for r in rows for s,m in r['metricas_oof'].items()]
    pd.DataFrame(flat).to_csv(out/'configuracoes_v2_oof.csv', index=False)
    pd.DataFrame(fold_rows).to_csv(out/'folds_v2.csv', index=False)
    meta = {'fingerprint': fingerprint, 'classe_positiva': 1, 'versions': versions(), 'identidade': identity,
            'campeao_provisorio': champion, 'modelos': selected,
            'hibrido_v2': {'status': 'não treinado nesta rodada; híbrido V1 preservado como referência'}}
    atomic_json(models/'metadata.json', meta)
    summary = {'fase': '06.2c_treinamento_final_v2', 'execucao_utc': utc(), 'fingerprint': fingerprint,
               'identidade': identity, 'versoes': versions(), 'n_desenvolvimento': len(y), 'n_folds': N_FOLDS,
               'configuracoes': len(rows), 'folds_avaliados': trained+hits, 'folds_treinados': trained,
               'folds_recuperados': hits, 'campeao_provisorio': champion, 'modelos': selected,
               'criterio': 'Metas recall>=0.90 e FPR<=0.05 em ambas as origens; maximizar menor BA, depois BA média; fallback mesma ordem sem metas. Seleção por OOF de desenvolvimento, não avaliação independente.',
               'teste_original_classificado': False, 'reserva_externa_classificada': False,
               'limitacoes': ['Amostra externa institucional proxy e somente 6 legítimas parametrizadas; viés de origem possível.', 'Parâmetros dos estimadores fixos (BASE fase05); sem nova busca extensa.', 'Métricas OOF usadas para seleção e ajuste de limiar, não estimativa independente.', 'Escores não calibrados.']}
    # Pacotes contêm apenas métricas agregadas e artefatos numéricos, sem URLs ou OOF individuais.
    atomic_json(out/'resumo_etapa_062c_preparacao.json', summary)
    public_names = ['configuracoes_v2_oof.csv','folds_v2.csv','resumo_etapa_062c.json']
    for archive, include_models in [('resultados_fase062c_publicos.zip',False),('modelos_fase062c_v2.zip',True)]:
        tmp = out/(archive+'.tmp')
        with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED) as z:
            for n in public_names:
                z.write(out/('resumo_etapa_062c_preparacao.json' if n.startswith('resumo_') else n), n)
            if include_models:
                for n in ['metadata.json']+[selected[k]['arquivo'] for k in MODELOS]:
                    z.write(models/n, 'models_v2/'+n)
        os.replace(tmp, out/archive)
    os.replace(out/'resumo_etapa_062c_preparacao.json', out/'resumo_etapa_062c.json')
    return summary


def main():
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('--threads', type=int, default=2, choices=range(1,9)); args = p.parse_args()
    check_contract(); base = PRIV/'lote02'; amp = PRIV/'fase062/ampliacao01'
    approved = json.loads((ROOT/'heuristica/particao_aprovada.json').read_text(encoding='utf-8'))
    verify(ROOT/'src/features.py', approved['sha256_extrator_python']); verify(base/'teste_selado_privado.zip', SEAL_SHA)
    out = PRIV/'fase062/treinamento01'
    if (out/'resumo_etapa_062c.json').exists(): raise ValueError('Treinamento já congelado; resultados em treinamento01')
    diag = external_frame(base/'diagnostico_privado.csv', DIAG_SHA, 3598, 3000)
    new = external_frame(amp/'legitimas_desenvolvimento_privado.csv', NEW_SHA, 928, 0)
    if set(diag.grupo_dominio) & set(new.grupo_dominio): raise ValueError('Sobreposição entre bases externas')
    print('Reconstruindo partição UCI aprovada...', flush=True)
    orig, digest, all_groups = original_dev(PRIV/'phiusiil_original.zip', approved)
    ext = pd.concat([diag,new], ignore_index=True)
    if set(ext.grupo_dominio) & all_groups: raise ValueError('Sobreposição UCI / externo')
    # A ampliação e o diagnóstico têm hashes previamente aprovados; a reserva é apenas conferida por hash.
    d = pd.concat([orig.assign(origem='uci'),ext.assign(origem='externo')],ignore_index=True)
    if len(d)!=192822 or d.URL.duplicated().any(): raise ValueError('Desenvolvimento divergente')
    print(f'Extraindo {len(FEATURE_NAMES)} atributos em {len(d)} URLs de desenvolvimento...', flush=True)
    x = vectors(d)
    identity = {'sha256_particao_uci': digest, 'sha256_diagnostico': DIAG_SHA, 'sha256_ampliacao': NEW_SHA,
                'sha256_reserva': SEAL_SHA, 'sha256_extrator': approved['sha256_extrator_python'],
                'n_uci':len(orig), 'n_externo':len(ext)}
    summary = train(x, d.target_phishing.to_numpy(int), d.grupo_dominio.to_numpy(), d.origem.to_numpy(), out, identity, args.threads)
    print('Campeão provisório:', summary['campeao_provisorio'], '\nResultados:',out, flush=True)


if __name__ == '__main__':
    try: main()
    except (ValueError, OSError, KeyError, AssertionError, zipfile.BadZipFile) as e:
        raise SystemExit(f'Treinamento interrompido: {type(e).__name__}: {e}') from None
