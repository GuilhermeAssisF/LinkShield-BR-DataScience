"""Ponte offline Python/Node; não registra URLs nem evidências textuais."""
import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
import pandas as pd


def verificar_motor(root):
    root = Path(root)
    origem = json.loads((root/'heuristica/origem.json').read_text(encoding='utf-8'))
    hashes = origem['arquivos_sha256']
    for nome, esperado in hashes.items():
        real = hashlib.sha256((root/'heuristica/original'/nome).read_bytes()).hexdigest()
        if real != esperado:
            raise ValueError(f'Motor original divergente: {nome}')
    return hashes


def avaliar_lote(meta, root, timeout=900):
    """Recebe DataFrame com índice id_linha e URL; preserva todas as linhas."""
    root = Path(root).resolve()
    verificar_motor(root)
    node = shutil.which('node')
    if not node:
        raise RuntimeError('Node.js não encontrado; instale antes de continuar.')
    if not meta.index.is_unique or len(meta)==0:
        raise ValueError('Lote vazio ou identificadores duplicados')
    with tempfile.TemporaryDirectory() as td:
        inp, out = Path(td)/'in.jsonl', Path(td)/'out.jsonl'
        with inp.open('w', encoding='utf-8', newline='\n') as f:
            for i,u in meta.URL.items():
                f.write(json.dumps({'id_linha':int(i),'url':str(u)}, ensure_ascii=True)+'\n')
        t = time.perf_counter()
        with inp.open('rb') as f, out.open('wb') as g:
            proc = subprocess.run([node,str(root/'heuristica/adapter.js')], stdin=f,stdout=g,stderr=subprocess.PIPE,timeout=timeout)
        wall = time.perf_counter()-t
        if proc.returncode:
            raise RuntimeError(f'Falha do processo Node (código {proc.returncode}); nenhum resultado validado.')
        with out.open(encoding='utf-8') as f:
            rows = [json.loads(line) for line in f]
    ids = [int(i) for i in meta.index]
    if [r.get('id_linha') for r in rows] != ids:
        raise RuntimeError('Resposta incompleta, fora de ordem ou com identificadores divergentes')
    for r in rows:
        if r['status'] not in ('ok','invalida_motor','erro_motor'):
            raise ValueError('Status desconhecido')
        if r['status']=='ok':
            s = r['pontuacao']
            if not isinstance(s,int) or not 0<=s<=100 or r['predicao']!=int(s>=25) or r['nivel']!=('alto' if s>=50 else 'atencao' if s>=25 else 'baixo'):
                raise ValueError('Resposta inconsistente')
        elif 'predicao' in r or 'pontuacao' in r:
            raise ValueError('Falha não pode ser classificada')
    df = pd.DataFrame(rows).set_index('id_linha')
    return df, {'tempo_lote_s':wall,'tempo_lote_ms_por_url':wall*1000/len(meta),'node':subprocess.check_output([node,'--version'],text=True).strip()}
