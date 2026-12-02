# Reprodução dos experimentos

Execute os comandos a partir da raiz, com Python 3.13, Node.js e as dependências de `requirements.txt`. As versões e hashes dos artefatos aprovados constam dos manifestos em `results/publico/` e `results/publico/final/`.

## V1 (PhiUSIIL)

O notebook `notebooks/Trabalho_Final_LinkShield_BR.ipynb` contém exploração, limpeza, engenharia, divisão, treinamento/avaliação e referências aos artefatos privados. A fase 06 usa o pacote privado da fase 05 produzido pela equipe. O notebook não é necessário para abrir o Streamlit. Para Colab, disponibilize a árvore do código (por exemplo, clone o repositório e use sua raiz como diretório de trabalho) antes da célula de importação; a alternativa histórica `fase06_colab.zip` não é distribuída. As saídas foram removidas nesta edição pública; a reexecução pode mostrar URLs brutas, portanto não publique novamente as saídas sem revisão.

## Etapas externas e V2

Os arquivos privados continuam na árvore original `data/externa_privado/`. Para reprodução exata, use os snapshots e partições originais, sem alterar os hashes. Consulte [instruções históricas](etapas/LEIA_ME_FASE061.md), [coleta por sitemaps](etapas/LEIA_ME_SITEMAPS.md), [ampliação](etapas/LEIA_ME_FASE062A.md), [auditoria](etapas/LEIA_ME_FASE062B.md), [treinamento](etapas/LEIA_ME_FASE062C.md) e [avaliação final](etapas/LEIA_ME_FASE062D.md). Os comandos e pacotes históricos são registros do desenvolvimento; não execute novamente a seleção sobre os conjuntos de teste finais.

O notebook `notebooks/Validacao_Externa_LinkShield_BR.ipynb` pode ser aberto com os agregados públicos, sem dados privados. Os resultados das duas versões e os limites de aplicação estão também no Streamlit.

## Verificação

```powershell
.\.venv\Scripts\python.exe -m pytest -q
$env:PYTHON = (Resolve-Path ".\.venv\Scripts\python.exe").Path
node tests/test_features_parity.js
```

Use `git status` e `git diff --cached --name-only` antes de cada publicação. A `.gitattributes` impede normalização de quebras de linha, pois extratores, metadados e motor original têm hashes congelados. Não regrave esses arquivos em editores que mudem seus bytes.

Não publique `.venv`, credenciais, dados brutos, checkpoints, predições individuais ou snapshots externos. O relatório final e o link de implantação podem ser adicionados após a entrega.
