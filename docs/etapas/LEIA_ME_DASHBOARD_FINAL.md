> Registro histórico da etapa. Os comandos são executados na raiz do repositório; os pacotes incrementais e dados privados não fazem parte desta distribuição.

# LinkShield BR — dashboard final (v1.2)

Atualização incremental da aplicação existente; extrair na raiz do projeto, substituindo `app.py`, `src/predicao.py` e `.gitignore`. Se o `.gitignore` local tiver regras próprias posteriores à versão enviada, mesclar as novas regras em vez de sobrescrever. Nenhuma modificação dos modelos V1, extrator ou extensão. Os modelos V2 são os artefatos congelados recebidos; não há treinamento nesta etapa.

## Execução local (PowerShell)

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_predicao_v2_dashboard.py -v
.\.venv\Scripts\python.exe -m streamlit run app.py
```

## Conferência visual

- Visão geral: 12 métodos, comparação externa da acurácia balanceada.
- Modelagem: abas V1 e V2; resultados OOF por abordagem e origem.
- Resultados: seletor de teste original ou reserva externa; métricas, matriz, curvas e comparação pareada.
- Interpretabilidade: auditoria univariada de atributos, erros segmentados finais, importância histórica V1.
- Analisador: XGBoost V2 pré-selecionado como opção inicial; todos os 12 métodos disponíveis. Testar `https://www.gov.br/pt-br/servicos` com LightGBM V1 e XGBoost V2, além de `https://example.test` (exemplo sintético sem rótulo real).
- Análise em lote: usar CSV de exemplos sintéticos; exportação sem URLs. Não usar credenciais ou URLs privadas.

O Random Forest V2 apresentou a maior acurácia balanceada observada na reserva externa (70,275%), não substitui retrospectivamente o XGBoost V2 selecionado por OOF. Nenhum modelo atingiu as metas de recall e FPR no teste externo; a aplicação é um protótipo acadêmico. Os rótulos institucionais são presumidos, os escores não calibrados. O teste UCI já era conhecido na V1; a reserva externa ficou preservada até o teste final.

## Publicação futura

Use Python 3.13 e `requirements.txt` na raiz, `packages.txt` para Node.js. Antes de publicar, conferir `git status` e arquivos já rastreados: `.gitignore` não remove arquivos anteriormente adicionados ao Git. Nunca publicar bases externas privadas, CSV bruto PhishTank ou predições individuais. Os arquivos do diretório `results/publico/final/` deste pacote são agregados. Verificar as licenças antes da entrega definitiva. Não foram criados links de implantação nesta etapa.

## Verificação local do pacote

Hashes dos cinco modelos V2, identidade do extrator e fingerprint confrontados com o treinamento e a avaliação. Quatro testes novos (incluindo todos os 12 métodos), nove testes históricos e compilação sintática aprovados no ambiente de preparação (Python 3.13.5, NumPy 2.3.5; demais bibliotecas principais coincidentes). Streamlit não está instalado neste ambiente; renderização e interação visual devem ser conferidas no ambiente do projeto. Não foram reavaliadas as bases privadas.
