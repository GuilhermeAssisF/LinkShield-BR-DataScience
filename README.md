# LinkShield BR | Intelligence

**Análise comparativa de métodos heurísticos e Machine Learning na detecção de phishing**

Projeto acadêmico de Ciência de Dados — IFSULDEMINAS, Campus Machado.  
Docente: Prof. Dr. Emerson A. Carvalho.  
Equipe: Esaú Paiva, Gabriel Marcelini, Guilherme Assis e Pierre Cauê.

O projeto investiga a classificação de URLs por características lexicais e compara a heurística local do LinkShield BR com cinco algoritmos em duas versões de treinamento. O produto demonstrável é o Streamlit: exploração, limpeza, transformações, modelagem, resultados, interpretabilidade e análise individual/em lote de URLs.

## Resultados em destaque

| Indicador | Valor |
|---|---:|
| URLs PhiUSIIL após limpeza | 235.370 |
| Atributos lexicais expandidos | 43 |
| Registros de desenvolvimento V2 | 192.822 |
| Teste PhiUSIIL | 47.074 |
| Reserva externa | 2.400 |
| Métodos avaliados | 12 |
| Modelos ML | 10 |

A V1 apresentou alto desempenho no PhiUSIIL, mas baixa generalização externa. A V2 incorporou dados externos e ponderação por origem, classe e domínio. Na mesma reserva externa, os cinco algoritmos melhoraram a acurácia balanceada, com redução de falsos positivos e perda de recall. XGBoost V2 foi pré-selecionado no desenvolvimento; Random Forest V2 teve a maior acurácia balanceada observada na reserva (70,28%), sem nova seleção pelo teste.

| Modelo | Acurácia balanceada externa V1 | V2 |
|---|---:|---:|
| Regressão Logística | 48,85% | 60,35% |
| Árvore de Decisão | 49,08% | 64,00% |
| Random Forest | 49,15% | 70,28% |
| XGBoost | 49,18% | 62,35% |
| LightGBM | 49,15% | 66,60% |

## Executar localmente

Pré-requisitos: Python 3.13, Node.js no PATH e Git (para clonar). No PowerShell, a partir da raiz:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

No Linux/macOS, use `python3.13 -m venv .venv` e `.venv/bin/python` nos comandos de instalação e execução.

A aplicação usa modelos e resultados já congelados. Não precisa baixar bases ou treinar modelos para funcionar. O deploy utiliza `app.py`, `requirements.txt` e `packages.txt` (Node.js e libgomp1); selecionar Python 3.13 no Streamlit Community Cloud. Link público a inserir após a publicação.

## Estrutura

```text
app.py             Aplicação Streamlit
.streamlit/        Tema
assets/            Ícone e licença de origem
src/               Extratores e pipelines científicos
heuristica/        Motor original e adaptador offline
extension/         Extrator JS para testes de paridade (não é extensão instalável)
models/            Modelos V1 e metadados
models_v2/         Modelos V2 e metadados
results/publico/   Agregados científicos V1 e finais
notebooks/         Notebooks principais (saídas limpas)
docs/              Metodologia, reprodução, licenças e etapas
data/              Instruções sobre bases locais
tests/             Testes automatizados
```

## Documentação e reprodução

- [Reprodução dos experimentos](docs/REPRODUCAO.md)
- [Dicionário de atributos](docs/dicionario_atributos.md)
- [Modelagem V1](docs/metodologia_modelagem.md)
- [Validação externa](docs/metodologia_validacao_externa.md)
- [Avaliação final](docs/etapas/LEIA_ME_FASE062D.md)
- [Licenças, fontes e disponibilidade de dados](docs/LICENCAS.md)
- [Notebook principal](notebooks/Trabalho_Final_LinkShield_BR.ipynb)
- [Notebook de resultados externos](notebooks/Validacao_Externa_LinkShield_BR.ipynb)

## Limitações e uso responsável

Protótipo acadêmico: não comprova segurança ou fraude. Os escores não são probabilidades calibradas. Rótulos legítimos externos são presumidos a partir de fontes institucionais; a reserva externa não representa toda a internet. Nenhum modelo atingiu simultaneamente as metas de recall e falsos positivos no teste externo. A inferência é textual, sem abrir destinos. Não envie URLs com tokens, senhas ou dados pessoais; no Streamlit hospedado, a entrada é processada no servidor. Não houve integração dos modelos na extensão original.
