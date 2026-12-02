> Registro histórico da etapa. Os comandos são executados na raiz do repositório; os pacotes incrementais e dados privados não fazem parte desta distribuição.

# LinkShield BR — Fase 06.1: diagnóstico externo da V1

Esta atualização incremental não substitui o notebook cumulativo, app.py, modelos, limiares, extratores ou motor heurístico. A etapa investiga a mudança observada em URLs legítimas com caminhos internos, antes de qualquer V2.

## 1. Preparação no Windows (terminal PowerShell na raiz do projeto)

Extraia o ZIP na raiz do projeto. Pare o Streamlit com Ctrl+C se estiver usando o mesmo terminal. Use o ambiente virtual já criado na Fase 07:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
New-Item -ItemType Directory -Force data\externa_privado
```

O Node.js já instalado continua necessário. As dependências de ML são as de `requirements.txt`; não atualize os modelos ou bibliotecas indiscriminadamente. A fase exige Python 3.13 e idna 3.17; diferenças de revisão do Python e NumPy são registradas. Os resumos aprovados e os hashes dos modelos são verificados.

## 2. Obtenha os snapshots das fontes

- PhishTank: https://data.dev.phishtank.com/developer_info.php — baixe a base **online-valid.csv** (CSV de URLs verificadas e online; também é aceita a variante CSV compactada `.gz` ou `.bz2`). Salve em `data\externa_privado\online-valid.csv`, mantendo a extensão real se compactado. O acesso pode ser limitado ou exigir cadastro/chave; não faça tentativas repetidas e não cole nenhuma chave na conversa. NÃO abra endereços contidos na base. Caso não obtenha o CSV, informe apenas o erro da página de download.
- get.gov (recomendado para ampliar domínios inéditos): https://get.gov/about/data/ — baixe **All.gov domains (csv)**, salve como `data\externa_privado\current-full.csv`. É uma lista de domínios registrados, não uma lista de páginas comprovadamente seguras. Se não baixar, omita o argumento `--registry`.
- PhiUSIIL: se já tiver `phiusiil_original.zip` salvo da execução anterior, use `--uci "CAMINHO_DO_ZIP"`. Caso contrário o script tenta baixar a mesma versão da UCI; exige o hash aprovado. Se o acesso automático falhar, baixe a base no site https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset e indique o ZIP original. Não use um CSV modificado ou reconstruído como substituto.

O coletor legítimo consulta apenas o índice público do Common Crawl, não os destinos. A lista institucional está no código e não é uma lista de exceções dos classificadores. A amostra automática utiliza a primeira página de tamanho limitado por host de um índice recente, congelado na primeira execução, e opcionalmente até 40 domínios adicionais inéditos do registro .gov. Há limites de requisições e pausas; em caso de bloqueio, use a alternativa manual abaixo. Resultados de coleta são armazenados em cache privado. Não prometer 10 mil registros: a quantidade dependerá dos dados efetivamente encontrados após os filtros.

## 3. Coleta, filtros e separação externa

```powershell
.\.venv\Scripts\python.exe -m src.validacao_externa coletar --phishing data\externa_privado\online-valid.csv --registry data\externa_privado\current-full.csv
```

Se o PhishTank estiver compactado, ajuste o nome do arquivo. Se não tiver baixado a lista .gov, retire `--registry` e seu caminho. Se houver ZIP original local, acrescente `--uci "C:\caminho\phiusiil_original.zip"`.

A coleta utiliza registros observados a partir de 2025-01-01; exclui domínios de TODA a UCI e o grupo gov.br (caso que motivou o experimento), URLs inválidas, duplicatas e grupos mistos. Limita cada grupo a 100 URLs e aplica cotas máximas por segmento. Os rótulos legítimos automáticos são **presumidos** (host institucional + índice HTTP 200/HTML), não verdade absoluta. Nenhuma URL legítima é inventada. A exclusão de domínios e grupos mistos e a seleção de fontes podem introduzir novos vieses.

É exigido um mínimo operacional de 50 URLs e 5 grupos por classe no conjunto coletado, além de 20 URLs e 2 grupos por classe em cada partição. Isso permite executar o diagnóstico, mas não torna a amostra representativa. O conjunto é dividido por grupos de domínio, aproximadamente 60% diagnóstico e 40% reserva. As proporções reais podem variar. O manifesto registra as contagens, hashes e fontes. O script interrompe a execução se não houver base suficiente. Se precisar ampliar a coleta, use `--lote lote02` após preparar fontes adicionais. Para retomar uma coleta ainda não congelada, repita o comando com os mesmos argumentos.

### Alternativa se o Common Crawl estiver indisponível ou não alcançar diversidade suficiente

Prepare um CSV privado `legitimas_revisadas.csv` com as colunas `URL,fonte,data_observacao,evidencia`. Inclua somente URLs reais de serviços institucionais ou fontes oficiais, com referência verificável e data ISO 8601; não invente URLs, não use links de autenticação com tokens nem copie dados de sessões. A revisão humana é de responsabilidade da equipe. O script não abre os endereços nem confirma automaticamente a revisão. Pode usar esse CSV como complemento (`--legitimas CAMINHO`) ou como única fonte legítima:

```powershell
.\.venv\Scripts\python.exe -m src.validacao_externa coletar --lote lote02 --phishing data\externa_privado\online-valid.csv --sem-indice --legitimas data\externa_privado\legitimas_revisadas.csv
```

Se já tiver congelado lote01, não sobrescreva sua reserva; use um identificador novo. Não escolha o lote com base nos resultados dos modelos.

## 4. Diagnóstico externo V1 (sem treinamento)

```powershell
.\.venv\Scripts\python.exe -m src.validacao_externa diagnosticar
```

Se coletou `lote02`, use `diagnosticar --lote lote02`. O comando verifica os modelos originais e limiares aprovados, calcula os 43 atributos, executa a heurística local e os cinco modelos e o híbrido original. A reserva de teste não é aberta nem avaliada pelo comando. A comparação com PhiUSIIL é descritiva, não uma comparação de amostras idênticas.

## 5. Arquivos para enviar ao ChatGPT

No lote usado, abra `data\externa_privado\lote01\resultados` e envie SOMENTE:

- `resumo_etapa_061.json`
- `resultados_fase061_publicos.zip`

Caso a coleta não termine, envie somente o erro ou os indicadores agregados exibidos no terminal. Não envie o CSV bruto de phishing, snapshots, predições individuais nem a reserva de teste. Não abra CSVs privados em planilhas (URLs e outros campos podem ser interpretados como fórmulas ou links). A pasta `externa_privado` é coberta pelo `.gitignore` anterior; não force sua inclusão no GitHub. Atenção: a pasta local do seu projeto fica no OneDrive; se não quiser sincronizar dados privados, mova o projeto para uma pasta local não sincronizada antes de coletar.

O arquivo `notebooks/Validacao_Externa_LinkShield_BR.ipynb` é complementar, para leitura dos resultados agregados no ambiente local Jupyter/VS Code. Não precisa executar o notebook para rodar a etapa. Não o execute no Colab sem transferir os agregados.

A V2 não é treinada nesta etapa. Após examinar as métricas diagnósticas, definiremos se é necessário ampliar a base/rever atributos. A reserva externa é uma separação metodológica, não criptografia: não abra nem use seus registros antes de congelar o protocolo de avaliação da V2. Guarde seu hash e mantenha os arquivos privados. Nunca reclassifique o mesmo teste repetidamente para escolher parâmetros.
