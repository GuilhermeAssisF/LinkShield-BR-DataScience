> Registro histórico da etapa. Os comandos são executados na raiz do repositório; os pacotes incrementais e dados privados não fazem parte desta distribuição.

# Correção incremental Fase 06.1 — coleta por sitemaps

Extraia na raiz do projeto existente. Substitui `src/validacao_externa.py` (inclui os ajustes anteriores de diagnóstico e intervalo do Common Crawl) e adiciona `src/coleta_sitemaps.py` e testes. Não requer novas dependências. Não altera modelos, notebooks anteriores ou Streamlit.

## PowerShell na raiz do projeto

```powershell
.\.venv\Scripts\python.exe -m src.validacao_externa coletar --phishing data\externa_privado\online-valid.csv --registry data\externa_privado\current-full.csv --sitemaps --lote lote02
```

A opção `--sitemaps` substitui a consulta ao Common Crawl. O lote02 preserva a tentativa anterior. Reutiliza o ZIP original UCI e os dois CSVs já baixados. Coleta somente robots.txt e arquivos de metadados XML/gzip, sem abrir páginas listadas ou URLs do PhishTank; sem seguir redirecionamentos; limites por host e tamanho. Snapshots válidos são salvos no lote para retomada. Alguns hosts podem não ter sitemaps acessíveis. Se necessário, amplie a coleta com `--n-registry 80` antes de congelar o lote, não após observar métricas. O coletor não inventa caminhos, URLs simples ou parâmetros para preencher cotas.

Após a mensagem de lote congelado:

```powershell
.\.venv\Scripts\python.exe -m src.validacao_externa diagnosticar --lote lote02
```

Enviar somente `data/externa_privado/lote02/resultados/resumo_etapa_061.json` e `resultados_fase061_publicos.zip` da mesma pasta. Se a coleta for insuficiente, enviar a saída agregada do terminal; não compartilhar os CSVs privados ou a reserva. Se os parâmetros forem raros ou ausentes, registrar essa limitação ou complementar com URLs públicas reais e revisadas antes do congelamento, em novo lote se necessário. A existência de um URL no sitemap é um rótulo institucional presumido, não confirmação de conteúdo, disponibilidade ou data de criação. A data registrada indica quando o sitemap foi obtido. A partição e os critérios de inclusão anteriores continuam valendo.
