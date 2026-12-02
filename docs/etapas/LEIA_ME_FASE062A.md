> Registro histórico da etapa. Os comandos são executados na raiz do repositório; os pacotes incrementais e dados privados não fazem parte desta distribuição.

# LinkShield BR — Fase 06.2a: ampliação dos dados legítimos

Atualização incremental para extrair na raiz do projeto da Fase 06.1. Nenhum arquivo existente é substituído. Não altera os modelos V1, o notebook principal, a extensão nem o dashboard. Não treina modelos. Esta etapa coleta dados para o desenvolvimento da V2; não pretende demonstrar o desempenho da V2.

## Pré-requisitos

- Ambiente virtual existente com `requirements.txt` instalado; sem novas dependências.
- `data/externa_privado/current-full.csv` (registro oficial get.gov, https://get.gov/about/data/).
- `data/externa_privado/phiusiil_original.zip` (SHA-256 original aprovado).
- Lote02 concluído: `manifesto_coleta.json`, `diagnostico_privado.csv`, `teste_selado_privado.zip` e `snapshots/phishtank.csv`. O script exige os hashes registrados no resumo da Fase 06.1 aprovado. Se faltar um arquivo, não reconstrua a reserva: preserve os originais e informe o erro.

## Execução no PowerShell, na raiz do projeto

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_ampliacao_v2.py -v
.\.venv\Scripts\python.exe -m src.ampliacao_v2 --registry data\externa_privado\current-full.csv --n-registry 120 --saida ampliacao01
```

O plano e os resultados de cada instituição ficam em cache. Pode retomar com o mesmo comando; as tentativas já registradas, inclusive falhas, serão reaproveitadas. Alterações no plano, no arquivo de registro ou no código requerem outra pasta `--saida ampliacao02`. Uma nova saída poderá repetir hosts da anterior, portanto não concatene lotes sem nova deduplicação e nova auditoria.

O coletor acessa apenas `robots.txt` e a raiz HTTPS de hosts institucionais predefinidos ou do registro oficial, sem seguir redirecionamentos, sem abrir os links encontrados e sem consultar URLs de phishing. Respeita as regras interpretadas pelo `urllib.robotparser`, mas não implementa integralmente todos os padrões do RFC 9309. A checagem de DNS público é uma precaução, não uma garantia absoluta de segurança de rede. Não utiliza proxy automático; redes corporativas podem bloquear o acesso. Somente links realmente encontrados no HTML ou a raiz requisitada com sucesso podem entrar automaticamente. Parâmetros são limitados a chaves e valores públicos conservadores; nenhum parâmetro é fabricado. Não armazena o HTML bruto, apenas as URLs filtradas e metadados de proveniência privados.

A reserva externa é aberta exclusivamente para ler a coluna `grupo_dominio`, depois de validar seu hash; não se lê rótulo, escore ou atributo dela para desenvolvimento. São excluídos os grupos de todo PhiUSIIL, diagnóstico externo, reserva externa, caso gov.br e snapshot original do PhishTank. Teto de 50 URLs novas por grupo, com alternância por segmento. A reserva e o diagnóstico não são sobrescritos. Não publicar o diretório `data/externa_privado/`.

## Resultado

`data/externa_privado/fase062/ampliacao01/`:
- `resumo_etapa_062a.json` — agregados sem URLs; envie somente este arquivo ao assistente.
- `legitimas_desenvolvimento_privado.csv` — dados candidatos privados.
- `plano_privado.json` e `cache_privado/` — metadados e candidatos por host, privados.

Metas preliminares propostas, não garantidas: 50 novos grupos no total, 500 URLs com parâmetros em pelo menos 20 grupos. Se os resultados ficarem abaixo, não retreinar automaticamente. A fonte institucional tem rótulos proxy e pode introduzir viés de origem; avaliar a necessidade de fontes independentes e revisão manual.

## Entrada opcional de URLs revisadas manualmente

CSV UTF-8 com cabeçalho `URL,fonte,data_observacao,evidencia`. Cada linha deve corresponder a endereço real observado em fonte legítima, revisado pelo pesquisador, com data de observação ISO e evidência pública; não gerar URLs sintéticas nem inserir dados pessoais. O programa não visita essas URLs. Exemplo de execução (somente após criar o CSV):

```powershell
.\.venv\Scripts\python.exe -m src.ampliacao_v2 --registry data\externa_privado\current-full.csv --n-registry 120 --revisadas data\externa_privado\legitimas_revisadas.csv --saida ampliacao02
```

## Validação desta entrega

Oito testes automatizados offline com fixtures sintéticas (incluindo proteção de hashes, leitura exclusiva de grupos, deduplicação, limite por domínio, parâmetros e regras de acesso). Confirmada a leitura dos 175.506 grupos do PhiUSIIL e dos 17.161 hosts do registro presente no ZIP anterior. A coleta real e a validação dos hashes dos arquivos finais do lote02 ainda dependem da execução local; o ZIP anterior não contém a reserva produzida posteriormente. Nenhuma métrica de V2 foi produzida.
