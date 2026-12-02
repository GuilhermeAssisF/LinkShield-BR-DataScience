> Registro histórico da etapa. Os comandos são executados na raiz do repositório; os pacotes incrementais e dados privados não fazem parte desta distribuição.

# Fase 06.2B — Auditoria descritiva de atributos

Atualização incremental: extraia na raiz do projeto existente, sem alterar os modelos ou notebooks. Requer as dependências da fase anterior e o módulo src/ampliacao_v2.py.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_auditoria_v2.py -v
.\.venv\Scripts\python.exe -m src.auditoria_v2 --ampliacao ampliacao01
```

Usa a base UCI original, o diagnóstico congelado do lote02 e a ampliação01 de 928 registros; os hashes são fixados conforme os resultados reportados. A partição original é reconstruída com a função aprovada da Fase 03 e seu hash precisa coincidir. A reconstrução por grupos pode ser computacionalmente demorada. A extração de atributos é exclusiva do desenvolvimento. A reserva externa é apenas verificada por hash, não aberta. A ausência de arquivos ou divergências interrompe a execução.

A auditoria calcula estatísticas por classe e origem, AUC univariada bruta e ponderada (peso total 1 por grupo dentro da classe), mudanças de direção de associação e contagens por segmento. Os 14 atributos propostos relacionados ao domínio/autoridade são um candidato de ablação, não seleção definitiva. Os resultados não estabelecem causalidade ou desempenho de um modelo multivariado.

Resultados em `data/externa_privado/fase062/auditoria01/`. Compartilhe `resumo_etapa_062b.json` e `resultados_fase062b_publicos.zip`, que contêm apenas agregados. Não compartilhe os CSVs brutos ou a reserva.

Testes unitários: 5 aprovados no ambiente de preparação. A reconstrução integral da partição UCI não terminou dentro do limite de execução desse ambiente; a execução integral com os arquivos externos reais não foi realizada. Não há novos modelos nem resultados científicos simulados apresentados como reais.

Limitações: base externa de desenvolvimento com apenas 6 URLs legítimas parametrizadas, todas de um grupo; rótulos institucionais presumidos; amostra intencional. Esta fase é diagnóstica e não autoriza implantação de V2.
