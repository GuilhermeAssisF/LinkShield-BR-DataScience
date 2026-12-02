# Fase 06 — Avaliação científica

## Protocolo
- Reutilizar a partição aprovada (47.074 URLs de teste; 26.970 legítimas, 20.104 phishing) com SHA-256 verificado.
- Recuperar o ZIP privado da Fase 05; confrontar resumo, versões, fingerprint, metadados, tamanho e SHA-256 de cada Joblib com o resumo aprovado. Não carregar Joblib de terceiros: a desserialização pode executar código. Preservar os arquivos originais.
- Manter a ordem dos 43 atributos, a classe positiva 1 e os limiares congelados. Não refazer treino, seleção de atributos, ajuste de hiperparâmetros ou limiares no teste.
- Reexecutar o motor local original e conferir as métricas agregadas da Fase 04. Tempos variam naturalmente; o hash do CSV de predições pode mudar porque contém tempos. Não usar Safe Browsing nem visitar URLs.
- Usar o mesmo conjunto completo de teste para os cinco modelos e a heurística. Cobertura incompleta ou divergência de identidade interrompe a avaliação.
- Medir acurácia, precisão, recall, F1, FPR, FNR, especificidade, ROC-AUC, PR-AUC trapezoidal, Average Precision e matriz de confusão. Curvas publicadas são subamostradas para visualização; métricas usam todos os escores.
- Comparar erros pareados (fraudes recuperadas, perdidas, alertas indevidos evitados e novos), e erros agregados por faixa de comprimento e sinais estruturais. Segmentos não são mutuamente exclusivos.
- O modelo principal é o LightGBM pré-selecionado no desenvolvimento, não o melhor número observado no teste. Precisão >=90%, FPR <=2%, recall superior à heurística e tempo individual <=100 ms são metas, não garantias.

## Híbrido exploratório
Pesos fixos de 0,5 para o escore ML do campeão de desenvolvimento e 0,5 para a pontuação heurística normalizada por 100. Reexecutar a heurística em desenvolvimento e combinar com escores OOF alinhados por id. O limiar maximiza recall sob as mesmas restrições da Fase 05 (fallback F1). Como a proposta foi formalizada após observar a referência de teste da heurística, o resultado é exploratório, não confirmatório. Não escolher o modo de produção a partir do teste; uma avaliação externa futura é recomendável. Escores não são probabilidades calibradas. OOF agregado é conferido contra métricas aprovadas; isso não constitui autenticação criptográfica do arquivo OOF, que deve vir do próprio ZIP confiável.

## Interpretabilidade e desempenho
Permutação com Average Precision em amostra fixa de até 3.000 registros do desenvolvimento e três repetições; análise descritiva in-sample (o modelo final já viu esses registros), não evidência independente nem causal. Latência individual Python em amostra fixa de até 200 URLs de teste, após aquecimento, inclui extração, montagem do DataFrame e predição. Lote usa atributos pré-calculados. Tempos da heurística (motor Node e lote) são reportados separadamente, pois não são diretamente equivalentes às medidas Python. A medição híbrida ponta a ponta e a latência real no Chrome ficam para etapa de integração. Registrar ambiente e hardware disponível; não extrapolar para outros sistemas.

## Limitações e exportação
O teste é por domínio, porém vem da mesma fonte; o viés estrutural das URLs legítimas pode inflar resultados. Não interpretar métricas como garantia de segurança. As tabelas públicas contêm indicadores agregados; as privadas contêm IDs e escores e devem permanecer privadas. Os modelos recuperados permanecem congelados; exportação ONNX e paridade no navegador serão verificadas na Fase 08.
