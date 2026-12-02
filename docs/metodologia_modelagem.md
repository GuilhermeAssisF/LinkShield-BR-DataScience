# Metodologia de modelagem — Fase 05

## Protocolo
A partição aprovada é validada por hash e indicadores. Somente os 188.296 registros de desenvolvimento entram na função `train_development`; a classe positiva é phishing (1). Os 47.074 registros de teste não influenciam a seleção. O motor heurístico permanece intacto. O notebook reapresenta as etapas anteriores, inclusive a referência fixa da fase 04, mas o módulo de treinamento não recebe suas saídas.

Cinco folds de StratifiedGroupKFold (seed 42) mantêm domínios inteiros separados; todos os algoritmos e configurações usam as mesmas divisões. A regressão logística usa StandardScaler dentro do pipeline; os demais modelos usam atributos sem escala. Os 4, 15 e 43 atributos do contrato 1.0.0 são comparados nas configurações iniciais, e não se usam colunas de auditoria, rótulos, identificadores ou estatísticas ajustadas sobre a base inteira.

## Busca e seleção
Regressão logística, árvore de decisão, Random Forest, XGBoost e LightGBM. Os espaços e as configurações iniciais estão em `src/treinamento.py`. Após 15 configurações iniciais, cada algoritmo recebe dez configurações amostradas sem reposição por ParameterSampler em seu melhor conjunto (equivalente a uma busca aleatória manual). São 65 configurações e 325 fits de validação no orçamento padrão, mais cinco ajustes finais. O critério é a média de Average Precision nos folds, com desempate por menor número de atributos e menor desvio-padrão. A configuração inicial permanece elegível.

O limiar utiliza somente as predições out-of-fold (OOF) da configuração selecionada. Maximizamos recall sob precisão >= 90% e FPR <= 2%, exigindo pelo menos um verdadeiro positivo. Em empate, prioriza-se precisão, menor FPR e maior limiar. Quando não existe limiar elegível, maximiza-se F1 (desempates: precisão, menor FPR, recall e limiar) e registra-se o não atendimento das restrições. O campeão provisório é escolhido pelas restrições atendidas, recall (ou F1 se não atendidas), precisão, menor FPR e AP média. O escore predict_proba não deve ser interpretado como probabilidade calibrada sem avaliação específica.

Os valores OOF não são uma estimativa independente depois da seleção: os mesmos folds orientam a busca e o limiar. A fase 06 será a avaliação final independente, com os modelos e os limiares congelados. As diferenças entre classes e o viés estrutural do PhiUSIIL precisam permanecer explícitos na discussão. Tempo de inferência e ONNX ficam para fases posteriores.

## Retomada e artefatos
Cada checkpoint de fold contém apenas escores, índices posicionais e tempo de treino, com checksum. O diretório é identificado por SHA-256 de dados, ordem, partição, configuração, código, dependências e folds. Arquivo inválido é recalculado. O Drive é opcional e deve ser privado. Os tempos recuperados representam o ambiente original de cada fold e não são benchmarks comparáveis entre sessões.

Arquivos: `baseline_cv.csv`, `configuracoes_cv.csv`, `folds_cv.csv`, `modelos_selecionados_oof.csv`, `oof_privado.csv`, `models/*.joblib`, `models/metadata.json`, `resumo_etapa_05.json`, gráficos. O ZIP de resultados é privado. Os modelos Joblib não devem ser carregados de origens não confiáveis. Os metadados registram hashes, versões, ordem dos atributos, limiares, configurações e métricas OOF. As predições OOF e os checkpoints não devem ser publicados.
