# Fase 04 — Protocolo de avaliação da heurística local

## Protocolo congelado
- Mesma base e partição da Fase 03: 47.074 URLs de teste (26.970 legítimas, 20.104 phishing). A validação compara os hashes da fonte, da partição, da PSL e dos extratores com `heuristica/particao_aprovada.json` antes de avaliar.
- Os quatro módulos do motor, licença, README, configuração e testes foram conferidos byte a byte via SHA-256 com o ZIP original. A regra de proteção de domínios oficiais é preservada. Não se recalibram pesos ou limiares.
- O motor recebe a URL da base limpa e contexto vazio. Nenhum acesso de rede, conteúdo de página, reputação externa ou Gemini. HTTP ainda recebe seu peso padrão. Não equivale à extensão integrada com Google Safe Browsing.
- Limiar binário fixo 25; níveis baixo, atenção e alto conforme o original. O escore 0–100 não é probabilidade. Classe positiva: phishing (1). Resultado inválido/erro não recebe predição nem pontuação.
- Processo Node único, comunicação JSON Lines via arquivos temporários privados; ordem e identidade verificadas. Fatores retornam somente ID e peso, sem evidência textual. Falha do subprocesso interrompe a avaliação; falha individual mantém o registro.
- Métricas calculadas entre respostas válidas; informar cobertura, falhas por classe e limites de recall/FPR considerando as possíveis classificações das abstinências. Comparação futura com ML no mesmo subconjunto quando necessário, além da avaliação ML em todo o holdout. ROC-AUC, área trapezoidal PR e average precision registrados separadamente.
- Tempo individual da função original após 30 chamadas de aquecimento fixas; mediana, média, P95 e máximo. Tempo do processo inclui inicialização, aquecimento e comunicação; tempo ponta a ponta inclui preparação, verificação e leitura no Python. Não representa latência real do Chrome.
- Proibido usar os resultados do holdout para selecionar modelos, atributos, limiares, hiperparâmetros ou regra híbrida. Usar apenas desenvolvimento, com agrupamento de domínios e validação cruzada. A base já foi explorada anteriormente: não é validação externa. Resultados históricos com Safe Browsing e 100 URLs são contexto, não comparação direta.
- URLs e tabelas por registro ficam privadas. Publicar apenas agregados, após revisão. Não abrir URLs do dataset.

## Reprodução
Execute `python -m pytest -q tests/test_heuristica.py` na raiz com Node.js instalado. O Colab executa os testes anteriores e os novos automaticamente. O pacote `fase04_colab.zip` contém as dependências locais de código das Fases 03 e 04. As versões de sklearn e idna da Fase 03 são preservadas para reproduzir a partição; a incompatibilidade de idna com httpx2 do Colab pode continuar aparecendo. Usar ambiente dedicado. Nenhum resultado da base real foi executado na preparação deste pacote.
