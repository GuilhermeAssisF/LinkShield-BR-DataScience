> Registro histórico da etapa. Os comandos são executados na raiz do repositório; os pacotes incrementais e dados privados não fazem parte desta distribuição.

# LinkShield BR — Fase 06.2C (v1.0)

Última rodada de treinamento, sem nova coleta e sem integração com a extensão.
Extraia este pacote incremental na raiz do projeto atualizado até 06.2B.
Preserve `data/externa_privado/`, os modelos V1 e os arquivos de resultados.

## Execução no PowerShell

Com as dependências já utilizadas na auditoria:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_treinamento_v2.py -v
.\.venv\Scripts\python.exe -m src.treinamento_v2 --threads 2
```

O comando pode ser retomado após interrupção com os mesmos argumentos; os escores de cada fold já concluído são conferidos e reutilizados. Após a conclusão, o manifesto final impede sobrescrever a execução congelada. Não apague os checkpoints durante a execução.

## Protocolo

- Reproduz a partição UCI aprovada (188.296 desenvolvimento), confere os hashes do diagnóstico (3.598), ampliação (928) e reserva externa selada. A reconstrução da partição UCI consulta os rótulos/grupos originais apenas para reproduzir a divisão; não extrai atributos dos registros de teste, não usa seus escores e não os inclui no ajuste.
- 192.822 registros, sendo 4.526 de desenvolvimento externo, com seis URLs legítimas parametrizadas.
- Cinco algoritmos originais, hiperparâmetros BASE da fase 05 (fixos para comparação controlada), três configurações: A domínio/autoridade (14 atributos); B completo (43); C completo ponderado (43). A e B sem pesos. C distribui massa igual pelas quatro células origem × classe, depois igualmente entre os grupos da célula, e divide entre suas linhas. A regressão logística também pondera a padronização dentro de cada fold.
- Três folds estratificados por classe e agrupados por domínio em cada origem, combinados com verificação de isolamento e cobertura OOF. 15 configurações, 45 ajustes em CV, mais cinco ajustes finais. Folds usam apenas desenvolvimento. Cada ajuste é sequencial; `--threads` limita paralelismo interno dos estimadores que o suportam.
- Cada configuração recebe um limiar único OOF para ambas as origens. Busca exata nos escores observados, incluindo as decisões constantes. Prioriza recall ≥ 90% e FPR ≤ 5% em cada origem; dentre limiares elegíveis, maior pior acurácia balanceada, maior média das duas, menor pior FPR e limiar maior. Se não houver solução, aplica a mesma ordenação sem a restrição. Caso extremo de nenhum positivo pode usar limiar acima de 1. Escores não são probabilidades calibradas.
- Seleciona uma configuração por algoritmo e um campeão provisório pelo cumprimento das metas, pior acurácia balanceada, média, menor ROC AUC entre as duas origens (maximizada), pior FPR (minimizado), menor número de atributos. Empates restantes: ordem fixa. Métricas OOF orientam seleção, não constituem avaliação independente. Não otimiza usando a reserva nem altera V1.
- O híbrido V1 é preservado como referência; não há treinamento de um híbrido V2 nesta rodada. O relatório final deve explicitar isso.

## Resultados

`data/externa_privado/fase062/treinamento01/`:

- `resumo_etapa_062c.json`: manifesto final com métricas OOF por origem e hashes.
- `resultados_fase062c_publicos.zip`: CSVs agregados e manifesto.
- `modelos_fase062c_v2.zip`: mesmos agregados, metadados e cinco estimadores V2. Nenhum URL, rótulo individual, índice de fold ou base bruta.
- `models_v2/`: modelos separados da V1.
- `checkpoints_privado/`: escores e índices OOF privados. Não compartilhar nem publicar.

Envie o JSON e o ZIP de resultados agregados. Mantenha o pacote dos modelos localmente; será utilizado na avaliação final e no Streamlit. Carregue joblib apenas de origem confiável, com hashes verificados.

## Limitações e validação

A legitimidade dos links institucionais é presumida. A origem dos rótulos e o domínio podem criar viés adicional; não há dados externos suficientes para avaliar adequadamente parâmetros legítimos. A reserva externa continua sem legítimas parametrizadas. A validação final deve comparar V1/V2/heurística/híbrido V1 na mesma reserva, sem reajuste posterior. A V2 pode não atingir os objetivos; os resultados reais serão reportados.

Os testes automatizados exercitam ponderação, folds, limiar, cache e treinamento real dos cinco algoritmos em uma fixture sintética. O treino integral exige as partições privadas mantidas na máquina do usuário; nenhum resultado real da V2 é fornecido neste pacote.
