> Registro histórico da etapa. Os comandos são executados na raiz do repositório; os pacotes incrementais e dados privados não fazem parte desta distribuição.

# Fase 06.2D — Avaliação científica final

Extrair na raiz do projeto, sem substituir os modelos anteriores. Não instalar novas dependências nem realizar novo treinamento.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_avaliacao_v2.py -v
.\.venv\Scripts\python.exe -m src.avaliacao_v2
```

Pré-requisitos: ambiente da Fase 06.2C, Node.js, arquivos privados originais em `data/externa_privado`, inclusive `phiusiil_original.zip`, `lote02/teste_selado_privado.zip`, `lote02/diagnostico_privado.csv`, `lote02/manifesto_coleta.json`, `fase062/ampliacao01/legitimas_desenvolvimento_privado.csv` e `fase062/treinamento01/resumo_etapa_062c.json` + `models_v2/` (metadata e cinco modelos). Não alterar esses arquivos. O módulo confere hashes previamente aprovados e contrato; usa somente artefatos joblib próprios e confiáveis.

Avalia os sete métodos de referência/V1 e cinco V2 nos mesmos 47.074 registros UCI e 2.400 da reserva externa, com limiares congelados. Campeão V2 pré-selecionado: XGBoost. Nenhum reajuste, treinamento ou escolha de campeão no teste. As diferenças nas contagens históricas da V1 UCI, se existirem, são registradas. Ausência de cobertura integral interrompe o processo. A reserva não será mais inédita após esta execução. Não usar para novos ajustes. A base institucional possui rótulos proxy; não representa prevalência real e não contém negativas parametrizadas na reserva. Escores não calibrados.

Saída: `data/externa_privado/fase062/avaliacao01/`. Enviar `resumo_etapa_062d.json` e `resultados_fase062d_publicos.zip`. Para a etapa Streamlit, enviar também o pacote próprio `modelos_fase062c_v2.zip` da pasta `treinamento01` (modelos e agregados, sem URLs brutas ou checkpoints). Não enviar a reserva nem as bases privadas. A extensão permanece fora do escopo.

Validação local: seis testes unitários/integração passaram, usando modelos V1 reais e exemplos sintéticos, sem os modelos V2 reais ou os conjuntos de teste privados. A execução integral permanece pendente na máquina do projeto.
