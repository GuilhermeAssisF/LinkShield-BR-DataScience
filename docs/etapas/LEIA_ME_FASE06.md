> Registro histórico da etapa. Os comandos são executados na raiz do repositório; os pacotes incrementais e dados privados não fazem parte desta distribuição.

# LinkShield BR — atualização incremental Fase 06

1. Extraia este ZIP na raiz do projeto existente (aceite substituir o notebook). Não apague fases anteriores.
2. Abra `notebooks/Trabalho_Final_LinkShield_BR.ipynb` no Colab, de preferência em sessão nova com CPU.
3. Envie **fase06_colab.zip** à raiz `/content` (não a `sample_data`). Não precisa dos pacotes anteriores.
4. Execute tudo. A coleta/limpeza/extração e a heurística são reexecutadas para conferir a partição. Na seção 17.1, autorize o Drive para recuperar `MyDrive/LinkShield-BR-DataScience/artefatos_fase05_privado.zip`. Se preferir, altere `USAR_DRIVE=False` e envie o ZIP privado original para `/content`. **Não envie os checkpoints nem treine novamente.** O notebook recupera os cinco modelos e valida o hash de cada um. Não carregue pacotes de terceiros.
5. A seção 18 avalia os modelos e o híbrido exploratório. A heurística também roda sobre desenvolvimento para escolher o limiar do híbrido sem consultar os resultados do teste. Nenhum dos 325 ajustes CV será repetido.
6. Em `linkshield_dados/`, guarde `resumo_etapa_06.json`, `resultados_fase06_publicos.zip` e `artefatos_fase06_privado.zip`. Se o Drive estiver habilitado, são copiados para `MyDrive/LinkShield-BR-DataScience/`. Envie para revisão o JSON, o notebook executado e o ZIP público. Preserve o ZIP privado para a fase de integração; não publique o arquivo.

## Ambiente
As versões do treinamento são verificadas: Python 3.13 (patch pode variar), NumPy 2.4.6, pandas 2.2.3, scikit-learn 1.8.0, XGBoost 3.1.3, LightGBM 4.6.0, Joblib 1.5.3. A versão idna 3.17 fica mantida para reproduzir a partição; o aviso com httpx2 pode reaparecer. Se o ambiente mudou, a recuperação será interrompida com mensagem de versões, sem retreinar automaticamente. Envie o erro para corrigirmos de maneira controlada. Não altere a partição ou limiares para contornar a verificação.

## Validação
Testes sintéticos verificam recuperação, avaliação dos cinco modelos e do híbrido, alinhamento OOF e rejeição de modelo adulterado. A avaliação real depende dos modelos binários que estão no seu Drive; não foram fornecidos nesta conversa. Nenhuma métrica de teste de ML foi inventada.
