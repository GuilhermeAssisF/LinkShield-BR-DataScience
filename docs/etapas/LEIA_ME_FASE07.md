> Registro histórico da etapa. Os comandos são executados na raiz do repositório; os pacotes incrementais e dados privados não fazem parte desta distribuição.

# Fase 07 — Dashboard Streamlit

Atualização incremental: extraia os arquivos na raiz do projeto existente.
O arquivo `app.py` é o ponto de entrada. Não é necessário executar Colab ou retreinar.
O pacote contém somente resultados agregados e modelos aprovados; não contém predições privadas.

## Windows / VS Code

Use Python 3.13 e Node.js (preferencialmente 22 LTS, compatível com o experimento).
Abra o terminal PowerShell na raiz do projeto:

```powershell
py -3.13 -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt
node --version
.\\.venv\\Scripts\\python.exe -m streamlit run app.py
```

Abra a URL local que aparecer no terminal (normalmente http://localhost:8501).
Não é necessário ativar o ambiente virtual via PowerShell.
Se `py -3.13` não estiver disponível, instale Python 3.13 ou ajuste o comando para o executável correspondente.
Se Node.js estiver ausente, os métodos heurístico e híbrido estarão indisponíveis; os cinco modelos Python podem funcionar normalmente.

## Testes

```powershell
.\\.venv\\Scripts\\python.exe -m pip install pytest
.\\.venv\\Scripts\\python.exe -m pytest tests/test_predicao_dashboard.py -q
```

## Dados e privacidade

Os 23 arquivos de `results/publico` são cópias dos agregados da Fase 06.
Os cinco modelos são os artefatos aprovados; os hashes são validados antes de carregar.
Não enviar pacotes privados, CSVs de predições individuais ou checkpoints para GitHub.
Antes de publicar, revisar também as saídas dos notebooks anteriores, que podem conter URLs ou tokens.
A aplicação não acessa destinos. No Streamlit hospedado, a entrada chega ao servidor:
não enviar URLs com credenciais ou informações pessoais. Não há persistência explícita
das URLs de entrada; o CSV exportado contém somente número da linha e resultados.
O limite de lote é 1.000 linhas, 2 MB e 10.000 caracteres por URL.
O escore não é probabilidade calibrada, e uma classificação legítima não garante segurança.

## Futuro deploy

O `requirements.txt` e `packages.txt` na raiz estão preparados para o Streamlit
Community Cloud, sujeito à disponibilidade de Python 3.13, das dependências e do Node.js.
O deploy e o funcionamento da interface ainda precisam ser validados localmente e na nuvem.
O `.gitignore` permite os modelos aprovados e os 23 arquivos públicos específicos,
mantendo a proteção de outros arquivos de dados. Não publique o projeto sem revisar
os arquivos já rastreados pelo Git e os notebooks.

## Validações realizadas

Integridade do ZIP privado, cinco hashes de modelos, metadados aprovados, 23 arquivos
públicos idênticos ao ZIP público, inferência real dos sete métodos e tratamento de
entradas inválidas. O ambiente de teste local usa Python 3.13.5, NumPy 2.3.5
(diferentes das versões do Colab), scikit-learn 1.8.0, XGBoost 3.1.3, LightGBM 4.6.0,
Pandas 2.2.3, Joblib 1.5.3 e Node 22.16.0.
A interface Streamlit não foi executada neste ambiente por ausência da biblioteca.
