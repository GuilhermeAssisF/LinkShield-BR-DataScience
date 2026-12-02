# Dicionário de atributos — Fase 03

Contrato 1.0.0. Entrada: URL HTTP(S) absoluta, textual, sem acesso à rede. O extrator opera na string recebida; não decodifica percentuais, não normaliza caminhos e preserva a caixa fora do hostname usado para atributos. A normalização conservadora da Fase 02 é mantida para o dataset; a inferência futura deve receber a URL em forma equivalente. Use pontos de código Unicode e classes ASCII explícitas para contagens. Porta válida entre 0 e 65535; espaços, controles, barras invertidas e escapes no hostname são rejeitados. Não é um parser WHATWG completo. URLs numericamente ambíguas não são interpretadas como IPv4; a aplicação futura deverá registrar essa limitação e validar entradas. Não utilizar a classificação para garantir segurança.

`DomainLength` é recalculado a partir do hostname e pode divergir do campo publicado; a razão e os logaritmos são recalculados também. As proporções não são arredondadas. Os limites de discretização vêm da atividade anterior, portanto já foram explorados na mesma base: são fixos, mas a avaliação não constitui validação externa. Z-Score e Min-Max ajustados na Fase 02 não são usados para treinar. Ajustar escalas dentro de cada fold. Nenhuma coluna de auditoria, rótulo, domínio identificador ou URL bruta é usada como entrada.

| Atributo | Tipo | Conjunto inicial | Definição |
|---|---|---|---|
| `URLLength` | int64 | A_basico | Comprimento textual da URL em pontos de código Unicode |
| `DomainLength` | int64 | A_basico | Comprimento do hostname lexical (sem porta, colchetes ou credenciais) |
| `IsDomainIP` | int64 | A_basico | IPv4 decimal canônico ou IPv6 literal válido |
| `IsHTTPS` | int64 | A_basico | Protocolo HTTPS |
| `URLLength_log1p` | float64 | B_transformado | ln(1 + URLLength) |
| `DomainLength_log1p` | float64 | B_transformado | ln(1 + DomainLength) |
| `razao_dominio_url` | float64 | B_transformado | Comprimento do hostname dividido pelo comprimento da URL |
| `profundidade_caminho` | int64 | B_transformado | Segmentos após retirar barras das extremidades; segmentos vazios internos contam |
| `tem_query` | int64 | B_transformado | Query não vazia |
| `qtd_digitos_url` | int64 | B_transformado | Dígitos ASCII 0–9 na URL |
| `proporcao_digitos_url` | float64 | B_transformado | Dígitos ASCII divididos pelo comprimento da URL |
| `faixa_url_curta` | int64 | B_transformado | URL até 25 caracteres |
| `faixa_url_media` | int64 | B_transformado | URL de 26 a 50 caracteres |
| `faixa_url_longa` | int64 | B_transformado | URL de 51 a 100 caracteres |
| `faixa_url_muito_longa` | int64 | B_transformado | URL acima de 100 caracteres |
| `comprimento_caminho` | int64 | C_expandido | Comprimento do caminho bruto |
| `comprimento_query` | int64 | C_expandido | Comprimento da query sem ? |
| `comprimento_fragmento` | int64 | C_expandido | Comprimento do fragmento sem # |
| `qtd_rotulos_host` | int64 | C_expandido | Rótulos não vazios do hostname, zero para IP |
| `qtd_pontos_host` | int64 | C_expandido | Pontos no hostname |
| `qtd_hifens_host` | int64 | C_expandido | Hífens no hostname |
| `qtd_barras_caminho` | int64 | C_expandido | Barras no caminho |
| `qtd_arrobas` | int64 | C_expandido | Ocorrências de @ na URL |
| `qtd_percentuais` | int64 | C_expandido | Ocorrências de % na URL |
| `qtd_iguais` | int64 | C_expandido | Ocorrências de = na URL |
| `qtd_e_comercial` | int64 | C_expandido | Ocorrências de & na URL |
| `qtd_underscores` | int64 | C_expandido | Ocorrências de _ na URL |
| `qtd_interrogacoes` | int64 | C_expandido | Ocorrências de ? na URL |
| `qtd_letras_ascii` | int64 | C_expandido | Letras ASCII A–Z/a–z na URL |
| `proporcao_simbolos` | float64 | C_expandido | Caracteres não alfanuméricos ASCII divididos pelo comprimento |
| `qtd_digitos_host` | int64 | C_expandido | Dígitos ASCII no hostname |
| `proporcao_digitos_host` | float64 | C_expandido | Dígitos ASCII divididos pelo comprimento do hostname |
| `porta_incomum` | int64 | C_expandido | Porta explícita diferente da padrão do protocolo |
| `qtd_parametros` | int64 | C_expandido | Segmentos não vazios da query separados por & |
| `tem_fragmento` | int64 | C_expandido | Presença de # mesmo sem conteúdo |
| `tem_punycode` | int64 | C_expandido | Rótulo do hostname iniciado por xn-- |
| `qtd_escapes_percentuais` | int64 | C_expandido | Ocorrências de % seguido de dois hexadecimais |
| `entropia_url` | float64 | C_expandido | Entropia de Shannon em bits por ponto de código da URL |
| `entropia_host` | float64 | C_expandido | Entropia de Shannon em bits por ponto de código do hostname |
| `qtd_termos_sensiveis` | int64 | C_expandido | Número de termos distintos da lista fixa encontrados como substring ASCII case-insensitive |
| `tem_url_em_query` | int64 | C_expandido | Presença de http(s):// ou http(s)%3a%2f%2f na query |
| `tem_userinfo` | int64 | C_expandido | Presença de userinfo na autoridade |
| `qtd_subdominios_aprox` | int64 | C_expandido | Máximo(0, número de rótulos − 2); aproximação lexical, não PSL |

## Conjuntos cumulativos
A: 4 atributos; B: 15; C: 43. Os termos sensíveis constam de `src/feature_schema.json`. A lista é fixa e não aprende rótulos. A aproximação de subdomínios não é um cálculo exato do domínio registrável.

## Agrupamento e divisão
`domain_groups.py` utiliza a seção ICANN da Public Suffix List congelada em `src/public_suffix_list.dat`, extraída da cópia distribuída com IO::Socket::SSL::PublicSuffix no ambiente de desenvolvimento (arquivo datado 2024-08-29, data exata da lista não informada). Licença MPL 2.0, texto em LICENSE-PSL.txt. A seção privada não é usada: subdomínios de uma mesma plataforma ficam juntos, de forma conservadora. Suporte a regras exatas, wildcard e exceções; IDNA UTS46; IPs agrupados pela forma canônica. Hosts ambíguos/IDNA inválido usam grupos conservadores e são contabilizados. Não resolve aliases DNS, campanhas ou tempo. Hash da PSL registrado no resumo.

A divisão é o primeiro fold de StratifiedGroupKFold (5 folds, seed 42); todos os registros de um grupo permanecem juntos. O tamanho e a proporção de classes podem variar em relação a 80/20. O conjunto de teste não deve orientar seleção de modelos, atributos ou hiperparâmetros. O desenvolvimento será usado para CV agrupada nas próximas fases. Como o dataset já foi explorado integralmente nas atividades anteriores, a partição é um holdout para a modelagem, não uma amostra nunca observada. A validação externa permanece recomendada.

## Testes
Na raiz, instale dependências e execute `python -m pytest -q tests/test_features.py` e `node tests/test_features_parity.js` (Node 18+; Python do PATH ou variável PYTHON). Os casos sintéticos incluem Unicode, IP, portas, percentuais, queries, rejeições e agrupamentos. Não demonstram equivalência universal com todos os parsers do navegador.
