# LinkShield BR

Extensão de navegador (Manifest V3) para análise de URLs e prevenção de phishing,
com regras heurísticas ajustadas ao contexto brasileiro.

Implementação de referência do Trabalho de Conclusão de Curso *Detecção de
phishing no contexto brasileiro: desenvolvimento de uma extensão para análise de
URLs suspeitas* — Bacharelado em Sistemas de Informação, IFSULDEMINAS, Câmpus
Machado, 2026.

Autores: Guilherme Assis Fernandes e Pierre Cauê Luiz de Moraes
Orientador: Prof. Matheus Guedes Vilas Boas
Coorientador: Prof. Matheus Eloy Franco

---

## Em uma frase

Duas camadas de detecção — 22 regras heurísticas locais que rodam em ~1 ms e sem
internet, mais consulta opcional ao Google Safe Browsing — combinadas com uma
interface que **explica** por que um endereço é suspeito, em vez de apenas
classificá-lo.

Nos testes incluídos: **14/14** casos rotulados classificados corretamente e
**0 falsos positivos** em 25 sites legítimos brasileiros.

---

## Instalação

```bash
git clone https://github.com/SEU-USUARIO/linkshield-br.git
cd linkshield-br
cp src/lib/chave-local.exemplo.js src/lib/chave-local.js
```

Depois, no Chrome:

1. `chrome://extensions` → ativar **Modo do desenvolvedor**
2. **Carregar sem compactação** → selecionar a pasta do projeto

Não há build, bundler nem dependências. É JavaScript puro.

### Chaves de API (opcionais)

A extensão funciona sem nenhuma chave — a análise heurística local é
independente. As chaves habilitam recursos adicionais:

| Chave | Onde gerar | Habilita |
|---|---|---|
| Safe Browsing | `console.cloud.google.com` | Confirmação em base de ameaças |
| Gemini | `aistudio.google.com/apikey` | Assistente educativo |

Preencha em `src/lib/chave-local.js` ou pela página de Ajustes da extensão.
Use chaves **separadas**: a do Safe Browsing deve ficar restrita apenas àquela
API, e liberar o Gemini nela anularia a restrição.

`src/lib/chave-local.js` está no `.gitignore` e nunca é versionado.

---

## Rodar os testes fora do navegador

```bash
node tests/verificar.js          # 14 casos rotulados, detecção
node tests/falsos-positivos.js   # 25 sites legítimos brasileiros
```

A camada de análise não importa nenhuma API do Chrome — por isso ela roda em
Node e pode ser testada isoladamente. Essa separação é o que torna a fase de
avaliação reprodutível.

---

## Arquitetura

```
manifest.json                    configuração e permissões (MV3)
src/background/service-worker.js orquestra: evento de aba → análise → badge → aviso
src/lib/dominio.js               decomposição da URL e Public Suffix List
src/lib/similaridade.js          Damerau-Levenshtein + normalização de homoglifos
src/lib/marcas.js                base de marcas, termos sensíveis e listas auxiliares
src/lib/heuristica.js            motor de regras, pesos e pontuação
src/lib/safebrowsing.js          cliente da Safe Browsing API v4 com cache
src/lib/analisador.js            fusão das duas camadas → veredito
src/popup/                       interface de alerta
src/content/aviso.js             faixa na página + detecção de campo de senha
src/options/                     ajustes + bancada de avaliação em lote
```

Fluxo de uma análise:

```
onUpdated → heurística local (~1 ms, offline)
          → consulta seletiva ao Safe Browsing (só se necessário)
          → pontuação 0-100 → nível → badge + popup + faixa
```

---

## Regras implementadas

| Regra | Peso | O que detecta |
|---|---|---|
| `safe_browsing` | decisivo | Correspondência na base do Google |
| `homoglifo` | 40 (+15) | Caractere trocado por parecido (`paypaI`, `1tau`) |
| `gov_falso` | 38 | Menciona órgão público fora de `.gov.br` |
| `marca_fora_do_oficial` | 34 (+15) | Marca conhecida com domínio real diferente |
| `typosquatting` | 30 (+15) | Distância de edição ≤ 2 de um domínio oficial |
| `punycode` | 28 | Domínio internacionalizado (ataque homográfico) |
| `sufixo_trocado` | 26 (+15) | Mesmo nome, terminação diferente (`itau.top`) |
| `ip_como_host` | 26 | IP no lugar do domínio |
| `encurtador` | 25 | Destino oculto |
| `arroba_na_url` | 24 | Autoridade falsa antes do `@` |
| `extensao_perigosa` | 22 | Caminho aponta para executável |
| `credenciais_em_http` | 16–26 | Sem TLS, agravado se houver campo de senha |
| `tld_abusado` | 14 | `.top`, `.xyz`, `.zip`… |
| `hospedagem_gratuita` | 14 | `.web.app`, `.pages.dev`… |
| `redirecionamento_na_query` | 14 | Segundo endereço nos parâmetros |
| `subdominios_excessivos` | 12 | 3+ subdomínios encadeados |
| `hifens_no_dominio` | 10 | 3+ hífens no nome |
| `porta_incomum` | 10 | Fora de 80/443 |
| `url_codificada` | 10 | Codificação percentual em excesso |
| `url_muito_longa` | 8 | Mais de 100 caracteres |
| `digitos_no_rotulo` | 6 | Números misturados a letras |
| `termos_sensiveis` | 6 × n | `pix`, `desbloquear`, `restituicao`… (mín. 2) |

`(+15)` = bônus quando a marca imitada é de banco, meio de pagamento, governo
ou crédito.

Limiares: **0–24** baixo · **25–49** atenção · **50–100** alto risco.
Ajustáveis na página de opções.

### Retorno visual na página

| Nível | Badge | Na página |
|---|---|---|
| Baixo | `✓` verde | Selo verde no canto, some em 4 s |
| Atenção | `!` âmbar | Faixa âmbar no topo, dispensável |
| Alto | `!!` vermelho | Faixa vermelha + saída rápida + notificação opcional |

A intensidade acompanha o risco de propósito: alarme uniforme treina o usuário
a ignorar todos os avisos, inclusive o que importa. Cada nível pode ser
desligado individualmente nas opções.
Ajustáveis na página de opções.

Redutores de falso positivo:
- domínio na lista de oficiais → pontuação limitada abaixo do limiar de atenção;
- sufixos de registro restrito (`.gov.br`, `.jus.br`, `.edu.br`, `.leg.br`,
  `.mil.br`) tratados como confiáveis, já que o registro exige comprovação
  de vínculo institucional;
- termos de marca curtos ou ambíguos em português (`receita`, `claro`,
  `amazon`) exigem correspondência com um rótulo inteiro do host;
- domínio que apenas *contém* a marca como palavra maior (`amazonia`) não conta
  como typosquatting.

---

## Bancada de avaliação (seção 3.3.3)

Em **Ajustes → Avaliação em lote**, cole uma URL por linha:

```
https://www.itau.com.br/;legitima
https://bradesco.com.atendimento-seguro.top/login;fraudulenta
```

A bancada roda a análise completa em cada uma e devolve VP / VN / FP / FN,
acurácia, precisão, revocação, F1, taxa de falsos positivos e tempo médio e
mediano, com exportação em CSV para as tabelas do trabalho.

Nenhuma URL é aberta — só a string é analisada. Fontes de amostra sugeridas:
PhishTank e OpenPhish para as fraudulentas; Tranco ou uma lista própria de
sites brasileiros para as legítimas.

---

## Limitações conhecidas

1. **Chave da API exposta.** A Lookup API v4 exige a chave no cliente. Em uma
   extensão distribuída publicamente, ela é extraível. Mitigação real: um
   proxy próprio, ou migrar para a Update API (prefixos de hash locais).
2. **Privacidade.** A Lookup API transmite a URL em claro ao Google. A consulta
   seletiva reduz o volume, mas não elimina o envio. A Update API resolveria isso.
3. **Public Suffix List parcial.** O `dominio.js` embarca um subconjunto. A
   lista completa tem cerca de 9 mil entradas e precisa de atualização periódica.
4. **Lista de marcas estática.** Só protege marcas cadastradas. Uma marca fora
   da lista não gera detecção por similaridade.
5. **Análise apenas da URL.** Não inspeciona conteúdo, certificado, idade do
   domínio (WHOIS) nem comportamento da página.
6. **Sem aprendizado de máquina.** Os pesos são definidos manualmente. Um passo
   natural de trabalho futuro é usar o CSV da bancada para ajustar os pesos por
   regressão logística, mantendo a explicabilidade que a extensão oferece hoje.

---

## Assistente educativo (chat com IA)

Botão **"Tirar dúvida"** no popup abre um chat que explica a análise da página
atual e responde perguntas sobre golpes digitais.

### Configurar

1. Gere uma chave em `aistudio.google.com/apikey`
2. Cole em `src/lib/chave-local.js` (`CHAVE_GEMINI`) ou em Ajustes → Assistente
3. Recarregue a extensão

Precisa ser uma chave **diferente** da usada no Safe Browsing: aquela deve ficar
restrita apenas àquela API, e liberar o Gemini nela anularia a restrição.

### O modelo não classifica risco

Decisão central de projeto. O modelo apenas **explica** um resultado que a
heurística já produziu. Três razões:

1. **Reprodutibilidade.** Os resultados da avaliação precisam ser idênticos a
   cada execução. Modelo generativo é estocástico; se participasse da decisão, a
   matriz de confusão mudaria a cada rodada.
2. **Latência.** A heurística responde em ~1 ms. Uma chamada a modelo leva
   segundos — inviável para bloquear uma navegação.
3. **Confiabilidade.** Modelo pode alucinar. Uma ferramenta de segurança não
   pode ter seu veredito inventado.

O resultado da análise é injetado no prompt como contexto factual (ancoragem).
O modelo explica os dados que recebeu, em vez de opinar sobre a URL sozinho.

### Limitações adicionais

- A pergunta e o endereço analisado são enviados ao Google. Some-se isso à
  transmissão já feita ao Safe Browsing.
- As respostas podem conter erros, como qualquer saída de modelo de linguagem.
  A interface avisa isso explicitamente.
- O escopo é restrito por instrução de sistema, o que reduz mas não elimina
  desvio de assunto.
