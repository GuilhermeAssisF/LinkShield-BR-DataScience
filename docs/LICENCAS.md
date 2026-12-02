# Fontes, licenças e disponibilidade

- **PhiUSIIL Phishing URL (Website)** — Arvind Prasad e Shalini Chandra (2024), UCI Machine Learning Repository, registro 967. [Fonte oficial](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), [artigo associado](https://doi.org/10.1016/j.cose.2023.103545). Foram feitas limpeza, seleção de colunas, transformações, engenharia lexical e divisão por domínio. O ZIP original pode ser obtido da UCI; o hash aprovado está nos manifestos.
- **PhishTank** — [fonte](https://phishtank.org/), [termos](https://phishtank.org/terms.php). O snapshot de URLs verificadas/online foi utilizado no experimento externo. O feed varia no tempo. Não redistribuímos o CSV bruto nem os registros individuais.
- **Get.gov** — [registro de domínios](https://get.gov/about/data/); sitemaps e links publicados por instituições para rótulos legítimos presumidos. Os snapshots, URLs individuais e registros de coleta são mantidos localmente.
- **Public Suffix List** — [projeto original](https://publicsuffix.org/); cópia congelada e licença em `src/public_suffix_list.dat` e `src/LICENSE-PSL.txt`.
- **LinkShield BR original** — código heurístico e identidade visual reutilizados sob licença MIT, preservada em `heuristica/original/LICENSE` e `assets/LICENSE-LinkShield.txt`.

O repositório fornece código, modelos congelados e resultados agregados. O snapshot privado original é necessário para reproduzir exatamente a avaliação externa; novos downloads não garantem o mesmo conjunto. Os resultados não incluem URLs individuais. Os notebooks são publicados sem saídas para evitar expor amostras brutas.

A licença dos novos componentes acadêmicos deve ser decidida pelos autores. Não se aplica automaticamente a licença MIT do código reutilizado a todos os arquivos do projeto.
