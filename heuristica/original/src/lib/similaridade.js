/**
 * similaridade.js
 * Comparação textual entre o domínio acessado e domínios legítimos conhecidos.
 *
 * Duas técnicas complementares:
 *  - Distância de Damerau-Levenshtein: cobre inserção, remoção, substituição e
 *    transposição de caracteres (os quatro erros de digitação descritos na
 *    seção 2.3.2 do trabalho). A transposição é o que diferencia Damerau da
 *    Levenshtein clássica e cobre casos como "gogole.com".
 *  - Normalização por esqueleto: cobre substituição por caracteres visualmente
 *    semelhantes (paypaI.com, g00gle.com, rnercadolivre.com.br), que a
 *    distância de edição sozinha não captura, porque para o algoritmo "I" e "l"
 *    são caracteres completamente diferentes.
 */

/**
 * Mapa de homoglifos: caractere visualmente ambíguo -> forma canônica.
 * Inclui latinos, dígitos e cirílicos usados em ataques homográficos.
 */
const HOMOGLIFOS = {
  // Dígitos que imitam letras
  // Atenção: 'l', 'i' e '1' colapsam na MESMA classe. São os três caracteres
  // mais explorados em imitação de domínio (paypaI, 1tau, c1elo) e tratá-los
  // como distintos faz a comparação perder justamente o caso mais comum.
  '0': 'o', '1': 'i', 'l': 'i', '3': 'e', '4': 'a', '5': 's', '6': 'g',
  '7': 't', '8': 'b', '9': 'g',
  // Maiúsculas ambíguas (após lowercase, sobram poucos casos, mas o host
  // pode chegar com acentos e IDN)
  'ı': 'i', 'í': 'i', 'ì': 'i', 'î': 'i', 'ï': 'i',
  'á': 'a', 'à': 'a', 'ã': 'a', 'â': 'a', 'ä': 'a', 'å': 'a',
  'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e',
  'ó': 'o', 'ò': 'o', 'õ': 'o', 'ô': 'o', 'ö': 'o', 'ø': 'o',
  'ú': 'u', 'ù': 'u', 'û': 'u', 'ü': 'u',
  'ç': 'c', 'ñ': 'n', 'ý': 'y',
  // Cirílicos visualmente idênticos ao latino
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
  'і': 'i', 'ѕ': 's', 'ј': 'j', 'ԁ': 'd', 'һ': 'h', 'ӏ': 'i', 'ԛ': 'q',
  'в': 'b', 'к': 'k', 'м': 'm', 'н': 'h', 'т': 't',
  // Gregos
  'ο': 'o', 'α': 'a', 'ρ': 'p', 'ν': 'v', 'κ': 'k', 'τ': 't', 'ι': 'i'
};

/** Dígrafos que imitam uma única letra. Aplicados antes do mapa unitário. */
const DIGRAFOS = [
  ['rn', 'm'],
  ['vv', 'w'],
    ['nn', 'm']
];

/**
 * Reduz uma string à sua "forma esqueleto": tudo que se parece vira a mesma
 * coisa. Assim "paypaI", "paypa1" e "рaypal" (cirílico) colapsam em "paypal".
 * @param {string} texto
 * @returns {string}
 */
export function esqueleto(texto) {
  let s = texto.toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '');
  for (const [de, para] of DIGRAFOS) s = s.split(de).join(para);
  let out = '';
  for (const ch of s) out += HOMOGLIFOS[ch] ?? ch;
  return out.replace(/[^a-z0-9]/g, '');
}

/**
 * Distância de Damerau-Levenshtein (variação por distância restrita).
 * Implementação com duas linhas + linha anterior, para custo O(min(a,b)) de
 * memória — relevante porque roda a cada navegação contra ~90 domínios.
 *
 * @param {string} a
 * @param {string} b
 * @param {number} limite corte antecipado: se a distância passar disso, retorna limite+1
 * @returns {number}
 */
export function distanciaEdicao(a, b, limite = Infinity) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > limite) return limite + 1;
  if (!a.length) return b.length;
  if (!b.length) return a.length;

  const n = a.length;
  const m = b.length;
  let anterior2 = null;
  let anterior = new Array(m + 1);
  let atual = new Array(m + 1);

  for (let j = 0; j <= m; j++) anterior[j] = j;

  for (let i = 1; i <= n; i++) {
    atual[0] = i;
    let melhorDaLinha = atual[0];

    for (let j = 1; j <= m; j++) {
      const custo = a[i - 1] === b[j - 1] ? 0 : 1;
      let d = Math.min(
        atual[j - 1] + 1,      // inserção
        anterior[j] + 1,       // remoção
        anterior[j - 1] + custo // substituição
      );
      // transposição de caracteres adjacentes
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        d = Math.min(d, anterior2[j - 2] + 1);
      }
      atual[j] = d;
      if (d < melhorDaLinha) melhorDaLinha = d;
    }

    if (melhorDaLinha > limite) return limite + 1;

    anterior2 = anterior;
    anterior = atual;
    atual = new Array(m + 1);
  }

  return anterior[m];
}

/**
 * Procura o domínio legítimo mais parecido com o domínio analisado.
 *
 * A comparação é feita sobre o rótulo principal (sem o sufixo), porque
 * "itau.com.br" e "itau.top" têm o mesmo rótulo mas sufixos diferentes — e a
 * troca de sufixo é tratada como um caso próprio, mais grave.
 *
 * @param {string} dominioEfetivo  ex.: "1tau-seguro.top"
 * @param {string} rotulo          ex.: "1tau-seguro"
 * @param {string[]} alvos         lista de domínios oficiais
 * @returns {null|{alvo: string, distancia: number, tipo: string, rotuloAlvo: string}}
 */
export function maisParecido(dominioEfetivo, rotulo, alvos) {
  if (!rotulo || rotulo.length < 3) return null;

  const rotuloEsq = esqueleto(rotulo);
  let melhor = null;

  for (const alvo of alvos) {
    if (alvo === dominioEfetivo) return null; // é o próprio domínio legítimo

    const rotuloAlvo = alvo.split('.')[0];
    const alvoEsq = esqueleto(rotuloAlvo);
    if (alvoEsq.length < 3) continue;

    // Caso 1: esqueletos idênticos, domínios diferentes.
    // Ex.: paypaI.com vs paypal.com, g00gle.com vs google.com.
    if (rotuloEsq === alvoEsq) {
      const mesmaGrafia = rotulo === rotuloAlvo;
      return {
        alvo,
        rotuloAlvo,
        distancia: 0,
        tipo: mesmaGrafia ? 'sufixo-trocado' : 'homoglifo'
      };
    }

    // Caso 2: distância de edição pequena entre esqueletos.
    //
    // Antes de medir, descarta o caso em que um nome é simplesmente uma
    // palavra maior que começa ou termina com o outro: "amazonia" contém
    // "amazon", mas não é erro de digitação — é outra palavra. Erro de
    // digitação altera caracteres no meio ou duplica um; ele não acrescenta
    // duas ou mais letras no começo ou no fim. Sem essa guarda, qualquer
    // palavra do português que comece com o nome de uma marca vira suspeita.
    const dif = Math.abs(rotuloEsq.length - alvoEsq.length);
    const umDentroDoOutro =
      rotuloEsq.startsWith(alvoEsq) || rotuloEsq.endsWith(alvoEsq) ||
      alvoEsq.startsWith(rotuloEsq) || alvoEsq.endsWith(rotuloEsq);
    if (umDentroDoOutro && dif >= 2) continue;

    const tolerancia = alvoEsq.length <= 5 ? 1 : 2;
    const d = distanciaEdicao(rotuloEsq, alvoEsq, tolerancia);
    if (d <= tolerancia && (!melhor || d < melhor.distancia)) {
      melhor = { alvo, rotuloAlvo, distancia: d, tipo: 'typosquatting' };
    }
  }

  return melhor;
}
