/**
 * heuristica.js
 * Motor de regras locais. Não faz rede, não depende de serviço externo.
 *
 * Cada regra devolve um "achado" quando dispara:
 *   { id, titulo, explicacao, peso, evidencia }
 *
 * A pontuação final é a soma dos pesos, limitada a 100. Nenhuma regra isolada
 * (exceto as marcadas como decisivas) atinge o limiar de risco alto sozinha —
 * essa é a exigência declarada na seção 2.5.2 do trabalho.
 */

import {
  decompor, HOSPEDAGEM_GRATUITA, ENCURTADORES, TLDS_ABUSADOS
} from './dominio.js';
import {
  MARCAS, DOMINIOS_OFICIAIS, ALVOS_TYPOSQUATTING, TERMOS_SENSIVEIS,
  EXTENSOES_PERIGOSAS, TERMOS_AMBIGUOS, SETORES_CRITICOS, SUFIXOS_RESTRITOS
} from './marcas.js';
import { maisParecido, esqueleto } from './similaridade.js';

/** Limiares de classificação. Ajustáveis nas opções da extensão. */
export const LIMIARES = { atencao: 25, alto: 50 };

/** Pesos centralizados: um único lugar para calibrar durante os testes. */
export const PESOS = {
  marca_fora_do_oficial: 34,
  gov_falso: 38,
  homoglifo: 40,
  punycode: 28,
  typosquatting: 30,
  sufixo_trocado: 26,
  bonus_setor_critico: 15,  // somado quando a marca imitada é banco, pagamento ou governo
  ip_como_host: 26,
  arroba_na_url: 24,
  extensao_perigosa: 22,
  credenciais_em_http: 16,
  hospedagem_gratuita: 14,
  encurtador: 25,
  tld_abusado: 14,
  subdominios_excessivos: 12,
  hifens_no_dominio: 10,
  url_muito_longa: 8,
  porta_incomum: 10,
  digitos_no_rotulo: 6,
  termos_sensiveis: 6,        // por termo, limitado por MAX_TERMOS
  url_codificada: 10,
  redirecionamento_na_query: 14
};

const MAX_TERMOS_SENSIVEIS = 3;

/**
 * Decide se um termo de marca aparece no host.
 *
 * Substring pura gera falso positivo em português: "receita" casaria com
 * "receitas-de-bolo.com.br" e "claro" com "clarodigital.com.br". Por isso
 * termos curtos ou ambíguos exigem correspondência com um rótulo inteiro
 * (separado por ponto, hífen ou sublinhado); os demais aceitam substring.
 *
 * @param {string} termo
 * @param {string[]} rotulosEsq  rótulos do host já normalizados
 * @param {string} hostEsq       host inteiro normalizado, sem separadores
 */
function marcaAparece(termo, rotulosEsq, hostEsq) {
  const te = esqueleto(termo);
  if (te.length < 3) return false;
  const exigeRotulo = te.length < 6 || TERMOS_AMBIGUOS.has(termo);
  return exigeRotulo ? rotulosEsq.includes(te) : hostEsq.includes(te);
}

/**
 * Executa todas as regras sobre uma URL.
 *
 * @param {string} urlBruta
 * @param {{ paginaTemFormularioSensivel?: boolean }} [contexto]
 * @returns {{
 *   valida: boolean, erro?: string, partes: object, achados: Array,
 *   pontuacao: number, naListaOficial: boolean, marcaOficial: object|null
 * }}
 */
export function analisarHeuristica(urlBruta, contexto = {}) {
  const partes = decompor(urlBruta);
  if (!partes.valida) {
    return { valida: false, erro: partes.erro, partes, achados: [], pontuacao: 0, naListaOficial: false, marcaOficial: null };
  }

  const achados = [];
  const add = (id, titulo, explicacao, peso, evidencia) =>
    achados.push({ id, titulo, explicacao, peso, evidencia });

  const {
    host, protocolo, porta, ehIP, dominioEfetivo, rotuloPrincipal,
    subdominios, sufixo, tld, caminho, query, temPunycode, hostUnicode
  } = partes;

  const urlCompleta = urlBruta;
  const hostEsq = esqueleto(host);
  const rotulosEsq = host.split(/[.\-_]/).map(esqueleto).filter(Boolean);
  const marcaOficial = DOMINIOS_OFICIAIS.get(dominioEfetivo) || null;
  // Sufixos como .gov.br exigem comprovação de vínculo institucional no
  // registro. Quem está sob eles passou por verificação humana — é uma
  // allowlist que não precisa ser mantida à mão.
  const sufixoRestrito = SUFIXOS_RESTRITOS.has(sufixo);
  const naListaOficial = Boolean(marcaOficial) || sufixoRestrito;

  // ── 1. Host é endereço IP ────────────────────────────────────────────────
  if (ehIP) {
    add('ip_como_host', 'Endereço IP no lugar do domínio',
      'Serviços legítimos usam nome de domínio. Um IP cru impede identificar a quem o site pertence e é comum em páginas temporárias de golpe.',
      PESOS.ip_como_host, host);
  }

  // ── 2. Punycode / IDN ────────────────────────────────────────────────────
  if (temPunycode) {
    add('punycode', 'Domínio com caracteres internacionais',
      `O endereço usa codificação Punycode e é exibido como "${hostUnicode}". Essa técnica permite registrar domínios visualmente idênticos a marcas conhecidas usando alfabetos diferentes.`,
      PESOS.punycode, host);
  }

  // ── 3. Marca conhecida fora do domínio oficial ───────────────────────────
  // Só faz sentido se o domínio efetivo não estiver na lista de oficiais.
  if (!naListaOficial && !ehIP) {
    for (const m of MARCAS) {
      const apareceNoHost = m.termos.some((t) => marcaAparece(t, rotulosEsq, hostEsq));
      if (!apareceNoHost) continue;

      if (m.apenasGovBr) {
        // Órgãos públicos brasileiros só registram sob .gov.br.
        if (sufixo !== 'gov.br') {
          add('gov_falso', `Simula serviço público ("${m.marca}")`,
            `O endereço menciona "${m.marca}", mas não está sob .gov.br — o único sufixo que órgãos públicos federais podem registrar. O domínio real é ${dominioEfetivo}.`,
            PESOS.gov_falso, dominioEfetivo);
          break;
        }
      } else {
        const ehOficial = m.oficiais.includes(dominioEfetivo);
        if (!ehOficial) {
          const extra = SETORES_CRITICOS.has(m.setor) ? PESOS.bonus_setor_critico : 0;
          add('marca_fora_do_oficial', `Usa o nome "${m.marca}" fora do domínio oficial`,
            `O nome aparece no endereço, mas o domínio realmente controlado é ${dominioEfetivo}. O domínio oficial é ${m.oficiais[0]}. Colocar a marca no subdomínio é o disfarce mais comum em golpes brasileiros.`,
            PESOS.marca_fora_do_oficial + extra, dominioEfetivo);
          break;
        }
      }
    }
  }

  // ── 4. Typosquatting / homoglifos ────────────────────────────────────────
  if (!naListaOficial && !ehIP) {
    const parecido = maisParecido(dominioEfetivo, rotuloPrincipal, ALVOS_TYPOSQUATTING);
    if (parecido) {
      const marcaAlvo = DOMINIOS_OFICIAIS.get(parecido.alvo);
      const extra = marcaAlvo && SETORES_CRITICOS.has(marcaAlvo.setor)
        ? PESOS.bonus_setor_critico : 0;
      if (parecido.tipo === 'homoglifo') {
        add('homoglifo', 'Caracteres trocados por parecidos',
          `"${rotuloPrincipal}" é visualmente equivalente a "${parecido.rotuloAlvo}" (${parecido.alvo}), mas usa caracteres diferentes. É uma imitação deliberada, não um domínio parecido por acaso.`,
          PESOS.homoglifo + extra, `${dominioEfetivo} ≈ ${parecido.alvo}`);
      } else if (parecido.tipo === 'sufixo-trocado') {
        add('sufixo_trocado', 'Mesmo nome, terminação diferente',
          `O nome confere com ${parecido.alvo}, mas a terminação é ".${sufixo}". Domínios com terminações diferentes são registros independentes e podem pertencer a qualquer pessoa.`,
          PESOS.sufixo_trocado + extra, `${dominioEfetivo} vs ${parecido.alvo}`);
      } else {
        add('typosquatting', 'Domínio quase igual a um site conhecido',
          `Diferença de ${parecido.distancia} caractere(s) para ${parecido.alvo}. Pode ser erro de digitação explorado por um domínio registrado de propósito.`,
          PESOS.typosquatting + extra, `${dominioEfetivo} ≈ ${parecido.alvo}`);
      }
    }
  }

  // ── 5. Estrutura do host ─────────────────────────────────────────────────
  if (!ehIP) {
    if (subdominios.length >= 3) {
      add('subdominios_excessivos', `${subdominios.length} subdomínios encadeados`,
        `Quanto mais subdomínios, mais longe o domínio real fica do início do endereço. Aqui o domínio real é ${dominioEfetivo}.`,
        PESOS.subdominios_excessivos, subdominios.join('.'));
    }

    const hifens = (rotuloPrincipal.match(/-/g) || []).length;
    if (hifens >= 3) {
      add('hifens_no_dominio', 'Muitos hífens no nome do domínio',
        'Nomes longos com vários hífens são usados para montar frases que passam credibilidade, como "banco-atendimento-seguro".',
        PESOS.hifens_no_dominio, rotuloPrincipal);
    }

    if (/\d/.test(rotuloPrincipal) && /[a-z]/.test(rotuloPrincipal)) {
      add('digitos_no_rotulo', 'Números misturados ao nome',
        'Dígitos no meio do nome podem substituir letras parecidas ou apenas gerar variações descartáveis do mesmo golpe.',
        PESOS.digitos_no_rotulo, rotuloPrincipal);
    }

    if (TLDS_ABUSADOS.has(tld)) {
      add('tld_abusado', `Terminação ".${tld}" com alto índice de abuso`,
        'Registro barato ou gratuito, muito usado em campanhas descartáveis de phishing. Não condena sozinho, mas pesa junto com os demais sinais.',
        PESOS.tld_abusado, `.${tld}`);
    }

    if (HOSPEDAGEM_GRATUITA.has(sufixo)) {
      add('hospedagem_gratuita', 'Hospedagem gratuita com subdomínio livre',
        `Qualquer pessoa cria um endereço sob "${sufixo}" em minutos e sem custo. Empresas e bancos não atendem clientes por esse tipo de endereço.`,
        PESOS.hospedagem_gratuita, sufixo);
    }

    if (ENCURTADORES.has(dominioEfetivo)) {
      add('encurtador', 'Link encurtado',
        'O destino real fica escondido até o clique. Encurtadores não são maliciosos por si, mas impedem qualquer avaliação prévia do endereço.',
        PESOS.encurtador, dominioEfetivo);
    }
  }

  if (porta && porta !== '80' && porta !== '443') {
    add('porta_incomum', `Porta não padrão (${porta})`,
      'Sites públicos usam 80 ou 443. Portas alternativas costumam indicar servidor improvisado.',
      PESOS.porta_incomum, porta);
  }

  // ── 6. Estrutura da URL completa ─────────────────────────────────────────
  if (urlCompleta.includes('@')) {
    add('arroba_na_url', 'Símbolo @ dentro do endereço',
      'Tudo que vem antes do @ é ignorado pelo navegador. Isso permite escrever "https://bb.com.br@site-falso.top" e acessar site-falso.top.',
      PESOS.arroba_na_url, urlCompleta.slice(0, 80));
  }

  if (urlCompleta.length > 100) {
    add('url_muito_longa', `Endereço com ${urlCompleta.length} caracteres`,
      'Endereços longos dificultam ver o domínio real, principalmente no celular, onde a barra corta o texto.',
      PESOS.url_muito_longa, `${urlCompleta.length} caracteres`);
  }

  const percentuais = (urlCompleta.match(/%[0-9a-f]{2}/gi) || []).length;
  if (percentuais >= 4) {
    add('url_codificada', 'Trechos codificados no endereço',
      'Codificação percentual em excesso costuma ser usada para esconder palavras ou outro endereço dentro da URL.',
      PESOS.url_codificada, `${percentuais} sequências`);
  }

  const redir = /[?&](url|link|redirect|redirect_uri|next|goto|dest|destino|continue|r|u)=https?%3a|[?&](url|link|redirect|next|goto|dest|destino|continue)=https?:/i;
  if (redir.test(urlCompleta)) {
    add('redirecionamento_na_query', 'Outro endereço embutido nos parâmetros',
      'A URL carrega um segundo endereço como parâmetro. É a forma clássica de usar um site confiável como trampolim para uma página fraudulenta.',
      PESOS.redirecionamento_na_query, query.slice(0, 80));
  }

  const caminhoMin = caminho.toLowerCase();
  const extensao = EXTENSOES_PERIGOSAS.find((e) => caminhoMin.endsWith(e));
  if (extensao) {
    add('extensao_perigosa', `Aponta para arquivo ${extensao}`,
      'O endereço leva direto a um arquivo executável ou instalável, e não a uma página.',
      PESOS.extensao_perigosa, caminho.slice(-60));
  }

  // ── 7. Termos sensíveis ──────────────────────────────────────────────────
  if (!naListaOficial) {
    const alvoTexto = esqueleto(host + caminho + query);
    const encontrados = [];
    for (const termo of TERMOS_SENSIVEIS) {
      const te = esqueleto(termo);
      if (te.length >= 3 && alvoTexto.includes(te)) encontrados.push(termo);
      if (encontrados.length >= MAX_TERMOS_SENSIVEIS) break;
    }
    if (encontrados.length >= 2) {
      add('termos_sensiveis', `Termos de urgência ou financeiros (${encontrados.length})`,
        `Palavras como ${encontrados.map((t) => `"${t}"`).join(', ')} no endereço são usadas para dar aparência de legitimidade e pressa. Isoladas não significam nada; combinadas, pesam.`,
        PESOS.termos_sensiveis * encontrados.length, encontrados.join(', '));
    }
  }

  // ── 8. Transporte ────────────────────────────────────────────────────────
  if (protocolo === 'http') {
    const temFormulario = contexto.paginaTemFormularioSensivel === true;
    add('credenciais_em_http', temFormulario
      ? 'Formulário de senha em conexão não criptografada'
      : 'Conexão sem criptografia (HTTP)',
      temFormulario
        ? 'A página pede dados sensíveis e envia tudo em texto aberto, legível por qualquer intermediário da rede.'
        : 'O tráfego não é criptografado. Sozinho não indica fraude, mas nenhuma instituição financeira opera assim hoje.',
      temFormulario ? PESOS.credenciais_em_http + 10 : PESOS.credenciais_em_http,
      protocolo);
  }

  // ── Pontuação ────────────────────────────────────────────────────────────
  let pontuacao = achados.reduce((s, a) => s + a.peso, 0);

  // Allowlist: domínio oficial reconhecido zera os sinais estruturais fracos,
  // reduzindo falsos positivos em sites legítimos com URLs longas ou muitos
  // subdomínios (ex.: caminhos internos do Mercado Livre).
  if (naListaOficial) pontuacao = Math.min(pontuacao, LIMIARES.atencao - 1);

  pontuacao = Math.max(0, Math.min(100, Math.round(pontuacao)));

  return {
    valida: true, partes, achados, pontuacao, naListaOficial, sufixoRestrito,
    marcaOficial: marcaOficial || (sufixoRestrito
      ? { marca: `Domínio institucional .${sufixo}`, setor: 'governo' }
      : null)
  };
}

/**
 * Traduz pontuação em nível de risco (sistema semafórico).
 * @param {number} pontuacao
 * @param {{atencao:number, alto:number}} [limiares]
 * @returns {'baixo'|'atencao'|'alto'}
 */
export function nivelDeRisco(pontuacao, limiares = LIMIARES) {
  if (pontuacao >= limiares.alto) return 'alto';
  if (pontuacao >= limiares.atencao) return 'atencao';
  return 'baixo';
}
