/**
 * dominio.js
 * Decomposição de URLs e identificação do "domínio efetivo" (eTLD+1).
 *
 * Por que isso existe:
 * um split ingênuo por "." quebra no Brasil. Em "itau.com.br", os dois últimos
 * rótulos são "com.br", que é um sufixo público — o domínio registrável é
 * "itau.com.br" (três rótulos), e não "com.br". Errar isso invalida toda a
 * heurística de subdomínio e de typosquatting.
 */

// Sufixos públicos de dois ou mais rótulos relevantes para o escopo do trabalho.
// A lista oficial (publicsuffix.org) tem ~9 mil entradas; aqui usamos um
// subconjunto suficiente para o cenário brasileiro e os domínios globais mais
// acessados. Para produção, o ideal é embarcar a lista completa e atualizá-la.
const SUFIXOS_COMPOSTOS = new Set([
  // Brasil — genéricos
  'com.br', 'net.br', 'org.br', 'edu.br', 'gov.br', 'mil.br', 'art.br',
  'ind.br', 'inf.br', 'rec.br', 'srv.br', 'tur.br', 'tv.br', 'etc.br',
  'adm.br', 'adv.br', 'arq.br', 'ato.br', 'bio.br', 'blog.br', 'cim.br',
  'cng.br', 'cnt.br', 'ecn.br', 'eco.br', 'emp.br', 'eng.br', 'esp.br',
  'far.br', 'flog.br', 'fnd.br', 'fot.br', 'fst.br', 'g12.br', 'geo.br',
  'ggf.br', 'imb.br', 'jor.br', 'jus.br', 'leg.br', 'lel.br', 'log.br',
  'mat.br', 'med.br', 'mus.br', 'não.br', 'nom.br', 'not.br', 'ntr.br',
  'odo.br', 'ppg.br', 'pro.br', 'psc.br', 'psi.br', 'qsl.br', 'radio.br',
  'seg.br', 'slg.br', 'taxi.br', 'teo.br', 'trd.br', 'vet.br', 'vlog.br',
  'wiki.br', 'zlg.br', 'app.br', 'dev.br',

  // Outros países frequentes em golpes direcionados ao Brasil
  'com.pt', 'com.ar', 'com.mx', 'com.co', 'com.uy', 'com.py', 'com.bo',
  'com.pe', 'com.ve', 'com.cl', 'co.uk', 'org.uk', 'gov.uk', 'com.au',
  'co.jp', 'com.cn', 'co.in', 'com.tr', 'com.ua', 'com.ru',

  // Plataformas de hospedagem gratuita (tratadas como sufixo para que o
  // subdomínio do atacante não seja confundido com um domínio registrado)
  'web.app', 'firebaseapp.com', 'pages.dev', 'workers.dev', 'r2.dev',
  'netlify.app', 'vercel.app', 'github.io', 'gitlab.io', 'glitch.me',
  'repl.co', 'replit.app', 'herokuapp.com', 'azurewebsites.net',
  'onrender.com', 'surge.sh', 'weebly.com', 'wixsite.com', 'blogspot.com',
  'duckdns.org', 'ngrok.io', 'ngrok-free.app', 'loca.lt', 'serveo.net',
  'sharepoint.com', 's3.amazonaws.com'
]);

/** Hospedagens gratuitas / túneis: subdomínio livre, alvo comum de phishing. */
export const HOSPEDAGEM_GRATUITA = new Set([
  'web.app', 'firebaseapp.com', 'pages.dev', 'workers.dev', 'r2.dev',
  'netlify.app', 'vercel.app', 'github.io', 'glitch.me', 'repl.co',
  'replit.app', 'herokuapp.com', 'onrender.com', 'surge.sh', 'weebly.com',
  'wixsite.com', 'blogspot.com', 'duckdns.org', 'ngrok.io', 'ngrok-free.app',
  'loca.lt', 'serveo.net', '000webhostapp.com', 'temp.swtest.ru'
]);

/** Encurtadores e redirecionadores. */
export const ENCURTADORES = new Set([
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'is.gd', 'cutt.ly', 'rebrand.ly',
  'shorturl.at', 'encurtador.com.br', 'l1nq.com', 'linktr.ee', 'bl.ink',
  'ow.ly', 'buff.ly', 'rb.gy', 'shorte.st', 'v.gd', 'tiny.cc', 'urlz.fr',
  'short.io', 'gg.gg', 'nnn.gg', 'me.gg'
]);

/** TLDs com histórico alto de abuso e baixo custo de registro. */
export const TLDS_ABUSADOS = new Set([
  'zip', 'mov', 'top', 'xyz', 'click', 'link', 'gq', 'cf', 'ml', 'tk', 'ga',
  'cfd', 'sbs', 'rest', 'quest', 'bond', 'cyou', 'icu', 'buzz', 'monster',
  'live', 'fun', 'lol', 'shop', 'store', 'online', 'site', 'website',
  'space', 'fit', 'autos', 'boats', 'beauty', 'hair', 'skin', 'mom',
  'wiki', 'work', 'support', 'ru', 'su', 'cn', 'cc', 'ws', 'to', 'pw'
]);

const REGEX_IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/**
 * Verifica se o host é um endereço IP literal (v4 ou v6).
 * @param {string} host
 * @returns {boolean}
 */
export function ehEnderecoIP(host) {
  if (!host) return false;
  if (host.startsWith('[') && host.endsWith(']')) return true; // IPv6
  const m = host.match(REGEX_IPV4);
  if (!m) return false;
  return m.slice(1).every((oct) => Number(oct) <= 255);
}

/**
 * Encontra o sufixo público do host.
 * @param {string} host  host já em minúsculas, sem porta
 * @returns {string} ex.: "com.br", "com", "web.app"
 */
export function sufixoPublico(host) {
  const partes = host.split('.');
  for (let i = Math.max(0, partes.length - 3); i < partes.length; i++) {
    const candidato = partes.slice(i).join('.');
    if (SUFIXOS_COMPOSTOS.has(candidato)) return candidato;
  }
  return partes[partes.length - 1] || '';
}

/**
 * Decompõe uma URL nas partes usadas pela análise.
 *
 * @param {string} urlBruta
 * @returns {{
 *   valida: boolean, erro?: string, url?: URL, protocolo?: string,
 *   host?: string, porta?: string, ehIP?: boolean, sufixo?: string,
 *   dominioEfetivo?: string, rotuloPrincipal?: string, subdominio?: string,
 *   subdominios?: string[], caminho?: string, query?: string, fragmento?: string,
 *   tld?: string, temPunycode?: boolean, hostUnicode?: string
 * }}
 */
export function decompor(urlBruta) {
  let url;
  try {
    url = new URL(urlBruta);
  } catch {
    return { valida: false, erro: 'URL malformada' };
  }

  if (!/^https?:$/.test(url.protocol)) {
    return { valida: false, erro: `Protocolo fora do escopo: ${url.protocol}` };
  }

  const host = url.hostname.toLowerCase();
  const ehIP = ehEnderecoIP(host);

  const base = {
    valida: true,
    url,
    protocolo: url.protocol.replace(':', ''),
    host,
    porta: url.port,
    ehIP,
    caminho: url.pathname,
    query: url.search,
    fragmento: url.hash,
    temPunycode: host.includes('xn--'),
    hostUnicode: decodificarPunycode(host)
  };

  if (ehIP) {
    return {
      ...base,
      sufixo: '',
      tld: '',
      dominioEfetivo: host,
      rotuloPrincipal: host,
      subdominio: '',
      subdominios: []
    };
  }

  const sufixo = sufixoPublico(host);
  const semSufixo = host.endsWith('.' + sufixo)
    ? host.slice(0, -(sufixo.length + 1))
    : host;
  const rotulos = semSufixo ? semSufixo.split('.') : [];
  const rotuloPrincipal = rotulos.length ? rotulos[rotulos.length - 1] : '';
  const subdominios = rotulos.slice(0, -1);

  return {
    ...base,
    sufixo,
    tld: sufixo.split('.').pop(),
    dominioEfetivo: rotuloPrincipal ? `${rotuloPrincipal}.${sufixo}` : host,
    rotuloPrincipal,
    subdominio: subdominios.join('.'),
    subdominios
  };
}

/**
 * Converte rótulos Punycode (xn--) de volta para Unicode, para exibir ao
 * usuário o que o domínio realmente parece. Usa URL como decodificador nativo.
 * @param {string} host
 * @returns {string}
 */
export function decodificarPunycode(host) {
  if (!host.includes('xn--')) return host;
  try {
    // O construtor de URL normaliza IDN; lendo de volta obtemos a forma exibida.
    const u = new URL(`https://${host}`);
    return u.hostname;
  } catch {
    return host;
  }
}
