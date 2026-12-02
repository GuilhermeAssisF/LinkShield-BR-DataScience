/**
 * Teste de sanidade do motor heurístico, executável fora do navegador:
 *   node tests/verificar.js
 * Só depende de heuristica.js/dominio.js/similaridade.js/marcas.js, que não
 * usam nenhuma API do Chrome de propósito — é o que torna essa camada testável.
 */
import { analisarHeuristica, nivelDeRisco } from '../src/lib/heuristica.js';
import { decompor } from '../src/lib/dominio.js';

const CASOS = [
  // [url, nivel esperado]
  ['https://www.itau.com.br/', 'baixo'],
  ['https://www.gov.br/inss/pt-br', 'baixo'],
  ['https://www.mercadolivre.com.br/ofertas?deal=abc123', 'baixo'],
  ['https://shopee.com.br/alltech', 'baixo'],
  ['https://bradesco.com.atendimento-cliente-seguro.top/login', 'alto'],
  ['http://192.168.10.4/pix/atualizar-cadastro', 'alto'],
  ['https://meu-inss-beneficio.com/consulta', 'alto'],
  ['https://www.1tau.com.br/', 'alto'],
  ['https://gov-br-restituicao.xyz/imposto', 'alto'],
  ['https://nubank-seguranca.web.app/desbloqueio', 'alto'],
  ['https://www.paypaI.com/signin', 'alto'],
  ['https://correios-rastreio-taxa.online/pagamento', 'alto'],
  ['https://bit.ly/3xYz', 'atencao'],
  ['https://blog.exemplo.com.br/post/como-fazer-pao', 'baixo']
];

let ok = 0, falhas = [];
console.log('\nURL'.padEnd(62), 'PONTOS'.padStart(7), 'NÍVEL'.padStart(9), '  FATOR PRINCIPAL');
console.log('─'.repeat(120));

for (const [url, esperado] of CASOS) {
  const r = analisarHeuristica(url);
  const nivel = nivelDeRisco(r.pontuacao);
  const principal = r.achados.sort((a,b)=>b.peso-a.peso)[0]?.id || '—';
  const marca = nivel === esperado ? ' ' : '✗';
  if (nivel === esperado) ok++; else falhas.push([url, esperado, nivel, r.pontuacao]);
  console.log(
    marca + url.slice(0, 60).padEnd(61),
    String(r.pontuacao).padStart(7),
    nivel.padStart(9),
    '  ' + principal
  );
}

console.log('─'.repeat(120));
console.log(`${ok}/${CASOS.length} casos com o nível esperado.`);
if (falhas.length) {
  console.log('\nDivergências (esperado -> obtido):');
  for (const [u,e,o,p] of falhas) console.log(`  ${u}\n    ${e} -> ${o} (${p} pontos)`);
}

// Sanidade da decomposição de domínio, que é a base de tudo
console.log('\nDecomposição:');
for (const h of ['www.itau.com.br','bradesco.com.seguro.top','nubank-x.web.app','www.gov.br','1.2.3.4']) {
  const d = decompor(`https://${h}/`);
  console.log(`  ${h.padEnd(30)} sub="${d.subdominio}" dominio="${d.dominioEfetivo}" sufixo="${d.sufixo}"`);
}
