import { analisarHeuristica, nivelDeRisco } from '../src/lib/heuristica.js';
const LEGITIMAS = [
  'https://www.google.com/search?q=teste+de+busca+com+parametros',
  'https://www.youtube.com/watch?v=dQw4w9WgXcQ',
  'https://www.receitasnestle.com.br/receitas/bolo-de-cenoura',
  'https://www.tudogostoso.com.br/receita/1234-bolo-de-fuba.html',
  'https://amazonia.org.br/quem-somos',
  'https://www.clarodigital.com.br/planos',
  'https://www.ifsuldeminas.edu.br/machado',
  'https://www2.camara.leg.br/atividade-legislativa',
  'https://www.tjmg.jus.br/portal-tjmg/',
  'https://www.gov.br/receitafederal/pt-br/assuntos/irpf/atualizar-dados',
  'https://www.caixa.gov.br/beneficios-trabalhador/fgts/Paginas/default.aspx',
  'https://conta.itau.com.br/login',
  'https://www.nubank.com.br/contato/',
  'https://sso.acesso.gov.br/login?client_id=meu.inss.gov.br',
  'https://produto.mercadolivre.com.br/MLB-123456-camera-de-seguranca-_JM',
  'https://shopee.com.br/Suporte-Camera-3D-i.123.456',
  'https://www.magazineluiza.com.br/busca/notebook/',
  'https://developer.chrome.com/docs/extensions/mv3/intro/',
  'https://stackoverflow.com/questions/1234/como-validar-url',
  'https://pt.wikipedia.org/wiki/Phishing',
  'https://www.correios.com.br/rastreamento',
  'https://www.bb.com.br/site/pra-voce/',
  'https://alltech-os.vercel.app/',
  'https://console.firebase.google.com/project/teste/firestore',
  'https://github.com/pierre/linkshield',
];
let flags = 0;
for (const u of LEGITIMAS) {
  const r = analisarHeuristica(u);
  const n = nivelDeRisco(r.pontuacao);
  if (n !== 'baixo') { flags++;
    console.log(`FP  ${n.padEnd(8)} ${String(r.pontuacao).padStart(3)}  ${u}`);
    r.achados.forEach(a => console.log(`        · ${a.id} (+${a.peso}) ${a.evidencia}`));
  } else {
    console.log(`ok  ${'baixo'.padEnd(8)} ${String(r.pontuacao).padStart(3)}  ${u}`);
  }
}
console.log(`\nFalsos positivos: ${flags}/${LEGITIMAS.length} (${(flags/LEGITIMAS.length*100).toFixed(1)}%)`);
