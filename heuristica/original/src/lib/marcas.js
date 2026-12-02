/**
 * marcas.js
 * Base local de marcas e seus domínios oficiais.
 *
 * Serve a dois propósitos distintos na análise:
 *  1. Lista de referência para detectar typosquatting (distância de edição).
 *  2. Detecção de "marca fora do domínio oficial": se o nome "bradesco" aparece
 *     em qualquer parte do host mas o domínio efetivo não é bradesco.com.br,
 *     há forte indício de imitação. Esse é o padrão dominante nos golpes
 *     brasileiros (bradesco.com.seguranca-cliente.top).
 *
 * O campo `termos` guarda as formas como a marca costuma aparecer escrita.
 * O campo `oficiais` guarda os domínios efetivos legítimos daquela marca.
 */

export const MARCAS = [
  // ── Bancos e instituições financeiras ─────────────────────────────────────
  { marca: 'Banco do Brasil', termos: ['bancodobrasil', 'bb'], oficiais: ['bb.com.br', 'bancobrasil.com.br'], setor: 'banco' },
  { marca: 'Caixa Econômica', termos: ['caixa', 'caixaeconomica', 'cef'], oficiais: ['caixa.gov.br', 'caixa.com.br'], setor: 'banco' },
  { marca: 'Itaú', termos: ['itau', 'itaú', 'itauunibanco'], oficiais: ['itau.com.br', 'iti.itau'], setor: 'banco' },
  { marca: 'Bradesco', termos: ['bradesco'], oficiais: ['bradesco.com.br', 'bradesconet.com.br'], setor: 'banco' },
  { marca: 'Santander', termos: ['santander'], oficiais: ['santander.com.br'], setor: 'banco' },
  { marca: 'Nubank', termos: ['nubank', 'nuconta'], oficiais: ['nubank.com.br'], setor: 'banco' },
  { marca: 'Banco Inter', termos: ['bancointer', 'interbanco'], oficiais: ['inter.co', 'bancointer.com.br'], setor: 'banco' },
  { marca: 'C6 Bank', termos: ['c6bank'], oficiais: ['c6bank.com.br'], setor: 'banco' },
  { marca: 'Banrisul', termos: ['banrisul'], oficiais: ['banrisul.com.br'], setor: 'banco' },
  { marca: 'Sicredi', termos: ['sicredi'], oficiais: ['sicredi.com.br'], setor: 'banco' },
  { marca: 'Sicoob', termos: ['sicoob'], oficiais: ['sicoob.com.br'], setor: 'banco' },
  { marca: 'Banco Safra', termos: ['bancosafra'], oficiais: ['safra.com.br'], setor: 'banco' },
  { marca: 'BTG Pactual', termos: ['btgpactual'], oficiais: ['btgpactual.com'], setor: 'banco' },
  { marca: 'Banco Original', termos: ['bancooriginal'], oficiais: ['original.com.br'], setor: 'banco' },
  { marca: 'Will Bank', termos: ['willbank'], oficiais: ['willbank.com.br'], setor: 'banco' },
  { marca: 'PicPay', termos: ['picpay'], oficiais: ['picpay.com'], setor: 'pagamento' },
  { marca: 'Mercado Pago', termos: ['mercadopago'], oficiais: ['mercadopago.com.br', 'mercadopago.com'], setor: 'pagamento' },
  { marca: 'PagBank', termos: ['pagbank', 'pagseguro'], oficiais: ['pagbank.com.br', 'pagseguro.uol.com.br'], setor: 'pagamento' },
  { marca: 'Stone', termos: ['stonepagamentos'], oficiais: ['stone.com.br'], setor: 'pagamento' },
  { marca: 'Cielo', termos: ['cielo'], oficiais: ['cielo.com.br'], setor: 'pagamento' },
  { marca: 'Getnet', termos: ['getnet'], oficiais: ['getnet.com.br'], setor: 'pagamento' },
  { marca: 'InfinitePay', termos: ['infinitepay'], oficiais: ['infinitepay.io'], setor: 'pagamento' },

  // ── Governo ───────────────────────────────────────────────────────────────
  { marca: 'Gov.br', termos: ['govbr', 'gov'], oficiais: [], setor: 'governo', apenasGovBr: true },
  { marca: 'Receita Federal', termos: ['receitafederal', 'receita'], oficiais: [], setor: 'governo', apenasGovBr: true },
  { marca: 'INSS', termos: ['inss', 'meuinss'], oficiais: [], setor: 'governo', apenasGovBr: true },
  { marca: 'Detran', termos: ['detran'], oficiais: [], setor: 'governo', apenasGovBr: true },
  { marca: 'Serasa', termos: ['serasa', 'serasaexperian'], oficiais: ['serasa.com.br', 'serasaexperian.com.br'], setor: 'credito' },
  { marca: 'SPC Brasil', termos: ['spcbrasil'], oficiais: ['spcbrasil.org.br'], setor: 'credito' },

  // ── Comércio eletrônico ───────────────────────────────────────────────────
  { marca: 'Mercado Livre', termos: ['mercadolivre', 'mercadolibre'], oficiais: ['mercadolivre.com.br', 'mercadolibre.com'], setor: 'ecommerce' },
  { marca: 'Magazine Luiza', termos: ['magazineluiza', 'magalu'], oficiais: ['magazineluiza.com.br', 'magalu.com'], setor: 'ecommerce' },
  { marca: 'Americanas', termos: ['americanas', 'lojasamericanas'], oficiais: ['americanas.com.br'], setor: 'ecommerce' },
  { marca: 'Casas Bahia', termos: ['casasbahia'], oficiais: ['casasbahia.com.br'], setor: 'ecommerce' },
  { marca: 'Amazon', termos: ['amazon'], oficiais: ['amazon.com.br', 'amazon.com'], setor: 'ecommerce' },
  { marca: 'Shopee', termos: ['shopee'], oficiais: ['shopee.com.br', 'shopee.com'], setor: 'ecommerce' },
  { marca: 'Shein', termos: ['shein'], oficiais: ['shein.com', 'shein.com.br'], setor: 'ecommerce' },
  { marca: 'AliExpress', termos: ['aliexpress'], oficiais: ['aliexpress.com'], setor: 'ecommerce' },
  { marca: 'Netshoes', termos: ['netshoes'], oficiais: ['netshoes.com.br'], setor: 'ecommerce' },
  { marca: 'Kabum', termos: ['kabum'], oficiais: ['kabum.com.br'], setor: 'ecommerce' },

  // ── Entregas e logística ──────────────────────────────────────────────────
  { marca: 'Correios', termos: ['correios'], oficiais: ['correios.com.br'], setor: 'entrega' },
  { marca: 'Jadlog', termos: ['jadlog'], oficiais: ['jadlog.com.br'], setor: 'entrega' },
  { marca: 'Loggi', termos: ['loggi'], oficiais: ['loggi.com'], setor: 'entrega' },
  { marca: 'DHL', termos: ['dhl'], oficiais: ['dhl.com'], setor: 'entrega' },
  { marca: 'FedEx', termos: ['fedex'], oficiais: ['fedex.com'], setor: 'entrega' },

  // ── Telecom e utilidades ──────────────────────────────────────────────────
  { marca: 'Vivo', termos: ['vivo'], oficiais: ['vivo.com.br'], setor: 'telecom' },
  { marca: 'Claro', termos: ['claro'], oficiais: ['claro.com.br'], setor: 'telecom' },
  { marca: 'TIM', termos: ['timbrasil'], oficiais: ['tim.com.br'], setor: 'telecom' },
  { marca: 'Enel', termos: ['enel'], oficiais: ['enel.com.br', 'enel.com'], setor: 'utilidade' },
  { marca: 'Cemig', termos: ['cemig'], oficiais: ['cemig.com.br'], setor: 'utilidade' },
  { marca: 'Copel', termos: ['copel'], oficiais: ['copel.com'], setor: 'utilidade' },
  { marca: 'Sabesp', termos: ['sabesp'], oficiais: ['sabesp.com.br'], setor: 'utilidade' },

  // ── Plataformas globais ───────────────────────────────────────────────────
  { marca: 'Google', termos: ['google', 'gmail'], oficiais: ['google.com', 'google.com.br', 'gmail.com', 'googleapis.com', 'googleusercontent.com', 'gstatic.com', 'youtube.com'], setor: 'plataforma' },
  { marca: 'Microsoft', termos: ['microsoft', 'outlook', 'office365'], oficiais: ['microsoft.com', 'outlook.com', 'live.com', 'office.com', 'microsoftonline.com'], setor: 'plataforma' },
  { marca: 'Apple', termos: ['apple', 'icloud'], oficiais: ['apple.com', 'icloud.com'], setor: 'plataforma' },
  { marca: 'WhatsApp', termos: ['whatsapp'], oficiais: ['whatsapp.com', 'wa.me'], setor: 'plataforma' },
  { marca: 'Instagram', termos: ['instagram'], oficiais: ['instagram.com'], setor: 'plataforma' },
  { marca: 'Facebook', termos: ['facebook'], oficiais: ['facebook.com', 'fb.com'], setor: 'plataforma' },
  { marca: 'Netflix', termos: ['netflix'], oficiais: ['netflix.com'], setor: 'plataforma' },
  { marca: 'Spotify', termos: ['spotify'], oficiais: ['spotify.com'], setor: 'plataforma' },
  { marca: 'Steam', termos: ['steam', 'steampowered'], oficiais: ['steampowered.com', 'steamcommunity.com'], setor: 'plataforma' },
  { marca: 'PayPal', termos: ['paypal'], oficiais: ['paypal.com', 'paypal.com.br'], setor: 'pagamento' },
  { marca: 'Binance', termos: ['binance'], oficiais: ['binance.com'], setor: 'cripto' },
  { marca: 'Mercado Bitcoin', termos: ['mercadobitcoin'], oficiais: ['mercadobitcoin.com.br'], setor: 'cripto' }
];

/** Índice: domínio oficial -> marca. Usado como allowlist. */
export const DOMINIOS_OFICIAIS = new Map();
for (const m of MARCAS) {
  for (const d of m.oficiais) DOMINIOS_OFICIAIS.set(d, m);
}

/** Lista plana de domínios usados como alvo na comparação por distância. */
export const ALVOS_TYPOSQUATTING = [...DOMINIOS_OFICIAIS.keys()];

/**
 * Termos de urgência, segurança e serviços recorrentes em phishing brasileiro.
 * Peso individual baixo: sozinhos não condenam, mas somam quando combinados.
 */
export const TERMOS_SENSIVEIS = [
  // Ação e urgência
  'login', 'signin', 'entrar', 'acesso', 'acessar', 'senha', 'senhas',
  'atualizar', 'atualizacao', 'recadastro', 'recadastramento', 'confirmar',
  'confirmacao', 'validar', 'validacao', 'verificar', 'verificacao',
  'desbloquear', 'desbloqueio', 'bloqueado', 'bloqueio', 'suspenso',
  'regularizar', 'regularizacao', 'pendencia', 'pendente', 'urgente',
  'expirar', 'expirado', 'ultimo-dia', 'aviso', 'alerta', 'notificacao',

  // Financeiro e serviços brasileiros
  'pix', 'chavepix', 'boleto', 'boletos', 'fatura', 'faturas', 'segunda-via',
  'segundavia', 'cobranca', 'debito', 'cartao', 'credito', 'limite',
  'saldo', 'extrato', 'transferencia', 'emprestimo',
  'consignado', 'fgts', 'inss', 'beneficio', 'auxilio', 'restituicao',
  'imposto', 'irpf', 'darf', 'multa', 'ipva', 'licenciamento', 'cnh',
  'titulo', 'nfe', 'nota-fiscal', 'divida', 'negativado', 'score',

  // Entrega
  'rastreio', 'rastreamento', 'encomenda', 'entrega', 'pacote', 'taxa',
  'alfandega', 'importacao', 'redespacho',

  // Isca genérica
  'premio', 'sorteio', 'ganhador', 'promocao', 'oferta', 'cupom',
  'gratis', 'brinde', 'recompensa', 'seguro', 'seguranca', 'suporte',
  'atendimento', 'central', 'cliente', 'conta', 'contas'
];

/**
 * Termos de marca que também são palavras comuns em português (ou prefixos de
 * outras palavras). Para eles, a correspondência precisa ser com um rótulo
 * inteiro do host — "receita" não pode casar com "receitas-de-bolo.com.br",
 * nem "amazon" com "amazonia.com.br".
 *
 * Termos curtos (< 6 caracteres) já recebem esse tratamento automaticamente.
 */
export const TERMOS_AMBIGUOS = new Set([
  'receita', 'amazon', 'original', 'entrega', 'seguro', 'central',
  'atendimento', 'credito', 'inter'
]);

/** Setores em que imitar a marca é sempre grave: eleva o peso da suspeita. */
export const SETORES_CRITICOS = new Set(['banco', 'pagamento', 'governo', 'credito', 'cripto']);

/** Sufixos que só podem ser registrados por entidades verificadas no Brasil. */
export const SUFIXOS_RESTRITOS = new Set(['gov.br', 'jus.br', 'leg.br', 'mil.br', 'edu.br']);

/** Extensões de arquivo perigosas quando aparecem no caminho da URL. */
export const EXTENSOES_PERIGOSAS = [
  '.exe', '.scr', '.bat', '.cmd', '.msi', '.vbs', '.js', '.jar', '.apk',
  '.ps1', '.hta', '.pif', '.com', '.lnk', '.iso', '.img'
];
