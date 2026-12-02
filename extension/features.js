// Extrator lexical local; sem fetch, DOM ou APIs Chrome.
export const FEATURE_NAMES = ["URLLength", "DomainLength", "IsDomainIP", "IsHTTPS", "URLLength_log1p", "DomainLength_log1p", "razao_dominio_url", "profundidade_caminho", "tem_query", "qtd_digitos_url", "proporcao_digitos_url", "faixa_url_curta", "faixa_url_media", "faixa_url_longa", "faixa_url_muito_longa", "comprimento_caminho", "comprimento_query", "comprimento_fragmento", "qtd_rotulos_host", "qtd_pontos_host", "qtd_hifens_host", "qtd_barras_caminho", "qtd_arrobas", "qtd_percentuais", "qtd_iguais", "qtd_e_comercial", "qtd_underscores", "qtd_interrogacoes", "qtd_letras_ascii", "proporcao_simbolos", "qtd_digitos_host", "proporcao_digitos_host", "porta_incomum", "qtd_parametros", "tem_fragmento", "tem_punycode", "qtd_escapes_percentuais", "entropia_url", "entropia_host", "qtd_termos_sensiveis", "tem_url_em_query", "tem_userinfo", "qtd_subdominios_aprox"];
export const FEATURE_SETS = {"A_basico": ["URLLength", "DomainLength", "IsDomainIP", "IsHTTPS"], "B_transformado": ["URLLength", "DomainLength", "IsDomainIP", "IsHTTPS", "URLLength_log1p", "DomainLength_log1p", "razao_dominio_url", "profundidade_caminho", "tem_query", "qtd_digitos_url", "proporcao_digitos_url", "faixa_url_curta", "faixa_url_media", "faixa_url_longa", "faixa_url_muito_longa"], "C_expandido": ["URLLength", "DomainLength", "IsDomainIP", "IsHTTPS", "URLLength_log1p", "DomainLength_log1p", "razao_dominio_url", "profundidade_caminho", "tem_query", "qtd_digitos_url", "proporcao_digitos_url", "faixa_url_curta", "faixa_url_media", "faixa_url_longa", "faixa_url_muito_longa", "comprimento_caminho", "comprimento_query", "comprimento_fragmento", "qtd_rotulos_host", "qtd_pontos_host", "qtd_hifens_host", "qtd_barras_caminho", "qtd_arrobas", "qtd_percentuais", "qtd_iguais", "qtd_e_comercial", "qtd_underscores", "qtd_interrogacoes", "qtd_letras_ascii", "proporcao_simbolos", "qtd_digitos_host", "proporcao_digitos_host", "porta_incomum", "qtd_parametros", "tem_fragmento", "tem_punycode", "qtd_escapes_percentuais", "entropia_url", "entropia_host", "qtd_termos_sensiveis", "tem_url_em_query", "tem_userinfo", "qtd_subdominios_aprox"]};
const TERMS = ["login", "senha", "password", "verify", "verificar", "validacao", "verification", "account", "conta", "pagamento", "payment", "secure", "seguranca", "update", "atualizar", "confirm", "confirmar", "recuperar", "access", "acesso"];
const low = s=>s.replace(/[A-Z]/g,c=>c.toLowerCase());
const length=s=>Array.from(s).length;
const count=(s,re)=> (s.match(re)||[]).length;
const occurrences=(s,c)=>s.split(c).length-1;
export function parseUrl(url){
  if(typeof url!=='string'||!url||/[\x00-\x20\x7f-\x9f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff\\]/u.test(url)) throw new Error('URL inválida');
  const m=/^(https?):\/\/([^/?#]+)([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/i.exec(url);
  if(!m) throw new Error('URL HTTP(S) absoluta exigida');
  const [,scheme,authority,path,query,fragment]=m;
  const at=authority.lastIndexOf('@'), hp=authority.slice(at+1);
  let host, portText, ip=false;
  if(hp.startsWith('[')){
    const v=/^\[([0-9a-fA-F:.]+)\](?::([0-9]+))?$/.exec(hp);
    if(!v) throw new Error('IPv6/porta inválido');
    [,host,portText]=v;
    try{ new URL('http://['+host+']/'); }catch{throw new Error('IPv6 inválido');}
    ip=true;
  }else{
    const v=/^([^:\[\]%]+)(?::([0-9]+))?$/.exec(hp);
    if(!v) throw new Error('Hostname/porta inválido');
    [,host,portText]=v;
    const parts=host.split('.');
    ip=parts.length===4&&parts.every(s=>/^(0|[1-9][0-9]{0,2})$/.test(s)&&Number(s)<=255);
  }
  let port=null;
  if(portText!==undefined){const p=portText.replace(/^0+/,'')||'0'; if(p.length>5||Number(p)>65535) throw new Error('Porta inválida'); port=Number(p);}
  return {scheme:low(scheme),host:low(host),path,query:query??'',fragment:fragment??'',has_fragment:fragment!==undefined,port,is_ip:ip,userinfo:at>=0};
}
function entropy(s){const a=Array.from(s);if(!a.length)return 0;const counts=new Map(); for(const c of a)counts.set(c,(counts.get(c)||0)+1);let v=0;for(const n of counts.values()){const p=n/a.length;v-=p*Math.log2(p);}return v;}
export function extractFeatures(url){
  const p=parseUrl(url), h=p.host,path=p.path,q=p.query,f=p.fragment;
  const n=length(url),nh=length(h),digits=count(url,/[0-9]/g),hd=count(h,/[0-9]/g);
  const labels=p.is_ip?[]:h.replace(/\.+$/,'').split('.').filter(Boolean), trimmed=path.replace(/^\/+|\/+$/g,'');
  const d={URLLength:n,DomainLength:nh,IsDomainIP:+p.is_ip,IsHTTPS:+(p.scheme==='https'),
    URLLength_log1p:Math.log1p(n),DomainLength_log1p:Math.log1p(nh),razao_dominio_url:nh/n,
    profundidade_caminho:trimmed?trimmed.split('/').length:0,tem_query:+!!q,qtd_digitos_url:digits,proporcao_digitos_url:digits/n,
    faixa_url_curta:+(n<=25),faixa_url_media:+(n>25&&n<=50),faixa_url_longa:+(n>50&&n<=100),faixa_url_muito_longa:+(n>100),
    comprimento_caminho:length(path),comprimento_query:length(q),comprimento_fragmento:length(f),
    qtd_rotulos_host:labels.length,qtd_pontos_host:occurrences(h,'.'),qtd_hifens_host:occurrences(h,'-'),
    qtd_barras_caminho:occurrences(path,'/'),qtd_arrobas:occurrences(url,'@'),qtd_percentuais:occurrences(url,'%'),
    qtd_iguais:occurrences(url,'='),qtd_e_comercial:occurrences(url,'&'),qtd_underscores:occurrences(url,'_'),qtd_interrogacoes:occurrences(url,'?'),
    qtd_letras_ascii:count(url,/[A-Za-z]/g),proporcao_simbolos:count(url,/[^A-Za-z0-9]/gu)/n,
    qtd_digitos_host:hd,proporcao_digitos_host:hd/nh,porta_incomum:+(p.port!==null&&p.port!==(p.scheme==='https'?443:80)),
    qtd_parametros:q.split('&').filter(Boolean).length,tem_fragmento:+p.has_fragment,
    tem_punycode:+labels.some(x=>x.startsWith('xn--')),qtd_escapes_percentuais:count(url,/%[0-9a-fA-F]{2}/g),
    entropia_url:entropy(url),entropia_host:entropy(h),qtd_termos_sensiveis:TERMS.filter(t=>low(url).includes(t)).length,
    tem_url_em_query:+/https?(?::\/\/|%3a%2f%2f)/.test(low(q)),tem_userinfo:+p.userinfo,qtd_subdominios_aprox:Math.max(0,labels.length-2)};
  return Object.fromEntries(FEATURE_NAMES.map(k=>[k,d[k]]));
}
export function featureVector(url,set='C_expandido'){const d=extractFeatures(url);return FEATURE_SETS[set].map(k=>d[k]);}
