"""Fase 06.2a: novos candidatos legítimos, somente para desenvolvimento.
Não treina modelos, não classifica a reserva e nunca visita links coletados.
"""
import argparse
from collections import Counter
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
from pathlib import Path
import re
import socket
import time
import urllib.error
import urllib.parse as up
import urllib.request as ur
import urllib.robotparser as rp
import zipfile

import pandas as pd
from src.domain_groups import domain_group
from src.features import parse_url, extract_features
from src.validacao_externa import (PRIV, HOSTS, UCI_SHA, COLUMNS, check_contract,
    original_groups, registry_hosts, safe_public_url, segmento, stable, sha, dump, utc)

DIAG_SHA = 'e0b09a862784b07420f9967045cc0218a410a9199c523be3c4968adbc59a4f2e'
SEAL_SHA = '58f6492778f3c65c01fe42246223de7c0d78b59e5355a9356a3054bd62a8fda4'
UA = 'LinkShieldBR-academic-validation/2.0'
MAX_BYTES = 2_000_000
CAP = 50
SEGMENTS = ('simples', 'caminho', 'parametros')
NUMERIC_KEYS = set('page p id year month day offset limit start end oldid diff curid section item itemid article articleid newsid category categoryid node nodeid documentid agendaid bidid eventid meetingid departmentid recordid contentid moduleid'.split())
ENUMS = {'sort': {'asc','desc'}, 'order': {'asc','desc'}, 'format': {'html','pdf'}, 'view': {'list','grid','print','all'}, 'print': {'yes','no','0','1'}, 'lang': None, 'language': None, 'hl': None, 'locale': None}

class NoRedirect(ur.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

class Anchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs = []
        self.base = None
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'a' and a.get('href'):
            self.hrefs.append(a['href'])
        if tag == 'base' and a.get('href') and self.base is None:
            self.base = a['href']


def public_candidate(url):
    """Apenas parâmetros públicos curtos; rejeita credenciais e tokens."""
    try:
        parse_url(url)
        p = up.urlsplit(url)
        if p.scheme != 'https' or p.fragment or '#' in url or len(url) > 2048:
            return False
        if not safe_public_url(up.urlunsplit((p.scheme,p.netloc,p.path,'',''))):
            return False
        if not p.query:
            return safe_public_url(url)
        pairs = up.parse_qsl(p.query, keep_blank_values=True, strict_parsing=True, max_num_fields=12)
        if not pairs:
            return False
        for k,v in pairs:
            k = k.lower()
            if k in NUMERIC_KEYS:
                if not re.fullmatch(r'\d{1,9}',v): return False
            elif k in ENUMS:
                allowed = ENUMS[k]
                if allowed is None:
                    if not re.fullmatch(r'[a-zA-Z]{2,3}(?:[-_][a-zA-Z]{2,4})?',v): return False
                elif v.lower() not in allowed: return False
            else: return False
        return True
    except (ValueError,TypeError,OverflowError):
        return False


def observed_links(html, homepage, allowed_hosts):
    parser = Anchors(); parser.feed(html); parser.close()
    base = up.urljoin(homepage, parser.base) if parser.base else homepage
    try:
        if up.urlsplit(base).netloc.lower() not in allowed_hosts or not public_candidate(base):
            return set()  # não interpretar href relativo com base externa
    except ValueError:
        return set()
    found = {homepage} if public_candidate(homepage) else set()  # raiz realmente requisitada com sucesso
    for href in parser.hrefs:
        try:
            url = up.urljoin(base, href.strip())
            if public_candidate(url) and parse_url(url)['host'] in allowed_hosts:
                found.add(url)
        except (ValueError,TypeError):
            continue
    return found


def host_variants(host):
    if host.startswith('www.'): return (host, host[4:])
    if host.endswith('.gov') and host.count('.') == 1: return (host, 'www.'+host)
    return (host,)


def fetch_root(host, path):
    if path not in ('/', '/robots.txt') or not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+',host):
        raise ValueError('Destino não autorizado.')
    # Não usar destinos de href, redirecionamentos, IPs privados ou proxy automático.
    ips = {r[4][0] for r in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
    if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):
        raise ValueError('Resolução não pública.')
    req = ur.Request('https://'+host+path, headers={'User-Agent':UA,'Accept-Encoding':'identity'})
    try:
        with ur.build_opener(ur.ProxyHandler({}),NoRedirect).open(req,timeout=10) as r:
            if r.status != 200: raise ValueError('Resposta não é HTTP 200.')
            if path == '/' and r.headers.get_content_type() not in ('text/html','application/xhtml+xml'):
                raise ValueError('Raiz não HTML.')
            b = r.read(MAX_BYTES+1)
            encoding = r.headers.get_content_charset() or 'utf-8'
        if len(b)>MAX_BYTES: raise ValueError('Resposta excede limite.')
        return b, encoding
    finally:
        time.sleep(1.5)


def collect_host(seed, fetcher=fetch_root):
    allowed = set(host_variants(seed)); status = Counter()
    for host in host_variants(seed):
        root = 'https://'+host+'/'
        robot = rp.RobotFileParser(); robot.set_url(root+'robots.txt')
        try:
            raw, _ = fetcher(host,'/robots.txt'); robot.parse(raw.decode('utf-8-sig',errors='replace').splitlines())
        except urllib.error.HTTPError as e:
            status['robots_http_'+str(e.code)] += 1
            if e.code not in (404,410): continue
            robot.parse([])
        except (OSError,ValueError):
            status['robots_falha'] += 1; continue
        if not robot.can_fetch(UA,root):
            status['robots_bloqueio'] += 1; continue
        delay = robot.crawl_delay(UA)
        if delay and delay > 10:
            status['robots_delay_alto'] += 1; continue
        if delay and delay > 1.5: time.sleep(delay)
        try:
            raw, enc = fetcher(host,'/'); html = raw.decode(enc,errors='replace')
            links = observed_links(html,root,allowed)
        except urllib.error.HTTPError as e:
            status['raiz_http_'+str(e.code)] += 1; continue
        except (OSError,ValueError,LookupError):
            status['raiz_falha'] += 1; continue
        stamp = utc(); digest = hashlib.sha256(raw).hexdigest()
        rows = [dict(URL=u,target_phishing=0,fonte='Link_publicado_institucional_proxy',data_observacao=stamp,
                     evidencia=f'pagina_origem={root};sha256_html={digest}',coleta_utc=stamp) for u in sorted(links,key=stable)]
        status['raiz_ok'] += 1
        return rows,dict(status)
    return [],dict(status)


def locked_groups(base, uci):
    """Lê apenas as chaves de grupo da reserva, nunca seus rótulos ou atributos."""
    d=base/'diagnostico_privado.csv'; s=base/'teste_selado_privado.zip'
    if not d.is_file() or not s.is_file():
        raise ValueError('Diagnóstico e reserva originais do lote02 não encontrados.')
    if sha(d)!=DIAG_SHA or sha(s)!=SEAL_SHA:
        raise ValueError('Hashes do lote02 divergem da Fase 06.1 aprovada. Não continue.')
    m=json.loads((base/'manifesto_coleta.json').read_text(encoding='utf-8'))
    if m['sha256_diagnostico']!=DIAG_SHA or m['sha256_reserva']!=SEAL_SHA or m['sha256_uci']!=UCI_SHA:
        raise ValueError('Manifesto da Fase 06.1 divergente.')
    dev=pd.read_csv(d,usecols=['grupo_dominio'],dtype=str,keep_default_na=False)
    with zipfile.ZipFile(s) as z:
        if z.namelist()!=['teste_externo.csv']: raise ValueError('Estrutura da reserva inesperada.')
        with z.open('teste_externo.csv') as f:
            seal=pd.read_csv(f,usecols=['grupo_dominio'],dtype=str,keep_default_na=False)
    gd=set(dev.grupo_dominio); gs=set(seal.grupo_dominio)
    if (len(dev),len(seal),len(gd),len(gs))!=(3598,2400,1857,1231) or gd&gs or '' in gd|gs:
        raise ValueError('Grupos das partições externas divergentes.')
    orig=original_groups(uci)
    if orig & (gd|gs): raise ValueError('Interseção inesperada com UCI.')
    return orig|gd|gs|{domain_group('https://www.gov.br')}, {'grupos_uci':len(orig),'grupos_diagnostico':len(gd),'grupos_reserva':len(gs)}


def manual_rows(path):
    df=pd.read_csv(path,dtype=str,keep_default_na=False,encoding='utf-8-sig')
    required=['URL','fonte','data_observacao','evidencia']
    if not set(required)<=set(df): raise ValueError('CSV revisado: URL,fonte,data_observacao,evidencia são obrigatórios.')
    stamp=utc(); rows=[]
    for r in df[required].to_dict('records'):
        date=pd.to_datetime(r['data_observacao'],utc=True,errors='coerce')
        if pd.isna(date) or not pd.Timestamp('2025-01-01',tz='UTC')<=date<=pd.Timestamp(stamp): continue
        if not r['fonte'].strip() or not r['evidencia'].strip() or not public_candidate(r['URL']): continue
        rows.append(dict(URL=r['URL'],target_phishing=0,fonte='Revisao_manual:'+r['fonte'],data_observacao=date.isoformat(),evidencia=r['evidencia'],coleta_utc=stamp))
    return rows


def filter_rows(rows, blocked):
    counts=Counter(); out=[]
    for r in rows:
        counts['recebidas']+=1; u=r['URL']
        try:
            if not public_candidate(u) or r['target_phishing']!=0: raise ValueError()
            g=domain_group(u); extract_features(u)
            if not g.startswith('domain:'): raise ValueError()
        except (ValueError,TypeError,OverflowError): counts['invalidas']+=1; continue
        if g in blocked: counts['grupos_excluidos']+=1; continue
        out.append(dict(r,grupo_dominio=g,segmento=segmento(u),ordem=stable(u)))
    if not out:
        return pd.DataFrame(columns=COLUMNS+['grupo_dominio','segmento']),dict(counts)
    d=pd.DataFrame(out).sort_values(['ordem','fonte','data_observacao'])
    before=len(d); d=d.drop_duplicates('URL'); counts['duplicadas']=before-len(d)
    d['rank_segmento']=d.groupby(['grupo_dominio','segmento']).cumcount()
    before=len(d); d=d.sort_values(['rank_segmento','ordem']).groupby('grupo_dominio',sort=False).head(CAP)
    counts['cap_dominio']=before-len(d)
    return d.sort_values('ordem').drop(columns=['ordem','rank_segmento']).reset_index(drop=True),dict(counts)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--registry',type=Path,required=True)
    p.add_argument('--n-registry',type=int,default=120)
    p.add_argument('--saida',default='ampliacao01')
    p.add_argument('--revisadas',type=Path)
    args=p.parse_args()
    if not 0<=args.n_registry<=500 or not re.fullmatch(r'ampliacao[0-9]{2,3}',args.saida): p.error('Use 0–500 domínios e saída ampliacaoNN.')
    check_contract(); base=PRIV/'lote02'; uci=PRIV/'phiusiil_original.zip'
    blocked,group_stats=locked_groups(base,uci)
    # Também excluir qualquer domínio observado no snapshot de phishing (mesmo não selecionado).
    snapshot=base/'snapshots'/'phishtank.csv'
    if not snapshot.is_file(): raise ValueError('Snapshot PhishTank original do lote02 não encontrado.')
    if sha(snapshot)!='8b8224220202b67e828033810d101910c6ca060ae1903bc9b05d55d90fccc062': raise ValueError('Snapshot PhishTank divergente.')
    known=set()
    for u in pd.read_csv(snapshot,usecols=['url'],dtype=str,keep_default_na=False).url:
        try: known.add(domain_group(u))
        except (ValueError,TypeError,OverflowError): continue
    blocked |= known
    registered=registry_hosts(args.registry)
    hosts=[]; groups=set()
    for h in sorted(set(HOSTS),key=stable)+registered:
        g=domain_group('https://'+h)
        if g in blocked or g in groups: continue
        groups.add(g); hosts.append(h)
        if len(hosts)>=args.n_registry: break
    if args.n_registry==0: hosts=[]
    out=PRIV/'fase062'/args.saida; cache=out/'cache_privado'; cache.mkdir(parents=True,exist_ok=True)
    plan={'hosts':hosts,'registry_sha256':sha(args.registry),'diagnostico_sha256':DIAG_SHA,'reserva_sha256':SEAL_SHA,'codigo_sha256':sha(__file__),'revisadas_sha256':sha(args.revisadas) if args.revisadas else None}
    pp=out/'plano_privado.json'
    if pp.exists() and json.loads(pp.read_text(encoding='utf-8'))!=plan: raise ValueError('Plano alterado: use nova saída ampliacaoNN.')
    if not pp.exists(): dump(pp,plan)
    print(f'Grupos excluídos: {len(blocked)}; novos hosts planejados: {len(hosts)}',flush=True)
    rows=[]; status=Counter()
    for i,h in enumerate(hosts,1):
        f=cache/(hashlib.sha256(h.encode()).hexdigest()+'.json')
        if f.exists():
            saved=json.loads(f.read_text(encoding='utf-8')); a,b=saved['rows'],saved['status']
        else:
            a,b=collect_host(h); tmp=f.with_suffix('.tmp'); dump(tmp,{'rows':a,'status':b}); tmp.replace(f)
        rows.extend(a); status.update(b)
        print(f'Instituições: {i}/{len(hosts)}; candidatos: {len(rows)}',flush=True)
    if args.revisadas: rows.extend(manual_rows(args.revisadas))
    d,counts=filter_rows(rows,blocked)
    private=out/'legitimas_desenvolvimento_privado.csv'; d.to_csv(private,index=False,encoding='utf-8')
    counts_seg={s:int(d.segmento.eq(s).sum()) for s in SEGMENTS}
    groups_seg={s:int(d.loc[d.segmento.eq(s),'grupo_dominio'].nunique()) for s in SEGMENTS}
    summary={'fase':'06.2a_ampliacao_legitimas','coleta_utc':utc(),'n':len(d),'grupos':int(d.grupo_dominio.nunique()),'segmentos':counts_seg,'grupos_por_segmento':groups_seg,'grupos_particoes_anteriores':group_stats,'intersecao_grupos_bloqueados':int(d.grupo_dominio.isin(blocked).sum()),'filtros':counts,'status_coleta':dict(status),'hosts_planejados':len(hosts),'sha256_uci':UCI_SHA,'sha256_diagnostico':DIAG_SHA,'sha256_reserva':SEAL_SHA,'sha256_nova_base':sha(private),'reserva_classificada':False,'modelos_retreinados':False,'limites':{'por_grupo':CAP,'alvos_preliminares':{'grupos_novos':50,'parametros':500,'grupos_com_parametros':20}},'limitacoes':['Links publicados em páginas institucionais são rótulos proxy, não verificação do destino.','Amostragem intencional, com predominância esperada de domínios .gov; não estima prevalência real.','Filtro de privacidade exclui parâmetros arbitrários; não são produzidas URLs artificiais.','Reserva lida apenas para chaves de domínio e verificação de hash; nenhuma inferência.']}
    dump(out/'resumo_etapa_062a.json',summary)
    print(json.dumps(summary,ensure_ascii=False,indent=2),flush=True)

if __name__=='__main__':
    try: main()
    except (ValueError,OSError,KeyError,zipfile.BadZipFile) as e:
        raise SystemExit(f'Fase 06.2a interrompida: {type(e).__name__}. {e}' if isinstance(e,ValueError) else f'Fase 06.2a interrompida: {type(e).__name__}. Confira os arquivos e o ambiente.') from None
