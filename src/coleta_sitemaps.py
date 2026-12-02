"""Coleta apenas metadados de sitemaps de hosts institucionais autorizados.
Não abre URLs de páginas listadas nem consulta destinos do PhishTank.
"""
import gzip
import hashlib
import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

LIMIT = 10_000_000
UA = 'LinkShieldBR-academic-validation/1.1'


def utc():
    return datetime.now(timezone.utc).isoformat()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def allowed_metadata(url, host):
    try:
        p = urllib.parse.urlsplit(url)
        return (p.scheme == 'https' and p.netloc.lower() == host.lower()
                and not p.query and not p.fragment and bool(p.path)
                and (p.path == '/robots.txt' or re.search(r'(?:\.xml(?:\.gz)?$|(?:^|/)[^/]*sitemap[^/]*(?:/[^/]*)?$)', p.path, re.I) is not None)
                and '..' not in urllib.parse.unquote(p.path).split('/')
                and '\\' not in urllib.parse.unquote(p.path))
    except ValueError:
        return False


def fetch_metadata(url, host, cache):
    if not allowed_metadata(url, host):
        raise ValueError('metadado fora do host autorizado')
    key = hashlib.sha256(url.encode()).hexdigest()
    raw = cache / (key + '.bin')
    meta = cache / (key + '.json')
    if raw.is_file() and meta.is_file():
        info = json.loads(meta.read_text(encoding='utf-8'))
        blob = raw.read_bytes()
        if info['sha256'] != hashlib.sha256(blob).hexdigest() or info['url'] != url:
            raise ValueError('cache de sitemap inconsistente')
        return blob, info['observado_utc'], info['sha256']
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Accept-Encoding':'identity'})
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=18) as response:
            blob = response.read(LIMIT + 1)
    finally:
        time.sleep(1.5)
    if len(blob) > LIMIT:
        raise ValueError('metadado excede limite')
    observed = utc()
    digest = hashlib.sha256(blob).hexdigest()
    raw.write_bytes(blob)
    meta.write_text(json.dumps({'url':url, 'observado_utc':observed, 'sha256':digest}), encoding='utf-8')
    return blob, observed, digest


def parse_sitemap(blob):
    if blob[:2] == b'\x1f\x8b':
        with gzip.GzipFile(fileobj=io.BytesIO(blob)) as f:
            blob = f.read(LIMIT + 1)
    if len(blob) > LIMIT:
        raise ValueError('XML descompactado excede limite')
    text = blob.decode('utf-8-sig')
    if re.search(r'<!\s*(DOCTYPE|ENTITY)', text, re.I):
        raise ValueError('XML com declaração não permitida')
    root = ET.fromstring(text)
    local = lambda tag: tag.rsplit('}', 1)[-1]
    kind = local(root.tag)
    if kind not in {'urlset', 'sitemapindex'}:
        raise ValueError('não é sitemap XML')
    expected = 'url' if kind == 'urlset' else 'sitemap'
    locs = []
    for child in root:
        if local(child.tag) != expected:
            continue
        for node in child:
            if local(node.tag) == 'loc' and node.text:
                locs.append(node.text.strip())
                break
    return kind, locs


def variants(host):
    if host.startswith('www.'):
        return (host, host[4:])
    if host.count('.') == 1 and host.endswith('.gov'):
        return (host, 'www.' + host)
    return (host,)


def collect_sitemaps(cache, hosts, *, safe_public_url, parse_url, segmento, stable, fetcher=fetch_metadata):
    cache = Path(cache)
    cache.mkdir(parents=True, exist_ok=True)
    status = Counter()
    rows = []
    source_hashes = set()
    for i, seed in enumerate(hosts, 1):
        candidates = {}
        approved = set(variants(seed))
        for host in variants(seed):
            prefix = 'https://' + host
            robot = urllib.robotparser.RobotFileParser()
            start = []
            try:
                blob, _, digest = fetcher(prefix + '/robots.txt', host, cache)
                lines = blob.decode('utf-8-sig').splitlines()
                robot.parse(lines)
                source_hashes.add(digest)
                for line in lines:
                    if line.lower().startswith('sitemap:'):
                        url = line.split(':', 1)[1].strip()
                        # Não seguir destinos externos nem redirecionamentos.
                        if allowed_metadata(url, host): start.append(url)
            except urllib.error.HTTPError as exc:
                status['robots_http_' + str(exc.code)] += 1
                # Se o robots está indisponível por bloqueio ou falha, não insistir neste host.
                if exc.code not in (404, 410): continue
                robot.parse([])
            except (OSError, ValueError):
                status['robots_falha'] += 1
                continue
            start += [prefix + '/sitemap.xml', prefix + '/sitemap_index.xml']
            pending = list(dict.fromkeys(start))
            visited = set()
            while pending and len(visited) < 6:
                url = pending.pop(0)
                if url in visited or not allowed_metadata(url, host) or not robot.can_fetch(UA, url):
                    continue
                visited.add(url)
                try:
                    blob, observed, digest = fetcher(url, host, cache)
                    kind, locs = parse_sitemap(blob)
                    source_hashes.add(digest)
                    status['xml_ok'] += 1
                    if kind == 'sitemapindex':
                        children = sorted({x for x in locs if allowed_metadata(x, host)}, key=stable)
                        pending = children[:6] + pending
                        continue
                    for loc in locs:
                        if not safe_public_url(loc) or parse_url(loc)['host'] not in approved:
                            status['urls_rejeitadas'] += 1
                            continue
                        candidates.setdefault(loc, dict(URL=loc, target_phishing=0,
                            fonte='Sitemap_institucional_proxy', data_observacao=observed,
                            evidencia=f'sitemap_sha256={digest};host={host}', coleta_utc=observed))
                except urllib.error.HTTPError as exc:
                    status['xml_http_' + str(exc.code)] += 1
                    if exc.code in (429, 503): break
                except (OSError, EOFError, ValueError, ET.ParseError):
                    status['xml_falha'] += 1
            if candidates:
                break
        # Candidatos observados somente: não construir caminhos/queries artificialmente.
        # Retém até 200 por segmento por host antes do teto global por domínio.
        for seg in ('simples', 'caminho', 'parametros'):
            matching = [u for u in candidates if segmento(u) == seg]
            rows.extend(candidates[u] for u in sorted(matching, key=stable)[:200])
        status['hosts_com_candidatos' if candidates else 'hosts_sem_candidatos'] += 1
        print(f'Sitemaps institucionais: {i}/{len(hosts)}; candidatos acumulados: {len(rows)}', flush=True)
    return rows, {'n_hosts': len(hosts), 'status': dict(status), 'snapshots_sha256': sorted(source_hashes),
                  'rotulo': 'proxy institucional; URL anunciada no sitemap, sem verificação do conteúdo',
                  'coleta_utc_fim': utc(), 'limite_xml_por_host':6}
