"""Agrupamento offline; PSL congelada (seção ICANN, sem sufixos privados)."""
from functools import lru_cache
from pathlib import Path
import ipaddress
import hashlib
import idna
from src.features import parse_url
PSL_PATH = Path(__file__).with_name('public_suffix_list.dat')
PSL_SHA256 = hashlib.sha256(PSL_PATH.read_bytes()).hexdigest()

def _ascii(host):
    return idna.encode(host, uts46=True, std3_rules=True).decode('ascii').lower()

@lru_cache(maxsize=1)
def rules():
    exact, wild, exception = set(), set(), set()
    for line in PSL_PATH.read_text(encoding='utf-8').splitlines():
        if 'END ICANN DOMAINS' in line: break
        line = line.strip()
        if not line or line.startswith('//'): continue
        if line.startswith('!'): exception.add(_ascii(line[1:]))
        elif line.startswith('*.'): wild.add(_ascii(line[2:]))
        else: exact.add(_ascii(line))
    return exact, wild, exception

@lru_cache(maxsize=250000)
def group_host(host):
    host=host.rstrip('.')
    try: return 'ip:'+ipaddress.ip_address(host).compressed
    except ValueError: pass
    # Endereços IPv4 alternativos não são interpretados como IP pelos extratores.
    # Agrupar casos numéricos ambíguos conservadoramente, sem acessar a rede.
    if host.split('.')[-1].isdigit() or host.split('.')[-1].lower().startswith('0x'):
        return 'numeric-host:ambiguous'
    try: host=_ascii(host)
    except (idna.IDNAError, UnicodeError):
        # Uma chave única evita que hostnames não normalizáveis cruzem conjuntos.
        return 'host:invalid-idna'
    labels=host.split('.')
    exact,wild,exceptions=rules()
    best=1
    for i in range(len(labels)):
        tail='.'.join(labels[i:]); size=len(labels)-i
        if tail in exceptions:
            best=size-1; break
        if tail in exact: best=max(best,size)
        if i>0 and tail in wild: best=max(best,size+1)
    return 'domain:'+ '.'.join(labels[-(best+1):])

def domain_group(url):
    return group_host(parse_url(url)['host'])
