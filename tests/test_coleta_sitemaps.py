import gzip
import urllib.error
from src.coleta_sitemaps import parse_sitemap, allowed_metadata, collect_sitemaps
from src.validacao_externa import safe_public_url, parse_url, segmento, stable
import pytest


def test_xml():
    xml=b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.test/guide?page=2&amp;lang=pt</loc></url></urlset>'
    assert parse_sitemap(gzip.compress(xml)) == ('urlset',['https://example.test/guide?page=2&lang=pt'])
    with pytest.raises(ValueError): parse_sitemap(b'<!DOCTYPE x [<!ENTITY a "a">]><urlset/>')
    assert not allowed_metadata('https://other.test/sitemap.xml','example.test')
    assert not allowed_metadata('https://example.test/guide','example.test')
    assert not allowed_metadata('https://example.test/sitemap.xml?x=y','example.test')


def test_collect_only_metadata(tmp_path):
    calls=[]
    def fake(url,host,cache):
        calls.append(url)
        data={
            '/robots.txt':b'User-agent: *\nAllow: /\nSitemap: https://example.test/main.xml\nSitemap: https://other.test/sitemap.xml',
            '/main.xml':b'<sitemapindex><sitemap><loc>https://example.test/pages.xml</loc></sitemap><sitemap><loc>https://other.test/a.xml</loc></sitemap></sitemapindex>',
            '/pages.xml':b'<urlset><url><loc>https://example.test/guide?page=2</loc></url><url><loc>https://example.test/help</loc></url><url><loc>https://other.test/guide</loc></url><url><loc>https://example.test/?token=secret</loc></url></urlset>'}
        path=url.split(host,1)[1]
        if path not in data: raise urllib.error.HTTPError(url,404,'not found',{},None)
        return data[path], '2026-01-01T00:00:00+00:00','a'*64
    rows,info=collect_sitemaps(tmp_path,['example.test'],safe_public_url=safe_public_url,parse_url=parse_url,segmento=segmento,stable=stable,fetcher=fake)
    assert {r['URL'] for r in rows}=={'https://example.test/guide?page=2','https://example.test/help'}
    assert all(r['fonte']=='Sitemap_institucional_proxy' for r in rows)
    assert all(allowed_metadata(u,'example.test') for u in calls)
    assert info['status']['hosts_com_candidatos']==1
