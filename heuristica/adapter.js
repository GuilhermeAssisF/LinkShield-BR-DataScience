// Adaptador offline; não altera nem consulta serviços externos.
import { createInterface } from 'node:readline';
import { performance } from 'node:perf_hooks';
import { once } from 'node:events';
import { analisarHeuristica, nivelDeRisco, LIMIARES } from './original/src/lib/heuristica.js';
if (LIMIARES.atencao !== 25 || LIMIARES.alto !== 50) throw new Error('Limiares originais inesperados');
// Aquecimento fixo, separado das medições.
for (let i=0; i<30; i++) analisarHeuristica('https://example.test/');
const rl = createInterface({input:process.stdin, crlfDelay:Infinity});
for await (const line of rl) {
  let id = null, result;
  try {
    const row = JSON.parse(line);
    if (!Number.isSafeInteger(row.id_linha) || typeof row.url !== 'string') throw new Error('entrada');
    id = row.id_linha;
    const t = performance.now();
    const r = analisarHeuristica(row.url, {});
    const tempo_ms = performance.now()-t;
    if (!r.valida) result = {id_linha:id,status:'invalida_motor',tempo_ms};
    else {
      const nivel = nivelDeRisco(r.pontuacao);
      result = {id_linha:id,status:'ok',pontuacao:r.pontuacao,nivel,
        predicao:Number(nivel!=='baixo'),tempo_ms,
        na_lista_oficial:Boolean(r.naListaOficial),
        fatores:r.achados.map(a=>({id:a.id,peso:a.peso}))};
    }
  } catch {
    result = {id_linha:id,status:'erro_motor'};
  }
  if (!process.stdout.write(JSON.stringify(result)+'\n')) await once(process.stdout,'drain');
}
