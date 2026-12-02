// Execute na raiz: node tests/test_features_parity.js
const {readFileSync}=require('node:fs');
const {spawnSync}=require('node:child_process');
const assert=require('node:assert/strict');
const path=require('node:path');
const root=path.resolve(__dirname,'..');
(async()=>{
const {extractFeatures,FEATURE_NAMES,FEATURE_SETS}=await import('../extension/features.js');
const cases=JSON.parse(readFileSync(path.join(__dirname,'feature_cases.json'),'utf8'));
const schema=JSON.parse(readFileSync(path.join(root,'src/feature_schema.json'),'utf8'));
assert.deepEqual(FEATURE_NAMES,schema.features.map(x=>x.name));assert.deepEqual(FEATURE_SETS,schema.sets);
const urls=[...cases.valid.map(x=>x.url),...cases.invalid];
const py=spawnSync(process.env.PYTHON||'python',['-c',`import json,sys\nfrom src.features import extract_features\nout=[]\nfor u in json.load(sys.stdin):\n try: out.append(extract_features(u))\n except ValueError: out.append(None)\nprint(json.dumps(out))`],{cwd:root,input:JSON.stringify(urls),encoding:'utf8',env:{...process.env,PYTHONIOENCODING:'utf-8'}});
if(py.status!==0)throw Error(py.stderr||String(py.error));
const expected=JSON.parse(py.stdout);
for(let i=0;i<urls.length;i++){
 let a;try{a=extractFeatures(urls[i]);}catch{a=null;}
 const b=expected[i]; if(i>=cases.valid.length){assert.equal(a,null);assert.equal(b,null);continue;}
 assert.ok(a&&b,`Caso ${i} inválido inesperadamente`);
 assert.deepEqual(Object.keys(a),FEATURE_NAMES);
 for(const k of FEATURE_NAMES)assert.ok(Math.abs(a[k]-b[k])<=1e-10,`Caso ${i}: ${k}: ${a[k]} != ${b[k]}`);
 for(const [k,v] of Object.entries(cases.valid[i].expected))assert.ok(Math.abs(a[k]-v)<=1e-10,`Caso ${i}: ${k}`);
}
console.log(`Paridade Python/JS: ${cases.valid.length} URLs válidas × ${FEATURE_NAMES.length} atributos; ${cases.invalid.length} rejeições equivalentes.`);
})().catch(e=>{console.error(e);process.exitCode=1;});
