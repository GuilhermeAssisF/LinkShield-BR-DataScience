# Motor heurístico original

Cópia sem alterações dos quatro módulos locais do LinkShield BR e dos testes originais. A estrutura original `src/lib/` foi preservada para manter os imports dos testes. Consulte `origem.json` para os hashes e `original/LICENSE` para a licença MIT e autoria.

Com Node.js instalado, a partir da raiz do projeto:

```powershell
node heuristica/original/tests/verificar.js
node heuristica/original/tests/falsos-positivos.js
```

O adaptador Python/Node.js e a comparação sobre a base de teste serão implementados em fase posterior. O experimento principal será offline, sem consultar páginas ou serviços de reputação. Os testes originais não são uma avaliação do PhiUSIIL.
