# Arquitetura interna

> Documento de referência técnica da arquitetura do analisador, disponibilizado
> para fins de documentação, transparência e reprodutibilidade acadêmica.
> Este documento não integra o pacote distribuído pelo npm.

Construída sobre a **TypeScript Compiler API**, com **Visitor Pattern** e **Taint Analysis** (análise de fluxo de dados).

```
src/
├── core/
│   ├── Analyzer.ts             Facade: parsing (TS Compiler API), passes de fixpoint, orquestração
│   ├── AstTraverser.ts         Estrutura do Visitor Pattern — descida recursiva, ZERO lógica de segurança
│   ├── TaintTracker.ts         Tabela de símbolos com rótulos TAINTED / SANITIZED / SAFE_LITERAL
│   ├── ElementTypeTracker.ts   Segunda dimensão de tracking: que tipo de elemento DOM uma variável é (createElement('script'))
│   ├── ExpressionEvaluator.ts  Classificador recursivo de expressões (retrocede na árvore sintática)
│   ├── AnalysisContext.ts      Contexto injetado nos visitantes (Dependency Inversion)
│   └── AstUtils.ts             Helpers puros (dot-paths, localizações, snippets)
├── visitors/                   Algoritmos do Visitor Pattern
│   ├── NodeVisitor.ts          Contrato: visitAssignment / visitPropertyAccess / visitCall / visitNewExpression / visitJsxAttribute
│   ├── TaintPropagationVisitor Rotula fontes e propaga/remove taint (fase de dados)
│   ├── ElementTypeVisitor      Reconhece document.createElement('script') e popula o ElementTypeTracker (fase de dados)
│   ├── SinkDetectionVisitor    Dispara DOM_XSS quando taint ininterrupto atinge um sink (fase de detecção)
│   └── FrameworkBypassVisitor  Política de bypassSecurityTrustHtml e dangerouslySetInnerHTML
├── rules/                      Regras como DADOS (Open/Closed)
│   ├── SourceRegistry.ts       Fontes não confiáveis (location.*, URLSearchParams, rotas Angular/Vue…)
│   ├── SinkRegistry.ts         Sinks DOM — ver tabela em "Sinks suportados" abaixo
│   ├── SanitizerRegistry.ts    Dicionário de untaint: DOMPurify.sanitize, sanitize-html, escapes…
│   └── BypassRegistry.ts       APIs nativas que desativam proteções de framework
├── suppression/
│   └── SuppressionScanner.ts   Diretiva // sast-ignore-next-line: <motivo> (JS) ou <!-- --> (Vue template)
├── vue/
│   └── VueTemplateScanner.ts   Detecta v-html no <template> de SFC .vue, cruzando com o taint do <script>
└── reporting/
    ├── Finding.ts              Modelo de domínio (achado, origem, sumário)
    ├── Reporter.ts             ConsoleReporter (alta clareza) e JsonReporter
    └── MetricsCollector.ts     TP/FP/FN/TN, taxa de detecção, taxa de FP, precisão
```

## Build e distribuição

O código-fonte (`src/`) fica aberto neste repositório, mas o pacote publicado no npm não contém `.ts` nem `.map` — só os bundles finais em `dist/`. `npm run build` ([scripts/build.js](scripts/build.js)) roda três etapas:

1. **Type-check** (`tsc --noEmit`) contra `tsconfig.json`.
2. **Bundle** com `esbuild` — cada entry point (`cli.ts`, `index.ts`) vira um único arquivo autocontido, fundindo todos os módulos internos (visitors, registries, taint tracker) e eliminando os nomes de arquivo que revelariam a arquitetura. A dependência `typescript` fica `external` (não é ofuscada, é biblioteca de terceiros).
3. **Ofuscação** com `javascript-obfuscator` — control-flow flattening, injeção de código morto, string array com encoding e nomes de identificador hexadecimais, protegendo o algoritmo do Visitor Pattern/Taint Analysis contra engenharia reversa.

A saída no terminal (diagnósticos e relatório de achados) não é afetada pela ofuscação — só a implementação interna fica ilegível.

O `README.md` apresenta as instruções de instalação, utilização e validação
experimental da ferramenta. Este documento complementa essas informações,
descrevendo a arquitetura e os mecanismos internos do analisador.

## Pipeline por arquivo

1. **Parsing** — `ts.createSourceFile` com `ScriptKind` inferido da extensão (`.ts/.tsx/.js/.jsx/.mjs/.cjs`), o que torna a análise transparente para Angular, React (JSX) e Vue.
2. **Supressão** — o scanner indexa diretivas `// sast-ignore-next-line` antes da detecção.
3. **Fase 1 (fixpoint)** — `TaintPropagationVisitor` e `ElementTypeVisitor` rodam repetidamente até a tabela de taint estabilizar, cobrindo reatribuições encadeadas e referências fora de ordem.
4. **Fase 2 (detecção)** — `SinkDetectionVisitor` e `FrameworkBypassVisitor` disparam achados apenas quando a condição exata é satisfeita: **taint ininterrupto da origem ao sumidouro**.

## Sinks suportados

| Shape | id | API |
|---|---|---|
| `property-assignment` | `dom.innerHTML` | `innerHTML` |
| `property-assignment` | `dom.outerHTML` | `outerHTML` |
| `property-assignment` | `dom.iframe.srcdoc` | `iframe.srcdoc` |
| `property-assignment` | `dom.location.href` | `location.href` (receptor restrito a `location`) |
| `call` | `dom.document.write` | `document.write()` |
| `call` | `dom.document.writeln` | `document.writeln()` |
| `call` | `dom.insertAdjacentHTML` | `insertAdjacentHTML()` |
| `call` | `dom.range.createContextualFragment` | `Range.createContextualFragment()` |
| `call` | `jquery.html` | `$(...).html()` |
| `call` | `dom.location.assign` / `dom.location.replace` | `location.assign()` / `location.replace()` |
| `bare-call` | `dom.eval` | `eval()` |
| `bare-call` | `dom.setTimeout.string` / `dom.setInterval.string` | `setTimeout()` / `setInterval()` (só quando o argumento não é uma função/arrow literal — `skipIfArgumentIsFunctionLike`) |
| `new-expression` | `dom.function.constructor` | `new Function()` (payload = último argumento, `dangerousArgIndex: -1`) |
| `call` | `dom.setAttribute.eventHandler` | `setAttribute('on*', payload)` — só dispara se o argumento 0 for um literal de string batendo `/^on/i` (`conditionalArgIndex`/`conditionalArgPattern`); nome de atributo dinâmico é tratado como "não confirmado", sem alerta |
| `property-assignment` | `dom.script.src` | `script.src` — só dispara se o receptor foi registrado como `'script'` no `ElementTypeTracker` (`requiresReceiverElementType`); `<img>.src`/`<iframe>.src`/receptor desconhecido não disparam |

Mais os bypasses de framework (`FrameworkBypassVisitor`, tabela abaixo): `bypassSecurityTrustHtml` (Angular) e `dangerouslySetInnerHTML` (React).

`bare-call` e `new-expression` foram adicionados pra cobrir chamadas sem receptor (`eval`/`setTimeout`/`setInterval`) e `NewExpression` (`new Function`, tipo de nó que o `AstTraverser` não visitava antes — agora despacha pra `visitNewExpression`). `conditionalArgIndex`/`conditionalArgPattern` cobrem sinks cujo perigo depende do *valor* de outro argumento (`setAttribute`). `requiresReceiverElementType` cobre sinks cujo perigo depende do *tipo* do receptor, não só do nome da propriedade (`script.src` vs `img.src`) — essa é a única extensão que precisou de uma dimensão de tracking nova (`ElementTypeTracker`), paralela ao `TaintTracker` mas rastreando proveniência de elemento em vez de perigo de valor.

## Vue SFC (.vue) — `v-html` no `<template>`

`.vue` não é TS/JS válido como arquivo inteiro, então tem um caminho próprio em `Analyzer.analyzeVueFile()`, usando `@vue/compiler-sfc` pra separar os blocos:

1. **Split** — `parse()` extrai `<script>`/`<script setup>` e `<template>` como blocos separados, cada um com seu offset de linha no arquivo real (`descriptor.script.loc.start.line`, idem pro template).
2. **Padding, não remapeamento** — cada bloco extraído é prefixado com `'\n'.repeat(offset - 1)` antes de virar `ts.SourceFile`/AST do template. Isso faz os números de linha calculados por TODO o resto do motor (inalterado) já baterem com o arquivo `.vue` real — zero aritmética manual de remapeamento em qualquer lugar downstream. Validado empiricamente com `<script>` antes e depois do `<template>` (as duas ordens comuns).
3. **`<script>` roda o pipeline normal** — mesmo `runPipeline()` (fixpoint taint + detecção) usado por qualquer `.ts`/`.js`, sem nenhuma mudança. O `TaintTracker` resultante fica em escopo.
4. **`<template>` via `VueTemplateScanner`** — compila o template (`compileTemplate` de `@vue/compiler-sfc`), percorre a AST procurando diretivas `v-html` (`NodeTypes.DIRECTIVE`, `name === 'html'`). Pra cada uma, reparse da expressão bruta (`loc.source`, não o `content` compilado — este último vem `undefined` pra expressões compostas tipo `a + b`, então usar sempre `loc.source`) como fragmento TS (`(expr);`), e avalia com uma **instância própria do `ExpressionEvaluator`** compartilhando o mesmo `TaintTracker`/`SourceRegistry`/`SanitizerRegistry` do script — reaproveita 100% a lógica de sanitizador/combine já existente (`v-html="DOMPurify.sanitize(bio)"` já sai `SANITIZED` de graça).
5. **Origem "fresca" direto no template** (ex.: `v-html="$route.query.raw"`, sem variável de script) — o `evaluate()` calcula a localização usando o `sourceFile` do fragmento avulso, que não mapeia pra nada no arquivo real. Detectado via um `fileName` marcador (`FRAGMENT_MARKER`) e substituído pela localização real do próprio `v-html` no template — menos granular que apontar pro `<script>`, mas nunca incorreto.

Suporta hoje **Composition API** (`<script setup>`, `const x = ...`) porque isso já é uma declaração de variável simples que o `TaintTracker` reconhece sem mudança nenhuma. **Options API** (`data() { return { bio: taintedExpr } }`) ainda não é reconhecida — a propriedade de um objeto retornado por um método não é uma declaração simples, exigiria uma nova regra pra mapear `data()`/`computed` pro mesmo símbolo de taint. Ver "Limitações conhecidas".

Fontes Vue registradas em `SourceRegistry`: `this.$route.query/params` (Options API, dentro de `<script>`) e `$route.query/params` sem `this.` (necessário pra template — lá `$route` nunca leva `this.`).

## Taint Analysis

- **Fontes** rotulam variáveis como contaminadas: `location.search/hash/href`, `document.URL/referrer/cookie`, `window.name`, `URLSearchParams.get()`, `localStorage/sessionStorage.getItem()`, `ActivatedRoute.snapshot.queryParams/params/paramMap.get()` (Angular), `this.$route.query/params` / `$route.query/params` (Vue), `element.value`.
- **Propagação** atravessa atribuições, `+=`, concatenações, template literals, ternários, métodos de string (`.trim()`, `.slice()`…), `await` (desembrulha a Promise, nunca o taint) e leituras de sub-propriedades de objetos contaminados (`queryParams['bio']`).
- - **Untaint (mitigação de falsos positivos)** — o avaliador identifica chamadas
  a funções de sanitização e codificação registradas no `SanitizerRegistry`,
  reclassificando o estado de contaminação conforme as regras implementadas.
  Esse reconhecimento é heurístico e não garante a segurança do fluxo em
  todos os contextos de execução. Literais estáticos são classificados como
  `SAFE_LITERAL`. Fluxos `UNKNOWN` não disparam alertas, o que pode resultar
  em falsos negativos.

## Política para bypasses nativos (ex.: `bypassSecurityTrustHtml`)

| Argumento | Comportamento do analisador |
|---|---|
| String literal estática (hardcoded) | Sem alerta |
| Valor reconhecido como sanitizado | Sem alerta |
| Fluxo dinâmico de fonte não confiável | Alerta CRITICAL |

## Extensibilidade (SOLID)

- **Novo sink** = um objeto `SinkRule` registrado — o traverser e os visitantes não mudam (vale para `property-assignment`/`call`; `bare-call` e `new-expression` também já são suportados como shapes, não precisam de código novo):
  ```ts
  const sinks = new SinkRegistry([{ id: 'jquery.append', memberName: 'append', shape: 'call', dangerousArgIndex: 0, severity: Severity.CRITICAL, apiLabel: '$(...).append()' }]);
  new Analyzer({ sinks });
  ```
- **Nova regra de segurança** = um novo `NodeVisitor` passado em `extraVisitors` — o processador de AST primário (`AstTraverser`) permanece intocado.
- **Novas fontes/sanitizadores** = dados nos respectivos registries (`register()` ou construtor).

## Métricas de benchmark (`MetricsCollector`)

O `MetricsCollector` cruza os achados com anotações de ground-truth declaradas no código-alvo:

```ts
// sast-expect-vulnerability   → a próxima linha É vulnerável
// sast-expect-safe            → a próxima linha NÃO deve ser sinalizada
```

E calcula:

- **Taxa de detecção (recall)** = TP / (TP + FN)
- **Taxa de falsos positivos** = FP / (FP + TN)
- **Precisão** = TP / (TP + FP)

**Não há flag de CLI para isso, e o CLI não calcula nem exibe essas
métricas.** O motivo é que a métrica só significa algo em código anotado.
Num projeto sem nenhuma anotação `sast-expect-*` — o caso normal de quem
roda a ferramenta no próprio código — não há com o que comparar, e o cálculo
cai no valor vácuo de 100% de recall / 0% de falsos positivos. Exibir isso
ao usuário como se fosse medição de acurácia seria enganoso.

Para obter os números de verdade, rode sobre código anotado (ver
`examples/`) e use uma das duas vias:

- `node scripts/benchmark/metrics.js <dir_escaneado> <relatorio.json>` sobre
  uma saída `--json` (mesma aritmética do `MetricsCollector`, por fora);
- ou consuma `MetricsCollector` diretamente como biblioteca (segue exportado
  em `src/index.ts`).

## Execução 100% local (sem telemetria)

A partir da **v2.0.0** a ferramenta é estritamente local. Não existe módulo
de telemetria, envio para API, prompt de consentimento, chave de ingestão,
fallback local de payload nem link de pesquisa no fim do scan.

Garantias de design da v2:

- **Zero rede.** O CLI não faz nenhuma chamada `fetch`/HTTP. O único I/O é
  leitura dos arquivos-alvo e escrita no stdout/stderr.
- **Zero coleta.** Nenhum dado (agregado ou não) sai da máquina do usuário,
  e nada é persistido em disco pelo próprio CLI — o relatório só vai para
  arquivo se o usuário redirecionar (`> relatorio.json`) ou usar o
  `OUTPUT_FILE` do container.
- **Zero prompt.** Toda execução é não-interativa, com ou sem `--json`, em
  TTY ou em CI. O comportamento é idêntico nos dois casos.
- **Sem variáveis de ambiente de telemetria.** `SAST_TELEMETRY_KEY` não
  existe mais e é ignorada se estiver setada.

Histórico: a v1.x tinha um `src/telemetry/TelemetryClient.ts` opt-in
(payload agregado, mostrado antes de perguntar, enviado só com confirmação
explícita). O módulo inteiro, o mapa `RULE_ID_TO_SINK_TYPE` e o endpoint
foram removidos nesta versão — não desativados por flag, removidos do código.

## Limitações conhecidas

Análise intra-arquivo com tabela de símbolos por nome (sem resolução de escopo léxico completa nem fluxo interprocedural entre arquivos); sanitizadores identificados por nome de callee (um wrapper local não registrado não remove o taint — comportamento conservador); `dom.script.src` só reconhece o elemento como `<script>` quando a criação (`document.createElement('script')`) está no mesmo arquivo/escopo simples da atribuição a `.src` — mesma limitação de tabela por nome, agora aplicada ao `ElementTypeTracker`; `dom.setAttribute.eventHandler` exige que o nome do atributo seja um literal de string — um nome montado dinamicamente não é reconhecido (conservador, não gera falso positivo, mas pode deixar passar um caso real).

**Vue Options API** — `v-html` em `<template>` já é detectado (ver seção acima), mas só cruza com variáveis declaradas como `const x = ...` em `<script setup>` (Composition API). O padrão `data() { return { bio: taintedExpr } }` da Options API não é reconhecido: uma propriedade de objeto retornada por um método não é uma declaração simples de variável, e o `TaintTracker` não tem regra pra mapear isso ainda. `v-html` referenciando uma fonte diretamente no template (`v-html="$route.query.raw"`, sem variável intermediária) funciona independente de Options ou Composition API, já que nesse caso não depende do `<script>` — é a Options API especificamente que fica sem cobertura pro caso comum de "variável de `data()` cai num `v-html`".
