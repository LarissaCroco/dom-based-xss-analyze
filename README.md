# @crocolaris/dom-based-xss-analyzer

[![npm version](https://img.shields.io/npm/v/@crocolaris/dom-based-xss-analyzer.svg)](https://www.npmjs.com/package/@crocolaris/dom-based-xss-analyzer)
[![license](https://img.shields.io/npm/l/@crocolaris/dom-based-xss-analyzer.svg)](LICENSE)
[![node](https://img.shields.io/node/v/@crocolaris/dom-based-xss-analyzer.svg)](package.json)

Ferramenta de análise estática de código (SAST) voltada à identificação de potenciais vulnerabilidades **DOM-based XSS** em JavaScript e TypeScript, com suporte a padrões específicos dos ecossistemas Angular, React, Vue e jQuery.

Desenvolvida no contexto de uma pesquisa acadêmica de especialização em Engenharia de Software, a ferramenta utiliza a TypeScript Compiler API, árvores sintáticas abstratas (AST) e mecanismos de análise de contaminação (Taint Analysis).

A análise possui caráter exclusivamente diagnóstico, sem modificar o código-fonte inspecionado. Os resultados constituem indicadores de potenciais vulnerabilidades e não substituem a revisão manual de segurança.

**100% local.** Não faz nenhuma chamada de rede, não coleta nem envia dado algum e não faz perguntas: lê os arquivos, imprime o relatório e sai. Seu código nunca sai da sua máquina.

## Índice

- [Instalação](#instalação)
- [Uso](#uso)
- [Uso em CI](#uso-em-ci)
- [Validação experimental](#validação-experimental)
- [Limitações conhecidas](#limitações-conhecidas)
- [Privacidade](#privacidade)

## Instalação

```bash
npm install --save-dev @crocolaris/dom-based-xss-analyzer
```

## Uso

De dentro do projeto:

```bash
npx sast-xss                        # escaneia o diretório atual
npx sast-xss ./caminho              # escaneia uma pasta específica
npx sast-xss ./arquivo.ts           # escaneia um único arquivo
npx sast-xss --json                 # saída em JSON (para CI/scripts)
npx sast-xss ./src --json           # combina caminho + flag
npx sast-xss --json > relatorio.json
```

## Uso em CI

```json
{
  "scripts": {
    "scan": "sast-xss",
    "scan:ci": "sast-xss --json"
  }
}
```

Código de saída: `0` sem achados, `1` com achados, `2` caminho inexistente.

## Validação experimental

O diretório `examples/` contém o benchmark controlado utilizado na pesquisa acadêmica, constituído por sete arquivos de código-fonte e 35 casos previamente anotados, sendo 26 vulneráveis e nove considerados seguros.

### Reprodução do benchmark

A revisão utilizada na avaliação comparativa realizada em 11 de dezembro de 2026 corresponde ao commit:

`8d347eee09eac0fc069a095c3b424b57c3afcc8a`

Para reproduzir a validação funcional, utilize o Node.js 22 e execute, a partir da raiz do repositório:

```bash
npm ci
npm run build
```

Em seguida:

```bash
(cd examples && node ../dist/cli.js . --json) > benchmark-report.json
node scripts/benchmark/metrics.js examples benchmark-report.json
```

O código de saída 1 do analisador é esperado, pois o benchmark contém casos intencionalmente vulneráveis.

### Resultados de referência

| Indicador | Resultado |
|---|---:|
| Casos avaliados | 35 |
| Verdadeiros positivos | 26 |
| Verdadeiros negativos | 9 |
| Falsos positivos | 0 |
| Falsos negativos | 0 |
| Precisão | 100% |
| Recall | 100% |

Esses resultados restringem-se ao benchmark controlado, elaborado no contexto do desenvolvimento do próprio analisador, e não representam uma garantia de desempenho equivalente em aplicações reais.

## Limitações conhecidas

A ferramenta possui caráter experimental e adota uma abordagem de análise predominantemente sintática, apresentando as seguintes limitações:

- Rastreamento de contaminação restrito ao escopo intra-arquivo.
- Cobertura limitada de fluxos interprocedurais.
- Reconhecimento heurístico de fontes de contaminação, destinos sensíveis e funções de sanitização.
- Possibilidade de colisões semânticas em mecanismos de reatividade de frameworks modernos.
- Cobertura parcial dos padrões sintáticos e arquiteturais dos ecossistemas suportados.
- Possibilidade de ocorrência de falsos positivos e falsos negativos.

A ausência de alertas não garante a inexistência de vulnerabilidades no código analisado. Da mesma forma, o reconhecimento de funções de sanitização não constitui garantia de segurança em todos os contextos de utilização.

Os resultados devem ser interpretados como evidências auxiliares à revisão de segurança do software.

## Privacidade

A ferramenta é estritamente local e não interativa:

- **Nenhuma chamada de rede.** Verificável rodando em rede desligada (ex.: `podman run --network=none ...`).
- **Nenhuma coleta.** Não há telemetria, analytics, identificador de instalação nem envio de métricas.
- **Nada escrito em disco** pela ferramenta — o relatório só vira arquivo se você redirecionar a saída.
- **Nenhum prompt.** O comportamento é idêntico em terminal e em CI.

## Disponibilidade e rastreabilidade experimental

Esta distribuição reúne a implementação do analisador,
o benchmark anotado, os testes, os scripts de avaliação
e os artefatos da comparação experimental com o Semgrep.

- [Avaliação comparativa com o Semgrep](experiments/semgrep-2026-12-11/README.md)
- [Procedimentos de avaliação do corpus](scripts/corpus/README.md)
- [Manifesto de integridade](REVISAO-EXPERIMENTAL.sha256)

A implementação foi exportada da revisão experimental
8d347eee09eac0fc069a095c3b424b57c3afcc8a,
preservada no repositório privado de desenvolvimento.

O manifesto SHA-256 registra 50 arquivos cujo conteúdo
corresponde à revisão experimental original.

A revisão acadêmica está preservada na tag `tcc-2026`.
A verificação do manifesto deve ser realizada nessa revisão,
pois versões posteriores podem conter alterações nos arquivos.

    DIRETORIO=$(mktemp -d)
    git archive tcc-2026 | tar -x -C "$DIRETORIO"
    (cd "$DIRETORIO" && shasum -a 256 -c REVISAO-EXPERIMENTAL.sha256)

A distribuição pública possui histórico Git independente
do repositório privado de desenvolvimento.

Os relatórios brutos das campanhas históricas e os
memorandos investigativos não integram esta distribuição.
As limitações de reprodução encontram-se documentadas
nos respectivos diretórios experimentais.
