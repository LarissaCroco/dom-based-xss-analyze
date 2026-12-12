# Avaliação comparativa — Semgrep Community Edition

Experimento realizado em 11 de dezembro de 2026, no contexto
de uma pesquisa acadêmica de especialização em Engenharia de Software.

## Configuração experimental

| Identificador | Configuração |
|---|---|
| Revisão experimental do analisador | 8d347eee09eac0fc069a095c3b424b57c3afcc8a |
| Imagem do analisador | sast-xss:node22-validation |
| Semgrep Community Edition | 1.189.0 |
| Imagem do Semgrep | docker.io/semgrep/semgrep:1.189.0-nonroot |
| Revisão das regras | 8eb1ac1eaf0926a8b0434a68552f74edcda40db4 |
| Regras selecionadas | 15 |
| Arquivos do benchmark | 7 |
| Casos anotados | 35 |
| Repetições temporais | 5 por ferramenta |

## Resultados experimentais

| Indicador | Analisador desenvolvido | Semgrep CE |
|---|---:|---:|
| Verdadeiros positivos | 26 | 10 |
| Falsos positivos | 0 | 4 |
| Verdadeiros negativos | 9 | 5 |
| Falsos negativos | 0 | 16 |
| Precisão | 100,00% | 71,43% |
| Recall | 100,00% | 38,46% |
| Especificidade | 100,00% | 55,56% |
| Tempo médio (s) | 0,3486 | 2,3585 |

## Artefatos disponibilizados

- regras-selecionadas.txt: relação das 15 regras utilizadas.
- benchmark-p4JWfl/examples/: benchmark experimental.
- benchmark-p4JWfl/analyzer-results.json: relatório do analisador.
- benchmark-p4JWfl/semgrep-results.json: relatório do Semgrep.
- benchmark-p4JWfl/comparative-metrics.json: métricas comparativas.
- benchmark-p4JWfl/registro-experimental.json: registro experimental.
- benchmark-p4JWfl/timing-vFbHbE/: resultados das medições temporais.

## Integridade e rastreabilidade

Os artefatos foram exportados sem alteração do conteúdo original.

O registro experimental contém 51 códigos SHA-256, dos quais
24 correspondem aos artefatos incluídos nesta distribuição.

Os demais correspondem aos arquivos originais das regras do
Semgrep e aos logs de execução, não incluídos nesta publicação.

As regras podem ser recuperadas no repositório oficial:
https://github.com/semgrep/semgrep-rules

A implementação publicada foi exportada da revisão experimental
preservada em repositório privado. O manifesto de integridade
REVISAO-EXPERIMENTAL.sha256 encontra-se na raiz deste repositório.

## Limitações

O benchmark foi elaborado no contexto do desenvolvimento do
próprio analisador, não constituindo uma validação independente.

A configuração experimental do Semgrep utilizou um subconjunto
das regras disponíveis. Os resultados não permitem estabelecer
uma relação de superioridade generalizada entre as ferramentas.

As métricas restringem-se aos 35 casos anotados. Uma ocorrência
adicional identificada pelo Semgrep foi analisada separadamente.

Os tempos mensurados incluem a inicialização, o processamento
e o encerramento dos contêineres, estando condicionados ao
ambiente experimental utilizado.

## Reprodução experimental

### Recuperação das regras do Semgrep

As 15 regras utilizadas foram extraídas do repositório oficial
semgrep-rules, preservando o conteúdo original dos arquivos.

A partir do diretório deste README, execute:

```bash
EXPERIMENTO="$PWD"
TEMP=$(mktemp -d)

git clone https://github.com/semgrep/semgrep-rules.git \
  "$TEMP/semgrep-rules"

REV=8eb1ac1eaf0926a8b0434a68552f74edcda40db4

while IFS= read -r regra || [ -n "$regra" ]; do
  mkdir -p "$TEMP/rules/$(dirname "$regra")"
  git -C "$TEMP/semgrep-rules" show "$REV:$regra" \
    > "$TEMP/rules/$regra" || break
done < "$EXPERIMENTO/regras-selecionadas.txt"
```

### Verificação da integridade das regras

```bash
node -e '
const r = require(process.argv[1]);
for (const [arquivo, hash] of Object.entries(r.sha256)) {
  if (arquivo.startsWith("rules/")) {
    console.log(`${hash}  ${arquivo}`);
  }
}
' "$EXPERIMENTO/benchmark-p4JWfl/registro-experimental.json" |
(cd "$TEMP" && shasum -a 256 -c)
```

Os 15 arquivos deverão apresentar resultado OK antes
da execução experimental.

As regras permanecem sujeitas às condições de licenciamento
do respectivo repositório de origem.

### Preparação das imagens

A partir do diretório deste README, após a recuperação
e validação das regras, execute:

```bash
RAIZ="$(cd ../.. && pwd)"

podman build -t sast-xss:node22-validation \
  -f "$RAIZ/Containerfile" "$RAIZ"

podman pull \
  docker.io/semgrep/semgrep:1.189.0-nonroot
```

Os identificadores das imagens originais estão registrados
no arquivo registro-experimental.json.

A reconstrução da imagem do analisador não garante
a obtenção de um identificador de imagem idêntico ao original.

### Execução do analisador desenvolvido

```bash
BENCHMARK="$EXPERIMENTO/benchmark-p4JWfl/examples"
SAIDA=$(mktemp -d)

podman run --rm --pull=never \
  --network=none \
  --read-only --tmpfs /tmp \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --env HOME=/tmp \
  --user 1000:1000 \
  -v "$BENCHMARK:/scan:ro" \
  -w /scan \
  --entrypoint node \
  sast-xss:node22-validation \
  /app/dist/cli.js . --json \
  > "$SAIDA/analyzer-results.json"
```

O código de saída 1 é esperado devido à presença
de casos intencionalmente vulneráveis.

### Execução do Semgrep Community Edition

```bash
podman run --rm --pull=never \
  --network=none \
  --read-only --tmpfs /tmp \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --env HOME=/tmp \
  -v "$BENCHMARK:/src:ro" \
  -v "$TEMP/rules:/rules:ro" \
  -w /src \
  --entrypoint semgrep \
  docker.io/semgrep/semgrep:1.189.0-nonroot \
  scan --config /rules \
  --oss-only --strict \
  --metrics=off \
  --disable-version-check \
  --no-autofix \
  --no-git-ignore \
  --json . \
  > "$SAIDA/semgrep-results.json"
```

### Critérios de avaliação

A unidade de avaliação corresponde ao caminho do arquivo
e à linha de código associada a cada anotação do benchmark.

Alertas redundantes referentes à mesma operação foram
contabilizados uma única vez. Ocorrências não contempladas
pelas anotações foram analisadas separadamente.

### Protocolo de mensuração temporal

Foram realizadas cinco rodadas de execução de cada ferramenta,
alternando-se a ordem de execução:

| Rodada | Primeira ferramenta | Segunda ferramenta |
|---|---|---|
| 1 | Semgrep | Analisador |
| 2 | Analisador | Semgrep |
| 3 | Semgrep | Analisador |
| 4 | Analisador | Semgrep |
| 5 | Semgrep | Analisador |

A mensuração utilizou process.hrtime.bigint() do Node.js,
considerando o tempo decorrido da execução do comando Podman,
incluindo a inicialização e o encerramento do contêiner.

Houve execuções anteriores às medições, sem limpeza explícita
dos caches entre as rodadas.

Foram calculados a média, a mediana, o desvio-padrão amostral
e os valores mínimo e máximo.

Os resultados individuais originais encontram-se no arquivo
benchmark-p4JWfl/timing-vFbHbE/timing-results.json.

A reprodução dos valores temporais exatos não é garantida,
considerando possíveis diferenças de hardware, sistema
operacional, virtualização e condições de execução.
