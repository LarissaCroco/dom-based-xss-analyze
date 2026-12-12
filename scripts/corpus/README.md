# Corpus evaluation

Scripts para rodar o `sast-xss` containerizado sobre um corpus de projetos
reais e consolidar os resultados. Ferramental de pesquisa — não faz parte
do conteúdo destinado à distribuição via npm.

## Contexto experimental

Os relatórios brutos das campanhas experimentais e os memorandos
históricos de análise foram preservados em repositório privado,
não integrando esta distribuição pública.

São disponibilizados os scripts de execução e consolidação,
bem como o manifesto de exclusões de bibliotecas e arquivos auxiliares.

As campanhas contemplaram diferentes configurações do motor de análise
e etapas de ampliação do corpus de projetos.

Não foi possível recuperar integralmente as revisões do código-fonte
utilizadas em todas as campanhas históricas. Portanto, a execução
dos scripts com a versão atual do analisador não garante a reprodução
exata dos resultados originalmente registrados.

Os relatórios constituem evidências históricas da pesquisa, devendo
ser interpretados considerando suas delimitações metodológicas.

## Uso

```sh
podman build -t sast-xss -f Containerfile .

scripts/corpus/run-corpus.sh <corpus_dir> <results_dir>
node scripts/corpus/summarize.js <results_dir>
```

Os caminhos também podem vir de `CORPUS_DIR` / `RESULTS_DIR`. Cada
subdiretório de `<corpus_dir>` é tratado como um projeto.

## Exclusões opcionais

O arquivo `vendors.txt` contém a relação de diretórios candidatos
à exclusão durante a análise do corpus.

Sua aplicação é opcional, mediante a variável `EXCLUDES_FILE`:

```sh
EXCLUDES_FILE=scripts/corpus/vendors.txt scripts/corpus/run-corpus.sh <corpus_dir> <results_dir>
```

Não foi possível confirmar retrospectivamente a aplicação integral
desse manifesto em todas as campanhas experimentais históricas.

## Saída

```
<results_dir>/
├── <projeto>/report.json    # --json, findings completos
├── <projeto>/report.txt     # console: feed por arquivo, severidade, trecho
├── <projeto>/stderr.log
├── run.log                  # exit code + duração por projeto
├── summary.csv
└── summary.json
```

## Isolamento

O corpus é código de terceiros, parte dele deliberadamente vulnerável
(juice-shop, NodeGoat, dvna). Cada scan roda com:

| flag | motivo |
|---|---|
| `--network=none` | a análise é estática e a v2 não faz nenhuma chamada de rede — a flag torna isso verificável de fora |
| `--read-only` + `--tmpfs /tmp` | rootfs imutável, único ponto gravável some no `--rm` |
| `-v <proj>:/scan:ro` | o corpus nunca é modificado |
| `--cap-drop=ALL` | o Node não precisa de capability nenhuma |
| `--security-opt=no-new-privileges` | sem escalonamento via setuid |

O relatório é redirecionado no **host**, não via `OUTPUT_FILE`/`/out` como
o `Containerfile` documenta. É o que permite o `--read-only`: nada é
gravado de dentro do container, então o diretório de resultados nunca
precisa ser montado.

## Notas

- **Sem `set -e`** no `run-corpus.sh`: o CLI sai com 1 sempre que encontra
  algo, o que é o resultado esperado na maior parte do corpus. O exit code
  é registrado no `run.log` porque distingue limpo (0) de com achados (1)
  de erro de path (2) — informação que o JSON não carrega.
- **Duas passadas por projeto** (`--json` e console). Custa ~2× o tempo,
  mas o `report.txt` traz trecho de código e explicação por achado, que o
  JSON não formata.
- **Bibliotecas de terceiros:** a inclusão de dependências externas,
  incluindo bundles minificados, pode influenciar significativamente
  o volume de alertas. A emissão de um alerta não comprova, isoladamente,
  a existência de uma vulnerabilidade explorável. A classificação
  dos achados depende da análise do fluxo de dados e do respectivo
  contexto de execução.
