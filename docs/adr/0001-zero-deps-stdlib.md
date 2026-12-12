# Build com dependências apenas da standard library do Go

A `certwatch` precisa ser portable e distribuível como binário único, sem gerenciamento de dependências externas. Decidimos manter o projeto com zero módulos Go de terceiros: toda a lógica de rede, parsing, concorrência e serialização usa apenas a standard library (`net/http`, `encoding/json`, `crypto/tls`, `sync`, etc.).

Isso implica que integrações com fontes externas (CT logs, passive DNS, scanners) devem consumir APIs REST diretamente via `net/http`, sem SDKs oficiais ou wrappers de terceiros. O trade-off é aceito: menos abstração e mais código próprio em troca de portabilidade, auditoria simples e build previsível.
