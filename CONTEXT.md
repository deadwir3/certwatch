# certwatch

Ferramenta portátil de reconhecimento ofensivo de superfície externa: enumera subdomínios de um domínio-alvo via Certificate Transparency (CT) logs e fontes de passive DNS, valida quais estão vivos, coleta metadata de TLS, e emite saída estruturada para consumo por agentes e humanos.

## Language

**Alvo (Target)**: Domínio principal sendo varrido. Ex: `example.com`.

**Subdomínio (Subdomain)**: Um FQDN abaixo do alvo. Ex: `admin.example.com`. Inclui wildcards (`*.example.com`) como encontrados nos CT logs.

**Fonte (Source)**: Uma origem de dados de CT logs ou passive DNS (crt.sh, CertSpotter, Censys, etc).

**Descoberta (Finding)**: Uma linha de evidência — subdomínio encontrado, resolução DNS, info de TLS, ou condição anormal (takeover, misconfig).

**Resolvedor (Resolver)**: Pool de workers que fazem resolução DNS e handshake TLS concorrentemente.

**OPSEC**: Camadas de anti-forense — mascaramento de processo, ofuscação de strings em binário, wipe de memória, deleção de binário, tráfego por proxy/Tor, jitter.
