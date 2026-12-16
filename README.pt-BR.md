# E-mail Forense — Um Padrão Auditável e Ancorado no Tempo para o E-mail como Prova Jurídica

> **O e-mail é tratado como prova. Ele não foi construído para ser prova.**
>
> Hoje, um e-mail pode ser fabricado, alterado ou retrodatado com a conivência — ou o comprometimento — dos servidores centrais que o transportam. DKIM, SPF e DMARC provam que *um servidor* enviou algo. Não provam que *uma pessoa* o escreveu, que ele foi efetivamente entregue, nem que existia na data alegada.
>
> Este projeto propõe um modo opcional, aberto e interoperável de **E-mail Forense / Auditável** que elimina a confiança cega no servidor — sem publicar nenhum conteúdo.

**English:** [README.md](README.md) · **Whitepaper (PT-BR):** [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) · **Whitepaper (EN):** [WHITEPAPER.md](WHITEPAPER.md) · **Manifesto (PT-BR):** [MANIFESTO.pt-BR.md](MANIFESTO.pt-BR.md) · **Manifesto (EN):** [MANIFESTO.md](MANIFESTO.md)

---

## Estado: v1.0 completa — e o que isso significa, com honestidade

A versão 1.0 desta proposta está completa e publicada: especificação, arquitetura, modelo de ameaças, análise jurídica (Brasil, EUA, UE) e uma prova de conceito executável, sem dependências, com mais de 290 testes — incluindo os ataques de exibição (texto que parece uma coisa na tela e é outra no hash) que uma prova forense precisa rejeitar.

"100%" aqui significa o pacote em código, especificação e emulação rotulada completo. **Não** significa que o mundo adotou. Limites honestos pós-v1.0:

- **Sem ancoragem ao vivo em rede pública ainda** — a ancoragem está desenhada e emulada, não rodando em produção contra uma rede pública.
- **Sem revisão independente** — nenhum criptógrafo externo auditou este desenho.
- **Sem teste com a diversidade real de e-mails** — clientes, codificações e provedores do mundo real vão encontrar coisas que uma suíte de testes não encontra.
- **Sem uso por pessoa não técnica ainda** — ninguém fora da área verificou um e-mail forense.

**Isto é uma mensagem numa garrafa.** Se você constrói clientes de e-mail, trabalha com prova digital ou faz criptografia: pegue, ataque, melhore, construa a próxima etapa — um cliente, um serviço de ancoragem, um verificador público. Abra uma issue; o desenho fica mais forte com crítica. Sem precisar de permissão (MIT).

---

## O problema em um parágrafo

No tribunal, no Congresso, numa investigação interna e no jornalismo, o e-mail é rotineiramente tratado como documento: quem o escreveu, quando, para quem e o que dizia. Mas a arquitetura do e-mail foi desenhada para entrega, não para prova.

Se remetente e destinatário usam o mesmo provedor — Servidor X para Servidor X — um único operador controla as duas pontas, as duas caixas postais, os logs e (historicamente) as chaves de assinatura. Um insider, um invasor que comprometeu a infraestrutura ou um provedor coagido por um Estado pode:

1. **Fabricar** uma mensagem que nunca foi escrita;
2. **Alterar** uma mensagem real e reassiná-la;
3. **Retrodatá-la**, reassinando com uma chave antiga ou reescrevendo logs;
4. **Negar** uma mensagem real, apagando-a das duas caixas e dos logs.

O DKIM não impede nada disso. O DKIM é uma assinatura *do servidor*, não *do autor*. Ele expira, na prática, quando as chaves giram e os registros DNS antigos desaparecem. E um carimbo de tempo emitido pelo mesmo servidor acusado de falsificação não é prova independente — é o suspeito testemunhando a seu próprio favor.

Isso não é um caso hipotético de borda. Toca o coração do Direito Penal de qualquer país: falsificação de documento, fraude processual, obstrução da justiça, destruição de prova e cadeia de custódia. Quando a prova originária é vulnerável, tudo o que se constrói sobre ela cai — os "frutos da árvore envenenada".

## A proposta em um parágrafo

Acrescentar ao e-mail um **modo forense opcional, aberto e interoperável** — primeiro na oferta corporativa / governamental de um grande provedor, depois como padrão aberto da IETF para todos os provedores — construído sobre quatro pilares que, juntos, eliminam a confiança cega em qualquer servidor:

| Nº | Pilar | O que prova | O que elimina |
|----|-------|-------------|----------------|
| 1 | **Assinatura local do autor** | Quem detinha a chave do autor assinou este conteúdo exato, num dispositivo que o servidor não controla, com uma chave que o servidor nunca possui — posse da chave, não autoria pessoal: chave compartilhada, vazada ou roubada produz assinatura idêntica, e a autoria por uma pessoa específica continua sendo inferência afastável | Falsificação por administrador de servidor ou nuvem comprometida |
| 2 | **Hash criptográfico com sal** | Este corpo, anexos e cabeçalhos críticos exatos existiram, byte a byte | Alteração silenciosa; pré-computação / adivinhação de mensagens curtas por observador sem o sal (quem detém o sal ainda pode atacar por dicionário — rodada 14) |
| 3 | **Recibo criptográfico de entrega** | O destinatário (ou seu servidor) recebeu *este* hash, *nesta* data | "Prova de gaveta" — um carimbo que prova existência, mas não transmissão nem recebimento |
| 4 | **Ancoragem em timechain pública via árvores de Merkle** | Este hash existia, no mais tardar, num ponto público, imutável e independentemente verificável no tempo | Retrodatação, fabricação retroativa e amnésia por rotação de chaves |

Nenhum conteúdo de mensagem vai para a cadeia pública. Apenas um hash de 32 bytes — e, periodicamente, apenas a raiz de 32 bytes de uma árvore de Merkle que agrega milhares de mensagens — é ancorado. O conteúdo em si nunca vai para a cadeia, mas a privacidade não é 100%: quem detém o sal e os cabeçalhos cobertos (ambos viajam com a mensagem) pode atacar um corpo curto por dicionário, e o volume dos lotes pode vazar metadados — ver a rodada de pesquisa 14. O custo é desprezível: uma âncora pode cobrir uma organização inteira, ou o mundo inteiro, por um período.

## As duas provas, enunciadas com precisão

Tudo neste projeto repousa sobre duas provas, e as duas ideias são tecnicamente corretas — com uma precisão cada:

- **O hash prova que o conteúdo em si não foi alterado.** Recalcula-se `H` a partir da mensagem e compara-se com o `H` assinado: um único byte alterado em qualquer lugar (corpo, anexo, cabeçalho coberto) faz falharem o hash, a assinatura e a prova de Merkle. O limite: um hash detecta alteração *depois* do cálculo; não detecta conteúdo já alterado *antes* do hash, e nada diz sobre quem escreveu ou quando — isso é o que a assinatura e a âncora acrescentam.
- **A timechain prova a data e a hora reais, dentro de uma janela declarada — e precisa viver numa blockchain pública externa.** O hash e o tempo são guardados fora de todas as partes que poderiam forjar o e-mail: uma cadeia ou um log operado pelo provedor não conta. A âncora prova que o hash existia **no máximo até** o momento da âncora `A`. Uma data/hora de envio alegada `S` é consistente se `S ≤ A` e falsa se `S > A`. Com o período de ancoragem de referência de 10 minutos e seis confirmações, a janela demonstrável é da ordem de uma a três horas — não o segundo exato, e não nada; sob congestionamento do mercado de taxas, ela se alarga ainda mais se o ancorador adiar em vez de pagar. Ver WHITEPAPER.pt-BR.md §3.5 e ARCHITECTURE.md §5.7.

Juntas: *quem detinha esta chave assinou este conteúdo exato, e este conteúdo exato existia no máximo até este momento público*. Isso é posse da chave, não prova de autoria pessoal — um terceiro com a chave ou a senha produz assinatura idêntica. Quebre qualquer elo da cadeia — assinatura → hash → prova de Merkle → âncora — e a verificação falha.

Veja [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) para o argumento completo, [ARCHITECTURE.md](ARCHITECTURE.md) para o desenho do protocolo, [THREAT_MODEL.md](THREAT_MODEL.md) para o modelo de ameaças e [LEGAL.md](LEGAL.md) para as implicações no Direito Penal no Brasil, nos Estados Unidos e na União Europeia.

## Por que isso importa além da tecnologia

- **Direito Penal:** Um e-mail forjado pode condenar o inocente ou absolver o culpado. Um e-mail comprovadamente autêntico pode fazer o oposto. O padrão de prova não deveria depender de confiar na infraestrutura do próprio acusado.
- **Administração pública:** Ordens, autorizações e aprovações enviadas por e-mail por agentes públicos precisam ser auditáveis anos depois, após mudanças de governo e rotação de chaves.
- **Responsabilidade corporativa:** Aprovações internas, denúncias de whistleblowers e registros de compliance precisam sobreviver a um administrador hostil.
- **Jornalismo e história:** E-mails vazados ou arquivados só são tão críveis quanto sua cadeia de custódia. Um hash ancorado no tempo transforma "confie em nós" em "verifique você mesmo".
- **Todo cidadão:** Se o Estado pode fabricar o e-mail que o incrimina, nenhuma salvaguarda processual posterior pode salvá-lo.

## O que este projeto é — e o que não é

**É:**
- Uma proposta pública de padrão aberto, dirigida primeiro aos maiores provedores de e-mail institucional e depois à IETF e a todos os provedores;
- Um whitepaper e um manifesto, em português e inglês, para o debate público;
- Uma arquitetura concreta e uma prova de conceito funcional (demonstração de ancoragem com árvore de Merkle);
- Um convite: melhore, ataque, implemente.

**Não é:**
- Um produto, uma empresa, nem uma alegação de que algum provedor tenha forjado algum e-mail;
- Um substituto do e-mail, do PGP ou do S/MIME — constrói-se sobre eles;
- Uma exigência de que todo e-mail se torne forense. O modo é **opcional**, por mensagem, por usuário ou por organização. O e-mail comum continua comum.
- Um pitch de produto blockchain. A timechain é usada apenas como um relógio público e append-only — uma âncora de 32 bytes por lote. Qualquer timechain pública (Bitcoin via OpenTimestamps é o desenho de referência) ou uma ancoragem em várias cadeias funciona.

## Os quatro pilares, em resumo

### 1. Assinatura local do autor — posse da chave, não sessão, e não autoria pessoal

A mensagem é assinada no dispositivo do remetente com uma chave privada sob controle exclusivo do autor: S/MIME, PGP ou certificados oficiais (ex.: ICP-Brasil, certificados qualificados eIDAS). O servidor nunca possui a chave e não pode assinar em nome do autor. Um servidor que queira forjar uma mensagem precisaria do dispositivo ou da chave de hardware do autor — não apenas de acesso de administrador.

FIDO2 / passkeys **não** são um mecanismo de assinatura aqui: o WebAuthn assina somente `authenticatorData || SHA-256(clientDataJSON)` e não tem operação padrão que assine bytes de documento. Uma passkey pode autenticar o usuário no cliente de e-mail e autorizar a liberação da chave S/MIME, mas a assinatura do documento vem da chave S/MIME / PGP (ver `docs/research/2026-12-09-round-03-signing-mechanism.md`).

*Aprimoramento em relação ao rascunho original:* a assinatura deve cobrir o hash com sal (Pilar 2), não apenas o corpo, e deve ser uma assinatura de validação de longo prazo (LTV), com status de revogação embutido, para permanecer verificável décadas depois, mesmo após a expiração do certificado (ver ARCHITECTURE.md §3).

### 2. Hash com sal — integridade e privacidade

`H = SHA-256(corpo canônico || anexos || cabeçalhos críticos || sal)`

Um sal aleatório novo de 256 bits por mensagem impede a *pré-computação* e ataques de dicionário por observador que **não** detém o sal — por exemplo, quem lê só a âncora ou o log público — e torna mensagens idênticas não vinculáveis pelo hash. Ele **não** impede o ataque de dicionário de quem detém o sal: o sal não é secreto (viaja num cabeçalho e em todo pacote de verificação), então quem detém o sal e os cabeçalhos cobertos testa corpos candidatos ("Aprovado.", "Sim.") a um SHA-256 por candidato; o sal conhecido não acrescenta trabalho (medido no PoC, rodada 14). Corpos curtos e previsíveis devem ser tratados como recuperáveis por detentores do sal, e o pacote como confidencial. O hash é a impressão digital da mensagem: a mudança de um único byte produz um hash completamente diferente, e o conteúdo em si nunca sai das caixas postais.

### 3. Recibo assinado de entrega — transmissão, não só existência

Um carimbo de tempo isolado prova que um arquivo existiu. Não prova que ele foi *enviado para* ou *recebido por* alguém. O protocolo exige, portanto, um recibo assinado: o servidor do destinatário (e, no modo mais forte, o cliente do destinatário) assina o hash recebido e devolve um recibo verificável. Isso fecha o circuito: envio → recebimento → recibo, cada passo assinado por uma parte diferente. O recibo é, ele próprio, hashed e ancorado (Pilar 4).

*Aprimoramento:* os recibos usam os conceitos existentes de MDN / DSN (RFC 8098, RFC 3464), mas com assinatura criptográfica sobre o hash, e com um "recibo de não entrega" igualmente assinado — para que um provedor não possa suprimir silenciosamente uma mensagem e depois alegar que ela nunca foi enviada.

### 4. Ancoragem em timechain pública — tempo imutável

Periodicamente (por exemplo, a cada 10 minutos), todos os hashes de mensagens e recibos daquele período são agrupados numa árvore de Merkle. Apenas a raiz da árvore — 32 bytes — é ancorada numa timechain pública (Bitcoin, via OpenTimestamps, é a referência; ver ARCHITECTURE.md §5 para ancoragem em várias cadeias). Qualquer pessoa, anos depois, pode verificar:

- a mensagem gera o hash da folha,
- a folha está na árvore (prova de Merkle, de tamanho logarítmico),
- a raiz está num bloco com timestamp conhecido,
- portanto, a mensagem existia **no mais tardar** naquele bloco.

Retrodatá-la exigiria reescrever a cadeia pública — não apenas os logs de um provedor. Girar uma chave DKIM não apaga mais a história, porque a história está ancorada fora do provedor.

## Prova de conceito

[`proof-of-concept/`](proof-of-concept/) contém uma pequena demonstração em Python, sem dependências:

- constrói um hash com sal para uma mensagem,
- assina-o (Ed25519, no lugar de uma chave de hardware),
- constrói uma árvore de Merkle sobre um lote de mensagens e recibos,
- produz uma prova de inclusão de Merkle,
- verifica toda a cadeia offline.

```bash
cd proof-of-concept
python3 merkle_demo.py
python3 run_tests.py   # suíte completa, só biblioteca padrão — sem pytest
```

Ela prova o *mecanismo*, não a *implantação*. A implantação precisa do provedor, do cliente e do padrão — é isso que esta proposta pede.

## Caminho sugerido de implementação

Veja [IMPLEMENTATION.md](IMPLEMENTATION.md) para o caminho completo. Em resumo:

1. **Fase 0 — Padrão (meses 0–6):** Publicar como Internet-Draft; formar grupo de trabalho com os maiores provedores e criptógrafos independentes; congelar os formatos de canonização, hash e Merkle.
2. **Fase 1 — Assinatura no cliente (meses 3–9):** o cliente de e-mail de um grande provedor adiciona assinatura local opcional com chaves de hardware e S/MIME LTV; o cliente exibe um selo "forense" e guarda sal + assinatura como cabeçalhos padrão.
3. **Fase 2 — Recibos (meses 6–12):** Recibos de entrega assinados entre provedores que suportam o padrão; recibos guardados junto à mensagem.
4. **Fase 3 — Ancoragem (meses 9–15):** Provedor (ou serviço independente de ancoragem) agrupa hashes em árvores de Merkle e ancora raízes numa timechain pública; um verificador público permite que qualquer pessoa cheque uma mensagem sem conta.
5. **Fase 4 — Ecossistema (meses 12+):** Outros provedores adotam o mesmo formato; tribunais, arquivos e ferramentas de e-discovery aceitam o pacote de verificação como peça padrão; assinaturas pós-quânticas (ML-DSA) são adicionadas ao lado das clássicas.

## Arquivos neste repositório

| Arquivo | Conteúdo |
|---------|----------|
| `WHITEPAPER.md` / `WHITEPAPER.pt-BR.md` | Argumento técnico e jurídico completo (EN / PT-BR) |
| `LEGACY_EMAIL.md` / `LEGACY_EMAIL.pt-BR.md` | O problema de 2010: por que o e-mail legado não pode ser provado genuíno retroativamente, níveis probatórios, congelamento de arquivo (EN / PT-BR) |
| `MANIFESTO.md` / `MANIFESTO.pt-BR.md` | Manifesto público curto para debate (EN / PT-BR) |
| `ARCHITECTURE.md` | Desenho do protocolo: canonização, assinaturas, árvores de Merkle, ancoragem, verificação |
| `HASH_TIME_BINDING.md` / `HASH_TIME_BINDING.pt-BR.md` | A camada Vínculo Hash-Tempo: hash com sal + âncora em timechain pública como especificação reutilizável, com trabalho anterior (EN / PT-BR) |
| `THREAT_MODEL.md` | Adversários, capacidades e o que cada pilar defende — e não defende |
| `LEGAL.md` | Implicações no Direito Penal e processual (Brasil, EUA, UE) e padrões de prova |
| `IMPLEMENTATION.md` | Sugestões de implementação, fases, custos, perguntas abertas |
| `proof-of-concept/` | Demonstração funcional de árvore de Merkle / assinatura em Python |
| `CONTRIBUTING.md` | Como contribuir, atacar ou melhorar a proposta |

## Perguntas abertas — precisamos da sua ajuda

- A ancoragem deve ser feita por cada provedor, por um serviço independente sem fins lucrativos, ou por ambos (ancoragem dupla)?
- Uma timechain ou várias? Só Bitcoin, ou Bitcoin + uma segunda cadeia por redundância?
- Como tratar perda de chave, comprometimento de chave e morte do autor para verificação de longo prazo?
- O recibo deve ser obrigatório no modo forense, ou a ancoragem sozinha basta para alguns casos de uso?
- Qual a granularidade certa: ancoragem por mensagem para e-mails de alto valor, ancoragem em lote para todo o resto?

Abra uma issue. Ataque o desenho. A proposta fica mais forte com isso.

## Licença

MIT. Esta é uma proposta pública: copie, traduza, envie ao seu provedor, ao seu parlamento, ao seu tribunal. Não precisa de permissão.

---

*Este repositório é uma proposta para debate público. Não alega que qualquer provedor tenha forjado qualquer e-mail. Argumenta que a arquitetura deveria tornar a falsificação matematicamente inviável — para que ninguém precise confiar numa negativa ou numa acusação apenas por fé.*
