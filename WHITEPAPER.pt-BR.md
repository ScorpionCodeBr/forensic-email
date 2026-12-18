# E-mail Forense: Um Padrão Auditável e Ancorado no Tempo para o E-mail como Prova Jurídica

**Versão:** 0.1 — Proposta para debate público. Esta é a versão deste documento de proposta, não a do software deste repositório, cuja versão está em `VERSION` (v1.6.1) e na linha de estado abaixo; os dois números se movem por motivos diferentes e nenhum implica o outro.
**Status:** Proposta em rascunho, com prova de conceito testada neste repositório (v1.6.1, 490 testes, 2026-12-18: FE4 vinculando os metadados das partes, uma linha de comando para assinar o próprio `.eml`, uma âncora OpenTimestamps opcional cujo ramo Bitcoin foi observado ao vivo e conferido offline para uma folha de teste não assinada — altura 980581, um calendário de quatro, não é âncora assinada nem §8 —, o verificador estrito consumindo esse pacote FE4 e esse recibo contra os próprios cabeçalhos, o `cronohash-bundle/2` carregando o FE4 pela janela de emissão §8 de dois lados e o `cronohash-bundle/3` acrescentando o recibo de servidor e o Completo no verificador de produção sobre uma cadeia de laboratório com conjunto UTXO real — só laboratório regtest, nenhuma âncora §8 rodada ao vivo —, seis furos de uma auditoria interna adversarial do código fechados e um app local em português primeiro, instalável no Windows desde a v1.6.0, sem assinatura digital, testado como usuário no Wine em modo Windows 11; o Windows 11 real ainda não foi retestado pelo autor). Não é um padrão, não está implantado, sem adoção, sem âncora de emissão ao vivo, sem âncora assinada ao vivo, diversidade de e-mails medida num corpus sintético de 2.326 mensagens em 36 classes, tabela por classe em `docs/research/2026-12-17-round-203-mail-diversity.md` — um corpus sintético mede as formas que lhe foram ditas, portanto isso não é um percentual do e-mail real (só-HTML recusado por decisão), nenhuma amostra licenciada e representativa de e-mail real, sem auditoria independente (a auditoria adversarial é interna) — ver README.pt-BR.md para os limites atuais. É um convite para construir o resto.
**Idiomas:** Português (este arquivo) · English: [WHITEPAPER.md](WHITEPAPER.md)

---

## Resumo

O e-mail é tratado por tribunais, governos, empresas, jornalistas e historiadores como um documento — com autor, data, destinatários e um conteúdo capaz de decidir um julgamento, encerrar uma carreira ou mover um mercado. O e-mail nunca foi desenhado para ser um documento. Foi desenhado para entregar texto entre servidores que confiavam uns nos outros.

Este whitepaper argumenta que a distância entre *como o e-mail é usado* e *como o e-mail é construído* é hoje um risco jurídico sistêmico, e propõe um remédio concreto, opcional, aberto e barato: um modo de **E-mail Forense / Auditável** construído sobre quatro camadas integradas — (1) assinatura local do autor, (2) hash criptográfico com sal, (3) recibo assinado de entrega e (4) ancoragem em timechain pública das raízes de árvores de Merkle — que, juntas, eliminam a confiança cega em qualquer servidor central, mantêm o conteúdo em si fora da cadeia pública (não "privacidade em 100%" — quem detém o sal pode atacar um corpo curto por dicionário; rodada 14) e produzem uma prova que pode ser verificada de forma independente, anos depois, por qualquer pessoa que detenha o pacote, as chaves públicas fixadas e os cabeçalhos da cadeia, sem pedir ao provedor que ateste a si mesmo. O que ela prova é enunciado de forma estreita em todo o texto: quem detinha a chave assinou o conteúdo coberto, e esse conteúdo existia no máximo até um limite público (dentro de uma janela de dois lados na forma de emissão) — nunca, por si só, qual pessoa detinha a chave.

A proposta é dirigida primeiro aos maiores provedores de e-mail institucional do mundo, e depois à IETF e a todos os demais provedores, como padrão aberto. É deliberadamente incremental, retrocompatível e opt-in. O e-mail comum não é tocado.

---

## 1. Contexto e relevância jurídica

### 1.1 O e-mail já é um documento jurídico na prática

Em praticamente todas as jurisdições:

- Um e-mail de um agente público ordenando, autorizando ou aprovando um ato é tratado como ato oficial, ou ao menos como prova de um ato.
- Um e-mail entre executivos aprovando uma transação é tratado como registro corporativo.
- Um e-mail produzido em discovery (*e-discovery*, produção de provas) é tratado como documento cuja autenticidade pode decidir um caso.
- Um e-mail vazado para a imprensa é tratado pelo público como prova do que foi dito, por quem e quando.

Os tribunais se adaptaram a essa realidade com regras sobre autenticação (por exemplo, a Regra 901 das Federal Rules of Evidence, nos EUA), cadeia de custódia (no Brasil, art. 158-A e seguintes do Código de Processo Penal, introduzidos pela Lei 13.964/2019) e assinaturas eletrônicas (por exemplo, o Regulamento eIDAS 910/2014, na UE). Mas todas essas regras pressupõem, explícita ou implicitamente, que o registro subjacente *é capaz* de ser autenticado. Este texto argumenta que, na arquitetura dominante, muitas vezes ele não é — ao menos não contra o adversário mais perigoso: o próprio operador da infraestrutura.

### 1.2 Os "frutos da árvore envenenada"

No processo penal, a prova obtida ilicitamente — ou uma prova cuja origem está comprometida — pode contaminar tudo o que dela deriva. Nos Estados Unidos, essa é a doutrina do *fruit of the poisonous tree* (*Wong Sun v. United States*, 371 U.S. 471 (1963)). No Brasil, o art. 5º, LVI da Constituição torna inadmissíveis as provas obtidas por meios ilícitos, e o art. 157 do Código de Processo Penal estende essa inadmissibilidade às provas derivadas. Princípios semelhantes existem na maioria dos sistemas de civil law e de common law.

A consequência é sistêmica, não individual: **uma prova originária vulnerável não apenas enfraquece um caso; ela gera nulidades, novos julgamentos e insegurança jurídica sistêmica.** Se um e-mail que fundamenta um mandado de busca, uma denúncia, um impeachment ou uma demissão pode, plausivelmente, ter sido fabricado pela parte que controla o servidor, então todo ato posterior herda essa dúvida. A defesa não precisa *provar* a falsificação; basta torná-la *plausível* — e, na arquitetura atual, ela é.

### 1.3 Por que agora

Três tendências convergem:

1. **Concentração.** Um punhado de provedores carrega a maior parte do e-mail institucional. O tráfego de Servidor X para Servidor X é, para fins práticos, intra-provedor: um único operador controla as duas pontas.
2. **Centralização da confiança.** DKIM, SPF e DMARC — ferramentas valiosas contra spam e phishing — tornaram-se silenciosamente o mecanismo *de fato* de autenticidade do e-mail nos tribunais, embora nunca tenham sido desenhados para rigor forense.
3. **Capacidade.** As primitivas criptográficas necessárias para corrigir isso — assinatura com suporte de hardware, árvores de Merkle, timechains públicas, OpenTimestamps — são maduras, baratas e já implantadas em larga escala em outros domínios (cadeia de suprimento de software, transparência de certificados, carimbo de tempo de documentos). As peças que faltam são um padrão, canonicalização que sobreviva ao e-mail do mundo real, custódia de chaves que as pessoas consigam manter de verdade, e a decisão de implantar — as primitivas sozinhas nunca foram a parte difícil.

---

## 2. O problema estrutural

### 2.1 O que DKIM, SPF e DMARC realmente provam — e o que não provam

| Mecanismo | O que prova | O que não prova |
|-----------|-------------|-----------------|
| **SPF** | O servidor remetente estava autorizado pelo dono do domínio (no momento da checagem) | Quem escreveu a mensagem; que o conteúdo não foi alterado após o envio; qualquer coisa anos depois |
| **DKIM** | Um servidor com a chave privada do domínio assinou a mensagem (ou cabeçalhos selecionados + hash do corpo) em algum momento | Que um *autor humano* a escreveu; que o servidor não a fabricou; que a assinatura continua verificável após a rotação de chaves |
| **DMARC** | A política do domínio para alinhamento de SPF/DKIM e um canal de relatórios | Autoria, entrega ou autenticidade de longo prazo |

O DKIM é o mais próximo de uma ferramenta forense, e seus limites são instrutivos:

- **É uma assinatura do servidor, não do autor.** A chave privada vive na infraestrutura do provedor, sob controle administrativo do provedor. Quem controla o servidor — um administrador desonesto, um invasor que o comprometeu ou o próprio provedor sob coação — pode assinar *qualquer* mensagem como se tivesse vindo de *qualquer* usuário daquele domínio.
- **Está vinculado a uma sessão, não a uma pessoa.** A autenticação na sessão de webmail (senha, cookie, token OAuth) não é prova criptográfica de que o titular humano redigiu o conteúdo. Sequestro de sessão, impersonação por administrador ("enviar como"), ferramentas de acesso legal e APIs de envio quebram o elo entre "a conta enviou" e "a pessoa escreveu".
- **Expira por desenho.** As chaves DKIM giram. As chaves públicas antigas são removidas do DNS. Uma mensagem de cinco anos atrás pode ser criptograficamente inverificável hoje — não porque foi forjada, mas porque a infraestrutura que poderia verificá-la já mudou. Para um sistema jurídico que precisa julgar fatos anos depois de ocorridos, isso é um defeito estrutural.
- **Não prova nada sobre entrega.** O DKIM não diz nada sobre se a mensagem chegou ao destinatário, quando, ou em que forma.

Nada disso é uma crítica aos desenhistas do DKIM. O DKIM foi desenhado para combater spam e phishing em escala de internet, e faz isso bem. O erro é *nosso*: tratar um mecanismo antispam como padrão forense.

### 2.2 As quatro fragilidades críticas

**Fragilidade 1 — Dependência do servidor (o problema do operador único).**
Quando o mesmo provedor controla origem e destino, ou mantém chaves privadas antigas após a rotação, não há prova matemática independente de que uma mensagem não foi alterada ou fabricada retroativamente. O provedor é, ao mesmo tempo, testemunha, custodiante e potencial parte interessada. Nenhum sistema jurídico aceitaria esse arranjo para um arquivo em papel: o arquivista não pode ser também a única testemunha da integridade do arquivo. No entanto, aceitamos isso para o e-mail.

**O ponto, enunciado como princípio — o servidor não pode ser testemunha de si mesmo.** Não há sequer uma timechain que prove quando o e-mail foi realmente emitido. Cada marca de tempo numa mensagem — `Date:`, `t=` do DKIM, `Received:`, o log do servidor — é a afirmação do próprio servidor sobre o tempo. Somos, portanto, *forçados a acreditar no servidor*: confiança forçada, não prova. É por isso que o desenho exige um **validador externo** — uma testemunha independente do provedor, independente do remetente e do destinatário, pública e verificável por qualquer pessoa, append-only na prática e distribuída, e não uma única parte confiável que poderia ser coagida (uma única autoridade de carimbo de tempo RFC 3161 é externa, mas continua sendo um ponto único de confiança; uma timechain pública é externa *e* distribuída, mantida por milhares de partes independentes sem interesse em nenhum e-mail específico). O validador externo não prova que o conteúdo é verdadeiro, e prova a existência *no mais tardar* na âncora, e não o minuto exato da criação — mas ele quebra o monopólio do servidor sobre o tempo, e sem ele as outras provas também desabam: uma chave retida pode falsificar a data de uma assinatura com a mesma facilidade com que falsifica um log.

**Fragilidade 2 — Autoria vinculada à sessão, não ao autor.**
O servidor assina o envio; ele não prova criptograficamente que o titular humano redigiu o conteúdo fora do controle da nuvem. Envio delegado, caixas compartilhadas, "enviar como" por administrador, envio por API e sessões comprometidas criam negação plausível — nas duas direções. Um autor genuíno pode negar uma mensagem real ("alguém usou minha conta"), e um falsificador pode atribuir uma mensagem falsa a um autor real ("veio da conta dele").

**Fragilidade 3 — "Prova de gaveta" (existência sem transmissão).**
Um carimbo de tempo — mesmo um carimbo confiável (RFC 3161) — atesta que um hash existia no máximo até o horário declarado pela autoridade, se você confia na autoridade. Não prova que o arquivo foi *transmitido* a alguém, *recebido* por alguém, ou recebido *naquela forma*. Uma parte pode carimbar uma mensagem que nunca enviou, ou enviar uma mensagem diferente daquela que carimbou. A prova forense de um e-mail deveria atestar também a *comunicação*, não apenas a existência de um documento numa gaveta — com o limite, declarado no §3.3, de que um recibo é a atestação de quem detinha uma chave, não uma observação de entrega.

**Fragilidade 4 — Expiração da validação.**
A rotação de chaves e a remoção do DNS tornam a auditoria independente difícil ou impossível anos após o envio. A validação de longo prazo (LTV) — embutir status de revogação e carimbos de tempo para que uma assinatura continue verificável após a expiração do certificado — existe para assinaturas em PDF e S/MIME (ETSI EN 319 142, RFC 4998 Evidence Record Syntax), mas não é o padrão para e-mail. Resultado: quanto mais antiga e importante uma mensagem se torna, mais difícil é verificá-la.

### 2.3 O adversário, dito com clareza

Veja [THREAT_MODEL.md](THREAT_MODEL.md) para o modelo completo. Em resumo, o desenho precisa resistir a:

- **Um insider malicioso** no provedor (administrador, engenheiro, contratado) com acesso a caixas postais, logs e chaves de assinatura;
- **Um invasor externo** que comprometeu a infraestrutura do provedor;
- **Um provedor coagido** — compelido por um Estado, por ordem judicial ou por extorsão a fabricar, alterar ou apagar uma mensagem, e a produzir um rastro de logs plausível;
- **Um remetente ou destinatário malicioso** que depois nega, altera ou fabrica uma mensagem para obter vantagem num litígio;
- **Um endpoint comprometido** — o dispositivo do autor — que está fora do alcance das defesas do lado do servidor, mas cujo custo de ataque a assinatura local com hardware eleva significativamente.

O desenho **não** precisa resistir a um Estado capaz de reescrever uma grande timechain pública, nem a um autor que assina voluntariamente uma declaração falsa. Nenhum sistema pode provar que uma declaração assinada é *verdadeira*; ele só pode mostrar que *quem detinha uma chave específica assinou um conteúdo coberto específico, que a assinatura existia até um limite público, e que quem detinha uma chave de recibo atestou aquele hash* — posse da chave, não autoria pessoal, que continua inferência afastável, e janela, não instante. Isso já é muito mais do que o e-mail prova hoje.

---

## 3. A proposta: quatro pilares

Propõe-se que os maiores provedores desenvolvam e ofereçam um modo opcional de **"E-mail Forense / Auditável"** — inicialmente para suas ofertas corporativas e governamentais, depois como padrão aberto — eliminando a necessidade de confiança cega no servidor por meio de quatro camadas integradas. Cada pilar é necessário; nenhum é suficiente sozinho.

### 3.1 Pilar A — Assinatura criptográfica local (posse da chave, não autoria)

**Regra:** A mensagem deve ser assinada digitalmente *no dispositivo do remetente*, com uma chave privada sob controle exclusivo do remetente *como premissa de implantação* — o protocolo não observa a custódia, e controle exclusivo é objetivo a demonstrar, não garantia que ele forneça —, antes de a mensagem chegar ao servidor.

**Mecanismos (qualquer um deles, de forma interoperável):**

- **S/MIME** com certificado emitido para a pessoa natural (não para o domínio), com validação de longo prazo (LTV) — status OCSP/CRL embutido e carimbo de tempo confiável, para que a assinatura continue verificável após a expiração;
- **OpenPGP** com chave guardada em token de hardware ou no enclave seguro do dispositivo;
- **Certificados oficiais** — por exemplo, ICP-Brasil, certificados qualificados eIDAS (UE) ou certificados emitidos por governos em outros lugares — para que a assinatura possa carregar o efeito jurídico que o regime aplicável dá àquele certificado — uma presunção legal sobre quem assinou, que não é a mesma coisa que prova criptográfica de quem detinha a chave. Um certificado também não elimina o trabalho do próprio verificador: a chave pública que ele aceitará para um autor precisa ser fixada a partir da fonte do próprio verificador, porque um pacote que carrega a própria chave e a própria cadeia de certificados pode nomear o próprio autor.

**O que FIDO2 / passkeys não podem fazer.** Uma passkey não pode assinar o hash de uma mensagem. O WebAuthn define apenas duas cerimônias — registro e autenticação — e uma asserção assina somente `authenticatorData || SHA-256(clientDataJSON)`; a única entrada controlada pelo solicitante é o `challenge`, e não existe operação padrão que assine bytes de documento fornecidos pelo chamador (o issue #1608 do W3C WebAuthn, aberto desde 2021, propõe assinaturas genéricas com apoio de hardware; nenhuma foi lançada no padrão). O papel real de uma passkey neste desenho é mais estreito e honesto: ela autentica o usuário no cliente de e-mail, autoriza a liberação da chave S/MIME guardada no enclave seguro do dispositivo ou no token de hardware, e fornece o gesto de verificação do usuário (biometria / PIN) como fator de ativação da assinatura. A assinatura do documento em si vem da chave S/MIME / PGP, nunca da passkey. Passkeys sincronizadas são copiáveis por desenho — suas chaves precisam ser exportáveis para sincronizar — então uma assinatura forense precisa registrar se sua chave era vinculada ao dispositivo ou sincronizável, e o verificador precisa informar isso (a NIST SP 800-63B-4, de julho de 2025, proíbe autenticadores sincronizáveis no nível AAL3 exatamente por isso). Ver `docs/research/2026-12-09-round-03-signing-mechanism.md`.

**O problema da adoção, dito com franqueza.** O S/MIME é o único mecanismo real, e tem cerca de 25 anos de adoção quase zero entre consumidores: certificados custam dinheiro e prova de identidade, e o gerenciamento de chaves falha para usuários comuns. Esta proposta não afirma resolver a adoção do S/MIME. Seu sequenciamento honesto é empresa e governo primeiro — os clientes que já possuem certificados de usuário — com o uso pelo consumidor vindo depois, se um dia o suporte dos clientes e a emissão de certificados se tornarem sem fricção. O padrão torna o S/MIME *utilizável como prova forense*; não o torna *popular*.

**O que muda:** Se a custódia se sustentar, forjar uma mensagem que se verifique exige a chave, o dispositivo do autor ou o controle do cliente de assinatura — não apenas acesso de administrador. Essa última via é real: um cliente web cujo código o provedor serve a cada sessão pode ser feito pedir à chave que assine outra coisa além do que o autor vê, então clientes instalados de forma independente e chaves de hardware com tela própria são uma história mais forte que JavaScript servido pelo provedor. Um administrador ainda pode *apagar* uma mensagem (disponibilidade é um problema separado), mas não pode, sozinho e sem a chave, *criar* uma que se verifique sob a chave do autor.

**O que não faz:** Não prova que o *conteúdo é verdadeiro*, e não prova *quem* o assinou. Prova que quem detinha a chave assinou aquele conteúdo coberto exato; autoria pessoal é inferência afastável a partir da prova de custódia, e chave compartilhada, vazada ou roubada produz assinatura idêntica. Também não ajuda se o dispositivo do autor for comprometido — mas comprometer um dispositivo de cada vez é um ataque fundamentalmente diferente (e muito mais caro) do que comprometer um servidor que atende milhões.

**Aprimoramento em relação ao rascunho original:** A assinatura deve cobrir o *hash com sal* definido no Pilar B, e não apenas o corpo puro — para que uma única assinatura ateste simultaneamente conteúdo, anexos, cabeçalhos críticos e o sal. E a assinatura deve ser LTV: uma assinatura que não pode ser verificada em dez anos não é uma assinatura forense. A carga assinada também deve ter separação de domínio — nomeando este protocolo, o papel de autor, uma versão e a chave pública pretendida junto a `H` (prova de conceito `FE-AUTHOR-1`, rodada de pesquisa 28): uma assinatura sobre o resumo cru, por mais genuína que seja em outro contexto em que a mesma chave assinou os mesmos 32 bytes (um hash de documento, um desafio de hash, outro protocolo), não deve verificar como assinatura de e-mail forense, porque aquele ato nunca significou este protocolo. Não há forma legada de resumo cru para a qual recuar; a separação de domínio ainda não impede um autor enganado a assinar esta carga, o que é um problema de interface e de custódia da chave.

**Canonizar primeiro, encapsular nunca (na forma recomendada).** A mensagem é canonizada e submetida a hash como foi escrita, *antes* de qualquer encapsulamento `multipart/signed`: embrulhá-la antes mudaria a árvore MIME que o FE4 vincula — um contêiner novo, uma parte de assinatura, entidades recodificadas —, então o digest seria do invólucro, não da mensagem que o autor escreveu, e cada agente de e-mail que reembrulhasse de outro jeito geraria outro hash. A forma recomendada é, portanto, uma **assinatura destacada sobre o digest FE4**, na carga com separação de domínio acima, transportada ao lado da mensagem (cabeçalhos ou pacote), deixando a mensagem canonizada byte a byte igual ao que foi submetido a hash. Uma implantação que insista no transporte `multipart/signed` precisa definir qual entidade interna é canonizada e provar que as duas leituras concordam; esta proposta não define esse perfil. E o estado honesto dos mecanismos listados acima: a prova de conceito assina só com **Ed25519 — não implementa S/MIME, CMS nem OpenPGP**. O S/MIME com LTV é o mecanismo de implantação proposto, não implementado nem medido neste repositório, e nada na suíte de testes é evidência sobre ele.

### 3.2 Pilar B — Hash criptográfico com alta entropia (integridade e privacidade)

**Regra:** Para cada mensagem forense, calcular o digest do formato dela — FE3 (congelado) ou FE4 (a árvore MIME vinculada) — exatamente como especificado aqui e nos arquivos normativos. Um rascunho anterior desta seção imprimia um esboço de uma linha, com os campos na ordem errada e nenhum enquadramento; não era implementável, e um padrão forense não pode carregar uma fórmula errada e copiável. `framed(x)` é um prefixo de comprimento de 8 bytes em big-endian seguido de `x`; toda contagem é de 8 bytes em big-endian; `freshness_flag` é o byte único `0x00`, ou `0x01` seguido de `B_F`, o hash de 32 bytes do bloco de frescor, na forma de emissão §8 (HASH_TIME_BINDING.pt-BR.md §8) e só nela.

```
FE3:  H = SHA-256( "FE3"
                 || framed(canonical_body)
                 || framed(covered_headers)
                 || count64(attachments)
                 || SHA-256(attachment_1) || ... || SHA-256(attachment_n)
                 || freshness_flag [|| B_F]
                 || framed(salt) )

FE4:  H = SHA-256( "FE4"
                 || framed(canonical_body)      # o do FE3, exatamente
                 || framed(covered_headers)     # os do FE3, exatamente
                 || framed(entity_tree)         # nomes, tipos, disposições,
                                                # parâmetros, ordem, aninhamento
                 || freshness_flag [|| B_F]
                 || framed(salt) )              # exatamente 32 bytes
```

A etiqueta é própria de cada formato, então um digest FE3 nunca se verifica como FE4 e quem apresenta não pode rebaixar uma mensagem assinada para o formato cujos nomes não são vinculados. Todo campo tem prefixo de comprimento e a contagem e a presença do frescor são explícitas, então nenhum byte pode ser deslocado entre corpo, cabeçalhos e a sequência de anexos, e ausente nunca colide com vazio. `salt` é um valor aleatório novo de 256 bits gerado por mensagem. A fórmula sozinha ainda não é a especificação: o que `canonical_body`, `covered_headers` e `entity_tree` são — e quais e-mails são rejeitados em vez de adivinhados — é normativo no ARCHITECTURE.md §2.4–§2.5 (FE3) e em `proof-of-concept/FE4.md` (FE4), implementado como `message_hash` em `proof-of-concept/merkle_demo.py` e `message_hash_fe4` em `proof-of-concept/mail_fe4.py`, com vetores dourados fixando os dois. Implemente a partir deles; esta seção existe para que nenhum leitor implemente a partir de um esboço.

**Por que o sal importa — e o limite dele (corrigido, rodada 14):** Um hash de uma mensagem curta e previsível ("Aprovado.", "Sim.", "Prossiga.") é vulnerável a ataque de dicionário. Um sal novo de 256 bits torna a *pré-computação* inviável, bloqueia o ataque de observador sem o sal (quem lê só a âncora/log público) e torna mensagens idênticas não vinculáveis pelo hash. Ele **não** torna a força bruta sem sentido contra quem detém o sal: o sal *não* é secreto — é guardado com a mensagem, viaja num cabeçalho e é transmitido com o pacote de verificação —, então quem o detém e conhece os cabeçalhos cobertos (que viajam em claro) testa cada corpo candidato com um SHA-256; o sal conhecido não acrescenta trabalho. Medido na prova de conceito: "Approved." é recuperado de um dicionário de 2.000 candidatos em 375 tentativas, e 200.001 candidatos levam ~7,9 s na demo Python não otimizada (~25.000 candidatos/s; um atacante otimizado é muito mais rápido). O sal precisa ser novo e imprevisível por mensagem — reuso vaza a igualdade de mensagens idênticas —, mas sal novo é não-vinculabilidade, não resistência a dicionário.

**Por que o hash cobre cabeçalhos e anexos:** Uma mensagem não é só seu corpo. Os cabeçalhos `To`, `Cc`, `Date`, `Subject`, `Message-ID` e `In-Reply-To` fazem parte do que um tribunal precisa estabelecer. Os anexos fazem parte do documento. Um hash que cobre só o corpo permite que um invasor mude a lista de destinatários ou troque um anexo sem ser detectado.

**Privacidade (corrigida, rodada 14):** Para observador sem o sal, o hash não dá meio prático de testar palpites sobre o conteúdo (assumindo sal novo e imprevisível e o SHA-256 se comportando como esperado; "não revela nada" em sentido absoluto não é alegação que um hash possa fazer), e publicar a raiz de Merkle não divulga texto. Isso é mais estreito que "privacidade em 100%": quem detém o sal pode atacar um corpo curto por dicionário (acima); o conjunto/volume de hashes ancorados pode vazar metadados (§7, item 6); e o próprio pacote (mensagem + sal) é confidencial. A ancoragem pública (Pilar D) só é compatível com a confidencialidade dentro desses limites declarados — uma instrução curta e sigilosa ("Aprovado.") é exatamente o caso recuperável por detentor do sal.

### 3.3 Pilar C — Recibo criptográfico de entrega (atestação assinada de transmissão)

**Regra:** O servidor do destinatário — e, no modo mais forte, o cliente do destinatário — assina o hash recebido e devolve um recibo verificável.

**Desenho:**

- O recibo assina `H` (o hash da mensagem), a folha do autor vinculada à assinatura `SHA-256(H || sig)` — de modo que não pode ser transplantado para outra assinatura de autor sobre o mesmo `H` —, a identidade do destinatário, o estado da entrega (`delivered` ou `non-delivered`, de modo que um retorno assinado não pode ser virado em entrega) e um carimbo de tempo do relógio do destinatário (ou, melhor, de uma fonte de tempo confiável). Esse carimbo é a afirmação do destinatário; assiná-lo não o torna verdadeiro, e só ancorar o recibo limita quando o recibo assinado existia. A assinatura precisa ser assimétrica (a prova de conceito usa Ed25519 desde a rodada de pesquisa 26): um recibo simétrico permite a quem pode verificá-lo forjar uma entrega que nunca aconteceu, e o verificador precisa fixar a chave pública do destinatário a partir da própria fonte, porque um recibo que carrega a própria chave nada prova sobre de quem ela é. O recibo também precisa assinar qual detentor de chave o assinou — o servidor do destinatário ou o cliente do destinatário (versão 3 da prova de conceito, rodada de pesquisa 27, obrigatório e sem padrão): um recibo de servidor é quem detinha a chave do servidor atestando a aceitação, um recibo de cliente é quem detinha a chave do cliente atestando a chegada ao dispositivo — atestações de detentores de chave, não observações independentes, e um detentor comprometido ou desonesto pode atestar falsamente — e um recibo sem rótulo permite apresentar o artefato mais fraco como o mais forte sem falsificação alguma. O papel assinado impede a reetiquetagem após a emissão; o verificador ainda precisa fixar o par (chave pública, papel) a partir da própria fonte, porque o papel é a afirmação do assinante e só o registro do verificador impede o detentor da chave do servidor de afirmar "client" na emissão — o que também significa chaves distintas por papel, pois uma só chave para ambos colapsa a distinção.
- O recibo é devolvido ao remetente e guardado junto à mensagem nas duas caixas postais.
- O recibo é, ele próprio, hashed e incluído no lote de Merkle para ancoragem (Pilar D), de modo que a *atestação* também é ancorada no tempo: a âncora limita quando o recibo assinado existia, não quando a entrega de fato ocorreu, e o horário alegado dentro do recibo continua sendo alegação de quem assinou.
- Um **recibo assinado de não entrega** é igualmente exigido: se uma mensagem for rejeitada, devolvida, colocada em quarentena ou suprimida, o servidor do destinatário deve assinar uma declaração nesse sentido. Um provedor que coopera não suprime sem deixar esse rastro assinado. Um provedor que descarta a mensagem e não assina nada não pode ser compelido pela criptografia: o remetente tem uma ausência onde um recibo era devido — lacuna que é prova em si, mas não prova de supressão, já que falhas e má configuração também deixam lacunas. E quem detém uma chave de recibo desonesta pode atestar entrega que nunca houve; o valor do recibo é a alegação ser assinada, específica e ancorada, não ela não poder ser falsa.

**Por que importa:** Isso estreita a lacuna da "prova de gaveta". Um carimbo limita a existência; um recibo acrescenta uma atestação assinada e ancorada de *comunicação*, de quem detinha a chave do recibo. A cadeia completa é:

```
autor assina H  →  servidor do remetente transmite H  →  destinatário assina recibo(H)  →  recibo é ancorado
```

Cada passo é assinado por uma *chave* diferente, o que nem sempre é uma parte diferente: quando remetente e destinatário compartilham o provedor, o recibo do servidor vem do mesmo operador, e o verificador precisa dizer isso. Fabricar a cadeia depois do fato exigiria a chave do autor, uma chave de recibo que o verificador fixe e um lugar numa âncora passada — o último é o que a cadeia encarece. Fabricá-la *prospectivamente*, com as chaves na mão e ancorando no prazo, não precisa de ataque nenhum à cadeia; nenhum carimbo de tempo impede um planejador.

**Relação com padrões existentes:** Isso se constrói sobre, em vez de substituir, as Notificações de Disposição de Mensagem (MDN, RFC 8098) e as Notificações de Status de Entrega (DSN, RFC 3464). Esses padrões definem *que* um recibo existe; esta proposta define *que o recibo é assinado criptograficamente sobre o hash* e *que ele é ancorado*.

### 3.4 Pilar D — Ancoragem em timechain pública via árvores de Merkle (tempo público, append-only na prática)

**Regra:** Periodicamente, as folhas das mensagens e dos recibos são agrupadas numa árvore de Merkle — uma folha nunca sendo o hash puro `H` da mensagem (passo 1 abaixo). Apenas a raiz da árvore é ancorada numa timechain pública e distribuída.

**Como funciona (ver ARCHITECTURE.md §5 e a prova de conceito):**

1. Num período (por exemplo, 10 minutos), coletam-se as folhas `L_1 … L_n` de todas as mensagens e recibos forenses daquele período. Num modo assinado, a folha de uma mensagem é a vinculada à assinatura, `SHA-256(H || sig)` (ARCHITECTURE.md §5.1), então a âncora data a assinatura assim como o conteúdo; **folhas de `H` puro são proibidas nos modos assinados**, porque uma chave obtida depois poderia assinar qualquer hash antigo ancorado. O modo Leve, sem assinatura (§4, item 9), tem a própria folha com separação de domínio, `SHA-256("FE-LITE-1" || 0x00 || H)` — só existência, nunca autoria nem entrega, e nunca promovível a uma alegação assinada depois do fato, já que nenhuma assinatura estava na folha ancorada. Um recibo entra como artefato assinado próprio.
2. Constrói-se uma árvore de Merkle; calcula-se sua raiz `R` (32 bytes).
3. Ancora-se `R` numa timechain pública — por exemplo, embutindo-a numa transação Bitcoin (OP_RETURN) via OpenTimestamps, ou publicando-a num log de transparência que é, ele próprio, ancorado.
4. Publica-se, junto a cada mensagem, uma **prova de inclusão de Merkle**: a lista de tamanho logarítmico de hashes irmãos que permite a qualquer pessoa recalcular `R` a partir de `L_i`.
5. Qualquer pessoa com o pacote e os cabeçalhos da cadeia pode verificar offline, anos depois: `L_i` → (prova) → `R` → (bloco) → o lugar do bloco na cadeia. Portanto, `L_i` — e, num modo assinado, a assinatura dentro dela — existia **no mais tardar** na inclusão daquele bloco — limite com a folga de carimbo do §3.5, não instante, e só tão durável quanto a cadeia e os cabeçalhos em que o verificador confia.

**Por que árvores de Merkle:** Ancorar cada mensagem individualmente seria caro e ineficiente. Uma árvore de Merkle agrega um número arbitrário de mensagens numa única raiz de 32 bytes. Uma raiz pode comprometer uma mensagem ou um lote muito grande; o custo em cadeia por mensagem cai com o lote, enquanto coletar hashes, distribuir provas, guardar pacotes e dar suporte continuam custando dinheiro de verdade. A prova de inclusão é `O(log n)` — para um milhão de mensagens, cerca de 20 hashes.

**Por que uma timechain pública:** Um carimbo de tempo emitido pelo mesmo provedor acusado de falsificação não é prova independente. Um carimbo numa ledger pública e distribuída, append-only na prática — mantida por milhares de partes independentes sem interesse em nenhum e-mail específico — é. Para retrodatá-la, um invasor precisaria reescrever a cadeia pública: reescrever o histórico do Bitcoin em profundidade exigiria refazer esse trabalho mais rápido que a rede honesta o estende — enormemente caro e publicamente visível, não "inviável" em sentido provado, e reorganizações rasas são rotina, e é por isso que confirmações e um checkpoint importam. Essa é a diferença entre "confie no log do provedor" e "verifique o relógio do mundo".


**Regra obrigatória — a blockchain deve ser externa e pública.** O hash e o tempo devem ser guardados numa blockchain pública externa, independente do remetente, do destinatário e de todos os provedores de e-mail envolvidos. Uma cadeia privada ou permissionada operada pelo provedor, ou o próprio log do provedor, não conta: é o servidor testemunhando a si mesmo com outro nome. O hash é guardado na cadeia em forma comprometida — a raiz de Merkle compromete todos os hashes do lote, de modo que nenhum hash comprometido pode ser alterado sem mudar a raiz, fora uma colisão de SHA-256 — e qualquer pessoa deve poder verificar `folha → prova → raiz → bloco` sem conta num provedor ou cooperação dele. Uma cadeia só se qualifica se for pública, sem permissão exigida para ler ou escrever (permissionless, sem gatekeeper), append-only na prática, independente e durável (ARCHITECTURE.md §5.4). "Pública" sozinha não basta: uma cadeia pequena que uma parte possa reescrever barato não se qualifica.
**Por que não colocar o hash de cada mensagem diretamente na cadeia:** Custo e escala. Uma raiz de Merkle é uma âncora por período por ancorador. O desenho de referência ancora uma raiz a cada 10 minutos por provedor participante (ou por serviço independente de ancoragem). Com os níveis de taxas do Bitcoin medidos em dezembro de 2026 (~1–4 sat/vB, BTC ≈ US$ 50.000), isso é aproximadamente US$ 10–45 por dia por ancorador — trivial diante do valor da prova. Mas o mercado de taxas dispara: as taxas médias chegaram a ~US$ 31 (maio de 2023), ~US$ 38 (dezembro de 2023), um recorde de ~US$ 128 (20 de abril de 2024) e ~US$ 83 (março de 2025). No pico de abril de 2024, uma âncora custava ≈ US$ 126 e um dia de ancoragem a cada 10 minutos ≈ US$ 18.000. O ancorador precisa, portanto, de uma política de taxas publicada — pagar, adiar ou elevar via replace-by-fee — e de um adiamento máximo declarado, porque adiar alarga a janela de tempo de envio (ver §3.5 e IMPLEMENTATION.md §4.1). A afirmação de custo é uma medição datada mais uma política, não um preço permanente.

**Ancoragem em várias cadeias (aprimoramento):** O padrão deve permitir — e implantações de alto valor devem usar — a ancoragem da mesma raiz em *duas ou mais* timechains independentes (por exemplo, Bitcoin e Litecoin, a candidata a segunda cadeia nomeada — ARCHITECTURE.md §5.4 — ou Bitcoin e um log de transparência ancorado no Bitcoin). A redundância protege contra a falha ou o comprometimento de qualquer cadeia isolada.

**O que a ancoragem prova — dito com precisão:** A ancoragem prova que o hash existia **no mais tardar** no momento da âncora. Ela *não* prova que a mensagem foi criada *naquele* momento (ela poderia ser mais antiga), e não prova que o conteúdo é verdadeiro. Combinada com a assinatura do autor (que vincula o conteúdo a quem detinha a chave — não, por si só, a uma pessoa) e o recibo de entrega (atestação assinada de quem detinha a chave do recibo sobre aquele hash), as três juntas dão: *quem detinha esta chave assinou este conteúdo coberto, quem detinha a chave do recibo atestou sobre ele, e ambos existiam no mais tardar nos seus limites públicos*. Esse é o núcleo forense.

---

### 3.5 As duas provas sobre as quais repousa todo o desenho — o hash do conteúdo e a âncora de tempo (a camada Vínculo Hash-Tempo)

Os Pilares B e D juntos formam uma camada com nome próprio e reutilizável deste projeto: o **Vínculo Hash-Tempo** — a fusão de um hash de conteúdo com sal e uma âncora em timechain pública, especificada por conta própria em [HASH_TIME_BINDING.pt-BR.md](HASH_TIME_BINDING.pt-BR.md). Não são dois recursos entre quatro. São as duas provas sobre as quais todo o resto se apoia, e precisam ser enunciadas com precisão, porque cada uma prova uma coisa, e só uma coisa.

**Prova 1 — o hash prova que o conteúdo em si não foi alterado.** Recalcula-se `H` a partir da mensagem que o verificador tem em mãos (corpo, anexos, cabeçalhos críticos, sal, na forma canônica) e compara-se com o `H` que o autor assinou. Se o conteúdo coberto mudou depois que o hash foi calculado de qualquer forma que sobreviva à canonização — uma palavra no corpo, um dígito nos bytes de um anexo, um destinatário num cabeçalho coberto — o hash recalculado é diferente (fora uma colisão de SHA-256) e a verificação falha; o que a canonização deliberadamente normaliza, quebras de linha por exemplo, nada muda, porque a prova é do mesmo conteúdo canônico coberto, não do mesmo arquivo bruto. A alteração é *detectada*, não impedida, e só dentro do conjunto coberto: cabeçalhos de transporte e a forma como um cliente renderiza a mensagem estão fora dele em qualquer formato aqui, e nomes e tipos de anexos estão fora do FE3 (o FE4, v1.1.0, vincula esses e a árvore MIME, desde a v1.2.0 o verificador estrito confere o pacote FE4 da linha de comando e o recibo da âncora contra os próprios cabeçalhos, de um lado só no tempo; e o `cronohash-bundle/2` carrega o FE4 pela janela de emissão §8 de dois lados `[F, A]` no verificador de produção — um laboratório regtest, nunca ancorado ao vivo — enquanto o `cronohash-bundle/1` continua FE3, nomes e tipos não vinculados, e precisa ser lido com esse limite), então uma edição ali não é escondida pelo hash — simplesmente não é tratada por ele, e é por isso que o conjunto coberto precisa ser lido como parte do veredito. É exatamente isso que uma prova forense precisa fazer.

Três limites devem ser ditos com honestidade. Primeiro, o hash prova que o conteúdo não foi alterado *depois* de calculado e assinado; nada diz sobre conteúdo já alterado *antes* do hash — uma mensagem escrita sob coação, ou um rascunho que o autor nunca viu, gera um hash tão válido quanto qualquer outro. Segundo, um hash sozinho nada prova sobre *quem* criou o conteúdo: isso é o que a assinatura do autor (Pilar A) estreita, vinculando `H` a quem detinha uma chave que o servidor não deveria deter — ainda posse da chave, não uma pessoa. Terceiro, um hash sozinho nada prova sobre *quando*: um hash não tem relógio. Isso é o que a âncora acrescenta.

**Prova 2 — a timechain limita a data e a hora; não prova o instante real.** A âncora prova que o hash existia **no máximo até** o momento da âncora `A` — o horário do bloco da transação que carrega a raiz de Merkle. Não prova que a mensagem foi criada *em* `A`, nem prova a hora ao segundo. O que ela prova sobre a data/hora de envio alegada `S` é um teste de consistência com uma janela:

- Seja `S` a data/hora de envio que o autor alega (o cabeçalho `Date:`, coberto pelo hash).
- Seja `A` o momento da âncora, e `T` o período de ancoragem (10 minutos no desenho de referência).
- `S ≤ A` significa só *não contradita*: toda data anterior passa num teste de um lado só, então uma fabricação alegando 2010 e ancorada hoje é "consistente" na forma básica. `S > A` contra um carimbo bruto escolhido pelo minerador também não é falsidade limpa — um bloco carimbado para baixo pode rejeitar uma alegação honesta (HASH_TIME_BINDING.pt-BR.md §8.5). A janela de emissão de dois lados `[F, A]`, com limites atrasados por confirmações, é a forma em que uma data alegada fora da janela de fato falha.
- A afirmação demonstrável é, portanto: *este conteúdo exato existia no máximo até `A`, e sua data/hora de envio alegada `S` não é posterior a `A`*. Com um período de ancoragem de 10 minutos e seis confirmações de bloco, a janela entre o momento mais cedo em que a mensagem pode ter sido ancorada e `A` é da ordem de **uma a três horas** — não segundos, e não "dezenas de minutos": os horários de bloco são escolhidos pelo minerador (válidos se maiores que a mediana dos 11 blocos anteriores e menores que o horário da rede + 2 horas), e seis confirmações acrescentam cerca de uma hora. Sob congestionamento do mercado de taxas, a janela cresce ainda mais se o ancorador adiar em vez de pagar (IMPLEMENTATION.md §4.1), e no pior caso ela não tem limite — o verificador DEVE informar a janela real, incluindo qualquer atraso por congestionamento. Encurtar `T` aperta a janela; não pode eliminá-la, porque a ancoragem é periódica por desenho. Não confunda essa folga com a janela da forma de emissão: `[F, A]` na configuração de referência é de cerca de **uma a duas horas** (HASH_TIME_BINDING.pt-BR.md §8.3), e ela é de dois lados, o que o limite da âncora básica nunca é.
- O recibo de entrega, ele próprio ancorado (Pilar C), acrescenta um segundo limite: a atestação assinada existia no máximo até a âncora do recibo. Não limita quando a mensagem de fato chegou a alguém.

**Por que as duas provas precisam uma da outra.** Um hash sem âncora não tem data: uma chave retida pode reassinar um hash antigo com um `Date:` retrodatado e o hash continua verificando. Uma âncora sem hash é vazia: uma raiz prova que *alguma coisa* existia naquele momento, mas sem o hash nada a vincula a *esta* mensagem. Juntas, e só juntas, elas tornam verdadeira a frase para a qual toda a proposta existe: *quem detinha esta chave assinou este conteúdo exato, e este conteúdo exato existia no máximo até este momento público*. A assinatura vincula o hash a quem detinha a chave (a autoria pessoal é inferência posterior e afastável, a partir da custódia da chave); a prova de Merkle vincula o hash à raiz; a âncora vincula a raiz ao tempo público. Quebre qualquer elo e a verificação falha — que é exatamente o que um padrão forense precisa fazer. Essa frase só é verdadeira porque a folha ancorada vincula a assinatura: a folha de Merkle de uma mensagem é `SHA-256(H || sig)` (ARCHITECTURE.md §5.1), então a âncora prova que a assinatura também existia até o momento `A`. Com folhas de `H` puro ela seria falsa — uma chave obtida depois poderia assinar qualquer hash antigo ancorado — e é por isso que folhas de `H` puro não são permitidas nos modos assinados, e a folha Leve, sem assinatura, tem separação de domínio (`SHA-256("FE-LITE-1" || 0x00 || H)`) e prova só existência: nenhuma assinatura pode ser lida dentro dela depois.


## 4. O que o desenho aprimora — resumo das melhorias

O rascunho original propôs os quatro pilares corretamente. Este whitepaper os fortalece das seguintes formas (cada uma desenvolvida nos arquivos complementares):

1. **Assinaturas LTV.** As assinaturas devem continuar verificáveis após a expiração do certificado, com status de revogação embutido (ARCHITECTURE.md §3).
2. **Canonização.** Uma forma canônica precisa para corpo, cabeçalhos e anexos é definida *antes* do hashing, para que duas implementações produzam o mesmo hash para a mesma mensagem (ARCHITECTURE.md §2).
3. **Não entrega assinada.** A supressão por um servidor que coopera deixa rastro assinado; o silêncio deixa uma lacuna relatável, não prova (§3.3 acima).
4. **Ancoragem em várias cadeias.** Uma cadeia é um ponto único de falha; o padrão permite várias (ARCHITECTURE.md §5).
5. **Log de transparência como camada intermediária.** Um log no estilo Certificate Transparency (por exemplo, Trillian) pode oferecer publicação rápida, auditável e append-only das raízes, com a timechain como âncora final (ARCHITECTURE.md §5.3).
6. **Prontidão pós-quântica.** Assinaturas clássicas (Ed25519 / ECDSA) são o padrão hoje; o formato reserva um campo para uma segunda assinatura pós-quântica (ML-DSA, FIPS 204), para que assinaturas feitas *antes* de existir um computador quântico relevante, e ancoradas então, mantenham uma segunda perna (ARCHITECTURE.md §6). Acrescentar o campo depois não resgata nada já assinado só classicamente, e as premissas da própria cadeia estariam sob pressão ao mesmo tempo.
7. **Tratamento de comprometimento e perda de chave.** Um protocolo de revogação e rotação, e uma regra sobre o que um verificador deve concluir quando uma chave é posteriormente relatada como comprometida (THREAT_MODEL.md §4).
8. **Pacote de verificação.** Uma peça única e portátil — mensagem + sal + assinatura + recibo + prova de Merkle + referência da âncora. Deliberadamente *não* autocontida quanto à confiança: as chaves do autor e do recibo, o checkpoint da cadeia e os cabeçalhos precisam vir das fontes do próprio verificador, porque um pacote que carrega as próprias raízes de confiança pode nomear o próprio autor (ARCHITECTURE.md §7).
9. **Modos graduados.** Nem todo e-mail precisa da pilha completa. O padrão define *Forense-Leve* (sem assinatura, sem recibo: a folha com separação de domínio `SHA-256("FE-LITE-1" || 0x00 || H)` ancorada — existência no máximo até o limite, e nada além disso; qualquer data anterior alegada passa num teste de um lado só, e autoria e entrega não são tratadas de forma alguma) e *Forense-Completo* (assinatura + hash + recibo + âncora), para que a adoção possa começar onde o valor é maior (ARCHITECTURE.md §8). Como implementado (v1.3.0, `cronohash-lite/1`, `production_verifier.py verify-lite`), o Lite exige o compromisso de frescor, então o veredito de produção é a janela bilateral `[F, A]` para a forma comprometida, sem chave de autor; o Lite de um lado só (só âncora) é analisado como limite e deliberadamente não é um caminho de produção. O Leve não é um primeiro passo que uma assinatura depois completa: os modos assinados ancoram outra folha, `SHA-256(H || sig)`, então uma âncora Leve nunca pode ser promovida a prova de que um detentor de chave assinou alguma coisa até aquele limite. Desde a v1.4.0 o recibo e o Completo existem no verificador de produção, em laboratório regtest e em lugar nenhum ao vivo: `cronohash-bundle/3` é o `/2` mais exatamente três campos obrigatórios (um recibo de servidor — Nível 1 — sob o `FE-RECEIPT-3` inalterado, a prova de Merkle dele e a âncora dele), `/1`, `/2` e Lite continuam rejeitando um recibo apresentado como campo desconhecido, a composição do recibo foi desacoplada da forma FE3 sem mudar um byte assinado, e a cadeia do laboratório carrega um conjunto UTXO real, de modo que a âncora do recibo gasta o troco da âncora de emissão em vez de regastar a moeda dela (scripts e assinaturas ainda não modelados). A chave do servidor e o destinatário são fixados fora de banda, a expectativa imposta nas duas direções — um `/3` sem os pins é erro de configuração, sem veredito, e qualquer pin de recibo ao lado de `/1` ou `/2` o rejeita —, o tempo alegado obrigatório e com teto (7 dias genérico, 24 horas de servidor, valendo o menor, nunca alargado pelo pacote nem pela linha de comando), e a não-entrega verifica como atestação própria, sem código de motivo no `FE-RECEIPT-3`: nomeado, não preenchido com prosa não assinada. O teto é um teste que passa: o laboratório não entrega e-mail nenhum, uma chave de servidor fixada assina "entregue" mesmo assim e toda checagem passa, de modo que um veredito Completo credita a atestação assinada de quem detinha aquela chave, com atraso e margem de retrodatação declarados — nunca entrega observada, nunca leitura, nunca identidade, nunca independência de operador. Ainda não há recibo de cliente (Nível 2) em produção; um genuíno e ancorado é recusado.
10. **Análise de abuso e coação.** O desenho trata explicitamente de fabricação compelida, apagamento compelido e o problema do "autor voluntário" — e declara o que não pode resolver (THREAT_MODEL.md §5).

---

## 5. Impacto estratégico

Se os maiores provedores liderarem isso como padrão aberto e o implementarem nativamente em seus serviços de e-mail, eles não apenas protegem seus clientes governamentais e corporativos contra fraudes e contestações de cadeia de custódia. Ele estabelece o novo padrão global de autenticidade documental na comunicação eletrônica — transformando parte do que o e-mail alega sobre o passado — conteúdo coberto, posse da chave, um limite público de tempo — em algo conferível, e deixando o resto honestamente rotulado como alegação.

A lógica competitiva e institucional é direta:

- **Para governos:** Um governo que adota o e-mail forense pode mostrar, anos depois, que o conteúdo coberto de uma ordem foi assinado sob determinada chave dentro de uma janela pública, e pode expor uma ordem atribuída sem essa assinatura ou âncora — enquanto quem detinha a chave, e se a ordem era lícita ou sábia, continuam questões de custódia e de direito. Isso é um interesse de soberania, não um pedido de recurso.
- **Para empresas:** Compliance, investigações internas e litigation hold dependem de e-mails que um único administrador, sem as chaves, não pode fabricar num pacote que se verifique — a negativa de quem detinha a chave alegando compartilhamento ou roubo continua possível, e é disputa de custódia, não criptográfica.
- **Para tribunais:** Um pacote de verificação padrão reduz o custo e a incerteza de autenticar e-mails, e reduz o número de casos que giram em torno de uma disputa de "ele disse, o servidor disse".
- **Para provedores:** O primeiro provedor a oferecer e-mail forense de forma crível se diferencia pela confiança — o único ativo que um provedor de comunicações não pode recomprar depois de perdê-lo. E, como o padrão é aberto, o provedor não prende os clientes; ele abre mão da capacidade de falsificar sozinho.
- **Para o público:** O cidadão ganha uma defesa que não depende de confiar no Estado ou no provedor: se o Estado apresenta um e-mail como prova contra ele, ele pode exigir o pacote de verificação — e, se ele não se verificar, o e-mail não deveria carregar peso decisivo só com a palavra de um servidor — o que um tribunal admite continua sendo decisão do tribunal.

---

## 6. Custos, escala e viabilidade

| Item | Custo / escala |
|------|----------------|
| Hash + sal por mensagem | Microssegundos de CPU; 32 bytes + 32 bytes armazenados |
| Assinatura por mensagem | Uma operação de chave de hardware (já feita por usuários de S/MIME) |
| Recibo por mensagem | Uma resposta assinada; guardada com a mensagem |
| Árvore de Merkle por período | Hashing `O(n)`; trivial para qualquer servidor de e-mail |
| Âncora por período | Uma raiz de 32 bytes por período; uma transação on-chain por período por ancorador (US$ 10–45/dia com as taxas medidas em dez/2026; US$ 100+/âncora em congestionamento — ver IMPLEMENTATION.md §4) |
| Prova de inclusão por mensagem | Hashes `O(log n)` (por exemplo, ~20 × 32 bytes para um lote de um milhão de mensagens) |
| Verificação | Offline, código aberto, segundos |

Não há transação em cadeia por mensagem nem conteúdo publicado. *Há* partes e custos novos, declarados em vez de desejados para longe: um ancorador em quem se confia para inclusão e vivacidade (não para o tempo), mineradores pagos por espaço de bloco, emissão e custódia de chaves, e mudanças nos clientes e no fluxo de recibos mesmo onde o transporte SMTP em si fica intacto. O ancorador não precisa ser o provedor: um serviço independente sem fins lucrativos pode ancorar raízes em nome de muitos provedores, e um provedor pode ancorar suas próprias raízes também (ancoragem dupla).

A parte difícil não é a criptografia nem o custo. É o acordo sobre formatos, canonização e a semântica da verificação — isto é, um padrão. É por isso que esta proposta é publicada como rascunho para debate público, e não como um produto acabado.

---

## 7. Limitações — declaradas com honestidade

1. **Não prova a verdade.** Uma pessoa pode assinar uma declaração falsa. O sistema mostra posse da chave ao assinar, integridade dos campos cobertos, uma atestação assinada de recibo e um limite ou janela pública de tempo — não autoria pessoal, não a entrega como fato observado, e não a veracidade. Chave compartilhada, vazada ou roubada assina de forma idêntica.
2. **Não protege um dispositivo de autor comprometido.** Se a chave de hardware do autor for roubada e usada, a falsificação se verificará. Mitigações (PIN, biometria, revogação e o fato de que comprometer dispositivos um a um não escala) elevam o custo, mas não eliminam o risco.
3. **Não garante disponibilidade.** Um provedor ainda pode apagar uma mensagem. O que um provedor sem as chaves não pode fazer é apagá-la *e* produzir outro histórico que se verifique sob aquelas chaves naquela âncora passada. A raiz permanece, mas uma raiz sozinha não nomeia uma mensagem: a ausência só é demonstrável para quem guardou o pacote ou a prova — especialmente se o destinatário tiver uma cópia e um recibo.
4. **Não resolve a assinatura compelida.** Uma pessoa coagida a assinar uma mensagem produz uma assinatura válida. Nenhum sistema criptográfico resolve a coação; os sistemas jurídicos a tratam por meio das doutrinas de coação e corroboração.
5. **Depende da sobrevivência de longo prazo da timechain.** A ancoragem em várias cadeias e a camada de log de transparência mitigam isso, mas a âncora final é tão durável quanto a ledger pública que ela usa. A ledger do Bitcoin é a ledger pública mais durável que existe hoje; essa é uma afirmação factual sobre sua história, não uma garantia sobre seu futuro.
6. **Cria um novo risco de metadados se implementada sem cuidado.** O *conjunto* de hashes ancorados num período poderia, em princípio, revelar o *volume* de e-mail forense enviado por uma organização naquele período. A mitigação é a agregação: ancorar raízes que misturem hashes de muitas organizações, ou ancorar com granularidade grossa, para que o volume de uma organização isolada seja mais difícil de isolar — o próprio ancorador continua vendo o que recebeu e quando, e a correlação temporal é reduzida, não eliminada. O padrão deve tratar disso explicitamente.
7. **Não conserta o passado.** Uma mensagem de 2010 — ou de antes do modo forense existir — não pode ser tornada confiável retroativamente. Uma checagem DKIM feita anos depois nem prova que tal mensagem é genuína (uma chave retida pode assiná-la a qualquer momento), nem prova que ela é forjada (a rotação e a remoção do DNS quebram e-mails genuínos). Ver [LEGACY_EMAIL.pt-BR.md](LEGACY_EMAIL.pt-BR.md) para a análise completa, o princípio da assimetria temporal ("uma prova de autenticidade precisa ser criada no momento do envio"), a proposta de níveis probatórios (Nível 0 legado até Nível 3 forense-completo) e o protocolo de congelamento de arquivo.

---

## 8. Chamado à ação

1. **Aos maiores provedores:** Implementar o Modo Forense em suas ofertas corporativas / governamentais como recurso opt-in, publicar os formatos como Internet-Draft e convidar outros provedores e a IETF a coautorar o padrão.
2. **À IETF:** Criar um grupo de trabalho sobre e-mail auditável. As primitivas existem; o que falta é uma canonização, um formato de cabeçalho, um formato de recibo e um formato de pacote de verificação.
3. **Aos governos:** Exigir e-mail forense para comunicações oficiais acima de um limiar definido de sensibilidade — e, simetricamente, exigir que o Estado apresente um pacote de verificação sempre que se apoiar num e-mail como prova num caso criminal.
4. **Aos tribunais e às ordens dos advogados:** Desenvolver orientação sobre prova para o pacote de verificação, para que um juiz não precise ser criptógrafo para admiti-lo ou rejeitá-lo.
5. **Aos criptógrafos, juristas e engenheiros que leem isto:** Ataquem-no. Encontrem a falha. Proponham o desenho melhor. Abram uma issue neste repositório.

O e-mail continuará a ser usado como prova, quer seja construído para ser prova, quer não. A única questão é se continuaremos pedindo a juízes, jurados e cidadãos que confiem no servidor — ou se lhes daremos matemática em vez disso.

---

## Referências

- OpenTimestamps — https://opentimestamps.org/ — carimbo de tempo escalável com Bitcoin; o material dele diz "trustless", palavra que este projeto evita: os calendários recebem confiança quanto a vivacidade e a devolver provas, o consenso da cadeia é uma premissa, e verificar exige cabeçalhos.
- RFC 3161 — Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP).
- RFC 3464 — An Extensible Message Format for Delivery Status Notifications.
- RFC 8098 — Message Disposition Notification (MDN).
- RFC 4998 — Evidence Record Syntax (ERS) para arquivamento de longo prazo.
- ETSI EN 319 122 / 319 142 — Assinaturas digitais CAdES / PAdES, validação de longo prazo.
- Regulamento (UE) 910/2014 (eIDAS) — identificação eletrônica e serviços de confiança.
- Brasil, Lei 13.964/2019 — cadeia de custódia (CPP art. 158-A e seguintes); Lei 14.063/2020 — assinaturas eletrônicas; ICP-Brasil.
- US Federal Rules of Evidence, Rule 901 (autenticação de prova); *Wong Sun v. United States*, 371 U.S. 471 (1963).
- Certificate Transparency (RFC 6962) — o modelo para a camada de log de transparência proposta aqui.
- Haber & Stornetta (1991) — o trabalho original de carimbo de tempo que está na base das timechains.
- NIST FIPS 204 (ML-DSA) — assinaturas digitais pós-quânticas.

---

*Este whitepaper é uma proposta para debate público. Não alega que qualquer provedor tenha forjado qualquer e-mail. Argumenta que a arquitetura deveria tornar a falsificação *sem a chave do autor* inviável sob as premissas criptográficas usuais — um servidor sozinho não poderia forjar uma assinatura nem inseri-la retroativamente numa âncora passada — enquanto uma chave compartilhada, vazada ou roubada continua assinando de forma idêntica, então custódia da chave e corroboração continuam parte de todo caso real — para que ninguém precise confiar numa negativa ou numa acusação apenas por fé.*
