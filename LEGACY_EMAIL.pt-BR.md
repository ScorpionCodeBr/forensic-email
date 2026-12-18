# E-mail Legado e o Problema de 2010

**Rodada 1 — 09/12/2026.** Nota de pesquisa que amplia o whitepaper.
**Pergunta:** O que garante que um e-mail dito de 2010 não pôde ter sido fabricado pelo operador-servidor a mando de alguém?

## Resposta curta

**Nada garante. Esse é o ponto.**

Considerando apenas os artefatos que um servidor de e-mail produz — a mensagem, seus cabeçalhos, uma assinatura DKIM e os próprios logs do servidor —, um e-mail genuíno de 2010 e um e-mail fabricado *inserido depois e retrodatado para 2010* são, no caso geral, indistinguíveis por observação. A arquitetura não oferece nenhuma testemunha independente capaz de diferenciá-los. Isso não é uma falha na implementação de um provedor. É uma propriedade da própria arquitetura.

Este documento enuncia essa afirmação com precisão, mostra os mecanismos e extrai as consequências: para o e-mail legado, para o Direito e para o que o padrão forense deve (e não deve) alegar.

---

## 1. O cenário histórico: o que existia em 2010

Para julgar um e-mail de 2010 com justiça, é preciso julgá-lo pelo que existia então — e pelo que sobreviveu desde então.

- **O DKIM existia, em sua primeira forma.** A RFC 4871, especificação original do DKIM, foi publicada em maio de 2007, fundindo as propostas anteriores DomainKeys e Identified Internet Mail. Foi substituída pela RFC 6376 em setembro de 2011.
- **O serviço de e-mail de um grande provedor já suportava assinatura desde o lançamento.** Um grande provedor afirma que apoia padrões de assinatura como DomainKeys e DKIM para validar e-mails de saída desde o lançamento desse serviço de e-mail em 2004, e que em 2011 disponibilizou a assinatura DKIM para todos os clientes corporativos.
- **O DKIM para administradores corporativos foi lançado em 2011**; as chaves DKIM de 2048 bits para clientes corporativos vieram em maio de 2016.
- **S/MIME e PGP existiam, mas eram raros.** A assinatura de ponta a ponta pelo autor estava disponível em princípio e quase nunca era usada no e-mail institucional comum. A imensa maioria do e-mail em 2010 era assinada, quando muito, apenas pelo *servidor* (DKIM), e não pelo *autor*.
- **Não existia ancoragem em timechain pública para e-mail.** O OpenTimestamps foi criado em 2016; o próprio Bitcoin só começou em 2009. Em 2010 não havia nenhuma forma implantada e padronizada de ancorar o hash de um e-mail numa ledger pública.

Portanto, um e-mail comum de 2010 carrega no máximo uma assinatura *do servidor* — a mensagem rara assinada então com S/MIME ou PGP e carimbada por autoridade independente é artefato diferente e muito mais forte, e a alegação deste documento é sobre o caso comum, não sobre toda mensagem já enviada. O e-mail comum carrega uma assinatura do servidor sob uma chave que o provedor controlava, um cabeçalho `Date:` escolhido pelo remetente e cabeçalhos `Received:` escritos pelos servidores. No pior caso, não carrega nada disso de forma verificável hoje.

## 2. Cinco formas pelas quais um operador poderia fabricar um e-mail de 2010

Suponha que o adversário seja o próprio operador (um insider, uma infraestrutura comprometida ou um provedor agindo a mando de alguém), com acesso administrativo à caixa postal, aos logs e às chaves de assinatura. Cada um destes mecanismos é viável com esse acesso; nenhum exige quebrar criptografia.

### 2.1 Reassinar com uma chave privada retida

A chave privada do DKIM vive na infraestrutura de assinatura. Se o operador mantém a chave privada de um seletor que estava ativo em 2010 — ou um backup, uma imagem de servidor desativado ou uma chave que nunca foi girada —, ele pode assinar *qualquer* mensagem hoje, com um cabeçalho `Date:` de 2010 e um timestamp DKIM `t=` de 2010, e a assinatura se verificará contra a chave pública publicada para aquele seletor, enquanto essa chave pública permanecer no DNS.

A rotação não salva o passado: a rotação substitui a chave para o futuro; ela não apaga cópias da chave privada antiga. E uma chave privada exfiltrada não tem, no protocolo, prazo de validade: quem a obtiver pode assinar e-mails como se fosse o domínio hoje, e a assinatura passa no DKIM e no DMARC. A rotação é o único mecanismo de revogação que existe. O mesmo vale para uma chave exfiltrada em 2010.

### 2.2 Inserir diretamente na caixa postal

O operador não precisa de SMTP. Pode escrever uma mensagem diretamente na pasta Enviados do remetente e na Caixa de Entrada do destinatário, com cabeçalhos `Received:` forjados descrevendo uma rota plausível de 2010 e um `Message-ID` no formato do provedor em 2010. A caixa postal é o banco de dados do operador; escrever nela é uma operação administrativa comum. Nenhuma parte externa observa a escrita.

### 2.3 Usar "enviar como" administrativo / envio por API

Ferramentas de administrador, envio delegado e envio por API permitem que uma conta privilegiada envie como outro usuário. A mensagem resultante é, vista de fora, uma mensagem comum daquele usuário. A distinção entre "o usuário enviou" e "um administrador enviou como o usuário" existe, quando existe, apenas em logs que o operador também controla.

### 2.4 Retrodatá-la livremente: nenhum cabeçalho é um relógio confiável

- O cabeçalho `Date:` é escolhido pelo remetente. Nada no SMTP o verifica contra um relógio confiável.
- O timestamp DKIM `t=` é escolhido por quem assina. Quem detém a chave pode defini-lo para qualquer momento.
- Os timestamps `Received:` são escritos por cada salto — saltos que o operador controla, no caso intra-provedor.
- O timestamp de um log de servidor é escrito pelo servidor. Um servidor que está fabricando a mensagem pode fabricar a entrada de log correspondente.

Não há nenhum cabeçalho num e-mail de 2010 ancorado a um relógio independente. Cada marca de tempo na mensagem é a afirmação de alguma parte sobre o tempo — no caso intra-provedor, do mesmo operador.

### 2.5 Apagar a contradição

Se uma mensagem genuína contradiz a fabricada — ou se o destinatário tem uma cópia diferente —, o operador pode apagar a mensagem genuína das duas caixas postais e podar os logs. O apagamento é a operação mais fácil de todas, e não deixa rastro criptográfico, porque não havia nenhuma âncora fora do provedor para preservar o original.

---

## 3. A assimetria da verificação: passar não prova nada, falhar não prova nada

Este é o núcleo do problema de 2010, e ele corta nos dois sentidos:

| Resultado da verificação hoje | O que ele realmente estabelece |
|---|---|
| **DKIM se verifica** | Um detentor da chave privada assinou este conteúdo em algum momento. *Não* estabelece *quando* foi assinado, *quem* detinha a chave então, nem que o autor humano o escreveu. Uma assinatura feita ontem com uma chave de 2010 retida se verifica exatamente como uma feita em 2010. |
| **DKIM falha / chave não encontrada** | A chave pública daquele seletor não está mais publicada. *Não* estabelece falsificação. Girar um seletor e remover o registro DNS antigo quebra a validação de e-mails genuínos arquivados: se você apaga ou deixa de publicar o registro DNS do seletor antigo, qualquer e-mail arquivado assinado com ele não pode mais ser validado, mesmo que fosse válido no momento do envio. Um e-mail genuíno de 2010 pode falhar hoje por motivos totalmente inocentes. |
| **Os logs concordam com a mensagem** | Os registros do operador são internamente consistentes. Não são prova independente: a mesma parte que produziu a mensagem produziu os registros. |
| **Nenhum log sobrevive** | Nada. A ausência de logs é consistente tanto com limites inocentes de retenção quanto com apagamento deliberado. |

**Portanto:** para o e-mail legado, a verificação DKIM não é necessária — cópias independentes, petições contemporâneas ou uma assinatura real do autor podem sustentar uma mensagem que o DKIM já não confere — nem suficiente (uma mensagem que passa no DKIM pode ainda assim ser fabricada). E sua falha não é prova de falsificação. O teste tem falsos positivos numa direção e falsos negativos na outra — e não há como, apenas a partir dos artefatos, dizer em qual caso se está.

## 4. O princípio da assimetria temporal (adição da Rodada 1 à tese)

> **Uma prova de autenticidade precisa ser criada no momento do envio. Ela não pode ser criada retroativamente.**

Este é o princípio que o problema de 2010 nos obriga a enunciar explicitamente, e ele agora faz parte da tese:

1. **A existência não é comprovável retroativamente.** Para provar em 2026 que uma mensagem existia em 2010, é preciso uma evidência criada em (ou antes de) 2010 e preservada de forma independente desde então. Uma assinatura, um hash ou um log criado em 2026 só pode provar que *alguma coisa* existia em 2026.
2. **Qualquer "prova" posterior é uma nova alegação.** Um provedor que em 2026 atesta "esta mensagem é de 2010" está fazendo uma alegação de 2026 sobre 2010. Essa alegação precisa de sua própria evidência. Ela não pode tomar emprestada a autoridade da data que afirma.
3. **A única cura é o testemunho independente e contemporâneo.** No momento do envio, a mensagem (ou seu hash) precisa ser testemunhada por uma parte que *não* seja o provedor do remetente e *não* esteja sob o mesmo controle — outro provedor, um arquivo independente, uma timechain pública. É exatamente o que os Pilares C (recibo do destinatário) e D (ancoragem pública) fazem, e por que precisam acontecer *na hora*, e não depois.

**Corolário — o congelamento do arquivo:** não podemos provar retroativamente que uma mensagem de 2010 é genuína. Mas *podemos*, a partir de agora, congelar o estado atual de um arquivo para que ele não possa ser alterado *no futuro* sem detecção: calcular o hash de cada mensagem arquivada hoje, construir uma árvore de Merkle e ancorar a raiz publicamente. Isso prova o estado do arquivo na data do congelamento. Não prova que o arquivo era genuíno antes do congelamento — e qualquer arquivo honesto precisa dizer isso —, mas estanca o sangramento: a partir do congelamento, alterar uma mensagem congelada é detectável por quem detém o manifesto e a prova, e uma mensagem acrescentada depois está ausente daquele manifesto. Nada disso ajuda um leitor que nunca recebeu o manifesto, e o congelamento nada diz sobre mensagens já faltantes.

## 5. O que *pode* corroborar um e-mail legado (e o que não pode)

Nenhum item abaixo prova que um e-mail de 2010 é genuíno. Cada um eleva o custo da fabricação, porque o falsificador precisa fabricar *aquilo também*, de forma consistente, em sistemas independentes. A corroboração é cumulativa e probabilística, não criptográfica.

| Corroboração | Por que ajuda | Por que não é prova |
|---|---|---|
| Cópia independente na caixa de *outro* provedor | O falsificador precisa comprometer dois provedores, e não um | A cópia pode ter sido encaminhada (e, portanto, criada depois) a partir do original fabricado |
| Resposta ou citação contemporânea | Uma resposta escrita em 2010 que cita a mensagem mostra que ela existia então | A resposta também pode ser fabricada, ou citar outra mensagem |
| Anexo também guardado em outro lugar | O hash do anexo pode ser conferido com uma cópia independente | O anexo prova que o *arquivo* existia, e não o e-mail |
| Arquivo externo / juntada em processo / publicação na época | Uma juntada em 2011 que anexa o e-mail é um registro contemporâneo e independente | A própria juntada poderia conter um anexo fabricado; isso só desloca a pergunta um passo para trás |
| Backup com hash independente / armazenamento WORM | Um backup feito em 2010 e nunca modificado é uma evidência forte | Poucas organizações têm backups assim com integridade verificável; o sistema de backup pode estar sob controle do operador |
| Consistência entre muitas mensagens | Uma mensagem fabricada que contradiz o fio, o estilo ou os fatos é suspeita | Um falsificador cuidadoso fabrica uma mensagem *consistente*; a consistência é uma evidência fraca |

**Regra proposta para os tribunais:** o e-mail legado — aquele sem testemunha independente contemporânea — deve ser tratado como um *nível probatório inferior* ao do e-mail forense, e deve exigir corroboração antes de fundamentar sozinho uma conclusão decisiva. Ver §6.

## 6. Níveis probatórios propostos (adição da Rodada 1 à tese)

| Nível | Definição | Tratamento probatório (proposto) |
|-------|-----------|----------------------------------|
| **Nível 0 — Legado** | Sem assinatura do autor, sem recibo independente, sem âncora pública. Inclui essencialmente todo o e-mail anterior ao modo forense, e todo o e-mail comum de hoje. | Admissível pelas regras existentes, mas *insuficiente por si só* para uma conclusão decisiva num caso criminal sem corroboração. Quem o apresenta precisa produzir corroboração (ver §5) ou explicar sua ausência. |
| **Nível 1 — Forense-Leve** | Hash com sal + âncora pública, como folha própria com separação de domínio `SHA-256("FE-LITE-1" || 0x00 || H)` — nunca o `H` puro, e sem assinatura, sem recibo. | **Só existência:** aquela folha, e portanto o conteúdo coberto que ela compromete, existia no mais tardar na inclusão daquele bloco. Qualquer data anterior alegada passa num teste de um lado só; autoria e entrega não são tratadas de forma alguma. Uma assinatura feita depois nada ganha com esta âncora — ela nunca esteve na folha ancorada —, então o Nível 1 não pode ser promovido a Nível 2 depois do fato. Quem detém o sal ainda pode atacar um corpo curto por dicionário. Como implementado (v1.3.0, `cronohash-lite/1`, `production_verifier.py verify-lite`), o Lite exige o compromisso de frescor, então o veredito de produção é a janela bilateral `[F, A]` para a forma comprometida, sem chave de autor; o Lite de um lado só (só âncora) é analisado como limite e deliberadamente não é um caminho de produção. |
| **Nível 2 — Forense-Padrão** | Assinatura local do autor + hash com sal + âncora pública da folha **vinculada à assinatura**, `SHA-256(H || sig)` (folhas de `H` puro são proibidas nos modos assinados; é outra folha, diferente da do Nível 1, não o Nível 1 mais uma assinatura). | Posse da chave ao assinar + integridade dos campos cobertos + um limite público de tempo, ou uma janela de dois lados na forma de emissão §8 — uma janela, nunca um instante. A autoria pessoal continua inferência afastável, e a entrega não é tratada. |
| **Nível 3 — Forense-Completo** | Nível 2 + recibo assinado de entrega. | Posse da chave ao assinar + integridade dos campos cobertos + atestação assinada de recibo + limite ou janela pública. Autoria pessoal continua inferência afastável, a entrega uma atestação, e nomes de anexos não vinculados no FE3 (`cronohash-bundle/1`, que precisa ser lido com esse limite). O FE4 vincula nomes, tipos e a árvore MIME: desde a v1.2.0 o verificador estrito confere o pacote FE4 da linha de comando e o recibo da âncora contra os próprios cabeçalhos, de um lado só no tempo, e o `cronohash-bundle/2` carrega o FE4 pela janela §8 de dois lados `[F, A]` no verificador de produção — um laboratório regtest, nunca ancorado ao vivo. Desde a v1.4.0 o recibo e o Completo existem no verificador de produção, em laboratório regtest e em lugar nenhum ao vivo: `cronohash-bundle/3` é o `/2` mais exatamente três campos obrigatórios (um recibo de servidor — Nível 1 — sob o `FE-RECEIPT-3` inalterado, a prova de Merkle dele e a âncora dele), `/1`, `/2` e Lite continuam rejeitando um recibo apresentado como campo desconhecido, a composição do recibo foi desacoplada da forma FE3 sem mudar um byte assinado, e a cadeia do laboratório carrega um conjunto UTXO real, de modo que a âncora do recibo gasta o troco da âncora de emissão em vez de regastar a moeda dela (scripts e assinaturas ainda não modelados). A chave do servidor e o destinatário são fixados fora de banda, a expectativa imposta nas duas direções — um `/3` sem os pins é erro de configuração, sem veredito, e qualquer pin de recibo ao lado de `/1` ou `/2` o rejeita —, o tempo alegado obrigatório e com teto (7 dias genérico, 24 horas de servidor, valendo o menor, nunca alargado pelo pacote nem pela linha de comando), e a não-entrega verifica como atestação própria, sem código de motivo no `FE-RECEIPT-3`: nomeado, não preenchido com prosa não assinada. O teto é um teste que passa: o laboratório não entrega e-mail nenhum, uma chave de servidor fixada assina "entregue" mesmo assim e toda checagem passa, de modo que um veredito Completo credita a atestação assinada de quem detinha aquela chave, com atraso e margem de retrodatação declarados — nunca entrega observada, nunca leitura, nunca identidade, nunca independência de operador. Ainda não há recibo de cliente (Nível 2) em produção; um genuíno e ancorado é recusado. Este nível como um todo continua sendo, portanto, uma proposta, não um artefato implantado. O nível recomendado para atos oficiais. |

Os níveis são deliberadamente assimétricos: elevam o padrão para a parte que *pode* fabricar (o Estado, o provedor, a grande organização) sem elevá-lo para o cidadão comum que apenas recebeu uma mensagem. E *não* são retroativos: o e-mail de Nível 0 não se torna inadmissível. Ele se torna o que sempre foi — uma alegação que precisa de apoio —, dito com honestidade em vez de disfarçado de prova.

## 7. Novas obrigações propostas na Rodada 1

Estas são adições à tese, para debate:

1. **Dever de transparência do provedor — log histórico de chaves.** Os provedores DEVERIAM publicar um log público e append-only das rotações de seletores DKIM: seletor, impressão digital da chave, data em que a chave entrou em vigor, data em que foi aposentada e data em que seu registro DNS foi removido. Isso não prova nenhuma mensagem individual, mas permite que um verificador saiba *qual* chave estava ativa em 2010 e se a chave que "verifica" uma mensagem hoje estava sequer ativa naquela data. Uma assinatura sob uma chave que não estava ativa na data alegada é uma inconsistência detectável — prova forte contra a alegação, e ainda assim algo que um tribunal pesa, em vez de uma máquina decidir falsificação.
2. **Protocolo de congelamento de arquivo.** Arquivos, tribunais e organizações que guardam e-mail legado DEVERIAM congelar seus arquivos agora (hash + Merkle + âncora pública, conforme §4), e DEVERIAM divulgar a data do congelamento e os limites do que o congelamento prova.
3. **Sem alegações forenses retroativas.** Nenhum provedor, arquivo ou parte DEVERIA alegar que uma mensagem legada foi "verificada forensicamente" com base numa checagem DKIM ou numa revisão de logs feita anos depois. A afirmação honesta é: "o DKIM se verifica contra a chave publicada atualmente" ou "os logs são internamente consistentes" — nenhuma das duas é prova de autenticidade.
4. **Agenda de pesquisa.** (a) ~~Levantar casos relatados no Brasil, nos EUA e na UE em que a autenticidade de e-mails foi contestada, e registrar como os tribunais os resolveram.~~ **Feito — Rodada 2 (2026-12-09): ver LEGAL.md §6.** A conclusão do levantamento é a lacuna do operador-adversário: os tribunais testam o artefato contra o sistema, não o sistema contra o seu operador. (b) Determinar, para os maiores provedores, a política real de retenção de chaves privadas DKIM aposentadas e a viabilidade de obter um log histórico de seletores. (c) Testar, empiricamente, se uma amostra de mensagens arquivadas de 2010–2015 ainda se verifica hoje, e por que as que falham, falham.

## 8. O que esta rodada não afirma

- Não afirma que algum e-mail de 2010 *foi* fabricado. Afirma que a fabricação era *possível* e *indetectável apenas a partir dos artefatos* — e que essa possibilidade é, por si só, o problema jurídico.
- Não afirma que o e-mail legado não vale nada. A maior parte do e-mail legado é genuína, e a corroboração geralmente estará disponível. Afirma que a genuinidade precisa ser *demonstrada*, e não *presumida a partir da palavra do servidor*.
- Não afirma que o padrão forense conserta o passado. Ele melhora o que se pode mostrar sobre e-mails enviados depois da adoção, para quem adotar, e dá ao passado um rótulo honesto (Nível 0) e um protocolo de congelamento, em vez de um certificado falso.

---

*Ver [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) §2 e [LEGAL.md](LEGAL.md) §5 para a proposta de níveis no contexto.*

## Referências (Rodada 1)

- RFC 4871 (maio de 2007), especificação original do DKIM; substituída pela RFC 6376 (setembro de 2011).
- Documentação de provedor (2011): assinatura DKIM disponível para todos os clientes empresariais; o serviço de e-mail do provedor oferece DomainKeys/DKIM desde 2004.
- Atualizações de provedor (11 de maio de 2016): chaves DKIM de 2048 bits para clientes empresariais; DKIM para administradores lançado em 2011.
- Rotação de seletores DKIM e validação arquivada: remover o registro DNS de um seletor antigo torna o e-mail arquivado não verificável, mesmo se ele era válido quando enviado.
- Chaves privadas DKIM exfiltradas não têm expiração no protocolo; a rotação é a única revogação.
- Grandes provedores recomendam girar as chaves DKIM anualmente.
