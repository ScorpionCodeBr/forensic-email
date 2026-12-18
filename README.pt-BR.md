# E-mail Forense — Um Padrão Auditável e Ancorado no Tempo para o E-mail como Prova Jurídica

> **O e-mail é tratado como prova. Ele não foi construído para ser prova.**
>
> Hoje, um e-mail pode ser fabricado, alterado ou retrodatado com a conivência — ou o comprometimento — dos servidores centrais que o transportam. DKIM, SPF e DMARC provam que *um servidor* enviou algo. Não provam que *uma pessoa* o escreveu, que ele foi efetivamente entregue, nem que existia na data alegada.
>
> Este projeto propõe um modo opcional, aberto e interoperável de **E-mail Forense / Auditável** que elimina a confiança cega no servidor quanto ao conteúdo coberto e ao seu limite de tempo — sem publicar o conteúdo em si (os limites de metadados e de quem detém o sal estão declarados abaixo).

**English:** [README.md](README.md) · **Whitepaper (PT-BR):** [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) · **Whitepaper (EN):** [WHITEPAPER.md](WHITEPAPER.md) · **Manifesto (PT-BR):** [MANIFESTO.pt-BR.md](MANIFESTO.pt-BR.md) · **Manifesto (EN):** [MANIFESTO.md](MANIFESTO.md)

---

## Estado: v1.4.0 — e o que isso significa, com honestidade

A versão 1.0 desta proposta estava completa e publicada: especificação, arquitetura, modelo de ameaças, análise jurídica (Brasil, EUA, UE) e uma prova de conceito executável, sem dependências — incluindo os ataques de exibição (texto que parece uma coisa na tela e é outra no hash) que uma prova forense precisa rejeitar. A **v1.1.0 (2026-12-17)** acrescentou as três coisas que uma pessoa de fato usa — FE4, um comando para assinar o próprio e-mail e uma âncora pública opcional — a **v1.2.0 (2026-12-17)** ligou o pacote FE4 e o recibo da âncora aos cabeçalhos do próprio verificador estrito (386 testes então), e a **v1.3.0 (2026-12-17)** é a correção da auditoria externa: `cronohash-bundle/2` (FE4 dentro da janela bilateral do §8), Lite implementado (`cronohash-lite/1`, frescor obrigatório, só existência), um único conjunto fixado de cargas de folha, a forma aninhada do `/1` fechada e os documentos corrigidos onde contradiziam o código ou uns aos outros ([AUDIT_RESPONSE.md](AUDIT_RESPONSE.md), em inglês), com 407 testes então. A **v1.4.0 (2026-12-17, `VERSION`)** integra uma rodada paralela inteira: o recibo desacoplado e o `cronohash-bundle/3` Completo no verificador de produção sobre uma cadeia de laboratório com conjunto UTXO real; seis furos reais encontrados por uma auditoria interna adversarial do código e fechados, cada um reproduzido antes do conserto — **não é auditoria independente**, o mesmo projeto escreveu o código e os ataques, com o código aberto; o ramo Bitcoin de calendário ao vivo observado e conferido offline para uma **folha de teste não assinada** (altura 980581, um calendário de quatro — não é âncora assinada, não é §8); e um app local em português primeiro em [`app/`](app/), **ainda sem instalador Windows**. **457 testes** (contagem verificada em 2026-12-17, os do app incluídos no mesmo runner; rode `proof-of-concept/run_tests.py` para a contagem atual). Uma quinta frente, a diversidade real de e-mails, parou antes de medir qualquer coisa e não está nesta versão: essa diversidade continua não medida, abaixo. Versões menores, não maiores, porque nada já assinado mudou de significado nelas: hashes FE3, digests FE4 e pacotes e recibos honestos mantêm o significado — um verificador aprendeu a ler mais, nenhum artefato foi reescrito. O `cronohash-bundle/2` e o `cronohash-lite/1` (abaixo) são formatos novos ao lado do `cronohash-bundle/1`, não edições dele. Uma mudança de comportamento da v1.3.0, dita em voz alta: um pacote `/1` com campos aninhados desconhecidos, uma raiz de confiança aninhada ou hex aninhado não canônico (maiúsculas, espaços embutidos) que passava antes não passa mais, e o antigo `anchor.confirmations` é relatado como declarado e não checado; nenhum pacote honesto do laboratório carrega isso, e um `/1` honesto verifica com o mesmo significado e os limites do FE3.

O que a v1.1.0 acrescentou, a v1.2.0 ligou, a v1.3.0 corrigiu contra uma auditoria externa e a v1.4.0 fechou ou observou:

- **FE4, que vincula o que o leitor exibe** ([proof-of-concept/FE4.md](proof-of-concept/FE4.md), em inglês). O FE3 vincula o corpo, os cabeçalhos cobertos e os *bytes* do anexo, então os mesmos bytes reetiquetados `fatura.pdf.exe`, com outro tipo, outra disposição ou movidos para outro contêiner verificavam no FE3. O FE4 é um formato novo ao lado do congelamento, sob etiqueta própria: o mesmo corpo e os mesmos cabeçalhos mais a árvore MIME inteira — nome, tipo, disposição, parâmetros, Content-ID, ordem e aninhamento de cada parte. Renomear um anexo agora faz a verificação falhar. **O FE3 continua sem vincular nomes nem tipos** — em qual formato um veredito está faz parte do veredito. Desde a v1.2.0 o mesmo ponto de entrada também lê FE4 de forma estrita (`verify-signed`, abaixo), e o `cronohash-bundle/2` agora põe o FE4 dentro da forma de emissão §8 em código (abaixo); nada disso enfia o FE4 num `cronohash-bundle/1` já existente, que continua sendo a tripla FE3, com os limites declarados.
- **Um comando para assinar o próprio e-mail** (`proof-of-concept/cronohash.py`): `keygen`, `sign message.eml` (FE4 por padrão), `verify`, mais `public-key`. É uma linha de comando em inglês, **não um botão gráfico**, só biblioteca padrão, e esses comandos nunca usam a rede. Desde a v1.4.0 existe também uma janela: [`app/`](app/) é um app local em português primeiro (inglês a um toque) sobre esse mesmo núcleo — assinar, verificar em duas colunas (*o que isto prova / o que isto NÃO prova*), prova de tempo opcional — só nesta máquina, sem conta, sem rede por padrão, a chave privada nunca guardada pelo servidor. Hoje ele roda como `python3 app/cronohash_app.py`; **ainda não há instalador Windows**, e essa fatia está nomeada em `app/README.md`, sem disfarce. Todo veredito declara o que não prova: posse da chave, não qual pessoa a detinha; e, sem uma âncora conferida, nada sobre quando.
- **Uma âncora pública opcional** (`cronohash.py anchor` / `anchor-upgrade`, [proof-of-concept/OTS_ANCHOR.md](proof-of-concept/OTS_ANCHOR.md), em inglês). Só porque você rodou o comando, depois de ele dizer exatamente o que vai sair e para onde, e perguntar: 32 bytes, a folha vinculada à assinatura `SHA-256(digest || signature)` — deliberadamente não o hash puro, que uma chave obtida depois poderia assinar depois — para calendários públicos OpenTimestamps, exigindo pelo menos dois grupos independentes de operadores, com o recibo num arquivo ao lado do pacote, para pacotes antigos verificarem exatamente como antes. Foi **testada ao vivo em 2026-12-17, com um hash de teste, até `pending` nos quatro calendários públicos**. Os calendários agrupam e mineram no ritmo deles, em geral horas, e em 2026-12-17 esse lote foi minerado: o ramo Bitcoin **foi observado ao vivo para aquela folha de teste não assinada** — um calendário de quatro (só a prova pendente dele tinha sido guardada), atestação Bitcoin na altura **980581**, emendada e repetida offline e conferida como `checked` contra os cabeçalhos do próprio verificador e um checkpoint não circular (979574, congelado uma semana antes de o digest de teste existir). Isso prova o formato de fio, o parser, a emenda do upgrade e o código de cabeçalhos num bloco real de calendário, e que aqueles 32 bytes de teste existiam no máximo até aquele bloco, dado o checkpoint. **Não é âncora assinada** (hash de uma string de teste, não uma mensagem, não a folha vinculada à assinatura), **não é §8**, é de um lado só, e um recibo assinado ao vivo de ponta a ponta continua não observado. Uma atestação pendente é promessa de calendário, **não prova de tempo**, e um caminho terminando numa altura de bloco também não é prova nesta ferramenta — conferir esse bloco exige os cabeçalhos do próprio verificador, prova de trabalho e checkpoint — o passo separado que o `verify-signed` agora faz, abaixo; o `cronohash.py` em si continua sem buscar nem conferir cabeçalho nenhum. Mesmo conferida, a âncora da linha de comando é de um lado só: existência **no máximo até** o bloco, uma janela com a folga do carimbo do bloco, nunca um instante. Ela não carrega compromisso de frescor, então não é a janela de emissão do §8.

- **O verificador estrito agora consome esse pacote e esse recibo** (`production_verifier.py verify-signed`, `proof-of-concept/signed_bundle_verifier.py`, v1.2.0). FE4 de ponta a ponta — digest recalculado da mensagem apresentada, assinatura, o resumo não assinado recalculado, chave pública fixada imposta quando fornecida, FE3 recusado aqui em vez de verificado sob o vínculo mais fraco — e o recibo repetido offline, atestação Bitcoin incluída, contra cabeçalhos, prova de trabalho, cronograma de dificuldade e um checkpoint que o próprio verificador fixou, reusando o código de checagem do caminho FE3. O arquivo de cabeçalhos é do verificador (os cabeçalhos de 80 bytes do nó dele; este código nunca os busca, e nunca os aceita de quem apresenta): precisa cobrir o trecho até o checkpoint, dez blocos antes da atestação e seis confirmações depois dela, mais o primeiro bloco de um período de dificuldade para qualquer fronteira dentro do trecho — atualizar é acrescentar cabeçalhos mais novos. Fora dessa cobertura, uma atestação está **presente, mas não conferida**, com essas palavras; dentro dela, um compromisso que não é a raiz de Merkle daquele bloco é prova falsa e rejeita. Conferido, o limite continua de um lado só: a folha vinculada à assinatura existiu **no máximo até aquele bloco**, a altura firme e qualquer leitura de tempo com a folga do carimbo do bloco — sem frescor, não é a janela do §8, nunca um instante, nunca uma pessoa. `--require-checked-anchor` recusa qualquer coisa menor. Este caminho é coberto offline com cabeçalhos em formato regtest minerados e calendários simulados; o núcleo de atestação dele agora também conferiu um bloco real de calendário ao vivo (a folha de teste não assinada acima, altura 980581 — o que encontrou um defeito real: as confirmações contavam a mera presença de cabeçalhos além do trecho conferido, então vinte cabeçalhos zerados transformavam seis confirmações conferidas em vinte e seis; corrigido e fixado em teste). O `verify-signed` completo continua sem nunca ter rodado sobre um recibo assinado ao vivo, porque nenhuma folha assinada foi ancorada ao vivo.

"100%" aqui significava o pacote em código, especificação e emulação rotulada completo. **Não** significa que o mundo adotou, e nenhuma versão muda isso. Limites honestos, atuais:

- **Sem adoção, sem implantação, sem serviço de ancoragem.** Nenhum provedor roda isto, nenhum tribunal aceitou um pacote, e a âncora de emissão §8 ao vivo (Signet/mainnet, confirmações reais) continua sem ter sido rodada. Uma folha de teste OpenTimestamps conferida num bloco real é medição de cliente, não âncora pública em produção.
- **Sem revisão independente** — nenhum criptógrafo externo auditou este desenho, incluídos o FE4 e o cliente de âncora. Os testes são escritos pelo mesmo projeto que escreveu o código, e a auditoria adversarial do código da v1.4.0 também: ela executou ataques reais com o código aberto e fechou seis furos reais (uma altura de atestação de 10^12 escrita por quem apresenta travando o verificador estrito; passos SHA-1 e RIPEMD-160 repetindo até uma âncora conferida, agora recusados; um recibo reescrito autorizando o próprio host atacante, e redirecionamentos saindo do host nomeado; rótulos de calendário inventados contando como grupos independentes de operadores; um nome de campo JSON hostil falando na voz do veredito; quatro grafias JSON hostis quebrando ou dividindo o parsing estrito), cada um reproduzido antes do conserto — e **não é auditoria independente**, nas palavras dela mesma.
- **Sem teste com a diversidade real de e-mails** — clientes, codificações e provedores do mundo real vão encontrar coisas que uma suíte de testes não encontra. Os custos de compatibilidade do FE4 são reais e estão registrados: `name*=` estendido ou nome em encoded-word no `Content-Type` rejeita (o parser congelado do FE3, o maior custo), assim como `filename=` simples ao lado de `filename*=`, nome de disposição em não-ASCII cru ou encoded-word, `name` e `filename` discordando, caminhos e dois-pontos num nome, e e-mail só-HTML (sem forma em nenhum dos formatos). Detalhe e evidência: FE4.md.
- **Sem uso por pessoa não técnica ainda** — ninguém fora da área verificou um e-mail forense. Existe uma linha de comando que uma pessoa técnica usa num `.eml` real, em inglês, e desde a v1.4.0 um app local em português primeiro (`python3 app/cronohash_app.py`), dirigido como usuário num navegador real; continua **sem instalador Windows** (então abrir ainda exige esse comando), sem botão em cliente de e-mail, e o verificador estrito é ferramenta de especialista, que exige chave do autor, checkpoint e arquivo de cabeçalhos fixados por fora do pacote.
- **O FE4 e a janela §8 de dois lados agora se encontram em código, num laboratório — nunca ainda ao vivo.** O `cronohash-bundle/2` carrega o FE4 (nomes e tipos de anexos e a árvore MIME vinculados) pela forma de emissão §8 — compromisso de frescor, lote de Merkle, transação de âncora — e o verificador de produção confere a janela de dois lados `[F, A]` sobre ele. Esse caminho é exercitado num laboratório regtest; **nenhuma âncora §8, em nenhum formato de pacote, foi rodada ao vivo**, e a única âncora ao vivo que este projeto observou é a folha de teste OpenTimestamps não assinada acima. O `cronohash-bundle/1` continua FE3, cujos nomes e tipos de anexos não são vinculados, e um veredito de pacote/1 precisa ser lido com esse limite; o veredito OpenTimestamps da linha de comando continua de um lado só no tempo, sem compromisso de frescor. Qual formato e qual forma de tempo você tem na mão faz parte do veredito. Desde a v1.4.0 o recibo e o Completo existem no verificador de produção, em laboratório regtest e em lugar nenhum ao vivo: `cronohash-bundle/3` é o `/2` mais exatamente três campos obrigatórios (um recibo de servidor — Nível 1 — sob o `FE-RECEIPT-3` inalterado, a prova de Merkle dele e a âncora dele), `/1`, `/2` e Lite continuam rejeitando um recibo apresentado como campo desconhecido, a composição do recibo foi desacoplada da forma FE3 sem mudar um byte assinado, e a cadeia do laboratório carrega um conjunto UTXO real, de modo que a âncora do recibo gasta o troco da âncora de emissão em vez de regastar a moeda dela (scripts e assinaturas ainda não modelados). A chave do servidor e o destinatário são fixados fora de banda, a expectativa imposta nas duas direções — um `/3` sem os pins é erro de configuração, sem veredito, e qualquer pin de recibo ao lado de `/1` ou `/2` o rejeita —, o tempo alegado obrigatório e com teto (7 dias genérico, 24 horas de servidor, valendo o menor, nunca alargado pelo pacote nem pela linha de comando), e a não-entrega verifica como atestação própria, sem código de motivo no `FE-RECEIPT-3`: nomeado, não preenchido com prosa não assinada. O teto é um teste que passa: o laboratório não entrega e-mail nenhum, uma chave de servidor fixada assina "entregue" mesmo assim e toda checagem passa, de modo que um veredito Completo credita a atestação assinada de quem detinha aquela chave, com atraso e margem de retrodatação declarados — nunca entrega observada, nunca leitura, nunca identidade, nunca independência de operador. Ainda não há recibo de cliente (Nível 2) em produção; um genuíno e ancorado é recusado.
- **O que nenhum formato aqui vincula:** cabeçalhos não cobertos (`Reply-To`, `Sender`, cabeçalhos de transporte), cabeçalhos de parte desconhecidos, preâmbulo e epílogo de multipart, conteúdo remoto para o qual uma parte HTML aponta, como um leitor higieniza um nome ao salvar, e o engano dentro de um nome exato (homógrafos, `fatura.pdf.exe` assinado *como* `fatura.pdf.exe`). O FE4 impede que um nome seja mudado; não certifica que um nome é honesto. E nada aqui prova qual pessoa detinha uma chave, que uma mensagem foi enviada ou recebida, ou que o `From` diz a verdade.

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
| 1 | **Assinatura local do autor** | Quem detinha a chave do autor assinou este conteúdo exato. Se a custódia funcionar como desenhada — chave no dispositivo do autor, nunca com o servidor — o servidor sozinho não a produz; o protocolo, em si, não enxerga onde a chave realmente estava — posse da chave, não autoria pessoal: chave compartilhada, vazada ou roubada produz assinatura idêntica, e a autoria por uma pessoa específica continua sendo inferência afastável | Falsificação por administrador de servidor ou nuvem comprometida |
| 2 | **Hash criptográfico com sal** | Este corpo, anexos e cabeçalhos críticos exatos existiram, byte a byte | Alteração silenciosa; pré-computação / adivinhação de mensagens curtas por observador sem o sal (quem detém o sal ainda pode atacar por dicionário — rodada 14) |
| 3 | **Recibo criptográfico de entrega** | Quem detinha a chave do recibo atestou, sobre *este* hash, um status e um papel declarados; o horário dentro do recibo é alegação de quem assinou até o recibo ser ancorado, e mesmo então a âncora limita quando a atestação existia, não quando a entrega ocorreu | "Prova de gaveta" — um carimbo que prova existência, mas não transmissão nem recebimento |
| 4 | **Ancoragem em timechain pública via árvores de Merkle** | Este hash foi comprometido numa cadeia pública, append-only na prática (reorganizações e custo de reescrita são reais, §5.7 do ARCHITECTURE.md), dando um limite de não-depois-de — janela, não instante | Retrodatação, fabricação retroativa e amnésia por rotação de chaves |

Nenhum conteúdo de mensagem vai para a cadeia pública. Apenas um hash de 32 bytes — e, periodicamente, apenas a raiz de 32 bytes de uma árvore de Merkle que agrega milhares de mensagens — é ancorado. O conteúdo em si nunca vai para a cadeia, mas a privacidade não é 100%: quem detém o sal e os cabeçalhos cobertos (ambos viajam com a mensagem) pode atacar um corpo curto por dicionário, e o volume dos lotes pode vazar metadados — ver a rodada de pesquisa 14. Uma raiz pode comprometer quantos hashes forem, então o custo em cadeia por mensagem cai com o lote — mas agrupar, distribuir provas, guardar pacotes e dar suporte não são de graça, e as taxas da cadeia disparam (IMPLEMENTATION.md §4.1).

## As duas provas, enunciadas com precisão

Tudo neste projeto repousa sobre duas provas, e as duas ideias são tecnicamente corretas — com uma precisão cada:

- **O hash prova que o conteúdo em si não foi alterado.** Recalcula-se `H` a partir da mensagem e compara-se com o `H` assinado: um único byte alterado num campo *coberto* (corpo canônico, bytes do anexo, cabeçalho coberto) faz o hash falhar, fora uma colisão de SHA-256. Bytes fora do conjunto coberto não são protegidos por ele — cabeçalhos de transporte e a renderização em qualquer formato, e nomes e tipos de anexos no FE3 (o FE4 vincula esses; ver o Estado acima). O limite: um hash detecta alteração *depois* do cálculo; não detecta conteúdo já alterado *antes* do hash, e nada diz sobre quem escreveu ou quando — isso é o que a assinatura e a âncora acrescentam.
- **A timechain limita a data e a hora — não prova o instante real** — e precisa viver numa blockchain pública externa.** O hash e o tempo são guardados fora de todas as partes que poderiam forjar o e-mail: uma cadeia ou um log operado pelo provedor não conta. A âncora prova que o hash existia **no máximo até** o momento da âncora `A`. Na forma básica, `S ≤ A` significa só *não contradita* — qualquer data anterior passa, então uma fabricação nova alegando 2010 e ancorada hoje é "consistente"; e `S > A` contra um carimbo de bloco bruto, escolhido pelo minerador, pode até rejeitar uma alegação honesta carimbada para baixo (HASH_TIME_BINDING.pt-BR.md §8.5). Só a forma de emissão (compromisso de frescor mais intervalo máximo de âncora) dá uma janela de dois lados `[F, A]` que uma data retrodatada fora dela não passa. Na configuração de referência, a janela de emissão `[F, A]` tem cerca de uma a duas horas de largura (HASH_TIME_BINDING.pt-BR.md §8.3) — não o segundo exato, e não nada; o atraso e a folga de carimbo da âncora básica, com período de 10 minutos e seis confirmações, são da ordem de uma a três horas, o que é uma afirmação sobre a folga do limite, não uma janela de dois lados. Sob congestionamento do mercado de taxas, as duas se alargam ainda mais se o ancorador adiar em vez de pagar, e o verificador precisa informar a janela real. Ver WHITEPAPER.pt-BR.md §3.5 e ARCHITECTURE.md §5.7.

Juntas: *quem detinha esta chave assinou este conteúdo exato, e este conteúdo exato existia no máximo até este momento público*. Isso é posse da chave, não prova de autoria pessoal — um terceiro com a chave ou a senha produz assinatura idêntica. Quebre qualquer elo da cadeia — assinatura → hash → prova de Merkle → âncora — e a verificação falha.

Veja [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md) para o argumento completo, [ARCHITECTURE.md](ARCHITECTURE.md) para o desenho do protocolo, [THREAT_MODEL.md](THREAT_MODEL.md) para o modelo de ameaças e [LEGAL.md](LEGAL.md) para as implicações no Direito Penal no Brasil, nos Estados Unidos e na União Europeia.

## Por que isso importa além da tecnologia

- **Direito Penal:** Um e-mail forjado pode condenar o inocente ou absolver o culpado. Um e-mail cuja posse da chave, conteúdo coberto e janela de tempo são verificáveis de forma independente dá ao tribunal algo melhor que a palavra do servidor — sem jamais provar, por si só, qual pessoa detinha a chave. O padrão de prova não deveria depender de confiar na infraestrutura do próprio acusado.
- **Administração pública:** Ordens, autorizações e aprovações enviadas por e-mail por agentes públicos precisam ser auditáveis anos depois, após mudanças de governo e rotação de chaves.
- **Responsabilidade corporativa:** Aprovações internas, denúncias de whistleblowers e registros de compliance precisam sobreviver a um administrador hostil.
- **Jornalismo e história:** E-mails vazados ou arquivados só são tão críveis quanto sua cadeia de custódia. Um hash ancorado no tempo é um elo criptográfico verificável dentro dessa cadeia documentada — nunca a cadeia em si, que continua precisando registrar quem coletou, guardou, armazenou e transferiu a prova — e, para esse elo, transforma "confie em nós" em "verifique você mesmo".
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
- Um pitch de produto blockchain. A timechain é usada apenas como um relógio público, append-only na prática — uma âncora de 32 bytes por lote. Qualquer timechain pública (Bitcoin via OpenTimestamps é o desenho de referência) ou uma ancoragem em várias cadeias funciona.

## Os quatro pilares, em resumo

### 1. Assinatura local do autor — posse da chave, não sessão, e não autoria pessoal

A mensagem é assinada no dispositivo do remetente com uma chave privada que *deveria* estar sob controle exclusivo do autor — custódia exclusiva é premissa de implantação e objetivo, nunca garantia do protocolo, e o verificador não consegue observá-la: S/MIME, PGP ou certificados oficiais (ex.: ICP-Brasil, certificados qualificados eIDAS). Sob essa premissa, o servidor nunca possui a chave e não assina em nome do autor; para forjar, precisaria da chave, do dispositivo ou de um cliente de assinatura que ele controle — por isso um cliente web cujo código o provedor serve a cada sessão é uma história de custódia mais fraca que um cliente instalado de forma independente ou uma chave de hardware. Se a chave foi compartilhada, vazada ou roubada, a assinatura é idêntica e indistinguível.

FIDO2 / passkeys **não** são um mecanismo de assinatura aqui: o WebAuthn assina somente `authenticatorData || SHA-256(clientDataJSON)` e não tem operação padrão que assine bytes de documento. Uma passkey pode autenticar o usuário no cliente de e-mail e autorizar a liberação da chave S/MIME, mas a assinatura do documento vem da chave S/MIME / PGP (ver `docs/research/2026-12-09-round-03-signing-mechanism.md`).

*Aprimoramento em relação ao rascunho original:* a assinatura deve cobrir o hash com sal (Pilar 2), não apenas o corpo, e deve ser uma assinatura de validação de longo prazo (LTV), com status de revogação embutido, para permanecer verificável décadas depois, mesmo após a expiração do certificado (ver ARCHITECTURE.md §3). A ordem importa: a mensagem é canonizada e submetida a hash **como foi escrita, antes de qualquer encapsulamento `multipart/signed`** — encapsular antes mudaria justamente a árvore MIME que o FE4 vincula — e a forma recomendada é uma **assinatura destacada sobre o digest FE4** (na carga com separação de domínio), carregada ao lado da mensagem, em vez de reembrulhá-la. O que existe em código é mais estreito: a prova de conceito assina só com **Ed25519 e não implementa S/MIME** (nem OpenPGP); o S/MIME acima é um mecanismo de implantação proposto, não implementado nem medido aqui.

### 2. Hash com sal — integridade e privacidade

Não há, deliberadamente, fórmula de uma linha aqui, porque a que este arquivo imprimia estava errada — ordem de campos errada, sem etiqueta de domínio, sem enquadramento por comprimento, sem sinalizador de frescor — e uma fórmula errada e copiável numa vitrine é pior que nenhuma. Em prosa: o digest é SHA-256 sobre uma etiqueta de formato (`FE3` ou `FE4`, para que nenhum formato possa se passar pelo outro), depois campos com prefixo de comprimento numa ordem fixa — o corpo canônico, os cabeçalhos cobertos e então ou os hashes contados dos anexos do FE3, ou a árvore MIME codificada do FE4 —, depois um sinalizador de frescor explícito (com o hash do bloco de frescor na forma de emissão §8, sem ele nos outros casos), depois o sal com prefixo de comprimento. Todo comprimento e toda contagem são explícitos, então nenhum byte pode ser deslocado entre campos. As fórmulas normativas são ARCHITECTURE.md §2.4 (FE3, congelado no §2.5) e [proof-of-concept/FE4.md](proof-of-concept/FE4.md) (FE4, em inglês), implementadas como `message_hash` em `proof-of-concept/merkle_demo.py` e `message_hash_fe4` em `proof-of-concept/mail_fe4.py`; o WHITEPAPER.pt-BR.md §3.2 imprime as duas por inteiro. Implemente a partir delas, nunca a partir de um resumo.

Um sal aleatório novo de 256 bits por mensagem impede a *pré-computação* e ataques de dicionário por observador que **não** detém o sal — por exemplo, quem lê só a âncora ou o log público — e torna mensagens idênticas não vinculáveis pelo hash. Ele **não** impede o ataque de dicionário de quem detém o sal: o sal não é secreto (viaja num cabeçalho e em todo pacote de verificação), então quem detém o sal e os cabeçalhos cobertos testa corpos candidatos ("Aprovado.", "Sim.") a um SHA-256 por candidato; o sal conhecido não acrescenta trabalho (medido no PoC, rodada 14). Corpos curtos e previsíveis devem ser tratados como recuperáveis por detentores do sal, e o pacote como confidencial. O hash é a impressão digital da mensagem: qualquer mudança num campo coberto produz outro hash (fora uma colisão de SHA-256), e a âncora não carrega conteúdo — embora o pacote, o sal e a própria mensagem viajem e devam ser tratados como confidenciais.

### 3. Recibo assinado de entrega — transmissão, não só existência

Um carimbo de tempo isolado limita quando um hash existia. Não prova que ele foi *enviado para* ou *recebido por* alguém. O protocolo exige, portanto, um recibo assinado: o servidor do destinatário (e, no modo mais forte, o cliente do destinatário) assina o hash recebido e devolve um recibo verificável. Isso estreita a lacuna: uma atestação de quem detinha a chave do recibo, sobre aquele hash, status e papel exatos. Nem sempre é uma parte *diferente* — no mesmo provedor, o recibo do servidor é assinado pelo mesmo operador — e não prova que uma pessoa leu coisa alguma. O recibo é, ele próprio, submetido a hash e ancorado (Pilar 4), o que limita quando a atestação existia; o horário alegado dentro dele continua sendo alegação de quem assinou.

*Aprimoramento:* os recibos usam os conceitos existentes de MDN / DSN (RFC 8098, RFC 3464), mas com assinatura criptográfica sobre o hash, e com um "recibo de não entrega" igualmente assinado — para que a supressão *por um servidor que coopera* deixe rastro assinado. Um servidor que simplesmente descarta a mensagem e não assina nada não pode ser obrigado pela criptografia a confessar: o que o remetente tem é uma ausência — uma lacuna onde um recibo era devido —, que é prova de uma lacuna, não do que aconteceu com a mensagem.

### 4. Ancoragem em timechain pública — tempo público, append-only na prática

Periodicamente (por exemplo, a cada 10 minutos), as folhas daquele período são agrupadas numa árvore de Merkle — e uma folha nunca é o hash puro `H` da mensagem. Num modo assinado, a folha é a vinculada à assinatura, `SHA-256(H || sig)`, então a âncora data também a assinatura e uma chave obtida depois não pode assinar um hash antigo ancorado para dentro do passado; folhas de `H` puro são proibidas nos modos assinados. O modo Leve, sem assinatura, mantém a própria folha com separação de domínio, `SHA-256("FE-LITE-1" || 0x00 || H)`, que prova **só existência — nunca autoria, nunca entrega** — e não pode depois ser promovida a uma alegação assinada, porque uma assinatura feita depois nunca esteve na folha ancorada. Os recibos entram no lote como artefatos assinados próprios. Apenas a raiz da árvore — 32 bytes — é ancorada numa timechain pública (Bitcoin, via OpenTimestamps, é a referência; ver ARCHITECTURE.md §5 para ancoragem em várias cadeias). Qualquer pessoa, anos depois, pode verificar:

- a mensagem gera o hash da folha,
- a folha está na árvore (prova de Merkle, de tamanho logarítmico),
- a raiz está num bloco com timestamp conhecido,
- portanto, o hash comprometido existia **no mais tardar** na inclusão daquele bloco (o carimbo do próprio bloco é escolhido pelo minerador dentro das regras de consenso, então o limite é uma janela com folga declarada, não um instante).

Inserir um hash num lote *passado* exigiria reescrever a cadeia pública daquele bloco em diante — caro e visível em profundidade, embora reorganizações rasas aconteçam, e é por isso que confirmações importam. O que a ancoragem sozinha *não* impede é alegar uma data antiga para um hash ancorado hoje, nem pré-ancorar uma fabricação planejada; a janela de emissão (HASH_TIME_BINDING.pt-BR.md §8) ataca a primeira, e nada criptográfico impede um planejador paciente na segunda. Girar uma chave DKIM não apaga mais a história, porque a história está ancorada fora do provedor.

## Prova de conceito

[`proof-of-concept/`](proof-of-concept/) contém Python sem dependências — o comando `cronohash.py` acima e uma demonstração do mecanismo em lote, que:

- constrói um hash com sal para uma mensagem,
- assina-o (Ed25519, no lugar de uma chave de hardware),
- constrói uma árvore de Merkle sobre um lote de mensagens e recibos,
- produz uma prova de inclusão de Merkle,
- verifica toda a cadeia offline.

```bash
cd proof-of-concept
python3 cronohash.py keygen                  # sua chave, offline
python3 cronohash.py sign message.eml        # FE4: nomes e tipos vinculados
python3 cronohash.py verify message.eml message.eml.cronohash.json
python3 cronohash.py anchor message.eml.cronohash.json   # opcional, rede, pergunta antes
python3 cronohash.py anchor-upgrade message.eml.cronohash.json  # horas depois
python3 merkle_demo.py
python3 run_tests.py   # suíte completa (457 testes na v1.4.0, app incluído), só biblioteca padrão — sem pytest
python3 acceptance_lab.py run-full    # /3 Completo no laboratório regtest: alturas, os dois outpoints
python3 acceptance_lab.py emit-full   # escreve pacote + cabeçalhos, imprime o comando exato de verificação
python3 ../app/cronohash_app.py       # a janela em português primeiro (ainda sem instalador Windows)
```

Ela demonstra e testa o *mecanismo*; testes são evidência, não prova de correção, e nada dizem sobre a *implantação*. A implantação precisa do provedor, do cliente e do padrão — é isso que esta proposta pede.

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
| `proof-of-concept/` | Python executável: `cronohash.py` (assinar, verificar e, se quiser, ancorar o próprio `.eml`), canonização FE3/FE4 (`FE4.md`), cliente OpenTimestamps opcional (`OTS_ANCHOR.md`), ancoragem de Merkle, laboratórios e o verificador estrito |
| `app/` | O app local em português primeiro sobre o mesmo núcleo (assinar, verificar, prova de tempo opcional); ainda sem instalador Windows |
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

*Este repositório é uma proposta para debate público. Não alega que qualquer provedor tenha forjado qualquer e-mail. Argumenta que a arquitetura deveria tornar a falsificação *sem a chave do autor* inviável sob as premissas criptográficas usuais — um servidor sozinho não poderia forjar uma assinatura nem inseri-la retroativamente numa âncora passada — enquanto uma chave compartilhada, vazada ou roubada continua assinando de forma idêntica, então custódia da chave e corroboração continuam parte de todo caso real — para que ninguém precise confiar numa negativa ou numa acusação apenas por fé.*
