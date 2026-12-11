# CronoHash — Vínculo Hash-Tempo, a camada reutilizável dentro do E-mail Forense

**English:** [HASH_TIME_BINDING.md](HASH_TIME_BINDING.md)

> **Nome — CronoHash.** *Crono* (tempo, da timechain) + *Hash* (o conteúdo). CronoHash é o nome curto e memorável desta camada, em inglês e em português. Seu nome técnico completo continua sendo **Vínculo Hash-Tempo / Hash-Time Binding**. Não confundir com um quebra-cabeça de time-lock: um CronoHash não atrasa a abertura, ele vincula um hash a um tempo.

## 1. O que é

**CronoHash (Vínculo Hash-Tempo)** é a camada com nome próprio deste projeto que funde duas coisas numa só prova:

1. um **hash criptográfico com sal** de um conteúdo, e
2. uma **âncora em timechain pública** desse hash.

Na sua forma básica, ela responde a uma pergunta, e só a uma pergunta: **este conteúdo exato existia no máximo até este momento público?**

Na sua forma de emissão (§8, a janela de emissão do CronoHash), ela responde a uma pergunta mais forte para comunicações e registros como e-mails e certidões: **este conteúdo exato foi emitido dentro desta janela pública estreita de tempo?** Essa forma mais forte é o sentido do nome: um CronoHash não é só um hash carimbado, é um hash vinculado ao tempo nos dois lados, frescor embaixo e âncora em cima.

É o núcleo do E-mail Forense (Pilares B e D do whitepaper), extraído e nomeado para que possa ser entendido, atacado e reutilizado por conta própria. Não é uma invenção nova, e não é a solução completa para o e-mail. Os dois pontos importam, e esta especificação os declara com clareza.

## 2. O que prova — e o que não prova

**Prova:**

- **Integridade do conteúdo.** Recalcula-se `H` a partir do conteúdo e compara-se com o `H` assinado: um único byte alterado em qualquer lugar faz falharem o hash, a assinatura e a prova de Merkle. A alteração é detectada, não impedida.
- **Existência no máximo até a âncora.** A âncora prova que o hash existia **no máximo até** o momento da âncora `A`. Um momento de criação alegado `S` é consistente se `S ≤ A` e falso se `S > A`. Com o período de ancoragem de referência de 10 minutos e seis confirmações, a janela demonstrável é da ordem de uma a três horas — não o segundo exato, e não nada — e se alarga ainda mais sob congestionamento do mercado de taxas se o ancorador adiar em vez de pagar (ver WHITEPAPER.pt-BR.md §3.5 e ARCHITECTURE.md §5.7).
- **Emissão dentro de uma janela estreita — só na forma de emissão do CronoHash (§8).** Quando um compromisso de frescor é incluído na emissão e a âncora vem dentro do intervalo máximo publicado `G_max`, prova-se que o conteúdo foi criado dentro do intervalo `[F, A]`, onde `F` é o median-time-past em `h_F` e `A` é o median-time-past em `h_A + K_A` (o tempo da âncora com atraso de confirmações, referência `K_A` = 6 — não o carimbo bruto do bloco da âncora, escolhido pelo minerador; ver §8.3). "Median-time-past na altura h" significa a mediana dos carimbos dos 11 blocos que terminam em h (o próprio h e os 10 anteriores) — exatamente o campo `mediantime` que o Bitcoin Core relata para esse bloco. Isso é uma janela, não um segundo exato, e só vale se o emissor seguiu o protocolo de emissão no momento do envio. Sem frescor (§8), não há limite inferior: qualquer `S` anterior passa no teste `S ≤ A`.

**Não prova:**

- **Quem criou o conteúdo.** Um hash não traz autor. Qualquer pessoa pode calcular o hash de qualquer coisa. A autoria é outra camada (no E-mail Forense: a assinatura local do autor, Pilar A). Quando a folha ancorada vincula a assinatura (§3, passo 3), a âncora prova adicionalmente que a *assinatura* existia até o tempo `A` — o tempo da assinatura fica delimitado, ainda que a autoria em si continue vindo da assinatura, não do hash.
- **Que o conteúdo foi entregue.** Existência não é comunicação. A entrega é outra camada (no E-mail Forense: o recibo de entrega assinado, Pilar C).
- **Que o conteúdo é verdadeiro.** Uma afirmação falsa gera um hash tão válido quanto uma verdadeira.
- **Que o conteúdo não foi alterado antes do hash.** O hash vincula o conteúdo como ele estava no momento do cálculo; nada diz sobre rascunhos anteriores, coação ou um dispositivo comprometido.
- **O segundo exato da criação, mesmo na forma de emissão do CronoHash.** O §8 estreita a emissão para uma janela `[F, A]`, tipicamente de cerca de uma a duas horas na configuração de referência (ver §8.3). Não prova um único segundo, e não prova que o conteúdo não existia antes de `F` em alguma outra forma sem âncora. “Insofismável” em sentido absoluto não é alegado aqui: a alegação é uma janela estreita e verificável publicamente, mais um custo alto de falsificação, não uma prova matemática de um instante.

Um sistema que oferece só o Vínculo Hash-Tempo e diz resolver o e-mail está vendendo demais. Um sistema que resolve o e-mail sem ele não tem prova de tempo nenhuma.

## 3. Como funciona

```
conteúdo → canonizar → [frescor B_F, §8, só na forma de emissão] → H = SHA-256(canônico || B_F || sal)
H → árvore de Merkle (lote, período T) → raiz R
R → blockchain pública externa (OP_RETURN / OpenTimestamps) → âncora A
pacote = { conteúdo, sal, H, prova de Merkle, registro da âncora [, registro de frescor B_F, h_F] }
```

1. **Canonizar** o conteúdo numa forma de bytes determinística (ARCHITECTURE.md §2 para e-mail; qualquer outra aplicação define sua própria forma canônica antes do hash).
2. **Calcular o hash** com um sal aleatório novo de 256 bits: `H = SHA-256(canônico || sal)`. O sal impede ataques de dicionário sobre conteúdos curtos e previsíveis. O sal não é secreto — ele viaja com o pacote. Na forma de emissão do CronoHash (§8), o hash do bloco de frescor `B_F` também entra no hash: `H = SHA-256(canônico || B_F || sal)`, de modo que o hash se compromete com o bloco de frescor tanto quanto com o conteúdo.
3. **Agrupar** os hashes do período `T` (referência: 10 minutos) numa árvore de Merkle; calcular a raiz `R` (32 bytes). A raiz é um compromisso criptográfico com todos os hashes do lote: nenhum hash pode ser alterado, adicionado ou removido sem mudar `R`. Para conteúdo assinado, a folha é a **folha vinculada à assinatura** `SHA-256(H || sig)`, não o hash puro: a âncora precisa vincular o tempo da assinatura tanto quanto o do conteúdo, ou uma chave obtida depois poderia assinar um hash antigo ancorado e retrodatá-lo (ver ARCHITECTURE.md §5.1 e `docs/research/2026-12-09-round-03-signing-mechanism.md`).
4. **Ancorar** `R` numa **blockchain pública externa** (obrigatório — ver §4). Só a raiz vai para a cadeia; nenhum conteúdo vai. Na forma de emissão, a âncora precisa vir após o bloco de frescor dentro do intervalo máximo publicado `G_max` (§8); caso contrário, o pacote só verifica como carimbo básico, não como emissão CronoHash.
5. **Verificar**, offline, sem nenhum provedor: recalcular `H` a partir do conteúdo, checar `H → prova → R`, checar que `R` está no bloco declarado, checar que a cadeia é externa e pública, e checar a alegação de tempo `S ≤ A`. Na forma de emissão, verificar também o §8: que `B_F` é um hash de bloco real na altura `h_F` numa cadeia qualificada, que `h_A − h_F ≤ G_max`, e que o momento de emissão alegado `S` está em `[F, A]`.

## 4. A regra obrigatória: a blockchain deve ser externa e pública

O hash e o tempo devem ser guardados numa blockchain pública externa, independente de todas as partes que poderiam forjar o conteúdo. Uma cadeia só se qualifica se for pública, sem permissão exigida, append-only na prática, independente e durável (ARCHITECTURE.md §5.4). Uma cadeia privada ou permissionada operada pela parte interessada, ou o próprio log dela, **não conta**: é o suspeito testemunhando a si mesmo com outro nome. Pelo menos uma âncora precisa estar numa cadeia assim; uma segunda cadeia independente é recomendada para conteúdos de alto valor. Um verificador precisa checar a cadeia, não só a prova de Merkle — uma âncora numa cadeia operada por provedor falha na verificação mesmo com a prova válida.

## 5. Trabalho anterior — esta camada não é nova

O Vínculo Hash-Tempo, como primitiva, é tecnologia estabelecida, e este projeto não reivindica novidade por ele:

- **Haber & Stornetta (1991)** — o trabalho original de carimbo de tempo: calcular o hash de um documento, encadeá-lo, publicar a cadeia para que o carimbo não possa ser retrodatado.
- **RFC 3161 (2001)** — carimbo de tempo confiável por uma autoridade de carimbo. Externa, mas um único ponto de confiança — por isso este desenho prefere uma timechain distribuída a uma única autoridade.
- **OpenTimestamps (2016)** — ancoragem de hashes na blockchain do Bitcoin via árvores de Merkle; a implementação de referência do passo 4 do §3.
- **Certificate Transparency (RFC 6962)** — o modelo de log de transparência com árvore de Merkle que este desenho toma emprestado para a camada intermediária.

O que *é* novo aqui não é a primitiva. É a aplicação: vincular essa primitiva à autoria e à entrega, e mapear o pacote resultante para as regras da prova (LEGAL.md §6), para que um tribunal possa tratar o pacote como prova, e não como curiosidade técnica. A forma de emissão do CronoHash (§8) acrescenta mais uma contribuição estreita por cima da primitiva: um compromisso de frescor mais um intervalo máximo de âncora publicado, que transforma uma prova unilateral de “existia até `A`” numa janela bilateral de emissão `[F, A]` para comunicações e registros. Essa janela é uma regra de protocolo, não uma nova função de hash, e é declarada como tal.

## 6. Reutilização — a camada não é específica do e-mail

O Vínculo Hash-Tempo funciona para qualquer conteúdo que possa ser hashed: um contrato, uma fotografia, um registro público, uma versão de código-fonte, um snapshot de um banco. Para reutilizá-lo, uma aplicação precisa só de três coisas:

1. uma forma canônica para o seu conteúdo, definida antes do hash;
2. um sal por item, guardado com o pacote;
3. um ancorador que agrupe hashes e ancore raízes numa blockchain pública externa, devolvendo provas de Merkle. O ancorador é uma conveniência não confiável (§8.4): o emissor pode ancorar diretamente, e nenhuma alegação de tempo pode depender de confiar no ancorador.

O E-mail Forense é a primeira aplicação da camada neste projeto. Outras da mesma família de ideias — por exemplo, snapshots ancorados no tempo dos passivos de um banco, ou carimbos de tempo para dados de oráculo — podem reutilizar a mesma camada e o mesmo código da prova de conceito, sem precisar argumentar a primitiva de novo.

## 7. Implementação de referência

`proof-of-concept/merkle_demo.py` implementa esta camada: hash com sal, assinatura do autor sobre o hash, folhas de Merkle vinculadas à assinatura, árvore de Merkle e prova de inclusão, âncora simulada em timechain com horário de bloco e cadeia, e verificação da cadeia completa, incluindo a checagem de cadeia externa e a alegação de tempo `S ≤ A`. Ele também implementa a forma de emissão do CronoHash (§8): compromisso de frescor no hash, cadeia simulada de cabeçalhos com median-time-past, checagem do intervalo máximo `G_max` e verificação da janela `[F, A]`, incluindo a rejeição de uma alegação retrodatada "de 2010", de uma âncora além de `G_max` e de um hash de frescor forjado. Desde a rodada de pesquisa 7 (2026-12-10), `A` é o tempo da âncora com atraso de confirmações — o median-time-past em `h_A + K_A`, referência `K_A` = 6 — não o carimbo bruto do bloco da âncora, de modo que um único minerador carimbando o bloco da âncora com horário baixo não consegue rejeitar falsamente um pacote honesto; o PoC demonstra esse caso. Desde a rodada de pesquisa 8 (2026-12-10), a matemática do §8 também é checada contra cabeçalhos reais da rede principal do Bitcoin: `proof-of-concept/test-vectors/real-headers-2026-12-10.json` contém 40 blocos reais consecutivos (979535..979574), buscados somente para leitura na API pública Esplora do blockstream.info (`fetch_real_headers.py`), cada hash verificado contra seu cabeçalho de 80 bytes reconstruído; `test_real_chain_vectors.py` roda a verificação completa de emissão sobre eles (janela de 115 minutos com carimbos reais), cruza o median-time-past do PoC com o `mediantime` que o Bitcoin Core relata para os mesmos blocos, e verifica uma alegação honesta na âncora real carimbada baixa 979567 (carimbada 316 s atrás de sua antecessora) que a regra do carimbo bruto refuta. Esse cruzamento encontrou e corrigiu um erro real de um bloco no PoC: median-time-past é a mediana dos 11 blocos que terminam na altura, inclusive — exatamente o `mediantime` do Core — e não a mediana dos 11 blocos anteriores a ela (ver §8.3). Desde a rodada de pesquisa 9 (2026-12-10), a matemática do §8 também é checada contra cabeçalhos reais da **Signet** do Bitcoin — a cadeia que o laboratório de emissão ao vivo vai usar: `proof-of-concept/test-vectors/signet-headers-2026-12-11.json` contém 40 blocos reais consecutivos da Signet (334609..334648), buscados somente para leitura na API pública Esplora do blockstream.info para Signet (`fetch_signet_headers.py`), cada hash verificado contra seu cabeçalho de 80 bytes reconstruído; `test_signet_vectors.py` roda a verificação completa de emissão sobre eles (janela de 8145 s / 136 min — mais larga que a referência da rede principal, porque os blocos da Signet são mais irregulares; ver §8.3) e cruza o median-time-past do PoC com o `mediantime` que o Core relata para os mesmos blocos. O registro de frescor agora nomeia a cadeia de onde foi lido (`freshness_record(..., chain_name="signet")`), de modo que um registro de frescor da Signet combinado com uma âncora da rede principal é rejeitado como divergência de cadeia. Desde a rodada de pesquisa 10 (2026-12-11), o PoC também checa a própria regra de horário do BIP 113 (`block_time_valid`, `chain_time_valid` — o horário de um bloco precisa exceder a mediana dos 11 blocos anteriores) e modela a distorção baixa sustentada no menor carimbo que o consenso aceita (`skew_chain_minimum_legal`): o carimbo no mínimo legal congela a mediana (~1 s por bloco), ambas as janelas reais congeladas de cabeçalhos passam na checagem do BIP 113, e o limiar de rejeição falsa está fixado — uma distorção começando um bloco antes da âncora rejeita falsamente um pacote honesto, e uma começando na âncora continua verificando por 6 s. Essa rodada também corrigiu a rodada 7: seu deslocamento plano de −7200 s constrói uma cadeia que o Bitcoin rejeitaria (seus 6 primeiros blocos recarimbados violam o BIP 113). Rode `python3 merkle_demo.py`; 67 testes cobrem a camada — rode-os com `python3 proof-of-concept/run_tests.py`, o executor da biblioteca-padrão (o pytest não está instalado neste ambiente, e `python3 -m unittest` executa silenciosamente zero desses testes em estilo de função). A cadeia simulada representa os cabeçalhos reais de bloco: um verificador de produção lê cabeçalhos do seu próprio nó ou de uma cadeia de cabeçalhos SPV, não de uma lista simulada.

## 8. Forma de emissão do CronoHash — vínculo bilateral de tempo, trustless

Esta seção é a forma de emissão. Ela vale para comunicações e registros — e-mails, certidões, contratos emitidos num momento — em que a emissão é um ato, não um arquivo parado no disco. Ela não muda a forma básica; acrescenta um limite inferior a ela.

### 8.1 O problema que ela ataca

A forma básica prova só um limite superior: o conteúdo existia no máximo até `A`. Qualquer data alegada `S ≤ A` passa, então uma fabricação supostamente de 2010, com hash calculado e ancorado em 2026, é “consistente”. Um adversário que planeja com antecedência pode pré-ancorar uma fabricação. A forma de emissão existe para atacar exatamente isso: vincular a emissão a uma janela pública estreita, para que uma alegação retrodatada fora da janela falhe na verificação.

### 8.2 Compromisso de frescor — o limite inferior

No momento da emissão, antes de assinar, o emissor:

1. lê o hash do cabeçalho do bloco mais recente `B_F`, na altura `h_F`, de uma cadeia pública externa qualificada (§4);
2. inclui `B_F` no hash: `H = SHA-256(canônico || B_F || sal)`;
3. assina `H`, de modo que a assinatura também se compromete com `B_F`.

`B_F` era imprevisível antes de o bloco `h_F` existir. Um conteúdo cujo hash se compromete com `B_F` não pode ter sido criado antes de `h_F`, na forma que foi assinada. `F` é o median-time-past em `h_F`: a mediana dos carimbos dos 11 blocos que terminam em `h_F` (o próprio bloco e os 10 anteriores) — exatamente o campo `mediantime` que o Bitcoin Core relata para `h_F` em `getblockheader`. Não usar só o carimbo bruto do bloco `h_F`, escolhido pelo minerador, nem a mediana dos 11 blocos *anteriores* a `h_F`: essa é a regra de validade BIP 113 para o bloco (o `mediantime` do bloco `h_F − 1`), um bloco antes, e um verificador que lesse o `mediantime` dos cabeçalhos calcularia um `F` diferente. O PoC cometia esse erro; os primeiros vetores de cadeia real o encontraram (rodada de pesquisa 8, 2026-12-10). Ver ARCHITECTURE.md §5.7.

### 8.3 Intervalo máximo de âncora — a janela

A altura do bloco da âncora `h_A` precisa satisfazer:

```
0 ≤ h_A − h_F ≤ G_max
```

`G_max` é um intervalo máximo publicado, por cadeia (referência: 6 blocos, cerca de 1 hora no Bitcoin). Ele precisa ser publicado com o pacote e fixado antes da emissão; emissor ou ancorador não podem alargá-lo depois.

Se o intervalo for maior, ou `h_A < h_F`, o pacote **não** verifica como emissão CronoHash. Ele ainda pode verificar como carimbo básico (§2, `S ≤ A`), mas a alegação de janela de emissão é rejeitada. É isso que mata o ataque da alegação de 2010 ancorada em 2026: o intervalo é de anos, muito acima de `G_max`.

A alegação verificada passa a ser, então:

```
momento de emissão S ∈ [F, A]
```

Uma janela, não um segundo exato. Janela de referência: cerca de uma a duas horas na configuração de referência (`G_max` = 6, blocos de 10 minutos). O limite inferior `F` é o median-time-past em `h_F`, que fica cerca de uma hora atrás do tempo real (metade da janela de mediana de 11 blocos), de modo que mesmo uma âncora no mesmo bloco dá uma janela de cerca de uma hora, e com `G_max` = 6 a janela é de cerca de duas horas. Um rascunho anterior dizia "minutos a cerca de uma hora"; isso assumia que `F` era o carimbo bruto do bloco `h_F`, o que o §8.2 proíbe — o carimbo bruto é escolhido pelo minerador e não pode ser o tempo de frescor. O verificador precisa relatar a janela `[F, A]`, não um instante único.

**A largura da janela depende da cadeia, não é uma propriedade só de `G_max`.** O `G_max` conta blocos; quanto tempo de relógio esses blocos abrangem depende do regime de tempo de bloco da cadeia. Na rede principal do Bitcoin a referência vale: uma emissão com intervalo 6 sobre cabeçalhos reais (blocos 979550..979556, rodada de pesquisa 8) dá uma janela de 6953 s (115 minutos). Na Signet — a cadeia que o laboratório de emissão ao vivo usa — o mesmo `G_max` = 6 dá uma janela mais larga: os blocos 334609..334648 (rodada de pesquisa 9) têm intervalos de 4 s a 1800 s (média 640 s) e atrasos de MTP de 867–5192 s (média 3125 s), de modo que cada janela de intervalo 6 no arquivo tem 7063–9660 s (118–161 minutos, média 8215 s ≈ 2,3 h). A janela continua estreita e pública; é só mais larga numa cadeia mais lenta e irregular. Um verificador precisa relatar a `[F, A]` medida para a cadeia que o pacote nomeia — nunca a largura de referência, e nunca uma largura assumida de outra cadeia.

**O limite superior `A` tem atraso de confirmações.** `A` é o median-time-past em `h_A + K_A`, onde `K_A` é um atraso de confirmações publicado (referência: 6 blocos, a mesma convenção de 6 confirmações que a forma básica já usa) — não o carimbo bruto do bloco da âncora. O carimbo bruto é escolhido pelo minerador: um bloco é válido se seu horário apenas exceder o median-time-past dos 11 blocos anteriores, de modo que um minerador pode carimbar um bloco até cerca de uma hora atrás do tempo real, e um pacote honesto cujo bloco da âncora foi carimbado com horário baixo falharia em `S ≤ A` sob a regra do carimbo bruto — uma rejeição falsa causada pelo carimbo de um único minerador, punindo exatamente o emissor honesto. O median-time-past em `h_A + K_A` é a mediana dos horários dos 11 blocos ao redor de `h_A` (blocos `h_A − 4 .. h_A + 6`), de modo que um único carimbo baixo o move no máximo um intervalo de bloco, e um verificador o lê direto dos cabeçalhos (o Bitcoin Core o expõe como `mediantime` em `getblockheader` — a mediana dos 11 blocos que terminam naquela altura, inclusive; ver §8.2 sobre por que o "terminam em" importa). Com blocos regulares de 10 minutos, MTP(`h_A` + 6) é o horário do bloco um depois da âncora, de modo que o atraso não custa largura de janela na configuração de referência: o atraso de confirmações compensa o atraso do MTP. (Um rascunho anterior desta seção dizia que MTP(`h_A` + 6) é exatamente o horário do próprio bloco da âncora; isso valia só para a mediana dos 11 blocos *anteriores* à altura, a definição pré-rodada-8 — a largura da janela é a mesma de qualquer jeito, mas o limite é um bloco depois.) Isso é um afastamento deliberado do OpenTimestamps, que relata o horário bruto do cabeçalho do bloco da âncora — a convenção certa para uma prova unilateral de "existia até", a errada para uma janela bilateral de emissão, em que um carimbo baixo só pode prejudicar o emissor honesto.

Duas consequências seguem. Primeiro, o verificador precisa de cabeçalhos até `h_A + K_A`: ele precisa esperar `K_A` confirmações após a âncora antes que a janela de emissão possa ser checada (a verificação normalmente acontece depois, de qualquer forma; se os cabeçalhos ainda não estiverem disponíveis, a verificação falha com esse motivo declarado, e o carimbo básico ainda pode valer). Segundo, sem cabeçalho nenhum o verificador recai no horário bruto do bloco da âncora e precisa relatar que a checagem com atraso não foi feita — não pode fingir que checou. O que o atraso não corrige: uma distorção baixa sustentada em toda a rede — a mediana dos horários de 11 blocos consecutivos correndo atrás de `S` — ainda empurra `A` para baixo de `S` e rejeita um pacote honesto (ver §8.5). Isso exige uma maioria sustentada da produção de blocos carimbando no menor carimbo que o consenso aceita, não um único minerador: cada horário de bloco precisa apenas exceder o median-time-past dos 11 blocos anteriores (BIP 113), e a regra das 2 horas limita carimbos no *futuro*, não no passado — portanto nenhuma regra de consenso limita o quanto a mediana pode ficar atrás do tempo real. A rodada de pesquisa 10 mediu isso no PoC: carimbar cada bloco com a mediana anterior mais um segundo congela a mediana (7 s de avanço em 12 blocos enquanto passam 7200 s de tempo real), e uma distorção começando um bloco antes da âncora rejeita falsamente um pacote honesto, enquanto uma distorção começando no próprio bloco da âncora continua verificando — por 6 segundos.

### 8.4 Trustless — obrigatório, não opcional

O CronoHash precisa ser trustless no sentido de confiança minimizada. Nenhuma terceira parte confiável pode ser necessária para que a prova de tempo se sustente. Isso é um requisito, não uma preferência:

- **Sem autoridade de carimbo (TSA).** Nenhuma autoridade RFC 3161, nenhum relógio central, nenhum carimbo de provedor é aceito como `F` ou `A`. `F` e `A` vêm só da própria cadeia pública.
- **O frescor vem da cadeia, não do ancorador.** O emissor lê `B_F` diretamente dos cabeçalhos da cadeia (nó próprio, ou cabeçalhos verificáveis contra a cadeia). Um valor de frescor fornecido por um ancorador, um servidor ou qualquer intermediário é rejeitado, a menos que o verificador possa checá-lo contra a própria cadeia.
- **A ancoragem é sem permissão.** Qualquer pessoa pode submeter a raiz à cadeia. Um ancorador é só uma conveniência para agrupar; ele não é confiável nem para o tempo nem para a inclusão. Ele não pode forjar um tempo: não pode inventar um `B_F` do futuro, e não pode retrodatá-lo num bloco de âncora.
- **A verificação é offline e independente.** Um verificador precisa só do conteúdo, do pacote e dos cabeçalhos da cadeia. Não precisa de ancorador, de TSA, de provedor, nem de permissão.
- **Omissão é falha de disponibilidade, não falsificação.** Um ancorador coagido ou com falha pode omitir um hash de um lote, e essa omissão é indetectável pelo verificador. Isso não permite forjar um tempo. O remédio não é confiança: o emissor pode reenviar, trocar de ancorador ou ancorar diretamente, e uma prova ausente é tratada como ausência de prova, nunca como prova de outro tempo.

O que de confiança resta, declarado com honestidade: a durabilidade e a honestidade majoritária da cadeia qualificada, a correção dos cabeçalhos de bloco que o verificador checa, o dispositivo e a chave do emissor no momento da assinatura, e o emissor de fato seguir §8.2–§8.3 na emissão. “Trustless” aqui significa nenhuma autoridade, servidor ou provedor único em quem confiar para o tempo — não zero premissas.

### 8.5 O que ele ainda não faz

- Não prova o segundo exato da emissão.
- Não prova que o conteúdo não existia antes de `F` em alguma outra forma sem assinatura e sem âncora. Prova que a forma assinada e comprometida com o frescor não existia antes de `F`.
- Não impede um emissor que segue o protocolo no momento da emissão e mente no próprio conteúdo: uma afirmação falsa emitida dentro de `[F, A]` continua verificando como emitida dentro de `[F, A]`.
- Não ajuda se o emissor não usar a forma de emissão. Um carimbo básico sem frescor não tem limite inferior, e um verificador precisa dizer isso.
- Não protege contra uma distorção baixa sustentada em toda a rede: se a mediana dos horários dos 11 blocos ao redor de `h_A` correr atrás do momento alegado de envio `S`, o `A` com atraso de confirmações cai abaixo de `S` e um pacote honesto é rejeitado como emissão. A rodada de pesquisa 10 (2026-12-11) mediu o residual dentro das regras de consenso em vez de apenas afirmá-lo: o único limite inferior do horário de um bloco é o median-time-past dos 11 blocos anteriores (BIP 113 — o horário de um bloco precisa ser estritamente maior que essa mediana), e a regra das 2 horas limita carimbos apenas no futuro, de modo que uma maioria sustentada carimbando cada bloco com a mediana anterior mais um segundo — o menor carimbo legal — congela a mediana (ela avança ~1 s por bloco enquanto o tempo real avança um intervalo inteiro de bloco por bloco; medido: 7 s em 12 blocos contra 7200 s de tempo real, terminando 7193 s atrás da mediana honesta). O limiar de rejeição falsa é nítido e é definido pelo *valor* congelado, não só por quantos blocos foram distorcidos: na geometria de referência do PoC, uma distorção começando um bloco antes da âncora rejeita falsamente um pacote honesto, enquanto uma distorção começando no próprio bloco da âncora continua verificando, por 6 segundos. Um único minerador não consegue fazer isso, e uma minoria de carimbos honestos mantém a mediana acima de `S` — mas nenhuma regra de consenso impede uma maioria sustentada de manter a mediana atrás do tempo real enquanto continuar carimbando. No ataque medido, o próprio bloco da âncora é carimbado na mediana congelada, abaixo de `S`, de modo que o carimbo básico falha junto com a forma de emissão.
- A própria forma básica (`S ≤ A`, §2) continua usando o carimbo bruto do bloco da âncora como `A`, de modo que o canto do carimbo baixo isolado permanece nela: uma alegação honesta pode falhar no teste de consistência básico se o bloco da âncora foi carimbado atrás do momento alegado de envio. A forma de emissão é a forma recomendada para alegações datadas justamente porque fecha esse canto; a alegação da forma básica é só "existia no máximo até o horário declarado do bloco", e um verificador que a relata deve dizer qual `A` usou.
- "Median-time-past na altura h" está fixado como a mediana dos 11 blocos que terminam em h, inclusive — o `mediantime` do Bitcoin Core para h. A mediana dos 11 blocos *anteriores* a h é um valor diferente (um bloco antes) e não deve ser usada como `F` ou `A`; o PoC a calculava até a rodada de pesquisa 8, quando os primeiros vetores de cadeia real encontraram a divergência contra o `mediantime` relatado pelo Core.
- Não estreita a janela abaixo do que o regime de tempo de bloco da cadeia permite: numa cadeia mais lenta ou mais irregular, o mesmo `G_max` abrange mais tempo de relógio (na Signet, `G_max` = 6 dá ~2–2,7 h em vez da referência de ~1–2 h da rede principal; ver §8.3). A janela continua estreita e pública, mas sua largura é uma propriedade medida da cadeia, não uma promessa do protocolo.
- Uma emissão ao vivo na Signet (uma âncora OP_RETURN real, uma espera real de confirmações para `K_A`) ainda não foi executada: o nó local da Signet não consegue sincronizar neste sandbox — seu tráfego P2P é bloqueado no proxy de saída (diagnosticado pelo loop irmão do SATD, ver seu `prototype/WP1_ENVIRONMENT.md` §5) — e as carteiras não têm moedas de teste, porque o faucet exige uma interação de navegador (Turnstile) que já falhou repetidas vezes. A matemática do §8 está verificada sobre cabeçalhos reais congelados da Signet; a âncora ao vivo continua sendo o passo aberto do laboratório.
