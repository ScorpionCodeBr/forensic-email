# Vínculo Hash-Tempo — a camada reutilizável dentro do E-mail Forense

**English:** [HASH_TIME_BINDING.md](HASH_TIME_BINDING.md)

## 1. O que é

**Vínculo Hash-Tempo** é a camada com nome próprio deste projeto que funde duas coisas numa só prova:

1. um **hash criptográfico com sal** de um conteúdo, e
2. uma **âncora em timechain pública** desse hash.

Ela responde a uma pergunta, e só a uma pergunta: **este conteúdo exato existia no máximo até este momento público?**

É o núcleo do E-mail Forense (Pilares B e D do whitepaper), extraído e nomeado para que possa ser entendido, atacado e reutilizado por conta própria. Não é uma invenção nova, e não é a solução completa para o e-mail. Os dois pontos importam, e esta especificação os declara com clareza.

## 2. O que prova — e o que não prova

**Prova:**

- **Integridade do conteúdo.** Recalcula-se `H` a partir do conteúdo e compara-se com o `H` assinado: um único byte alterado em qualquer lugar faz falharem o hash, a assinatura e a prova de Merkle. A alteração é detectada, não impedida.
- **Existência no máximo até a âncora.** A âncora prova que o hash existia **no máximo até** o momento da âncora `A`. Um momento de criação alegado `S` é consistente se `S ≤ A` e falso se `S > A`. Com o período de ancoragem de referência de 10 minutos, a janela demonstrável é de dezenas de minutos — não o segundo exato, e não nada (ver WHITEPAPER.pt-BR.md §3.5 e ARCHITECTURE.md §5.7).

**Não prova:**

- **Quem criou o conteúdo.** Um hash não traz autor. Qualquer pessoa pode calcular o hash de qualquer coisa. A autoria é outra camada (no E-mail Forense: a assinatura local do autor, Pilar A). Quando a folha ancorada vincula a assinatura (§3, passo 3), a âncora prova adicionalmente que a *assinatura* existia até o tempo `A` — o tempo da assinatura fica delimitado, ainda que a autoria em si continue vindo da assinatura, não do hash.
- **Que o conteúdo foi entregue.** Existência não é comunicação. A entrega é outra camada (no E-mail Forense: o recibo de entrega assinado, Pilar C).
- **Que o conteúdo é verdadeiro.** Uma afirmação falsa gera um hash tão válido quanto uma verdadeira.
- **Que o conteúdo não foi alterado antes do hash.** O hash vincula o conteúdo como ele estava no momento do cálculo; nada diz sobre rascunhos anteriores, coação ou um dispositivo comprometido.

Um sistema que oferece só o Vínculo Hash-Tempo e diz resolver o e-mail está vendendo demais. Um sistema que resolve o e-mail sem ele não tem prova de tempo nenhuma.

## 3. Como funciona

```
conteúdo → canonizar → H = SHA-256(canônico || sal)
H → árvore de Merkle (lote, período T) → raiz R
R → blockchain pública externa (OP_RETURN / OpenTimestamps) → âncora A
pacote = { conteúdo, sal, H, prova de Merkle, registro da âncora }
```

1. **Canonizar** o conteúdo numa forma de bytes determinística (ARCHITECTURE.md §2 para e-mail; qualquer outra aplicação define sua própria forma canônica antes do hash).
2. **Calcular o hash** com um sal aleatório novo de 256 bits: `H = SHA-256(canônico || sal)`. O sal impede ataques de dicionário sobre conteúdos curtos e previsíveis. O sal não é secreto — ele viaja com o pacote.
3. **Agrupar** os hashes do período `T` (referência: 10 minutos) numa árvore de Merkle; calcular a raiz `R` (32 bytes). A raiz é um compromisso criptográfico com todos os hashes do lote: nenhum hash pode ser alterado, adicionado ou removido sem mudar `R`. Para conteúdo assinado, a folha é a **folha vinculada à assinatura** `SHA-256(H || sig)`, não o hash puro: a âncora precisa vincular o tempo da assinatura tanto quanto o do conteúdo, ou uma chave obtida depois poderia assinar um hash antigo ancorado e retrodatá-lo (ver ARCHITECTURE.md §5.1 e `docs/research/2026-12-09-round-03-signing-mechanism.md`).
4. **Ancorar** `R` numa **blockchain pública externa** (obrigatório — ver §4). Só a raiz vai para a cadeia; nenhum conteúdo vai.
5. **Verificar**, offline, sem nenhum provedor: recalcular `H` a partir do conteúdo, checar `H → prova → R`, checar que `R` está no bloco declarado, checar que a cadeia é externa e pública, e checar a alegação de tempo `S ≤ A`.

## 4. A regra obrigatória: a blockchain deve ser externa e pública

O hash e o tempo devem ser guardados numa blockchain pública externa, independente de todas as partes que poderiam forjar o conteúdo. Uma cadeia só se qualifica se for pública, sem permissão exigida, append-only na prática, independente e durável (ARCHITECTURE.md §5.4). Uma cadeia privada ou permissionada operada pela parte interessada, ou o próprio log dela, **não conta**: é o suspeito testemunhando a si mesmo com outro nome. Pelo menos uma âncora precisa estar numa cadeia assim; uma segunda cadeia independente é recomendada para conteúdos de alto valor. Um verificador precisa checar a cadeia, não só a prova de Merkle — uma âncora numa cadeia operada por provedor falha na verificação mesmo com a prova válida.

## 5. Trabalho anterior — esta camada não é nova

O Vínculo Hash-Tempo, como primitiva, é tecnologia estabelecida, e este projeto não reivindica novidade por ele:

- **Haber & Stornetta (1991)** — o trabalho original de carimbo de tempo: calcular o hash de um documento, encadeá-lo, publicar a cadeia para que o carimbo não possa ser retrodatado.
- **RFC 3161 (2001)** — carimbo de tempo confiável por uma autoridade de carimbo. Externa, mas um único ponto de confiança — por isso este desenho prefere uma timechain distribuída a uma única autoridade.
- **OpenTimestamps (2016)** — ancoragem de hashes na blockchain do Bitcoin via árvores de Merkle; a implementação de referência do passo 4 do §3.
- **Certificate Transparency (RFC 6962)** — o modelo de log de transparência com árvore de Merkle que este desenho toma emprestado para a camada intermediária.

O que *é* novo aqui não é a primitiva. É a aplicação: vincular essa primitiva à autoria e à entrega, e mapear o pacote resultante para as regras da prova (LEGAL.md §6), para que um tribunal possa tratar o pacote como prova, e não como curiosidade técnica.

## 6. Reutilização — a camada não é específica do e-mail

O Vínculo Hash-Tempo funciona para qualquer conteúdo que possa ser hashed: um contrato, uma fotografia, um registro público, uma versão de código-fonte, um snapshot de um banco. Para reutilizá-lo, uma aplicação precisa só de três coisas:

1. uma forma canônica para o seu conteúdo, definida antes do hash;
2. um sal por item, guardado com o pacote;
3. um ancorador que agrupe hashes e ancore raízes numa blockchain pública externa, devolvendo provas de Merkle.

O E-mail Forense é a primeira aplicação da camada neste projeto. Outras da mesma família de ideias — por exemplo, snapshots ancorados no tempo dos passivos de um banco, ou carimbos de tempo para dados de oráculo — podem reutilizar a mesma camada e o mesmo código da prova de conceito, sem precisar argumentar a primitiva de novo.

## 7. Implementação de referência

`proof-of-concept/merkle_demo.py` implementa esta camada: hash com sal, assinatura do autor sobre o hash, folhas de Merkle vinculadas à assinatura, árvore de Merkle e prova de inclusão, âncora simulada em timechain com horário de bloco e cadeia, e verificação da cadeia completa, incluindo a checagem de cadeia externa e a alegação de tempo `S ≤ A`. Rode `python3 merkle_demo.py`; os 18 testes em `test_merkle_demo.py` cobrem a camada, incluindo rejeição de adulteração, refutação de alegação tardia, rejeição de âncora em cadeia de provedor e rejeição de assinatura feita após a ancoragem.
