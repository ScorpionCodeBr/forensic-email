# E-mail Forense, explicado em linguagem simples

_Este documento explica a proposta sem pressupor conhecimento técnico. Para a especificação completa, veja `WHITEPAPER.pt-BR.md`. A versão em inglês é `EXPLAINER.md`._

## O problema

Hoje, quando um e-mail é usado como prova — num processo, numa disputa, numa investigação — somos obrigados a **acreditar no servidor**. O e-mail passa por servidores que guardam, carimbam e entregam a mensagem, e não existe uma prova independente de quando ele foi enviado nem de que o conteúdo é o original.

Se o operador do servidor quiser, ele pode fabricar um e-mail antigo: reescrever a data, inserir a mensagem direto na caixa de entrada, assinar de novo com uma chave antiga. E os arquivos do próprio e-mail podem não denunciar nada, porque a data, os carimbos de entrega e os registros são todos produzidos pelo mesmo servidor que está sendo questionado. É o que chamamos no projeto de **"o servidor não pode ser testemunha de si mesmo"**.

O pior caso é quando remetente e destinatário usam o **mesmo provedor** — aí é um único painel de administração, uma única chave, nenhum salto independente. E vale também para o cenário mais grave: um Estado que queira incriminar alguém fabricando e-mails e depois apresentando a "descoberta" deles como prova.

## A proposta

Um modo opcional, chamado **E-mail Forense / Auditável**, que quem quiser ativa. Quem não ativar continua com o e-mail normal de sempre — nada muda para ninguém. Para quem ativa, quatro pilares:

1. **Assinatura do autor, na máquina dele.** A mensagem é assinada com uma chave privada que deveria ser controlada só pelo autor — de preferência num dispositivo de hardware, como uma chave física. O "deveria" importa: o sistema não enxerga quem realmente detinha a chave, e se ela foi compartilhada ou roubada a assinatura fica exatamente igual. Sob essa premissa, o servidor nunca tem a chave e não assina sozinho. Hoje a "autoria" está amarrada a uma sessão logada no servidor, não à pessoa.
2. **Hash do conteúdo.** Antes de enviar, calcula-se uma impressão digital matemática da mensagem — corpo, anexos, cabeçalhos importantes, mais um sal aleatório. Qualquer byte coberto alterado depois muda a impressão digital. Isso mostra que o conteúdo coberto não foi mexido *depois* de calculado — no formato anterior, o FE3, nomes de anexos não eram cobertos e ainda podiam ser trocados; o FE4 (v1.1.0) vincula também nome, tipo e ordem de cada parte, enquanto cabeçalhos de transporte e a renderização ficam fora de qualquer formato aqui.
3. **Recibo de entrega assinado.** Quem detém a chave do recibo — o servidor do destinatário ou, no modo forte, o dispositivo dele — assina uma atestação sobre aquele hash exato, ou uma declaração assinada de não entrega. O horário escrito dentro do recibo é alegação de quem assinou até o próprio recibo ser ancorado, e um servidor que descarta a mensagem e não assina nada deixa uma lacuna, não uma confissão. Hoje não há prova de entrega: o remetente tem que provar que o e-mail chegou, e um e-mail comum não prova isso.
4. **Ancoragem numa blockchain pública externa.** Só a raiz de uma árvore de hashes vai para a blockchain — nunca o conteúdo, e nunca o hash puro da mensagem também: a folha de uma mensagem assinada vincula a assinatura dela também, e o modo Leve, sem assinatura, tem a própria folha, que prova só existência, nunca quem escreveu alguma coisa. Isso prova que aquele hash **existia no máximo até** a hora da âncora. E a blockchain tem que ser externa e pública: um registro do próprio provedor não conta, porque é o mesmo servidor testemunhando a si mesmo.

## As duas provas

Tudo se resume a duas provas:

- **O hash prova o conteúdo**: se a mensagem for alterada depois, o hash não bate mais.
- **A blockchain limita o tempo**: uma âncora sozinha só diz "existia no máximo até aqui" — então um e-mail que alega 2010 e foi ancorado em 2026 *não* é refutado pela âncora sozinha; qualquer data anterior passa num teste de um lado só. É exatamente por isso que a forma de emissão abaixo amarra os dois lados da janela, para uma data alegada fora da janela falhar.

A fusão das duas tem nome próprio no projeto: **Hash-Time Binding** — e a forma bilateral dele se chama **CronoHash**. A ideia é amarrar o conteúdo ao tempo nos dois lados: o hash carrega o bloco público mais recente na hora da emissão, e a âncora carrega o hash. O resultado não é "foi enviado às 10h04 em ponto" — isso a blockchain não prova — e sim "esta forma assinada foi emitida dentro desta janela de mais ou menos 1 a 2 horas" (a largura é medida da cadeia, e congestionamento ou desvio de relógio entre mineradores pode alargá-la). É menos do que parece, mas é honesto e conferível por qualquer pessoa com o pacote, as chaves fixadas e os cabeçalhos da cadeia — confiando no consenso da cadeia e no código do verificador, não no servidor.

## O que ele NÃO prova

Essa parte é tão importante quanto a proposta:

- **Não prova que o conteúdo é verdadeiro.** Só mostra que o conteúdo coberto não foi alterado depois do hash e da assinatura. Uma mentira assinada e ancorada continua sendo mentira.
- **Não conserta o passado.** Um e-mail de 2010 sem essas proteções continua sem prova — não dá para criar prova retroativa. Para e-mail antigo, o que existe é uma tabela de corroboração: o que reforça ou enfraquece a credibilidade dele.
- **Não impede coerção.** Se alguém tomar o dispositivo ou obrigar a pessoa a assinar, a criptografia não salva. E quem fabrica uma acusação pode simplesmente não ativar o modo — o e-mail comum continua existindo e sendo aceito.
- **Não prova autoria.** O hash prova o conteúdo coberto, a âncora limita o tempo (uma janela, nunca um instante), e a assinatura prova apenas que quem detinha a chave assinou — um terceiro com a senha ou a chave produz assinatura idêntica. A autoria por uma pessoa específica continua sendo inferência, afastável por prova de que a chave foi compartilhada, vazou ou foi roubada.

## Onde o projeto está

O projeto é público, com whitepaper e manifesto em português e inglês, análise legal, modelo de ameaças e uma prova de conceito em Python que demonstra a mecânica. Rodadas de revisão adversarial dentro do próprio projeto — não uma auditoria externa independente, que não aconteceu — encontraram falhas reais — a principal era que a âncora amarrava o hash, não a assinatura — e elas foram corrigidas nas rodadas seguintes.

Desde a v1.1.0 (2026-12-17) existe também um comando que uma pessoa técnica usa num arquivo de e-mail real: assinar (em FE4, então nomes e tipos de anexos são vinculados e renomear um anexo quebra a verificação), verificar offline e — só se quiser, depois de saber exatamente o que sai da máquina — enviar 32 bytes a calendários públicos OpenTimestamps. Esse cliente de âncora foi testado ao vivo até a promessa pendente dos quatro calendários públicos; o ramo Bitcoin ainda não foi observado ao vivo, porque os calendários mineram no ritmo deles, em geral horas, e promessa pendente não é prova de tempo. Mesmo um caminho terminando num bloco ainda exige conferir os cabeçalhos do próprio verificador antes de qualquer tempo estar provado; desde a v1.2.0 essa checagem existe (`production_verifier.py verify-signed`: o pacote FE4 e o recibo da âncora contra cabeçalhos, prova de trabalho e um checkpoint que o próprio verificador fixou, com atestação fora da cobertura dos cabeçalhos relatada como presente, mas não conferida), e aí prova existência no máximo até aquele bloco — de um lado só, com a folga do carimbo do bloco, nunca um instante, e nunca qual pessoa detinha a chave. Testado offline com cabeçalhos de teste minerados; nenhum bloco de calendário ao vivo foi conferido ainda, porque nenhum foi observado ainda.

O que ainda não existe, para ninguém precisar adivinhar: nenhuma adoção nem implantação, nenhuma âncora de emissão ao vivo com confirmações reais, nenhuma auditoria independente, nenhum botão em cliente de e-mail (uma linha de comando em inglês não é isso), nenhum teste contra a diversidade real de e-mails do mundo, e a forma de emissão de dois lados nunca foi ancorada ao vivo. O que mudou: o `cronohash-bundle/2` agora carrega o FE4 — nomes, tipos e a árvore MIME vinculados — por essa janela §8 de dois lados `[F, A]` no verificador de produção, exercitado num laboratório regtest e nunca numa cadeia ao vivo; o `cronohash-bundle/1` continua FE3, cujos nomes e tipos de anexos não são vinculados, e o veredito OpenTimestamps da linha de comando continua de um lado só no tempo. Não existe recibo de entrega nem veredito Completo no verificador de produção, de forma alguma: `cronohash-bundle/1`, `cronohash-bundle/2` e `cronohash-lite/1` não carregam campo de recibo (um recibo apresentado é rejeitado como campo desconhecido), e a composição do recibo existe só dentro de `merkle_demo.verify_issued_bundle`, acoplada à forma FE3, com o laboratório sem conseguir modelar uma segunda âncora ao lado da âncora de emissão (sem conjunto UTXO). O Completo é o modo como desenhado, não um veredito entregue; o que se entrega é Lite e Padrão. O README mantém a lista atual.
