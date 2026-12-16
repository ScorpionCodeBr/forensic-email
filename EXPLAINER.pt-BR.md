# E-mail Forense, explicado em linguagem simples

_Este documento explica a proposta sem pressupor conhecimento técnico. Para a especificação completa, veja `WHITEPAPER.pt-BR.md`. A versão em inglês é `EXPLAINER.md`._

## O problema

Hoje, quando um e-mail é usado como prova — num processo, numa disputa, numa investigação — somos obrigados a **acreditar no servidor**. O e-mail passa por servidores que guardam, carimbam e entregam a mensagem, e não existe uma prova independente de quando ele foi enviado nem de que o conteúdo é o original.

Se o operador do servidor quiser, ele pode fabricar um e-mail antigo: reescrever a data, inserir a mensagem direto na caixa de entrada, assinar de novo com uma chave antiga. E nada nos arquivos do e-mail denuncia isso, porque a data, os carimbos de entrega e os registros são todos produzidos pelo mesmo servidor que está sendo questionado. É o que chamamos no projeto de **"o servidor não pode ser testemunha de si mesmo"**.

O pior caso é quando remetente e destinatário usam o **mesmo provedor** — aí é um único painel de administração, uma única chave, nenhum salto independente. E vale também para o cenário mais grave: um Estado que queira incriminar alguém fabricando e-mails e depois apresentando a "descoberta" deles como prova.

## A proposta

Um modo opcional, chamado **E-mail Forense / Auditável**, que quem quiser ativa. Quem não ativar continua com o e-mail normal de sempre — nada muda para ninguém. Para quem ativa, quatro pilares:

1. **Assinatura do autor, na máquina dele.** A mensagem é assinada com uma chave privada que só o autor controla — de preferência num dispositivo de hardware, como uma chave física. O servidor nunca tem essa chave. Hoje a "autoria" está amarrada a uma sessão logada no servidor, não à pessoa.
2. **Hash do conteúdo.** Antes de enviar, calcula-se uma impressão digital matemática da mensagem — corpo, anexos, cabeçalhos importantes, mais um sal aleatório. Qualquer byte alterado depois muda a impressão digital. Isso prova que o conteúdo não foi mexido *depois* de calculado.
3. **Recibo de entrega assinado.** Quem recebe devolve um recibo assinado confirmando que recebeu, o quê e quando — ou um recibo de não-entrega, também assinado. Hoje não há prova de entrega: o remetente tem que provar que o e-mail chegou, e um e-mail comum não prova isso.
4. **Ancoragem numa blockchain pública externa.** Só a raiz de uma árvore de hashes vai para a blockchain — nunca o conteúdo. Isso prova que aquele hash **existia no máximo até** a hora da âncora. E a blockchain tem que ser externa e pública: um registro do próprio provedor não conta, porque é o mesmo servidor testemunhando a si mesmo.

## As duas provas

Tudo se resume a duas provas:

- **O hash prova o conteúdo**: se a mensagem for alterada depois, o hash não bate mais.
- **A blockchain prova o tempo**: se alguém diz que o e-mail é de 2010 mas a âncora é de 2026, a data é falsa — porque a prova só vale para "existia até a âncora", nunca para um instante exato.

A fusão das duas tem nome próprio no projeto: **Hash-Time Binding** — e a forma bilateral dele se chama **CronoHash**. A ideia é amarrar o conteúdo ao tempo nos dois lados: o hash carrega o bloco público mais recente na hora da emissão, e a âncora carrega o hash. O resultado não é "foi enviado às 10h04 em ponto" — isso a blockchain não prova — e sim "foi emitido dentro desta janela de 1 a 2 horas". É menos do que parece, mas é honesto e verificável por qualquer pessoa, sem confiar em ninguém.

## O que ele NÃO prova

Essa parte é tão importante quanto a proposta:

- **Não prova que o conteúdo é verdadeiro.** Só prova que não foi alterado depois de assinado. Uma mentira assinada e ancorada continua sendo mentira.
- **Não conserta o passado.** Um e-mail de 2010 sem essas proteções continua sem prova — não dá para criar prova retroativa. Para e-mail antigo, o que existe é uma tabela de corroboração: o que reforça ou enfraquece a credibilidade dele.
- **Não impede coerção.** Se alguém tomar o dispositivo ou obrigar a pessoa a assinar, a criptografia não salva. E quem fabrica uma acusação pode simplesmente não ativar o modo — o e-mail comum continua existindo e sendo aceito.
- **Não prova autoria.** O hash prova o conteúdo, a âncora prova o tempo, e a assinatura prova apenas que quem detinha a chave assinou — um terceiro com a senha ou a chave produz assinatura idêntica. A autoria por uma pessoa específica continua sendo inferência, afastável por prova de que a chave foi compartilhada, vazou ou foi roubada.

## Onde o projeto está

O projeto é público, com whitepaper e manifesto em português e inglês, análise legal, modelo de ameaças e uma prova de conceito em Python que demonstra a mecânica. Uma revisão adversarial independente encontrou falhas reais — a principal era que a âncora amarrava o hash, não a assinatura — e elas foram corrigidas nas rodadas seguintes.
