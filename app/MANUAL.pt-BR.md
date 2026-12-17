# CronoHash — manual curto

*A prova do e-mail, sem depender da palavra do servidor. Este manual também é uma aba dentro do programa.*

## Para que isto serve

Quando um e-mail vira prova, hoje somos obrigados a acreditar no servidor que guardou a mensagem. O CronoHash tira essa dependência de uma parte do problema: você assina o e-mail na sua máquina e, se quiser, limita o tempo em calendários públicos. Depois, qualquer pessoa com os arquivos refaz as contas — sem o servidor, sem conta e sem pedir permissão a ninguém.

## Como abrir hoje

Ainda não existe instalador. Hoje o programa abre com este comando, na pasta do projeto:

    python3 app/cronohash_app.py

Ele abre a janela dele, só nesta máquina. Fechar a janela do comando encerra o programa. O instalador em português, com ícone e sem terminal, é a fatia que falta — dita aqui para ninguém precisar adivinhar.

## Como conseguir o arquivo .eml

No seu programa de e-mail, abra a mensagem e procure **“salvar como”**, **“baixar mensagem”** ou **“mostrar original”**. O que você quer é o arquivo da mensagem inteira, geralmente com final `.eml`. Uma foto da tela, um PDF ou um texto copiado e colado não servem: já perderam os cabeçalhos e os anexos como foram enviados.

## Os arquivos

- **O e-mail (.eml)** — a mensagem, do jeito que ela é. O programa nunca a altera.
- **A chave (cronohash-key.json)** — só sua, para sempre. Quem a tiver assina como essa chave. Nunca mande para ninguém; guarde uma cópia de segurança. Se você perder, não há recuperação: o que já foi assinado continua verificável, mas você deixa de assinar como essa chave.
- **O pacote de prova (.cronohash.json)** — pode viajar junto do e-mail para qualquer pessoa. É ele que permite conferir a assinatura.
- **O recibo (.ots.json)**, se você fizer a prova de tempo — também pode viajar junto.

## Assinar, verificar, limitar o tempo

**Assinar** são três passos na tela: o e-mail, a sua chave, assinar. Antes de assinar, a tela mostra o que será coberto — texto, cabeçalhos principais e cada anexo com conteúdo, nome, tipo e ordem. Nada sai da máquina.

**Verificar** refaz todas as contas a partir do e-mail apresentado e responde em duas colunas: o que isto prova e o que isto **não** prova. Se você tiver a chave pública por outro caminho, cole antes de verificar; sem isso, o pacote só é mostrado coerente com a chave dentro dele, e a tela avisa.

**Prova de tempo** é opcional e é a única coisa que usa a rede: 32 bytes, depois de você ver exatamente quais são, para onde vão e o que os calendários ainda aprendem (esses bytes, o seu endereço de internet e a hora). A resposta imediata é uma **promessa pendente**, que não é prova de tempo. Você guarda o recibo e volta em algumas horas para avançá-lo.

## O que uma assinatura prova — e o que não prova

Prova que **quem tinha a chave assinou exatamente aquele conteúdo**. Não prova **qual pessoa** tinha a chave (posse não é identidade), não prova que o e-mail foi enviado ou recebido, não prova que o conteúdo é verdadeiro e, sozinha, não prova **quando** — a data no pacote é o relógio de quem assinou.

Mesmo quando o recibo de tempo chega a um bloco público, esta janela não confere o cabeçalho desse bloco, então não declara tempo provado. Essa conferência existe no verificador técnico do projeto, com cabeçalhos obtidos pelo próprio verificador, e o resultado dela é sempre uma **janela** (“existia no máximo até aquele bloco”), nunca o instante da assinatura.

## Se a verificação não conferir

Isso prova que aqueles dois arquivos não combinam — não prova fraude, nem quem mexeu, nem por quê. Antes de concluir qualquer coisa, confira o óbvio: é o pacote desta mensagem? O .eml é o original, e não uma cópia reenviada ou exportada de novo? Algum anexo foi renomeado? A tela mostra as diferenças visíveis para ajudar, avisando que a descrição do pacote não é assinada.

## Limites que você deve conhecer

- Este programa é uma prova de conceito séria, não um produto auditado: não houve auditoria independente do código, nem adoção por provedor nenhum.
- A chave não tem senha. A proteção dela é onde você a guarda.
- Alguns e-mails são recusados de propósito — os que programas diferentes mostrariam de jeitos diferentes. Recusar é melhor que assinar uma ambiguidade. A tela diz o motivo em português e guarda o detalhe técnico exato, dobrado.
- Nada aqui conserta o passado: e-mail antigo sem assinatura continua sem esta prova.
