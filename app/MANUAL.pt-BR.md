# CronoHash — manual curto

*A prova do e-mail, sem depender da palavra do servidor. Este manual também é uma aba dentro do programa.*

## Para que isto serve

Quando um e-mail vira prova, hoje somos obrigados a acreditar no servidor que guardou a mensagem. O CronoHash tira essa dependência de uma parte do problema: você assina o e-mail na sua máquina e, se quiser, limita o tempo em calendários públicos. Depois, qualquer pessoa com os arquivos refaz as contas — sem o servidor, sem conta e sem pedir permissão a ninguém.

## Como abrir

**No Windows**, baixe o instalador `CronoHash-Setup-1.6.2.exe` da pasta `download/` do projeto, confira o SHA-256 publicado ao lado do download e abra o arquivo: o assistente é em português, passo a passo, não pede administrador e não exige nenhum outro programa — tudo vem dentro dele. Ao final, o ícone **CronoHash** fica na área de trabalho e no menu Iniciar; é só clicar. O programa abre na janela dele, em português, só nesta máquina, sem terminal e sem endereço para digitar.

O instalador **não tem assinatura digital**, então o SmartScreen do Windows pode mostrar uma tela azul dizendo que impediu um aplicativo não reconhecido de iniciar. Isso quer dizer "nunca vi este programa", não "este programa é um vírus" — mas também não é um atestado de segurança. Só continue (**Mais informações** → **Executar assim mesmo**) com uma cópia baixada da página do projeto e com o SHA-256 conferido. Limite dito inteiro: o instalador foi testado como usuário no Wine em modo Windows 11; o Windows 11 real ainda não foi retestado pelo autor.

Clicar no ícone de novo só reabre a janela da sessão que já está rodando. Desinstalar (menu Iniciar → CronoHash → Desinstalar) remove o programa, os atalhos e a pasta de dados dele — e nunca toca nas suas chaves, pacotes de prova ou e-mails, que ficam onde você os guardou.

**No Linux, ou a partir do código-fonte**, o mesmo programa abre com:

    python3 app/cronohash_app.py

Ele abre a janela dele, só nesta máquina. Fechar a janela do comando encerra o programa.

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

Prova que **quem tinha a chave assinou exatamente aquele conteúdo**. Não prova **qual pessoa** tinha a chave (posse não é identidade), não prova que o e-mail foi enviado ou recebido, não prova que o conteúdo é verdadeiro e, sozinha, não prova **quando** — a data escrita no pacote não é assinada, qualquer pessoa com o arquivo pode mudá-la, e no máximo ela foi o relógio de quem assinou. Cabeçalhos fora dos principais cobertos (por exemplo Reply-To, Bcc, os de transporte e campos X-) também podem ter sido acrescentados ou mudados depois.

Mesmo quando o recibo de tempo chega a um bloco público, esta janela não confere o cabeçalho desse bloco, então não declara tempo provado. Essa conferência existe no verificador técnico do projeto, com cabeçalhos obtidos pelo próprio verificador, e o resultado dela é sempre uma **janela** (“existia no máximo até aquele bloco”), nunca o instante da assinatura.

## Se a verificação não conferir

Isso prova que aqueles dois arquivos não combinam — não prova fraude, nem quem mexeu, nem por quê. Antes de concluir qualquer coisa, confira o óbvio: é o pacote desta mensagem? O .eml é o original, e não uma cópia reenviada ou exportada de novo? Algum anexo foi renomeado? A tela mostra as diferenças visíveis para ajudar, avisando que a descrição do pacote não é assinada.

## Limites que você deve conhecer

- Este programa é uma prova de conceito séria, não um produto auditado: não houve auditoria independente do código, nem adoção por provedor nenhum.
- A chave não tem senha. A proteção dela é onde você a guarda.
- Alguns e-mails são recusados de propósito — os que programas diferentes mostrariam de jeitos diferentes. Recusar é melhor que assinar uma ambiguidade. A tela diz o motivo em português e guarda o detalhe técnico exato, dobrado.
- Esta janela aceita arquivos de até 25 MB; a linha de comando do projeto (`cronohash.py`) não tem esse teto.
- Nada aqui conserta o passado: e-mail antigo sem assinatura continua sem esta prova.
