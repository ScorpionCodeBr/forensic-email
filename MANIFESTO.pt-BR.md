# Manifesto pelo E-mail Forense

## O e-mail é prova. Construa-o como prova.

Todos os dias, tribunais condenam e absolvem com base num e-mail. Governos caem com base num e-mail. Carreiras terminam com base num e-mail.

E, todos os dias, esse e-mail se apoia em nada além da confiança num servidor.

Dizem-nos para confiar que o provedor não o alterou. Para confiar que o administrador não o fabricou. Para confiar que o log não foi reescrito. Para confiar que a chave que o assinou há cinco anos — uma chave que desde então foi girada e apagada — disse um dia o que o provedor agora afirma que ela disse.

**Confiança não é prova. E, num julgamento criminal, confiança não basta.**

## A assimetria

Um cidadão acusado por um e-mail não pode inspecionar o servidor que o produziu. Não pode intimar a chave de assinatura que já não existe. Não pode provar um negativo — que uma mensagem *não* foi escrita, *não* foi alterada, *não* foi retrodatada — quando a única testemunha é a infraestrutura do acusador.

Um Estado que pode fabricar o e-mail que o incrimina não precisa fabricar mais nada. O resto do processo — o mandado, a denúncia, o julgamento — segue licitamente a partir de uma mentira.

Isso é verdade em todos os países, sob todos os sistemas jurídicos, para todos os cidadãos. Não é uma afirmação partidária. É um fato arquitetural.

## O que pedimos é pouco

Não pedimos que todo e-mail mude. Não pedimos que ninguém publique suas mensagens. Não pedimos uma nova empresa, uma nova moeda ou uma nova autoridade confiável.

Pedimos quatro coisas, todas já possíveis, todas baratas:

1. **Que o autor assine a mensagem no próprio dispositivo**, com uma chave que o servidor nunca possui — para que um servidor não possa forjar autoria.
2. **Que a mensagem seja hashed com um sal aleatório novo** — para que qualquer alteração seja detectável e o hash não revele nada a observador sem o sal (quem detém o sal pode atacar uma mensagem curta por dicionário — rodada 14).
3. **Que a entrega seja provada por um recibo assinado** — para que existência não seja confundida com transmissão.
4. **Que o hash seja ancorado numa timechain pública, por meio de uma árvore de Merkle** — para que o próprio tempo seja testemunhado pelo mundo, e não pelo suspeito.

Nenhum conteúdo vai a público. Uma raiz de 32 bytes por período ancora milhares de mensagens. O custo é de dezenas de dólares por dia com as taxas atuais — e pode multiplicar por cem quando a rede congestiona, e é por isso que a política de taxas faz parte do padrão, não é um detalhe operacional (IMPLEMENTATION.md §4.1). A matemática tem cinquenta anos. A única coisa que falta é a decisão de fazê-lo.

## Aos maiores provedores, e a todos os provedores

Vocês carregam a correspondência oficial do mundo. Isso não é apenas um negócio. É uma confiança pública.

Liderem. Construam o Modo Forense opcional. Publiquem-no como padrão aberto. Convidem seus concorrentes a adotar o mesmo formato, para que um e-mail forense do Servidor X se verifique no Servidor Y, e vice-versa. O provedor que tornar a falsificação matematicamente inviável não perderá a confiança — ele se tornará o lugar onde a confiança vive.

## Aos governos e aos tribunais

Exijam e-mail forense para atos oficiais. E quando o Estado oferecer um e-mail como prova num caso criminal, exijam o pacote de verificação: a assinatura, o hash, o recibo, a prova de Merkle, a âncora.

Se ele se verificar, admitam-no. Se não se verificar, não o admitam com base na palavra de um log de servidor.

Um sistema jurídico que aceita "confie em nós" como prova já decidiu quem ganha.

## A todos que leem isto

Um e-mail que pode ser forjado pelos poderosos é uma arma. Um e-mail que não pode ser forjado é um escudo — para o inocente, para o denunciante, para o jornalista, para o agente público que nada fez de errado e precisa prová-lo.

Publicamos esta proposta em aberto, em português e em inglês, para que possa ser atacada, melhorada, traduzida e implementada por qualquer pessoa. Não é preciso permissão. Ninguém é dono dela.

**Não confie no servidor. Verifique a matemática.**

*Leia o argumento completo: [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md)*
