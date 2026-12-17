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

1. **Que o autor assine a mensagem no próprio dispositivo**, com uma chave que o servidor nunca possui — para que um servidor sozinho não possa forjar a assinatura. Uma assinatura prova que quem detinha a chave assinou, nunca, por si só, qual pessoa era: chave compartilhada, vazada ou roubada assina de forma idêntica.
2. **Que a mensagem seja hashed com um sal aleatório novo** — para que qualquer alteração de campo coberto seja detectável e o hash não dê a observador sem o sal meio prático de testar palpites sobre o conteúdo (quem detém o sal pode atacar uma mensagem curta por dicionário — rodada 14).
3. **Que a entrega seja atestada por um recibo assinado** — quem detinha a chave do recibo assinando aquele hash e aquele status exatos, para que existência não seja confundida com transmissão, e a própria atestação ancorada, em vez de o horário alegado ser aceito por fé.
4. **Que o compromisso seja ancorado numa timechain pública, por meio de uma árvore de Merkle** — a folha vinculada à assinatura num modo assinado, nunca o hash puro que uma chave obtida depois poderia assinar para dentro do passado (a folha Leve, sem assinatura, prova só existência) — para que o próprio tempo seja testemunhado pelo mundo, e não pelo suspeito, como uma janela e nunca um instante.

Nenhum conteúdo vai a público. Uma raiz de 32 bytes por período ancora milhares de mensagens. O custo é de dezenas de dólares por dia com as taxas atuais — e pode multiplicar por cem quando a rede congestiona, e é por isso que a política de taxas faz parte do padrão, não é um detalhe operacional (IMPLEMENTATION.md §4.1). As primitivas têm décadas. O que falta é mais difícil que uma decisão: canonicalização que sobreviva ao e-mail real, custódia de chaves que pessoas comuns consigam manter, e adoção. Este repositório faz a primeira em aberto e diz com clareza onde estão as outras duas.

## Aos maiores provedores, e a todos os provedores

Vocês carregam a correspondência oficial do mundo. Isso não é apenas um negócio. É uma confiança pública.

Liderem. Construam o Modo Forense opcional. Publiquem-no como padrão aberto. Convidem seus concorrentes a adotar o mesmo formato, para que um e-mail forense do Servidor X se verifique no Servidor Y, e vice-versa. O provedor que tornar a falsificação *sem a chave do autor* inviável — inclusive a falsificação por ele mesmo — não perderá a confiança. Ele se tornará o lugar onde a confiança pode ser conferida.

## Aos governos e aos tribunais

Exijam e-mail forense para atos oficiais. E quando o Estado oferecer um e-mail como prova num caso criminal, exijam o pacote de verificação: a assinatura, o hash, o recibo, a prova de Merkle, a âncora.

Se ele se verificar, vocês sabem exatamente o que ele mostra: quem detinha a chave assinou aquele conteúdo coberto, e ele existia no máximo até um limite público — dentro de uma janela declarada de dois lados na forma de emissão —, custódia e verdade ainda a julgar. É um elo verificável dentro de uma cadeia de custódia documentada, nunca a cadeia em si: quem coletou, guardou e transferiu a prova continua precisando ser documentado por pessoas. Se não se verificar, não deixem um log de servidor carregar o peso sozinho.

Um sistema jurídico que aceita "confie em nós" como prova já decidiu quem ganha.

## A todos que leem isto

Um e-mail que pode ser forjado pelos poderosos é uma arma. Um e-mail que um servidor sozinho não pode forjar é um escudo — para o inocente, para o denunciante, para o jornalista, para o agente público que nada fez de errado e precisa prová-lo.

Publicamos esta proposta em aberto, em português e em inglês, para que possa ser atacada, melhorada, traduzida e implementada por qualquer pessoa. Não é preciso permissão. Ninguém é dono dela.

**Não confie no servidor. Verifique a matemática — e pergunte quem detinha a chave.**

*Leia o argumento completo: [WHITEPAPER.pt-BR.md](WHITEPAPER.pt-BR.md)*
