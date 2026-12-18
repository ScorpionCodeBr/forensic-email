; CronoHash — instalador para Windows (NSIS, MUI2, pt-BR).
;
; Instalação por usuário, sem pedir administrador: o programa
; fica em %LOCALAPPDATA%\Programs\CronoHash. Chaves, pacotes de
; prova e e-mails nunca moram dentro do programa — ficam onde a
; pessoa os guardou — então instalar, atualizar ou desinstalar
; não toca neles. A pasta de dados do programa
; (%LOCALAPPDATA%\CronoHash: registros, sessão e janela) é
; descartável e sai junto na desinstalação.
;
; Defines esperados do builder (packaging/windows/build_installer.py):
;   VERSION   versão, ex. 1.6.0
;   PAYLOAD   pasta com os arquivos do aplicativo (python\, app\, ...)
;   OUTFILE   caminho do .exe gerado
;   ICON      caminho do cronohash.ico
;   LICENSE   caminho do arquivo de licença
;   WELCOME   bitmap da primeira página
;   HEADER    bitmap do cabeçalho

Unicode True
; Instalador 64 bits: o payload já é Python amd64, e o alvo é o
; Windows atual (10/11 x64). Um instalador x86 só acrescentava a
; camada de compatibilidade sem servir a nenhum payload nosso.
Target amd64-unicode
RequestExecutionLevel user
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "1.6.1"
!endif

Name "CronoHash"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\CronoHash"
InstallDirRegKey HKCU "Software\CronoHash" "InstallLocation"
; Detalhes escondidos por padrão (botão para ver): com eles
; abertos, a página de instalação não avança sozinha para a
; página final -- achado instalando de verdade, rodada 207.

!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
!define MUI_WELCOMEFINISHPAGE_BITMAP "${WELCOME}"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "${WELCOME}"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_BITMAP "${HEADER}"
!define MUI_HEADERIMAGE_RIGHT

!define MUI_WELCOMEPAGE_TITLE "Bem-vindo ao CronoHash"
!define MUI_WELCOMEPAGE_TEXT "Este assistente instala o CronoHash no seu computador, passo a passo.$\r$\n$\r$\nO CronoHash é a prova do e-mail sem depender da palavra do servidor: você assina um e-mail na sua máquina e, depois, qualquer pessoa com os arquivos refaz as contas. Tudo acontece nesta máquina — sem conta, sem cadastro e, por padrão, sem rede.$\r$\n$\r$\nNão precisa ser administrador nem instalar nenhum outro programa: tudo o que o CronoHash precisa vem dentro deste instalador. Ao final, um ícone do CronoHash fica na sua área de trabalho.$\r$\n$\r$\nClique em Próximo para continuar."
!define MUI_FINISHPAGE_TITLE "O CronoHash foi instalado"
!define MUI_FINISHPAGE_TEXT "Pronto! O ícone está na área de trabalho e no menu Iniciar. Posse de chave não é identidade."
; Sem MUI_FINISHPAGE_RUN a caixa "abrir agora" nem aparece
; (achado na primeira instalação de teste, rodada 207).
!define MUI_FINISHPAGE_RUN ""
!define MUI_FINISHPAGE_RUN_TEXT "Abrir o CronoHash agora"
!define MUI_FINISHPAGE_RUN_FUNCTION "AbrirCronoHashAgora"

!include "MUI2.nsh"
!include "FileFunc.nsh"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${LICENSE}"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

; MUI2 não tem MUI_UNWELCOMEPAGE_*: os defines são os mesmos,
; redefinidos antes da página (achado desinstalando, rodada 207).
!define MUI_WELCOMEPAGE_TITLE "Desinstalar o CronoHash"
!define MUI_WELCOMEPAGE_TEXT "Este assistente remove o programa CronoHash, os atalhos dele e a pasta de dados do programa (registros, sessão e janela).$\r$\n$\r$\nAs suas chaves, os seus pacotes de prova e os seus e-mails NÃO serão apagados: eles nunca moraram dentro do programa, e sim onde você os guardou.$\r$\n$\r$\nClique em Próximo para continuar."
!insertmacro MUI_UNPAGE_WELCOME
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "PortugueseBR"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1046 "ProductName" "CronoHash"
VIAddVersionKey /LANG=1046 "FileDescription" "Instalador do CronoHash, a prova do e-mail sem depender da palavra do servidor"
VIAddVersionKey /LANG=1046 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1046 "ProductVersion" "${VERSION}"


; ------------------------------------------------------------------
; Fechar o CronoHash em execução antes de gravar por cima dele.
;
; A lição vem de um caso real num projeto irmão (2026-12-17):
; instalar por cima com o programa aberto travava os arquivos do
; Python embutido e a pessoa caía num diálogo cru de arquivo
; travado. Aqui o processo é encerrado antes da extração — só
; processos cujo caminho fica dentro de $INSTDIR, nunca um
; Python qualquer da pessoa — e, se algo ainda travar um
; arquivo, a pessoa recebe uma explicação em português simples
; com a chance de fechar o CronoHash e tentar de novo. Encerrar
; a sessão é seguro: nenhuma chave e nenhum e-mail moram nela.
!macro FecharEmExecucao PREFIXO ACAO
Function ${PREFIXO}FecharCronoHashEmExecucao
  IfFileExists "$INSTDIR\python\pythonw.exe" 0 fim
  DetailPrint "Fechando o CronoHash, se ele estiver aberto..."
  ; O caminho vai por variável de ambiente: aspas, apóstrofo ou
  ; curingas no nome da pasta da pessoa não quebram o comando
  ; nem alargam o alvo.
  System::Call 'Kernel32::SetEnvironmentVariable(t "CRONOHASH_INSTDIR", t "$INSTDIR")i'
  ExecWait 'powershell.exe -NoProfile -NonInteractive -Command "Get-Process -Name pythonw,python -ErrorAction SilentlyContinue | Where-Object { $$_.Path -and $$_.Path.StartsWith($$env:CRONOHASH_INSTDIR + [char]92, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force"'
  Sleep 800
  tentar:
  ClearErrors
  FileOpen $9 "$INSTDIR\python\_bz2.pyd" a
  IfErrors travado
  FileClose $9
  Goto fim
  travado:
  IfSilent cancelar
  MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "O CronoHash ainda está aberto e segurando os arquivos dele, então a ${ACAO} não consegue continuar.$\r$\n$\r$\nFeche a janela do CronoHash e clique em Repetir. Suas chaves e seus pacotes de prova não são tocados.$\r$\n$\r$\nSe preferir, clique em Cancelar, feche o CronoHash com calma e tente de novo." IDRETRY tentar
  cancelar:
  Abort "${ACAO} cancelada: feche o CronoHash e tente de novo. Nada foi alterado."
  fim:
FunctionEnd
!macroend

!insertmacro FecharEmExecucao "" "instalação"
!insertmacro FecharEmExecucao "un." "desinstalação"

Section "CronoHash (obrigatório)" SecMain
  SectionIn RO
  Call FecharCronoHashEmExecucao
  SetOutPath "$INSTDIR"
  ; Atualização sobre instalação existente: sobrescreve os
  ; arquivos do programa; chaves e provas moram fora daqui.
  File /r "${PAYLOAD}\*.*"
  File "${ICON}"

  WriteUninstaller "$INSTDIR\Desinstalar.exe"

  ; Atalho sem janela preta: pythonw (sem console) roda o
  ; lançador, que só abre a janela quando o programa responde
  ; e mostra qualquer erro numa caixa em português.
  CreateShortcut "$DESKTOP\CronoHash.lnk" \
    "$INSTDIR\python\pythonw.exe" '"$INSTDIR\cronohash_launcher.pyw"' \
    "$INSTDIR\cronohash.ico" 0
  CreateDirectory "$SMPROGRAMS\CronoHash"
  CreateShortcut "$SMPROGRAMS\CronoHash\CronoHash.lnk" \
    "$INSTDIR\python\pythonw.exe" '"$INSTDIR\cronohash_launcher.pyw"' \
    "$INSTDIR\cronohash.ico" 0
  CreateShortcut "$SMPROGRAMS\CronoHash\Desinstalar o CronoHash.lnk" \
    "$INSTDIR\Desinstalar.exe" "" "$INSTDIR\cronohash.ico" 0

  WriteRegStr HKCU "Software\CronoHash" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash" \
    "DisplayName" "CronoHash"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash" \
    "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash" \
    "DisplayIcon" "$INSTDIR\cronohash.ico"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash" \
    "Publisher" "CronoHash"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash" \
    "UninstallString" '"$INSTDIR\Desinstalar.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash" \
    "QuietUninstallString" '"$INSTDIR\Desinstalar.exe" /S'
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash" \
    "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash" \
    "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash" \
    "EstimatedSize" "$0"
SectionEnd

Section "Uninstall"
  Call un.FecharCronoHashEmExecucao
  Delete "$DESKTOP\CronoHash.lnk"
  RMDir /r "$SMPROGRAMS\CronoHash"
  RMDir /r "$INSTDIR"
  ; A pasta de dados do programa é descartável (registros,
  ; sessão, janela) e sai junto — dito na primeira página
  ; deste assistente. Chaves, pacotes e e-mails moram onde a
  ; pessoa os guardou e não são tocados.
  RMDir /r "$LOCALAPPDATA\CronoHash"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\CronoHash"
  DeleteRegKey HKCU "Software\CronoHash"
SectionEnd

Function AbrirCronoHashAgora
  Exec '"$INSTDIR\python\pythonw.exe" "$INSTDIR\cronohash_launcher.pyw"'
FunctionEnd
