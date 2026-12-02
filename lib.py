#Rafael Henrique Carvalho da Silva
#25/11/2026
#Arquivo com funções do PMG

#IMPORTAÇÃO DE BIBLIOTECA
import base64 #Base 64
import os #Sistema Operacional
from argon2 import low_level #Hash baixo nível
from cryptography.fernet import Fernet, InvalidToken #Criptografia do vault
from pathlib import Path #Caminho dos arquivos
from getpass import getpass #Senha segura
import urllib.request #Dados da API
import hashlib #Geração de Hash SHA1
import pyotp #Base 32
import qrcode #Criação qrcode
import json #Utilização de JSON
from datetime import datetime, timezone #Tempo do computador
import string #Geração de str
import secrets #Geração de segredos sem padrões

#FUNÇÕES

#Converte um str em bytes e combina com o salt, retornando a chave KEK 👌
def str_KEK(text:str,salt_b:bytes) -> bytes:

    text_b=text.encode("utf-8")

    #Geração do hash no formato ARGON2
    hash_bruto = low_level.hash_secret_raw(
            secret=text_b,        #str em bytes
            salt=salt_b,            #
            time_cost=3,          # 3 iterações
            memory_cost=65536,    # 64 MB de memória
            parallelism=4,        # 4 threads
            hash_len=32,          # 32 bytes de saída
            type=low_level.Type.ID
            )
    
    #Formatação da chave de 32 bytes para 44 bytes, adicionando bytes seguros, que é o padrão do Fernet
    chave_KEK = base64.urlsafe_b64encode(hash_bruto)
    return chave_KEK

#Utiliza uma KEK empacotada para cifrar a DEK e retorna o slot cifrado 👌
def lock_dek(kek_empacotada:Fernet, dek:bytes) ->bytes:
    slot_cifrado = kek_empacotada.encrypt(dek)
    return slot_cifrado

#Utiliza uma KEK empacotada pelo Fernet para decrifar a DEK no slot dado, retornando a DEK em bytes ou None 👌
def unlock_dek(kek_empacotada:Fernet, slot_cifrado:bytes) -> bytes | None:
    try:
        dek_desencriptada = kek_empacotada.decrypt(slot_cifrado)
        #Retorna os bytes da DEK
        return dek_desencriptada
    except InvalidToken:
        #Retorna nada se a decifração for incorreta
        return None

#Geração do arquivo vault.enc, retornando sucesso ou falha 👌
def geracao_vault(salt1:bytes, salt2:bytes, slot1:bytes, slot2:bytes, payload:bytes) ->str:
    #Verificação do tamanho dos componentes
    if len(salt1) != 16:
        raise ValueError(f"Salt 1 deve ter 16 bytes (recebido: {len(salt1)}).")
    if len(salt2) != 16:
        raise ValueError(f"Salt 2 deve ter 16 bytes (recebido: {len(salt2)}).")
    if len(slot1) != 140:
        raise ValueError(f"Slot 1 deve ter 140 bytes (recebido: {len(slot1)}).")
    if len(slot2) != 140:
        raise ValueError(f"Slot 2 deve ter 140 bytes (recebido: {len(slot2)}).")

    #Caminho do arquivo a ser criado
    caminho = Path("vault.enc")

    #Junção do todo
    arquivo = salt1+salt2+slot1+slot2 + payload

    #Cria um arquivo no caminho dado
    caminho.write_bytes(arquivo)

    return "\'vault.enc\'"

#Fatiamento do arquivo vault.enc, retornando salt1, salt2, slot1, slot2 e payload, todos em bytes 👌
def slice_vault(caminho:Path) -> tuple[bytes, bytes, bytes, bytes, bytes]:
    #Leitura do arquivo e verificação do tamanho mínimo
    arquivo = caminho.read_bytes()

    # "=<" garante que um arquivo vazia também seja dado como corrompido
    if len(arquivo) <= 312:
         raise ValueError("Arquivo Corrompido!!!: Tamanho mínimo de cabeçalho não atingido.")

    salt1 = arquivo[0:16]
    salt2 = arquivo[16:32]
    slot1 = arquivo[32:172]
    slot2 = arquivo[172:312]
    payload = arquivo[312:]

    return salt1, salt2, slot1, slot2, payload

#Geração da Senha-Mestre e seus requisitos, retornando seu valor em str 👌
def senha_mestre()->str:
    while True:
        #Limpa a tela, verificando o SO para usar o comando correto
        os.system("cls" if os.name == "nt" else "clear")

        print('=== GERAÇÃO DA SENHA-MESTRE ===\n')
        print("IMPORTANTE: Sua Senha Mestre criptografa todo o cofre e nunca é armazenada.\nGuarde-a bem: sem ela (ou sua Chave de Recuperação), seus dados são irrecuperáveis.\n")
    
        #REQUISITOS SENHA METRE
        print('==> REQUISITOS:')
        print("1. Passphrase - 4 palavras separadas por espaço;")
        print("2. Caracteres - 16 caracteres no mínimo (sem contar os espaços);")
        print("3. Palavras   - Mínimo de 3 letras por palavra;")
        print("4. Repetição  - Não se deve repetir nenhuma palavra.\n")

        #Evitar a captura da senha por tela ou olhando por fora
        print("Vale lembrar que a senha digitada não aparecerá no terminal 😉.")
        sm1 = getpass("Defina a Senha Mestre:")
        sm2 = getpass("Confirme a Senha Mestre: ")

        #Limpeza de borda das senhas
        sm1 = sm1.strip()
        sm2 = sm2.strip()

        #Verificação das senhas
        if sm1 != sm2:
            print("Erro: As senhas fornecidas não coincidem. Tente novamente.\n")
            input("Presione qualquer tecla para prosseguir...")
            continue

        #Verifição R1
        palavras = sm1.split()
        if len(palavras) != 4:
            print("Erro: A senha não possui 4 palavras. Tente novamente.\n")
            input("Presione qualquer tecla para prosseguir...")
            continue

        #Verificação R2:
        if len(sm1.replace(" ","")) < 16:
            print("Erro: A senha mestre deve conter no mínimo 16 caracteres.\n")
            input("Presione qualquer tecla para prosseguir...")
            continue

        #Verificação R3
        palavras_validas = 0
        for palavra in palavras:
            qnt_letras = 0
            for letra in palavra:
                if letra.isalpha():
                    qnt_letras += 1
            if qnt_letras >= 3:
                palavras_validas += 1   
        if palavras_validas != 4:
            print("Erro: Não há 3 letras em cada palavra. Tente novamente.\n")
            input("Presione qualquer tecla para prosseguir...")
            continue

        #Verificação R4
        #A transformar uma lista em conjunto elimina-se a repetição, podendo comparar os tamahos
        if len(palavras) != len(set(palavras)):
            print("Erro: Há repetição de palavras. Tente novamente.\n")
            input("Presione qualquer tecla para prosseguir...")
            continue

        #Verificação de senha já vazada ou em uso
        vazamentos = checar_vazamento(sm1)
        if vazamentos > 0:
            print("Senha já vazada na internet. Tente novamente.\n")
            input("Presione qualquer tecla para prosseguir...")
            continue

        return sm1

#Checa se a a senha usada ja foi vazada ou não pelo site Have I Been Pwned, retornando a quantidade de senhas iguais 👌
def checar_vazamento(senha: str) -> int:
    #Transforma a frase em bytes para ser transformada em hash com o SHA-1 (algoritmo de criptografia, dados em Hexadecimal{40 caracteres - hexdigest()})
    sha1 = hashlib.sha1(senha.encode("utf-8")).hexdigest().upper()
    #Divisão do hash para envio e comparação de vazamentos depois
    prefixo, sufixo = sha1[:5], sha1[5:]

    #Eviando a requisição (url) com os 5 primeiros dígitos para o Have I Been Pwned
    url = f"https://api.pwnedpasswords.com/range/{prefixo}"
    #Identificação do programa para a API, evitar ser confundido com um robô malicioso
    requisicao = urllib.request.Request(url, headers={"User-Agent": "Checagem_Vazamento_PMG"})

    #Estabelece conexão e espera até 5 seg para resultar caso não tenha internet ou outro problema. Utilizado o with pois ele já abre e fecha a requisição.
    print(f"VERIFICANDO VAZAMENTOS...")
    with urllib.request.urlopen(requisicao, timeout=5) as resposta:
        #read() = lê a resposta em bytes, decode() = transforma os bytes em str e o splitlines() = cada linha vira um item na lista, semelhante a "resposta.replace(\n, " ")\nresposta.split()"
        linhas = resposta.read().decode("utf-8").splitlines()   #Lista com todos os Hash que tem início igual ao do texto dado
        #print(linhas)

    #Comparando os Hashs
    repeticao = 0
    for linha in linhas:
        #Separando a parte do hash da quantidade
        hash_sufixo, quantidade = linha.split(":")
        if hash_sufixo == sufixo:
            repeticao += int(quantidade)  # Retorna quantas vezes já apareceu em vazamentos
    return repeticao  # Nenhuma ocorrência encontrada

#Geração de credenciais, tanto a DEK quanto a Chave de recuperação 👌
def credentials() -> tuple[bytes, str]:
    #Geração DEK, chave para ser usada para decriptar o conteúdo
    dek = Fernet.generate_key()

    #Geração da Chave de Recuperação
    lista_rec = []
    for _ in range (4):
        lista_rec.append(os.urandom(2).hex().upper()) #Separar em partes sua formação para evitar quebra se descobrir a "lógica". 2 Bytes(16 bits) -> 4 Hexadecimal (4bits*4)

    chave_recuperacao = " ".join(lista_rec)
    return dek, chave_recuperacao

#Geração dos salts, retornando em bytes 👌
def geracao_salts() -> tuple[bytes, bytes]:

    #Bytes aleatórios da memória ou ruídos
    salt1 = os.urandom(16)
    salt2 = os.urandom(16)

    return salt1, salt2

#Valida a conexão e se os códigos coincidem baseado na seed e no controlador totp dado, retornando devolutivas👌
def validacao_totp(totp_seed:str) ->str:
    totp = pyotp.TOTP(totp_seed) #Controlador do totp com a seed dada
    while True:
        try:
            codigo_totp = input("Digite o código exibido no aplicativo:\n")
            if totp.verify(codigo_totp,valid_window=1): #Checa se os códigos coindidem numa janela de tempo de 30 seg, algoritmo TOTP
                return "Autenticação validada"
            print("\nCódigo inválido ou expirado.")
        except ValueError:
            print("\nCódigo inválido ou expirado.")

#Emparelhamento dos dispoisitivos e suas configurações, retorna a validação e a seed👌
def totp_qrcode(usuario: str="usuario@PMG") -> tuple[str,int]: #Usuário padrão definido antes
    totp_seed = pyotp.random_base32() #Criação da semente padrão que será usada na 2F, base 32 de codificação
    totp = pyotp.TOTP(totp_seed) #Controlador na memória com o TOTP

    #Geração da URI para acionamento do app no celular via qr_code
    uri = totp.provisioning_uri(name=usuario, issuer_name="PMG_Vault") #Montagem do link
    qrcode_totp = qrcode.make(uri)
    qrcode_totp.save(Path("QR_CODE.png"))

    print(f"QR Code gerado com sucesso em {Path("QR_CODE.png")}. Favor fazer sua digitalização pelo aplicativo.") #Resposta ao usuário

    #Validação e sincronização
    print(validacao_totp(totp_seed))
    
    #Exclusão do qr code para evitar revalidações ou reconexões
    Path("QR_CODE.png").unlink(missing_ok=True) #Evita travamentos caso o qr code seja excluído

    #Intervalo de tempo para solicitação da verificação
    while True:
        print("\nCom que freqência deseja ser solicitado a Autenticação de 2 Fatores (QR Code)?")
        try:
            intervalo_tempo = int(input("Digite um intervalo entre 0 e 72 horas(somente números): "))

            if isinstance(intervalo_tempo,int) and (intervalo_tempo>=0) and (intervalo_tempo<= 72):#Verificação da tipologia e intervalo de números da variável
                print(f"Intervalo de tempo definido para {intervalo_tempo} horas.")
                break
            print("Intervalo de tempo inválido. Tente Novamente")
        except ValueError:
            print("Intervalo de tempo inválido. Tente Novamente")
    
    return totp_seed, intervalo_tempo

#Geração de senha de forma segura👌
def gerar_senha(tamanho: int = 12) -> str:
    if tamanho < 10:
        raise ValueError("A senha deve ter no mínimo 10 caracteres.")

    #Definição dos parâmetros para a senha
    maiusculas = string.ascii_uppercase  # A-Z
    minusculas = string.ascii_lowercase  # a-z
    numeros = string.digits              # 0-9
    especiais = string.punctuation       # !@#$%&*...

    #Obrigatoriedade de ao menos 1 tipo de cada
    senha = [
        secrets.choice(maiusculas), #Escolhendo aleatóriamente algum elemento
        secrets.choice(minusculas),
        secrets.choice(numeros),
        secrets.choice(especiais),
    ]

    #Criação de 4 caracteres por vez
    todos = maiusculas + minusculas + numeros + especiais
    for _ in range(tamanho - 4):
        senha.append(secrets.choice(todos))

    #Randomiza a ordem dos primeiros caracteres
    secrets.SystemRandom().shuffle(senha)

    #Junta a lista senha em uma string só
    return "".join(senha)

#Adição de senha ao payload com relacao, senha e tempo, resultando em uma lista 👌
def adicao_senha()->list:
    relacao = input("Digite a relação da senha: ")
    while True:
        metodo = input ("\nDeseja criar sua própria senha?\n\"1\" - SIM\n\"0\" - NÃO\n-> ")
        match metodo:
            case "1":
                senha = input ("Digite sua senha: ")
                if checar_vazamento(senha) > 0:
                    print("\nSenha vulnerável. Tente novamente.") 
                    continue
                break

            case "0":
                try:
                    tamanho = int(input("De qual tamanho deseja a criar (somente números): "))
                    print("Criando sua senha...")
                    senha = gerar_senha(tamanho)
                except ValueError as erro:
                    print(f"Entrada inválida: {erro}. Tente novamente.")
                    continue
                print(f"Senha criada: {senha}")
                input("\nPressione \"Enter\" para prosseguir...")
                break
            case _:
                print("Valor inválido. Tente novamente")
    criacao = datetime.now(timezone.utc).isoformat()
    dados_senha = [relacao, senha, criacao]
    return dados_senha

                
