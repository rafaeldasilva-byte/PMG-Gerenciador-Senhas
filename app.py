#Rafael Henrique Carvalho da Silva
#25/11/2026
#Arquivo Main do PMG

#IMPORTAÇÃO DE BIBLIOTECA
import lib as l
from cryptography.fernet import Fernet, InvalidToken #Cifra criptográfica AES-128 em modo CBC (algoritmo de criptografia simétrica AES, encadeamento de blocos de cifra)
#HMAC (Hash-based Message Authentication Code), SHA-256 (Secure Hash Algorithm 256-bit
from pathlib import Path
from datetime import datetime, timezone, timedelta
import json
from getpass import getpass
import os
import sys

#BLOCO A

#FLUXO INICIAL
def fluxo_inicial():
    print("=== PRIMEIRO ACESSO DETECTADO — CONFIGURAÇÃO DO COFRE ===")
    print("Arquivo de cofre não localizado. Redirecionando para a inicialização do sistema.\n")
    input("Pressione Enter para iniciar a configuração...")
    #Geração senha-mestre
    senha_mestre = l.senha_mestre()

    #Credenciais
    dek, chave_recuperacao = l.credentials()
    print(f"Chave de recuperação: {chave_recuperacao}\n")

    #Geração dos salts
    salt_1, salt_2 = l.geracao_salts()

    #Geração das KEKS já "empacotadas"
    kek_1 = Fernet(l.str_KEK(senha_mestre,salt_1))
    kek_2 = Fernet(l.str_KEK(chave_recuperacao, salt_2))

    #Geração dos slots
    slot_1 = l.lock_dek(kek_1, dek)
    slot_2 = l.lock_dek(kek_2, dek)

    #Validação e autenticação do 2º Fator
    usuario = input("Digite um nome de usuário para o 2º fator: ")

    #Semente do totp e tempo para verificaçaõ
    totp_seed, intervalo_tempo = l.totp_qrcode(usuario+"@PMG")

    #Geração do Payload cabeçalho
    estrutura_dados = {
        "totp_seed": totp_seed,
        "totp_intervalo_tempo": intervalo_tempo,
        "ultimo_totp": datetime.now(timezone.utc).isoformat(), #"timezone.utc", evita caso o fuso seja distinto, "isoformat()" converte de datetime -> str (formato padrão)
        "registro": []
    }

    #Converte o dicionário em json e depois em bytes, "ensure_ascii" garante que acentos sejam aceito
    json_bytes = json.dumps(estrutura_dados, ensure_ascii=False).encode("utf-8")

    #Cifrando o arquivo e encriptando com o Fernet utilizando a dek
    payload = Fernet(dek).encrypt(json_bytes)

    #Geração do arquivo VAULT.ENC
    print(f"Arquivo {l.geracao_vault(salt_1,salt_2,slot_1,slot_2,payload)} criado com sucesso!")


#BLOCO B

#FLUXO AUTENTICAÇÃO
def fluxo_autenticacao() ->tuple[bytes,bytes]:
    caminho_vault = Path("vault.enc")

    #Fatiamento do arquivo
    salt_1, salt_2, slot_1, slot_2, payload = l.slice_vault(caminho_vault)

    #5 tentativas para acertar a senha
    n=5
    for _ in range (5):
        tentativa = f"Tentativas restantes: {n}"
        print(tentativa,"\n")

        #Entrada Senha-Mestre
        entrada_senha = getpass("Digite a senha-mestre ou \"0\" para \'esqueci minha senha\': ").strip()

        #Entrada Chave recuperação 
        if entrada_senha == "0":
            recuperacao = True
            entrada_senha= getpass("Digite a chave de recuperação: ").strip().upper()
            #Formação da KEK 2
            kek_tentativa = Fernet(l.str_KEK(entrada_senha, salt_2))
            slot_tentativa  = slot_2
        
        #Formação da KEK 1
        else:
            recuperacao = False
            kek_tentativa = Fernet(l.str_KEK(entrada_senha, salt_1))
            slot_tentativa  = slot_1

        #Tentativa de decriptar o slot, retornando o DEK
        dek_tentativa = l.unlock_dek(kek_tentativa, slot_tentativa)
        if (dek_tentativa is not None):
            print("Senha correta, acessando arquivo...")
            if recuperacao:
                payload = fluxo_senha_nova(dek_tentativa, payload)
            return dek_tentativa, payload
        else:
            print("Senha incorreta, próxima tentativa")

        n -= 1
    print("Número de tentativas máxima atingida. Saindo do programa.")
    
def fluxo_senha_nova(dek:bytes, payload:bytes) -> bytes:
    print("Chave de recuperação usada, autenticando usuário...")

    #Buscando a totp_seed para validação
    payload_decriptado = Fernet(dek).decrypt(payload)
    payload_json = json.loads(payload_decriptado)
    totp_seed = payload_json["totp_seed"]

    #Autenticaçao TOTP para validar o usuário
    print(l.validacao_totp(totp_seed))

    #Atualizando o estado do totp
    payload_json["ultimo_totp"] = datetime.now(timezone.utc).isoformat()
    json_bytes = json.dumps(payload_json, ensure_ascii=False).encode("utf-8")
    novo_payload = Fernet(dek).encrypt(json_bytes)

    #NOVOS PARÂMETROS

    #Nova senha
    nova_sm1 = l.senha_mestre()

    #Nova chave de recuperação
    nova_dek, nova_chave_recuperação = l.credentials()
    print(f"Nova chave de recuperação: {nova_chave_recuperação}\n")

    #Novos salts
    novo_salt_1, novo_salt_2 = l.geracao_salts()

    #Novas KEKs
    nova_kek_1 = Fernet(l.str_KEK(nova_sm1, novo_salt_1))
    nova_kek_2 = Fernet(l.str_KEK(nova_chave_recuperação, novo_salt_2))

    #Cifrando a DEK nos novos slots
    novo_slot_1 = l.lock_dek(nova_kek_1, dek)
    novo_slot_2 = l.lock_dek(nova_kek_2, dek)

    #Sobrescrevendo o arquivo 
    print(f"Arquivo {l.geracao_vault(novo_salt_1,novo_salt_2,novo_slot_1,novo_slot_2,novo_payload)} atualizado com sucesso!")
    return novo_payload
    
def descriptografar_arquivo(dek:bytes, payload:bytes) ->dict:
    payload_descriptografado = Fernet(dek).decrypt(payload)
    dados_cofre = json.loads(payload_descriptografado.decode("utf-8"))

    #VALIDANDO TEMPO TOTP

    #Conversão e formatação das horas para o formato datetime
    ultimo_totp = datetime.fromisoformat(dados_cofre["ultimo_totp"])
    hora_agora = datetime.now(timezone.utc)

    #Diferença de tempo
    diferenca = hora_agora - ultimo_totp
    if diferenca >= timedelta(hours=(dados_cofre["totp_intervalo_tempo"])):
        print("Prazo da 2ª verificação expirado.")
        print(l.validacao_totp(dados_cofre["totp_seed"]))
        
        dados_cofre["ultimo_totp"] = datetime.now(timezone.utc).isoformat()
        salt_1, salt_2, slot_1, slot_2, _ = l.slice_vault(Path("vault.enc"))
        json_bytes = json.dumps(dados_cofre, ensure_ascii=False).encode("utf-8")
        novo_payload = Fernet(dek).encrypt(json_bytes)
        l.geracao_vault(salt_1, salt_2, slot_1, slot_2, novo_payload)


    return dados_cofre

#BLOCO C

#Exibição do cofre e opções
def exibir_payload(dados:dict, dek:bytes):
    input("Pressione enter para continuar...")

    while True:
        os.system("cls" if os.name == "nt" else "clear")
        senhas = dados["registro"]
        print("=== SENHAS ===")
        print(json.dumps(senhas, indent=4, ensure_ascii=False))

        adicao = input("Deseja adicionar uma senha nova?\n  \"1\"   - SIM\n\"Enter\" - SAIR\n-> ")
        match adicao:
            case "1":
                dados_senha = l.adicao_senha()
                print("Adicionando ao arquivo...")

                senhas.append(dados_senha)  # Insere o novo registro na lista dentro de dados["registro"]
                salt_1, salt_2, slot_1, slot_2, _ = l.slice_vault(Path("vault.enc"))  # Mantém o cabeçalho atual
                json_bytes = json.dumps(dados, ensure_ascii=False).encode("utf-8")
                novo_payload = Fernet(dek).encrypt(json_bytes)  # Re-cifra o cofre atualizado com a DEK
                l.geracao_vault(salt_1, salt_2, slot_1, slot_2, novo_payload)
                print("Senha salva com sucesso!")
                input("Pressione enter para continuar...")

            case "":
                print("Saindo do programa...")
                input("Pressione enter para continuar...")
                os.system("cls" if os.name == "nt" else "clear")
                sys.exit()

            case _:    # Qualquer outra tecla avisa e volta ao menu sem fechar
                input("Opção inválida. Pressione Enter para tentar novamente...")

# Coloque a chamada no FINAL do arquivo main.py
if __name__ == "__main__":
    caminho = Path("vault.enc")
    if not caminho.exists():
        fluxo_inicial()
    else:
        print("Arquivo de cofre localizado. Redirecionando para fluxo de autenticação.")
        resultado = fluxo_autenticacao()
        if resultado is not None:  # Evita erro se esgotar as 5 tentativas
            dek, payload = resultado #define valores corretos para os retornos
            payload_real = descriptografar_arquivo(dek, payload)
            exibir_payload(payload_real, dek)


