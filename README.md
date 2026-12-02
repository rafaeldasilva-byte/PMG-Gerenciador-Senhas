# PMG — Password Manager Guard (Cofre de Senhas em Python)

## 1. Descrição do Projeto

* **Autor:** Rafael Henrique Carvalho da Silva
* **Disciplina:** Computação para Engenharia (CPE) — 2º Semestre de 2026

O **PMG (Password Manager Guard)** é um gerenciador de senhas local de linha de comando (CLI) projetado para resolver o problema do armazenamento seguro de credenciais sem depender de servidores externos ou bancos de dados em texto plano. 

### Principais Funcionalidades
* **Criptografia de Duplo Envelope (*Key Wrapping*):** Utiliza derivação de chaves resistente a força bruta (**Argon2id**) para proteger uma chave mestra de dados (**DEK**) por meio de dois compartimentos independentes (*Slots*): um vinculado à **Senha Mestre** (*passphrase* de 4 palavras) e outro a uma **Chave de Recuperação** hexadecimal.
* **Autenticação Multifator (2FA / TOTP):** Gera uma semente Base32 e um QR Code temporário para pareamento com aplicativos autenticadores (Google Authenticator, Authy, Microsoft Authenticator, etc.), com janela de confiança configurável de `0` a `72` horas.
* **Verificação de Vazamentos (*Have I Been Pwned*):** Consulta a API pública HIBP utilizando o modelo *k-Anonymity* (enviando apenas os 5 primeiros caracteres do hash SHA-1) para impedir o cadastro de senhas comprometidas.
* **Gerador de Senhas Seguras:** Cria senhas aleatórias de no mínimo 10 caracteres utilizando entropia criptográfica (`secrets`), garantindo letras maiúsculas, minúsculas, números e símbolos especiais.
* **Modo de Recuperação:** Permite redefinir a Senha Mestre e rotacionar os *salts* e a Chave de Recuperação mediante validação do segundo fator (TOTP), mantendo o cofre de senhas intacto.

### Fluxo de Entrada, Processamento e Saída
* **Entradas:** Senha Mestre (*passphrase*), Chave de Recuperação (em caso de esquecimento), códigos temporários de 6 dígitos (TOTP) e dados das credenciais a serem cadastradas (relação/serviço e senha).
* **Processamento:** Fatiamento binário do arquivo cifrado (`312` bytes de cabeçalho + *payload*), derivação de chaves via Argon2id, descriptografia simétrica autenticada (AES-128 / Fernet) exclusivamente na memória RAM, validação temporal em UTC e serialização JSON.
* **Saídas:** Arquivo binário criptografado `vault.enc`, imagem temporária `QR_CODE.png` (excluída automaticamente após o pareamento) e exibição formatada no terminal dos registros descriptografados.

---

## 2. Requisitos de Instalação e Estrutura

* **Linguagem:** Python `3.12` (compatível com Python `3.10+`)
* **Ferramentas Externas:** Git (para clonagem) e um aplicativo autenticador TOTP instalado no smartphone (ex.: Google Authenticator, Authy).
* **Sistemas Operacionais Testados:** Linux (Ubuntu / Linux Mint) e Windows 10/11.
* **Bibliotecas Externas (`requirements.txt`):** `argon2-cffi`, `cryptography`, `pyotp`, `qrcode` e `pillow` (módulos nativos como `os`, `json`, `secrets`, `hashlib`, `pathlib`, `getpass` e `datetime` fazem parte da biblioteca padrão do Python e não exigem instalação).

### Estrutura do Repositório
```text
PMG/
├── app.py              # Arquivo principal (orquestração dos fluxos de inicialização, login, 2FA e menu)
├── lib.py              # Módulo auxiliar com funções criptográficas, validações, TOTP e manipulação binária
├── requirements.txt    # Dependências externas com as versões testadas
├── README.md           # Documentação do projeto
└── .gitignore          # Regras para ignorar ambientes virtuais, caches e o arquivo vault.enc
```

---

## 3. Clonagem do Repositório

Abra o terminal e execute os comandos abaixo (substitua `USUARIO` e `REPOSITORIO` pelo endereço exato do seu repositório no GitHub):

```bash
git clone https://github.com/rafaeldasilva-byte/PMG-Gerenciador-Senhas.git
cd PMG-Gerenciador-Senhas
```

---

## 4. Instalação das Dependências

Recomenda-se criar e ativar um ambiente virtual isolado (`.venv`) antes de instalar as bibliotecas listadas no `requirements.txt`.

### No Linux ou macOS (Terminal Bash/Zsh)
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### No Windows (Prompt de Comando — CMD)
```cmd
py -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
```

---

## 5. Execução e Exemplo de Uso

Com o ambiente virtual ativado, inicie o programa executando o arquivo `app.py`:

* **Linux / macOS:**
  ```bash
  python3 app.py
  ```
* **Windows:**
  ```cmd
  python app.py
  ```

### Exemplo de Uso (Primeiro Acesso e Cadastro)
1. **Inicialização:** Ao detectar que `vault.enc` não existe, o sistema solicita uma *passphrase* de 4 palavras (mínimo de 16 caracteres sem contar espaços e sem palavras repetidas) e verifica se ela não consta em vazamentos públicos.
2. **Chave de Recuperação e 2FA:** O programa exibe a Chave de Recuperação (formato `XXXX XXXX XXXX XXXX`), gera o arquivo `QR_CODE.png` na pasta do projeto, aguarda a leitura pelo aplicativo autenticador e valida o código de 6 dígitos (apagando o `QR_CODE.png` logo em seguida). Por fim, solicita o intervalo de confiança do 2FA (`0` a `72` horas).
3. **Acesso e Painel de Senhas:** Nas execuções seguintes, após validar a Senha Mestre (ou acionar a recuperação digitando `0`), o painel exibe os registros salvos e permite adicionar novas credenciais:

```text
Arquivo de cofre localizado. Redirecionando para fluxo de autenticação.
Tentativas restantes: 5

Digite a senha-mestre ou "0" para 'esqueci minha senha':
Senha correta, acessando arquivo...

=== SENHAS ===
[
    [
        "GitHub",
        "k9#Lm2@pQ8xR",
        "2026-12-02T09:00:00+00:00"
    ]
]
Deseja adicionar uma senha nova?
"1" - SIM
"Enter" - SAIR
->
```

---

## 6. Arquivos e Configurações

* **Geração Automática do Cofre (`vault.enc`):** Não é necessário criar planilhas, bancos de dados ou arquivos de configuração prévios. O arquivo `vault.enc` é gerado automaticamente na pasta raiz ao concluir o primeiro acesso e atualizado a cada nova senha cadastrada ou troca de credenciais.
* **Arquivo Temporário (`QR_CODE.png`):** Criado apenas durante o pareamento inicial do segundo fator e removido automaticamente pelo próprio sistema após a confirmação do código TOTP.
* **Acesso à API Externa:** O sistema realiza consultas anônimas via HTTPS à API pública *Have I Been Pwned* (`api.pwnedpasswords.com`), não exigindo chaves de API ou variáveis de ambiente. É necessário apenas acesso à internet no momento do cadastro de senhas.

---

## 7. Registro de Verificação (Teste Limpo)

* **Ambiente Testado:** Linux (Ubuntu / Linux Mint — Terminal Bash)
* **Versão do Python:** Python 3.12
* **Procedimento Validado:** Clonagem em diretório isolado, criação de `.venv`, instalação via `requirements.txt`, inicialização do `vault.enc`, pareamento TOTP via `QR_CODE.png`, autenticação com Senha Mestre, cadastro de registro e reabertura do cofre.