import sqlite3
import hashlib
import getpass
import re
import os

class LoginSystem:
    def __init__(self, db_name="users.db"):
        """Inicializa o sistema de login e cria a base de dados"""
        self.db_name = db_name
        self.create_database()
    
    def create_database(self):
        """Cria a tabela de utilizadores se não existir"""
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        conn.commit()
        conn.close()
        print("Base de dados inicializada com sucesso!")
    
    def hash_password(self, password):
        """Cria um hash seguro da password"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def is_valid_email(self, email):
        """Validação: tem de conter @ e terminar em .com"""
        email = email.lower().strip()
        if not ('@' in email and email.endswith('.com')):
            return False
        # Verificação básica extra (pelo menos alguma coisa antes e depois do @)
        parts = email.split('@')
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return False
        domain_parts = parts[1].split('.')
        if len(domain_parts) < 2 or not domain_parts[-1]:
            return False
        return True
    
    def is_valid_username(self, username):
        """Valida o username com regras estritas"""
        username = username.strip()
        
        if len(username) < 3:
            return False, "O nome de utilizador deve ter pelo menos 3 caracteres."
        
        if not re.search(r'\d', username):
            return False, "O nome de utilizador deve conter pelo menos 1 número (0-9)."
        
        return True, "Username válido"
    
    def is_strong_password(self, password):
        """Verifica se a password cumpre os requisitos mínimos"""
        if len(password) < 10:
            return False, "A password deve ter pelo menos 10 caracteres."
        
        if not re.search(r'[a-z]', password):
            return False, "A password deve conter pelo menos 1 letra minúscula."
        
        if not re.search(r'[A-Z]', password):
            return False, "A password deve conter pelo menos 1 letra maiúscula."
        
        if not re.search(r'\d', password):
            return False, "A password deve conter pelo menos 1 número."
        
        if not re.search(r'[@$!%*?& #+=\-_]', password):
            return False, "A password deve conter pelo menos 1 caractere especial (@ $ ! % * ? & # + = - _)"
        
        return True, "Password válida"
    
    def register_user(self, username, email, password):
        """Regista um novo utilizador"""
        try:
            # Validações antes de tentar inserir
            if not username or not email or not password:
                return False, "Todos os campos são obrigatórios!"
            
            valid_user, msg_user = self.is_valid_username(username)
            if not valid_user:
                return False, msg_user
            
            if not self.is_valid_email(email):
                return False, "Email inválido! Deve conter @ e terminar em .com\nExemplo: utilizador@exemplo.com"
            
            is_strong, msg_pass = self.is_strong_password(password)
            if not is_strong:
                return False, msg_pass
            
            conn = sqlite3.connect(self.db_name)
            cursor = conn.cursor()
            
            password_hash = self.hash_password(password)
            
            cursor.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, password_hash)
            )
            
            conn.commit()
            conn.close()
            return True, "Utilizador registado com sucesso!"
        
        except sqlite3.IntegrityError as e:
            if "username" in str(e):
                return False, "Erro: Este nome de utilizador já existe!"
            if "email" in str(e):
                return False, "Erro: Este email já está registado!"
            return False, "Erro de integridade na base de dados."
        
        except Exception as e:
            return False, f"Erro ao registar utilizador: {str(e)}"
    
    def login_user(self, username, password):
        """Verifica as credenciais de login"""
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        password_hash = self.hash_password(password)
        
        cursor.execute(
            "SELECT * FROM users WHERE username = ? AND password_hash = ?",
            (username, password_hash)
        )
        
        user = cursor.fetchone()
        conn.close()
        
        if user:
            return True, f"Login bem-sucedido! Bem-vindo, {username}!"
        else:
            return False, "Nome de utilizador ou password incorretos!"
    
    def list_users(self):
        """Lista todos os utilizadores registados"""
        conn = sqlite3.connect(self.db_name)
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, username, email, created_at FROM users")
        users = cursor.fetchall()
        conn.close()
        
        return users


def main():
    system = LoginSystem()
    
    while True:
        print("\n" + "="*60)
        print("       SISTEMA DE LOGIN - MENU PRINCIPAL")
        print("="*60)
        print("1. Registar novo utilizador")
        print("2. Fazer login")
        print("3. Listar utilizadores registados")
        print("4. Sair")
        print("="*60)
        
        choice = input("\nEscolha uma opção (1-4): ").strip()
        
        if choice == "1":
            print("\n--- REGISTO DE NOVO UTILIZADOR ---")
            print("Requisitos:")
            print("• Nome de utilizador:")
            print("  → Mínimo 3 caracteres")
            print("  → Obrigatoriamente pelo menos 1 número (0-9)")
            print("  Exemplos válidos: joao123, user99, ana2026, xpto25")
            print("  Exemplos inválidos: joao, a1, ab, abc, x9, 12")
            print("• Email: deve conter @ e terminar em .com")
            print("  Exemplo: maria.silva@gmail.com")
            print("• Password (mínimo 10 caracteres):")
            print("  → Pelo menos 1 letra minúscula")
            print("  → Pelo menos 1 letra maiúscula")
            print("  → Pelo menos 1 número")
            print("  → Pelo menos 1 caractere especial (@ $ ! % * ? & # + = - _)\n")
            
            username = input("Nome de utilizador: ").strip()
            email    = input("Email: ").strip()
            password = getpass.getpass("Password: ")
            confirm  = getpass.getpass("Confirme a password: ")
            
            if not username or not email:
                print("Erro: Nome de utilizador e email são obrigatórios!")
                continue
            
            if password != confirm:
                print("Erro: As passwords não coincidem!")
                continue
            
            success, message = system.register_user(username, email, password)
            print(f"\n{message}")
        
        elif choice == "2":
            print("\n--- LOGIN ---")
            username = input("Nome de utilizador: ").strip()
            password = getpass.getpass("Password: ")
            
            success, message = system.login_user(username, password)
            print(f"\n{message}")
            
            if success:
                print("\nAcesso concedido ao sistema!")
        
        elif choice == "3":
            print("\n--- UTILIZADORES REGISTADOS ---")
            users = system.list_users()
            
            if not users:
                print("Nenhum utilizador registado ainda.")
            else:
                print(f"\nTotal de utilizadores: {len(users)}\n")
                print(f"{'ID':<5} {'Username':<20} {'Email':<30} {'Data de Registo':<20}")
                print("-" * 80)
                for user in users:
                    print(f"{user[0]:<5} {user[1]:<20} {user[2]:<30} {user[3]:<20}")
        
        elif choice == "4":
            print("\nObrigado por usar o sistema. Até breve!")
            break
        
        else:
            print("\nOpção inválida! Escolha 1, 2, 3 ou 4.")


if __name__ == "__main__":
    main()