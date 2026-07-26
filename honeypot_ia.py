import socket
import threading
import os
import sys
import paramiko
from groq import Groq

# Charger la clé RSA générée localement (server.key)
HOST_KEY = paramiko.RSAKey(filename='server.key')

# Configuration de l'API Groq
GROQ_API_KEY = os.getenv("GROQ_API_KEY")
client = Groq(api_key=GROQ_API_KEY) if GROQ_API_KEY else None

def analyser_attaquant_avec_ia(ip_attaquant, username, password, commandes):
    """Envoie la session de l'attaquant à Groq Llama 3.1 pour analyse."""
    if not client:
        print("[!] Clé GROQ_API_KEY non trouvée. Analyse IA ignorée.")
        return

    prompt = f"""
    En tant qu'Analyste Cyber / Threat Hunter dans un SOC, analyse cette session enregistrée par notre Honeypot SSH.

    DÉTAILS DE LA SESSION :
    - IP Attaquant : {ip_attaquant}
    - Identifiants tentés : Username = '{username}', Password = '{password}'
    - Commandes exécutées par l'attaquant :
    {commandes}

    Fournis un rapport d'analyse court comprenant :
    1. 🎯 Profil de l'attaquant (Script Kiddie, Bot automatisé, Attaquant ciblé).
    2. 🔍 Intention & Objectif (Reconnaissance, Téléchargement de Malware, Escalade de privilèges, etc.).
    3. ⚠️ Niveau de menace (Faible / Moyen / Élevé / Critique).
    4. 🛡️ Recommandation d'action rapide pour le SOC (ex: Bloquer l'IP, surveiller le sous-réseau).
    """

    print("\n[🤖 IA GROQ] Analyse de la session en cours...")
    try:
        response = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="llama-3.1-8b-instant",
        )
        print("\n" + "="*50)
        print("RAPPORT D'ANALYSE DE MENACE HONEYPOT")
        print("="*50)
        print(response.choices[0].message.content)
        print("="*50 + "\n")
    except Exception as e:
        print(f"[!] Erreur lors de l'appel à l'API Groq : {e}")


class Server(paramiko.ServerInterface):
    def __init__(self, client_address):
        self.client_address = client_address
        self.username = ""
        self.password = ""

    def check_channel_request(self, kind, chanid):
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        self.username = username
        self.password = password
        print(f"[🚨 HONEYPOT] Tentative de connexion de {self.client_address[0]} avec User: '{username}' | Pass: '{password}'")
        # On accepte tous les mots de passe pour piéger l'attaquant
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_shell_request(self, channel):
        return True

    def check_channel_pty_request(self, channel, term, modes, height, width, pixelwidth, pixelheight):
        return True


def handle_connection(client_soc, client_addr):
    transport = paramiko.Transport(client_soc)
    transport.add_server_key(HOST_KEY)
    server = Server(client_addr)

    try:
        transport.start_server(server=server)
    except paramiko.SSHException:
        print("[!] Échec de la négociation SSH.")
        return

    chan = transport.accept(20)
    if chan is None:
        print("[!] Aucun canal ouvert par le client.")
        return

    chan.send("Welcome to Ubuntu 22.04 LTS (GNU/Linux 5.15.0-88-generic x86_64)\r\n\r\n")
    
    commandes_capturees = []
    buffer = ""

    # Faux shell interactif
    chan.send("user@ubuntu:~$ ")
    
    while True:
        try:
            char = chan.recv(1024).decode('utf-8', errors='ignore')
            if not char:
                break

            for c in char:
                if c in ['\r', '\n']:
                    chan.send('\r\n')
                    cmd = buffer.strip()
                    if cmd:
                        commandes_capturees.append(cmd)
                        print(f"[📜 COMMAND CAPTURED] {client_addr[0]} > {cmd}")
                        
                        if cmd.lower() in ["exit", "quit"]:
                            chan.send("Bye!\r\n")
                            chan.close()
                            break
                        
                        # Réponse factice
                        chan.send(f"bash: {cmd}: command not found\r\n")
                    
                    buffer = ""
                    if not chan.closed:
                        chan.send("user@ubuntu:~$ ")
                elif c in ['\x7f', '\x08']:  # Touche Effacer (Backspace)
                    if len(buffer) > 0:
                        buffer = buffer[:-1]
                        chan.send('\b \b')
                else:
                    buffer += c
                    chan.send(c)

            if chan.closed:
                break

        except Exception:
            break

    chan.close()
    transport.close()
    print(f"[🔒 HONEYPOT] Déconnexion de {client_addr[0]}.")

    # Envoi des données à l'IA s'il y a eu au moins une commande
    if commandes_capturees:
        analyser_attaquant_avec_ia(
            client_addr[0], 
            server.username, 
            server.password, 
            "\n".join(commandes_capturees)
        )


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('0.0.0.0', 2222))
    sock.listen(100)

    print("="*60)
    print("🍯 HONEYPOT SSH INTELLIGENT ACTIF (PORT 2222)")
    print("En attente de tentatives d'intrusion...")
    print("="*60)

    while True:
        client_soc, client_addr = sock.accept()
        t = threading.Thread(target=handle_connection, args=(client_soc, client_addr))
        t.start()

if __name__ == "__main__":
    main()
