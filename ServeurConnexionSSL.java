import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.security.KeyStore;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Serveur de messagerie sécurisé SSL/TLS multi-clients sur port 12345.
 * 
 * Fonctionnalités :
 * - Authentification basique par pseudo unique,
 * - Gestion multi-clients via threads,
 * - Mise à jour dynamique de la liste utilisateurs et broadcast de messages,
 * - Utilisation d'SSLServerSocket pour sécuriser les communications,
 * - Les clients peuvent demander la déconnexion propre avec "LOGOUT".
 */
public class ServeurConnexionSSL {

    public static final int PORT = 12345;

    // Mot de passe du keystore (à adapter)
    private static final String KEYSTORE_PASSWORD = "123456";

    // Chemin relatif du keystore serveur (place-le dans le même dossier que ce fichier)
    private static final String KEYSTORE_PATH = "/home/SERVEUR/messagerie/serverkeystore.jks";


    // Map <Pseudo, HandlerClient> des clients connectés
    private static final Map<String, ClientHandler> clients = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        System.out.println("Serveur SSL démarré sur le port " + PORT + "...");

        try {
            // Chargement du keystore serveur
            KeyStore keyStore = KeyStore.getInstance("JKS");
            try (InputStream is = new FileInputStream(KEYSTORE_PATH)) {
                keyStore.load(is, KEYSTORE_PASSWORD.toCharArray());
            }

            // Initialisation du KeyManagerFactory avec le keystore
            KeyManagerFactory kmf = KeyManagerFactory.getInstance("SunX509");
            kmf.init(keyStore, KEYSTORE_PASSWORD.toCharArray());

            // Création et initialisation du contexte SSL
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(kmf.getKeyManagers(), null, null);

            // Création de SSLServerSocket à partir du contexte initialisé
            SSLServerSocketFactory ssf = sslContext.getServerSocketFactory();
            SSLServerSocket serverSocket = (SSLServerSocket) ssf.createServerSocket(PORT);

            System.out.println("En attente de connexions sécurisées...");

            // Boucle d'écoute des connexions entrantes
            while (true) {
                SSLSocket clientSocket = (SSLSocket) serverSocket.accept();
                System.out.println("Nouvelle connexion SSL : " + clientSocket.getInetAddress());

                // Création du thread gestionnaire du client
                ClientHandler handler = new ClientHandler(clientSocket);
                handler.start();
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * Diffuse à tous les clients la liste des utilisateurs connectés.
     */
    private static void broadcastUserList() {
        StringBuilder sb = new StringBuilder("USER_LIST ");
        for (String user : clients.keySet()) {
            sb.append(user).append(" ");
        }
        String liste = sb.toString().trim();

        for (ClientHandler client : clients.values()) {
            client.sendMessage(liste);
        }
    }

    /**
     * Diffuse un message à tous les clients sauf à l'expéditeur.
     * @param sender Pseudo de l'expéditeur
     * @param message Contenu du message
     */
    private static void broadcastMessage(String sender, String message) {
        for (ClientHandler client : clients.values()) {
            if (!client.getPseudo().equals(sender)) {
                client.sendMessage("MSG " + sender + " " + message);
            }
        }
    }

    /**
     * Classe interne : gestion d'un client connecté dans un thread.
     */
    private static class ClientHandler extends Thread {

        private final SSLSocket socket;
        private PrintWriter out;
        private BufferedReader in;
        private String pseudo;

        public ClientHandler(SSLSocket socket) {
            this.socket = socket;
        }

        public String getPseudo() {
            return pseudo;
        }

        /**
         * Envoie un message au client connecté.
         */
        public void sendMessage(String message) {
            out.println(message);
        }

        @Override
        public void run() {
            try {
                socket.setEnabledCipherSuites(socket.getSupportedCipherSuites());
                socket.startHandshake();

                // Création des flux d'entrée/sortie
                out = new PrintWriter(new OutputStreamWriter(socket.getOutputStream(), "UTF-8"), true);
                in = new BufferedReader(new InputStreamReader(socket.getInputStream(), "UTF-8"));

                // Phase d'authentification simple : demande et validation du pseudo
                while (true) {
                    out.println("SUBMITNAME"); // Demande le nom au client
                    pseudo = in.readLine();
                    if (pseudo == null) {
                        socket.close();
                        return;
                    }
                    pseudo = pseudo.trim();
                    if (pseudo.isEmpty()) {
                        continue; // Pas de pseudo vide
                    }
                    synchronized (clients) {
                        if (!clients.containsKey(pseudo)) {
                            clients.put(pseudo, this);
                            break; // Pseudo valide et unique, on poursuit
                        } else {
                            out.println("NAMEINUSE"); // Pseudo déjà pris
                        }
                    }
                }

                out.println("NAMEACCEPTED " + pseudo);
                System.out.println("Utilisateur connecté : " + pseudo);

                // Notification aux autres clients de la nouvelle connexion
                broadcastUserList();

                // Boucle de réception des messages du client
                String clientMessage;
                while ((clientMessage = in.readLine()) != null) {
                    clientMessage = clientMessage.trim();
                    if (clientMessage.equalsIgnoreCase("LOGOUT")) {
                        // Demande de déconnexion propre
                        break;
                    }
                    // Diffuse le message à tous les clients sauf expéditeur
                    broadcastMessage(pseudo, clientMessage);
                }

            } catch (IOException e) {
                System.err.println("Erreur client " + pseudo + " : " + e.getMessage());
            } finally {
                // Nettoyage à la déconnexion
                if (pseudo != null) {
                    System.out.println("Utilisateur déconnecté : " + pseudo);
                    clients.remove(pseudo);
                    broadcastUserList();
                }
                try {
                    socket.close();
                } catch (IOException ex) {
                    // Ignore
                }
            }
        }
    }
}
