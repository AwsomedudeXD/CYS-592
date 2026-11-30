// Server.java
// The central relay server. It waits for two users to connect and then
// passes every line from one user to the other. It will reject additional users
//
// The server is NOT a trusted authority. Server host never gets the encryption keys, so it can only
// see scrambled data.
//
// Run: java Server 5000

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.net.ServerSocket;
import java.net.Socket;

public class Server {

    public static void main(String[] args) throws IOException {
        int port = (args.length > 0) ? Integer.parseInt(args[0]) : 5000;
        ServerSocket serverSocket = new ServerSocket(port);
        System.out.println("Server listening on port " + port + ", waiting for 2 users...");

        // Accept the two users. Each one sends "NAME|theirName" first.
        Socket[] sockets = new Socket[2];
        BufferedReader[] readers = new BufferedReader[2];
        PrintWriter[] writers = new PrintWriter[2];
        String[] names = new String[2];

        for (int i = 0; i < 2; i++) {
            sockets[i] = serverSocket.accept();
            readers[i] = new BufferedReader(new InputStreamReader(sockets[i].getInputStream()));
            writers[i] = new PrintWriter(sockets[i].getOutputStream(), true); // true = auto flush

            String first = readers[i].readLine();
            if (first == null || !first.startsWith("NAME|")) {
                System.out.println("Bad first message, closing connection");
                sockets[i].close();
                i--; // try this slot again
                continue;
            }
            names[i] = first.substring(5);
            System.out.println(names[i] + " connected from " + sockets[i].getInetAddress());
            writers[i].println("WAIT|Connected. Waiting for the other user...");
        }

        // Only two users are allowed, so stop accepting new connections.
        serverSocket.close();

        // Tell each user who the other one is. This starts the key exchange.
        writers[0].println("PEER|" + names[1]);
        writers[1].println("PEER|" + names[0]);

        // One thread forwards user 0 -> user 1, another forwards user 1 -> user 0.
        Thread t1 = new Thread(new Forwarder(names[0], readers[0], writers[1]));
        Thread t2 = new Thread(new Forwarder(names[1], readers[1], writers[0]));
        t1.start();
        t2.start();
    }

    // Reads lines from one user and sends them to the other user.
    static class Forwarder implements Runnable {
        private String fromName;
        private BufferedReader from;
        private PrintWriter to;

        Forwarder(String fromName, BufferedReader from, PrintWriter to) {
            this.fromName = fromName;
            this.from = from;
            this.to = to;
        }

        public void run() {
            try {
                String line;
                while ((line = from.readLine()) != null) {
                    // Log only the message type and size. The content is encrypted
                    // anyway, and printing it would show nothing useful.
                    String type = line.split("\\|")[0];
                    System.out.println("Relaying " + type + " from " + fromName + " (" + line.length() + " chars)");
                    to.println(line);
                }
            } catch (IOException e) {
                // the user disconnected
            }
            System.out.println(fromName + " disconnected");
            to.println("BYE|" + fromName + " left the chat");
            System.exit(0);
        }
    }
}
