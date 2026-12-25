package kalkan.worker;

import java.io.OutputStream;
import java.io.PrintStream;

/** Process entry point. Protocol bytes exclusively own the original stdout. */
public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        Protocol protocol = new Protocol(System.in, System.out);
        System.setOut(new PrintStream(OutputStream.nullOutputStream()));
        // Keep provider types out of Main so JVM verification can reach the
        // protocol error handler even when the provider JAR is incomplete.
        Session session;
        try {
            session = Session.open(protocol, Boolean.parseBoolean(args[0]));
        } catch (RuntimeException | LinkageError e) {
            protocol.initializationFailed();
            return;
        }
        protocol.serve(session);
    }
}
