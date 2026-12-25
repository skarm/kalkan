package kalkan.worker;

import static kalkan.worker.Arguments.utf8;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.util.Arrays;

/** Binary request framing, response limits and host callbacks; owns no cryptographic state. */
final class Protocol implements EvidenceFetcher {
    private final DataInputStream input;
    private final DataOutputStream output;
    // Framing errors must escape the operation exception mapping and end the session.
    private static final class CallbackError extends IOException {
        CallbackError() {
            super("Invalid network callback response");
        }
    }

    private int callbacks;
    private int maxOutput = 64 * 1024 * 1024;

    Protocol(InputStream input, OutputStream output) {
        this.input = new DataInputStream(new BufferedInputStream(input));
        this.output = new DataOutputStream(new BufferedOutputStream(output));
    }

    void setOutputLimit(int limit) throws Failure {
        if (limit <= 0) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Output limit must be positive");
        }
        maxOutput = limit;
    }

    void serve(Session session) throws IOException {
        while (true) {
            int opcode;
            try {
                opcode = input.readInt();
            } catch (EOFException eof) {
                return;
            }

            byte[][] request;
            try {
                request = readRequest(input);
            } catch (EOFException eof) {
                return;
            } catch (Failure e) {
                writeFailure(e.status, e.getMessage());
                return; // Invalid framing cannot be safely resynchronized.
            }

            executeRequest(session, opcode, request);
        }
    }

    private void executeRequest(Session session, int opcode, byte[][] request)
            throws IOException {
        try {
            callbacks = 0;
            session.beginOperation();
            byte[][] response = session.dispatch(opcode, request);
            if (opcode != Wire.Init.CODE) {
                checkOutputLimit(response);
            }
            writeResponse(output, Wire.SUCCESS, response);
        } catch (Failure e) {
            writeFailure(e.status, e.getMessage());
        } catch (CallbackError e) {
            throw e;
        } catch (CertificateExpiredException e) {
            writeFailure(Failure.CRYPTO_ERROR, "Certificate has expired");
        } catch (CertificateNotYetValidException e) {
            writeFailure(Failure.CRYPTO_ERROR, "Certificate is not yet valid");
        } catch (LinkageError e) {
            writeFailure(Failure.UNSUPPORTED, "Incompatible or missing Java runtime dependency");
        } catch (NoSuchAlgorithmException e) {
            writeFailure(
                    Failure.UNSUPPORTED,
                    "Algorithm is unavailable in the installed Kalkan Java provider");
        } catch (Exception e) {
            // Provider exception messages may contain user paths or certificate data.
            writeFailure(
                    Failure.CRYPTO_ERROR,
                    "Kalkan Java operation failed: " + e.getClass().getSimpleName());
        } finally {
            for (byte[] field : request) {
                Arrays.fill(field, (byte) 0);
            }
        }
    }

    private void checkOutputLimit(byte[][] response) throws Failure {
        for (byte[] field : response) {
            if (field.length > maxOutput) {
                throw new Failure(Failure.OUTPUT_LIMIT, Integer.toString(field.length));
            }
        }
    }

    @Override
    public byte[] fetch(String method, String url, byte[] body) throws Exception {
        if (++callbacks > Wire.MAX_CALLBACKS) {
            throw new Failure(Failure.CRYPTO_ERROR, "Too many network requests");
        }
        if (url.length() > Wire.MAX_TEXT || body.length > Wire.MAX_FETCH_BODY) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Network request exceeds protocol limits");
        }
        if (url.isEmpty()) {
            throw new Failure(
                    Failure.CRYPTO_ERROR, "Certificate has no configured revocation endpoint");
        }
        byte[][] request = new Wire.Fetch(method, url, body).encode();
        if (request[Wire.FETCH_URL_INDEX].length > Wire.MAX_TEXT) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Network URL exceeds protocol limit");
        }
        Wire.FetchReply response;
        try {
            writeResponse(output, Wire.FETCH_REQUEST, request);
            if (input.readInt() != Wire.FETCH_RESPONSE) {
                throw new CallbackError();
            }
            response = Wire.FetchReply.decode(readRequest(input));
        } catch (IOException | Failure invalid) {
            throw new CallbackError();
        }
        if (!Wire.FETCH_STATUS_OK.equals(response.Status()) && response.Body().length != 0) {
            throw new CallbackError();
        }
        // A failed callback carries only a status. Diagnostics must never
        // include caller URLs, response bytes or transport exception messages.
        switch (response.Status()) {
            case Wire.FETCH_STATUS_OK -> { }
            case Wire.FETCH_STATUS_POLICY ->
                    throw new Failure(Failure.INVALID_ARGUMENT, "Endpoint rejected by URL policy");
            case Wire.FETCH_STATUS_INVALID_URL ->
                    throw new Failure(Failure.INVALID_ARGUMENT, "Invalid network endpoint");
            case Wire.FETCH_STATUS_LIMIT ->
                    throw new Failure(Failure.INVALID_ARGUMENT, "Response exceeds input size limit");
            case Wire.FETCH_STATUS_HTTP ->
                    throw new Failure(Failure.CRYPTO_ERROR, "HTTP response is not successful");
            case Wire.FETCH_STATUS_TIMEOUT ->
                    throw new Failure(Failure.CRYPTO_ERROR, "Network timeout");
            case Wire.FETCH_STATUS_CANCELED ->
                    throw new Failure(Failure.CRYPTO_ERROR, "Network request canceled");
            case Wire.FETCH_STATUS_NETWORK ->
                    throw new Failure(Failure.CRYPTO_ERROR, "Network failure");
            default -> throw new CallbackError();
        }
        if (response.Body().length == 0) {
            throw new Failure(Failure.CRYPTO_ERROR, "Revocation server returned an empty response");
        }
        return response.Body();
    }

    private static byte[][] readRequest(DataInputStream input) throws IOException, Failure {
        int count = input.readInt();
        if (count < 0 || count > Wire.MAX_REQUEST_FIELDS) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Invalid request field count");
        }

        byte[][] fields = new byte[count][];
        for (int i = 0; i < count; i++) {
            int size = input.readInt();
            if (size < 0) {
                throw new Failure(Failure.INVALID_ARGUMENT, "Invalid request field length");
            }
            fields[i] = input.readNBytes(size);
            if (fields[i].length != size) {
                throw new EOFException();
            }
        }
        return fields;
    }

    private static void writeResponse(DataOutputStream output, int status, byte[][] fields)
            throws IOException {
        output.writeInt(status);
        output.writeInt(fields.length);
        for (byte[] field : fields) {
            output.writeInt(field.length);
            output.write(field);
        }
        output.flush();
    }

    private void writeFailure(int status, String message) throws IOException {
        writeResponse(output, status, new byte[][] {utf8(message)});
    }

    void initializationFailed() throws IOException {
        writeFailure(Failure.CRYPTO_ERROR, "Kalkan Java provider initialization failed");
        // The parent closes stdin after reading the failure. Keep the process
        // alive until then so exit cannot interrupt delivery of the reply.
        input.transferTo(OutputStream.nullOutputStream());
    }
}
