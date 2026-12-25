package kalkan.worker;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Date;

/** Conversion and validation of the bridge's scalar argument representation. */
final class Arguments {
    private Arguments() {}

    static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static CharBuffer decode(byte[] data) throws Failure {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data));
        } catch (CharacterCodingException e) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Invalid UTF-8 argument");
        }
    }

    static String string(byte[] data) throws Failure {
        return decode(data).toString();
    }

    static char[] password(byte[] data) throws Failure {
        CharBuffer buffer = decode(data);
        char[] password = new char[buffer.remaining()];
        buffer.get(password);
        buffer.rewind();
        while (buffer.hasRemaining()) {
            buffer.put('\0');
        }
        return password;
    }

    static boolean bool(byte[] data) throws Failure {
        return switch (string(data)) {
            case "1" -> true;
            case "0" -> false;
            default -> throw new Failure(Failure.INVALID_ARGUMENT, "Invalid boolean argument");
        };
    }

    static int number(byte[] data) throws Failure {
        try {
            int value = Integer.parseInt(string(data));
            if (value >= 0) {
                return value;
            }
        } catch (NumberFormatException ignored) {
            // Negative and malformed numbers share the same protocol error.
        }
        throw new Failure(Failure.INVALID_ARGUMENT, "Invalid nonnegative integer argument");
    }

    static Date validationTime(byte[] data) throws Failure {
        if (data.length == 0) {
            return null;
        }
        try {
            return new Date(Long.parseLong(string(data)));
        } catch (NumberFormatException e) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Invalid certificate validation time");
        }
    }

    static void count(byte[][] args, int expected) throws Failure {
        if (args.length != expected) {
            throw new Failure(Failure.INVALID_ARGUMENT, "Incorrect operation argument count");
        }
    }
}
