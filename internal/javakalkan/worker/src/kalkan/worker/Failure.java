package kalkan.worker;

/** An expected operation error whose status and safe message cross the bridge. */
final class Failure extends Exception {
    static final int INVALID_ARGUMENT = Wire.INVALID_ARGUMENT;
    static final int UNSUPPORTED = Wire.UNSUPPORTED;
    static final int CRYPTO_ERROR = Wire.CRYPTO_ERROR;
    static final int OUTPUT_LIMIT = Wire.OUTPUT_LIMIT;

    final int status;

    Failure(int status, String message) {
        super(message);
        this.status = status;
    }
}
