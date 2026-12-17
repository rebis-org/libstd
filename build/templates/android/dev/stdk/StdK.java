package dev.stdk;

public final class StdK {
    public static final int ABI_EPOCH = 13;
    public static final int OK = 0;
    public static final int INVALID_CALL = 1;
    public static final int UNSUPPORTED = 2;
    public static final int INSUFFICIENT_CAPACITY = 3;
    public static final int INVALID_DATA = 4;
    public static final int INTEGRITY_FAILURE = 5;
    public static final int IO_FAILURE = 6;
    public static final int RESOURCE_LIMIT = 7;
    public static final int INTERNAL_FAILURE = 8;

    @SuppressWarnings("restricted")
    static void loadNative() {
        System.loadLibrary("std");
    }

    static {
        loadNative();
    }

    private StdK() {}

    public static native long sessionStorage(String component, String verb, int provider);

    public static native long sessionCreate(
            String component,
            String verb,
            long maxEncoded,
            long maxDecoded,
            long maxWork,
            long maxEntries,
            int provider);

    public static int sessionStep(
            long session,
            byte[] input,
            int inputLen,
            byte[] output,
            int outputLen,
            boolean endOfInput,
            long[] counts) {
        requireHandle(session, "session");
        if (inputLen < 0
                || (input == null && inputLen != 0)
                || (input != null && inputLen > input.length)) {
            throw new IllegalArgumentException("inputLen out of range");
        }
        if (outputLen < 0
                || (output == null && outputLen != 0)
                || (output != null && outputLen > output.length)) {
            throw new IllegalArgumentException("outputLen out of range");
        }
        if (counts == null || counts.length < 3) {
            throw new IllegalArgumentException("counts must hold 3 elements");
        }
        return nativeSessionStep(session, input, inputLen, output, outputLen, endOfInput, counts);
    }

    private static native int nativeSessionStep(
            long session,
            byte[] input,
            int inputLen,
            byte[] output,
            int outputLen,
            boolean endOfInput,
            long[] counts);

    public static int sessionFailure(long session, long[] statusAndDetail) {
        requireHandle(session, "session");
        if (statusAndDetail == null || statusAndDetail.length < 2) {
            throw new IllegalArgumentException("statusAndDetail must hold 2 elements");
        }
        return nativeSessionFailure(session, statusAndDetail);
    }

    private static native int nativeSessionFailure(long session, long[] statusAndDetail);

    public static int sessionDestroy(long session) {
        requireHandle(session, "session");
        return nativeSessionDestroy(session);
    }

    private static native int nativeSessionDestroy(long session);

    public static void sessionFree(long storage) {
        if (storage == 0) {
            return;
        }
        nativeSessionFree(storage);
    }

    private static native void nativeSessionFree(long storage);

    public static native String sessionCatalog();

    private static void requireHandle(long handle, String what) {
        if (handle == 0) {
            throw new IllegalArgumentException(what + " must be non-zero");
        }
    }
}
