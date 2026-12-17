import dev.stdk.StdK;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPOutputStream;

public final class Consumer {
    private Consumer() {}

    private static byte[] gzip(byte[] plain) throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (GZIPOutputStream stream = new GZIPOutputStream(buffer)) {
            stream.write(plain);
        }
        return buffer.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        byte[] plain = "native JNI consumer".getBytes(StandardCharsets.UTF_8);
        byte[] encoded = gzip(plain);
        long storage = 0;
        int provider = 0;
        for (int candidate = 0; candidate < 4; candidate++) {
            long probe = StdK.sessionStorage("gzip", "decode", candidate);
            if (probe != 0) {
                storage = probe;
                provider = candidate;
                break;
            }
        }
        if (storage == 0) {
            throw new AssertionError("no session storage for gzip/decode");
        }
        long session = StdK.sessionCreate("gzip", "decode", 1 << 20, 1 << 20, 1 << 22, 1024, provider);
        if (session == 0) {
            throw new AssertionError("sessionCreate failed");
        }
        long[] counts = new long[3];
        byte[] output = new byte[64];
        int status =
                StdK.sessionStep(
                        session, encoded, encoded.length, output, output.length, true, counts);
        if (status != StdK.OK) {
            throw new AssertionError("sessionStep status " + status);
        }
        if (counts[2] != 1) {
            throw new AssertionError("session state is not done: " + counts[2]);
        }
        if (counts[1] != plain.length) {
            throw new AssertionError("produced " + counts[1] + " bytes, expected " + plain.length);
        }
        String decoded = new String(output, 0, (int) counts[1], StandardCharsets.UTF_8);
        if (!decoded.equals("native JNI consumer")) {
            throw new AssertionError("decoded payload mismatch: " + decoded);
        }
        if (StdK.sessionDestroy(session) != StdK.OK) {
            throw new AssertionError("sessionDestroy failed");
        }
        StdK.sessionFree(session);
        String catalog = StdK.sessionCatalog();
        if (!catalog.startsWith("v13:") || !catalog.contains("gzip/decode")) {
            throw new AssertionError("session catalog mismatch: " + catalog);
        }
        System.out.println("java jni ok: " + catalog);
    }
}
