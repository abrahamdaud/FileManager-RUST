package id.rfm;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Jembatan ke inti Rust (librfm.so). */
final class Core {
    static {
        System.loadLibrary("rfm");
    }

    private static native byte[] call(byte[] request);

    static byte[] run(String... parts) throws IOException {
        StringBuilder request = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (parts[i].indexOf('\0') >= 0) throw new IOException("Teks tidak valid");
            if (i > 0) request.append('\0');
            request.append(parts[i]);
        }
        byte[] response = call(request.toString().getBytes(StandardCharsets.UTF_8));
        if (response == null || response.length == 0) throw new IOException("Tidak ada respons");
        byte[] body = Arrays.copyOfRange(response, 1, response.length);
        if (response[0] != 0) throw new IOException(new String(body, StandardCharsets.UTF_8));
        return body;
    }
}
