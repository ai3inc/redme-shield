package ai.redme.shield;

import java.util.ArrayList;
import java.util.List;

/** What the engine makes of a request: status 0 passes it to the application, anything else is the whole answer. */
final class Decision {
    static final Decision PASS = new Decision(0, "", new byte[0]);

    final int code;
    final String contentType;
    final byte[] body;
    /** Header name, value, name, value ... */
    final List<String> headers = new ArrayList<String>();

    Decision(int code, String contentType, byte[] body) {
        this.code = code;
        this.contentType = contentType;
        this.body = body;
    }

    Decision header(String name, String value) {
        headers.add(name);
        headers.add(value);
        return this;
    }

    String header(String name) {
        for (int i = 0; i < headers.size(); i += 2) {
            if (headers.get(i).equals(name)) {
                return headers.get(i + 1);
            }
        }
        return "";
    }
}
