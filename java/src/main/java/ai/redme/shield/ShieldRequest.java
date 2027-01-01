package ai.redme.shield;

import java.util.List;

/**
 * What the engine reads of a request. The two servlet filters implement it; implement it yourself only to use the engine
 * outside a servlet container. Nothing here gives access to the body: the engine never reads it.
 */
public abstract class ShieldRequest {
    /** For subclasses. */
    protected ShieldRequest() {}

    /** The method as sent ("GET"). */
    public abstract String method();

    /** The path as it stood on the request line, percent-escapes and all, without the query. */
    public abstract String rawPath();

    /** The query as it stood on the request line, or null. */
    public abstract String rawQuery();

    /** The address of the socket peer, never one a header names. */
    public abstract String remoteAddr();

    /** The first line of a header, or null when the request has none of that name. Names are matched in any case. */
    public abstract String header(String name);

    /** Every line of a header, in order; empty when there is none. */
    public abstract List<String> headers(String name);

    /** The names of the headers, each once. */
    public abstract List<String> headerNames();

    /** The request of the framework this one was made from (an HttpServletRequest), or null. */
    public Object unwrap() {
        return null;
    }

    /** The first line of a header as a byte string, "" when there is none. */
    final String get(String name) {
        return B.wire(header(name));
    }

    final boolean has(String name) {
        return header(name) != null;
    }
}
