package ai.redme.shield;

import java.io.IOException;
import java.util.List;

/**
 * The DNS lookups of crawler verification. The default asks the resolver of the platform. Throw
 * {@link java.net.UnknownHostException} when the answer is certain that there is no such name, and any other
 * {@link IOException} when no answer could be had.
 */
public interface CrawlerResolver {
    /** The names of an address (PTR records). */
    List<String> names(String ip) throws IOException;

    /** The addresses of a name. */
    List<String> addresses(String host) throws IOException;
}
