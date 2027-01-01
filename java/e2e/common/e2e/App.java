package e2e;

import ai.redme.shield.Shield;

/** A running application. */
interface App extends AutoCloseable {
    int port();

    /** The engine in front of it; null when there is none. */
    Shield shield();

    @Override
    void close() throws Exception;
}
