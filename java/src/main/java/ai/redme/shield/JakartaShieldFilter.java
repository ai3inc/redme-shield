// Written by java/tools/jakarta.py from JavaxShieldFilter.java. Change that file and run the script.
package ai.redme.shield;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Enumeration;
import java.util.List;
import java.util.function.Function;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Redme Shield as a servlet filter for containers of the jakarta.servlet API (Servlet 5 and later: Tomcat 10 and later,
 * Spring Boot 3). Register it first, for "/*", with the dispatcher types of {@link #dispatcherTypes} and with asynchronous
 * processing allowed. It never reads the body of a request and never waits for the network.
 */
public final class JakartaShieldFilter implements Filter {
    private static final String SEEN = "ai.redme.shield.seen";
    /** The name of the servlet context attribute that holds the {@link Shield} of the application. */
    public static final String ATTRIBUTE = "ai.redme.shield.Shield";
    private static final int MAX_NAMES = 256;

    private volatile Shield shield;
    private boolean own;

    /** For web.xml: the engine is made from the environment and the init parameters when the filter starts. */
    public JakartaShieldFilter() {}

    /** A filter around an engine you made. You close it. */
    public JakartaShieldFilter(Shield shield) {
        this.shield = shield;
    }

    /** What the filter is to be mapped to: ordinary requests, their asynchronous continuation, forwards, and error pages. */
    public static EnumSet<DispatcherType> dispatcherTypes() {
        return EnumSet.of(DispatcherType.REQUEST, DispatcherType.ASYNC, DispatcherType.FORWARD, DispatcherType.ERROR);
    }

    /** Init parameters have the names of the environment variables; the environment wins, so that it can always switch off. */
    @Override
    public void init(final FilterConfig config) {
        if (shield == null) {
            try {
                final Function<String, String> env = ShieldOptions.environment();
                shield = new Shield(ShieldOptions.from(new Function<String, String>() {
                    @Override
                    public String apply(String name) {
                        String v = env.apply(name);
                        return v != null ? v : config.getInitParameter(name);
                    }
                }));
                own = true;
            } catch (VirtualMachineError e) {
                throw e;
            } catch (ThreadDeath e) {
                throw e;
            } catch (Throwable e) {
                // The application starts without the shield rather than not at all, also when a class is missing or broken.
                config.getServletContext().log("[redme-shield] could not start (" + e.getClass().getSimpleName() + "); every request passes", e);
                return;
            }
        }
        config.getServletContext().setAttribute(ATTRIBUTE, shield);
    }

    @Override
    public void destroy() {
        Shield s = shield;
        if (s != null && own) {
            s.close();
        }
    }

    /** The engine of the application a request belongs to, or null. */
    public static Shield of(ServletContext context) {
        Object s = context.getAttribute(ATTRIBUTE);
        return s instanceof Shield ? (Shield) s : null;
    }

    /** A request as the engine reads it. */
    public static ShieldRequest view(HttpServletRequest r) {
        return new View(r);
    }

    /**
     * See {@link Shield#isDecoyCredential}. Call it where your application has just refused a credential.
     *
     * @param value the password or token that was refused
     */
    public static boolean isDecoyCredential(String value, HttpServletRequest r) {
        Shield s = r == null ? null : of(r.getServletContext());
        return s != null && s.isDecoyCredential(value, view(r));
    }

    private static final class View extends ShieldRequest {
        private final HttpServletRequest r;

        View(HttpServletRequest r) {
            this.r = r;
        }

        @Override
        public String method() {
            return r.getMethod();
        }

        @Override
        public String rawPath() {
            return r.getRequestURI();
        }

        @Override
        public String rawQuery() {
            return r.getQueryString();
        }

        @Override
        public String remoteAddr() {
            return r.getRemoteAddr();
        }

        @Override
        public String header(String name) {
            return r.getHeader(name);
        }

        private static List<String> list(Enumeration<String> e) {
            if (e == null || !e.hasMoreElements()) {
                return Collections.emptyList();
            }
            List<String> out = new ArrayList<String>();
            while (e.hasMoreElements() && out.size() < MAX_NAMES) {
                out.add(e.nextElement());
            }
            return out;
        }

        @Override
        public List<String> headers(String name) {
            return list(r.getHeaders(name));
        }

        @Override
        public List<String> headerNames() {
            return list(r.getHeaderNames());
        }

        @Override
        public Object unwrap() {
            return r;
        }

    }

    /** What is remembered of a request while the application answers it. */
    private static final class Seen implements AsyncListener {
        final Shield s;
        final Shield.Handled handled;
        final ShieldRequest view;
        final HttpServletResponse response;
        private boolean told;
        private boolean listening;

        Seen(Shield s, Shield.Handled handled, ShieldRequest view, HttpServletResponse response) {
            this.s = s;
            this.handled = handled;
            this.view = view;
            this.response = response;
        }

        void tell(int status) {
            if (!told && s.follows(handled)) {
                told = true;
                s.answered(handled, view, status);
            }
        }

        /** The application goes on on other threads: its status is known when it is done. */
        void listen(ServletRequest r) {
            boolean wanted = s.follows(handled);
            if (!listening && wanted) {
                try {
                    r.getAsyncContext().addListener(this);
                    listening = true;
                } catch (IllegalStateException e) {
                    listening = false; // it was done in the meantime
                }
            }
        }

        @Override
        public void onComplete(AsyncEvent e) {
            try {
                tell(response.getStatus());
            } catch (RuntimeException x) {
                told = true; // the container took the response back already
            }
        }

        @Override
        public void onStartAsync(AsyncEvent e) {
            e.getAsyncContext().addListener(this);
        }

        // The container ends the response now, unless the application does something about it.
        @Override
        public void onTimeout(AsyncEvent e) {
        }

        @Override
        public void onError(AsyncEvent e) {
            onTimeout(e);
        }
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        Shield s = shield;
        if (s == null || s.disabled || !(request instanceof HttpServletRequest) || !(response instanceof HttpServletResponse)) {
            chain.doFilter(request, response);
            return;
        }
        Object had = request.getAttribute(SEEN);
        if (request.getDispatcherType() == DispatcherType.REQUEST && had == null) {
            first(s, (HttpServletRequest) request, (HttpServletResponse) response, chain);
        } else if (request.getDispatcherType() == DispatcherType.ASYNC && had instanceof Seen) {
            run((Seen) had, request, response, chain);
        } else {
            chain.doFilter(request, response);
        }
    }

    private static void first(Shield s, HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws IOException, ServletException {
        View view = new View(request);
        Shield.Handled h = s.handle(view);
        if (h.decision.code != 0) {
            answer(s, h.decision, view, response);
            return;
        }
        Seen seen = new Seen(s, h, view, response);
        request.setAttribute(SEEN, seen);
        run(seen, request, response, chain);
    }

    private static void run(Seen seen, ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        boolean done = false;
        try {
            chain.doFilter(request, response);
            done = true;
        } finally {
            if (!done) {
                seen.tell(500);
            }
            if (request.isAsyncStarted()) {
                seen.listen(request);
            } else {
                seen.tell(seen.response.getStatus());
            }
        }
    }

    private static void answer(Shield s, Decision d, View view, HttpServletResponse response) throws IOException {
        if (d.code == 200 && Decoys.held(view, d.header("ETag"), d.header("Last-Modified"))) {
            head(d, 304, response);
            return;
        }
        head(d, d.code, response);
        response.setContentType(d.contentType);
        response.setContentLength(d.body.length);
        if (!"HEAD".equals(view.method())) {
            response.getOutputStream().write(d.body);
        }
        response.flushBuffer();
    }

    private static void head(Decision d, int status, HttpServletResponse response) {
        response.setStatus(status);
        for (int i = 0; i < d.headers.size(); i += 2) {
            response.setHeader(d.headers.get(i), d.headers.get(i + 1));
        }
    }

}
