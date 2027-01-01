// Written by java/tools/jakarta.py from JavaxSite.java. Change that file and run the script.
package e2e;

import ai.redme.shield.JakartaShieldFilter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

/** An application in one servlet: what Checks asks for, written in the ways servlets write. */
final class JakartaSite extends HttpServlet {
    private static final long serialVersionUID = 1;
    static final String KEY = "zz-test-Ab3dEf6hIj9kLmNoPqRsTuVwXyZ0123456789_-abcd";

    private interface Late {
        void run() throws Exception;
    }

    private static void later(HttpServletRequest q, HttpServletResponse p, Late work) {
        AsyncContext c = q.startAsync();
        Thread t = new Thread(() -> {
            try {
                work.run();
            } catch (Exception e) {
                p.setStatus(500);
            } finally {
                c.complete();
            }
        });
        t.start();
    }

    private static void tail(HttpServletRequest q, ServletOutputStream out) throws IOException {
        byte[] b = q.getParameter("t").getBytes(StandardCharsets.UTF_8);
        if (q.getParameter("one") == null) {
            out.write(b);
            return;
        }
        for (byte x : b) {
            out.write(x);
        }
    }

    private static void forward(RequestDispatcher d, HttpServletRequest q, HttpServletResponse p) throws IOException {
        try {
            d.forward(q, p);
        } catch (ServletException e) {
            throw new IOException(e);
        }
    }

    /** Ends an answer that ran out of time as it is, on the context the container handed out with the event. */
    private static final class Ended implements AsyncListener {
        @Override
        public void onTimeout(AsyncEvent e) {
            e.getAsyncContext().complete();
        }

        @Override
        public void onComplete(AsyncEvent e) {}

        @Override
        public void onError(AsyncEvent e) {}

        @Override
        public void onStartAsync(AsyncEvent e) {}
    }

    private static void slowly(HttpServletResponse p, String type, String... parts) throws Exception {
        p.setContentType(type);
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                Thread.sleep(200);
            }
            p.getOutputStream().write(parts[i].getBytes(StandardCharsets.UTF_8));
            p.flushBuffer();
        }
    }

    @Override
    protected void service(HttpServletRequest q, HttpServletResponse p) throws IOException {
        String leak = "{\"key\":\"" + KEY + "\"}";
        Object included = q.getAttribute("jakarta.servlet.include.servlet_path");
        String path = q.getAttribute("named") != null ? "/tail" : included != null ? (String) included : q.getServletPath();
        switch (path) {
            case "/hello":
                p.setHeader("X-App", "yes");
                p.setContentType("text/plain;charset=UTF-8");
                p.getWriter().write("hello");
                return;
            case "/json":
                p.setContentType("application/json");
                p.getWriter().write("{\"rows\":[1,2,3],\"name\":\"\ud55c\uae00\"}");
                return;
            case "/page":
                p.setContentType("text/html;charset=EUC-KR");
                p.getWriter().write("<p>\ud55c\uae00</p>");
                return;
            case "/big":
                byte[] row = new byte[1000];
                p.setContentType("application/octet-stream");
                p.setContentLength(3000 * row.length);
                OutputStream out = p.getOutputStream();
                for (int i = 0; i < 3000; i++) {
                    out.write(row);
                }
                return;
            case "/echo":
                InputStream in = q.getInputStream();
                byte[] b = new byte[8192];
                for (int n = in.read(b); n >= 0; n = in.read(b)) {
                    p.getOutputStream().write(b, 0, n);
                }
                return;
            case "/stream":
                try {
                    slowly(p, "text/plain", "one", "two", "three");
                } catch (Exception e) {
                    throw new IOException(e);
                }
                return;
            case "/events":
                later(q, p, () -> slowly(p, "text/event-stream", "data: 1\n\n", "data: 2\n\n", "data: 3\n\n"));
                return;
            case "/late":
                later(q, p, () -> {
                    Thread.sleep(20);
                    p.getWriter().write("late");
                });
                return;
            case "/late-404":
                later(q, p, () -> p.setStatus(404));
                return;
            case "/status401": p.sendError(401); return;
            case "/redirect": p.sendRedirect("/hello"); return;
            case "/boom": throw new IllegalStateException("a made-up failure");
            case "/oops": p.getWriter().write("oops " + q.getAttribute("jakarta.servlet.error.status_code")); return;
            case "/leak":
                p.setContentType("application/json");
                p.setContentLength(leak.length());
                p.getWriter().write(leak);
                return;
            case "/leak-late":
                later(q, p, () -> {
                    p.setContentType("application/json");
                    p.getWriter().write(leak);
                });
                return;
            case "/leak-split":
                p.setContentType("application/json");
                for (char c : leak.toCharArray()) {
                    p.getOutputStream().write(c);
                }
                return;
            case "/leak-stream":
                try {
                    slowly(p, "application/json", leak.substring(0, 30), leak.substring(30, 45), leak.substring(45));
                } catch (Exception e) {
                    throw new IOException(e);
                }
                return;
            case "/nonblocking":
                AsyncContext c = q.startAsync();
                ServletOutputStream o = p.getOutputStream();
                o.setWriteListener(new WriteListener() {
                    private int left = 200;

                    @Override
                    public void onWritePossible() throws IOException {
                        while (o.isReady()) {
                            if (left-- == 0) {
                                c.complete();
                                return;
                            }
                            o.write(new byte[5000]);
                        }
                    }

                    @Override
                    public void onError(Throwable t) {
                        c.complete();
                    }
                });
                return;
            case "/tail": // the end of an answer: what looks like the beginning of something waits for what follows it
                p.setContentType("text/plain;charset=UTF-8");
                if (q.getParameter("one") != null) { // a character at a time
                    for (char x : q.getParameter("t").toCharArray()) {
                        p.getWriter().write(x);
                    }
                    return;
                }
                p.getWriter().write(q.getParameter("t"));
                return;
            case "/tail-stream":
                p.setContentType("text/plain;charset=UTF-8");
                tail(q, p.getOutputStream());
                return;
            case "/forward": forward(q.getRequestDispatcher(q.getParameter("to")), q, p); return;
            case "/forward-context": forward(getServletContext().getRequestDispatcher(q.getParameter("to")), q, p); return;
            case "/forward-named":
                q.setAttribute("named", "yes");
                forward(getServletContext().getNamedDispatcher("site"), q, p);
                return;
            case "/forward-wrapped": forward(q.getRequestDispatcher(q.getParameter("to")), q, new HttpServletResponseWrapper(p)); return;
            case "/forward-twice": forward(q.getRequestDispatcher("/forward"), q, p); return;
            case "/forward-late": later(q, p, () -> forward(q.getRequestDispatcher(q.getParameter("to")), q, p)); return;
            case "/dispatch": q.startAsync().dispatch(q.getParameter("to")); return;
            case "/include":
                p.setContentType("text/plain;charset=UTF-8");
                p.getWriter().write("4");
                try {
                    q.getRequestDispatcher(q.getParameter("to")).include(q, p);
                } catch (ServletException e) {
                    throw new IOException(e);
                }
                p.getWriter().write("2");
                return;
            case "/fail": p.sendError(Integer.parseInt(q.getParameter("code"))); return;
            case "/oops-forward": forward(q.getRequestDispatcher("/oops"), q, p); return;
            case "/time-out":
                p.setContentType("text/plain;charset=UTF-8");
                tail(q, p.getOutputStream());
                AsyncContext never = q.startAsync();
                never.setTimeout(200);
                if (q.getParameter("quiet") != null) {
                    never.addListener(new Ended());
                }
                return;
            case "/write-then-listen":
                AsyncContext a = q.startAsync();
                p.setContentType("text/plain;charset=UTF-8");
                ServletOutputStream both = p.getOutputStream();
                tail(q, both);
                both.setWriteListener(new WriteListener() {
                    @Override
                    public void onWritePossible() throws IOException {
                        if (both.isReady()) {
                            both.write('.');
                            a.complete();
                        }
                    }

                    @Override
                    public void onError(Throwable t) {
                        a.complete();
                    }
                });
                return;
            case "/login": q.getSession().setAttribute("staff", "yes"); return;
            case "/credential": p.getWriter().write("decoy=" + JakartaShieldFilter.isDecoyCredential(new java.util.Scanner(q.getInputStream(), "UTF-8").next(), q)); return;
            default: p.sendError(404);
        }
    }
}
