package e2e;

import java.nio.charset.StandardCharsets;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.async.DeferredResult;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

/** An ordinary Spring MVC application. Nothing in it mentions the shield: the dependency alone puts it in front. */
@SpringBootApplication
@RestController
public class Site {
    static final String LEAK = "{\"key\":\"zz-test-Ab3dEf6hIj9kLmNoPqRsTuVwXyZ0123456789_-abcd\"}";

    private static ResponseEntity.BodyBuilder ok(String type) {
        return ResponseEntity.ok().contentType(MediaType.parseMediaType(type));
    }

    private static <T> DeferredResult<T> later(T value) {
        DeferredResult<T> r = new DeferredResult<T>(5000L);
        new Thread(() -> {
            sleep(20);
            r.setResult(value);
        }).start();
        return r;
    }

    private static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static ResponseEntity<StreamingResponseBody> slowly(String type, String... parts) {
        return ok(type).body(out -> {
            for (int i = 0; i < parts.length; i++) {
                if (i > 0) {
                    sleep(200);
                }
                out.write(parts[i].getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        });
    }

    @GetMapping("/hello")
    ResponseEntity<String> hello() {
        return ok("text/plain;charset=UTF-8").header("X-App", "yes").body("hello");
    }

    @GetMapping("/json")
    java.util.Map<String, Object> json() {
        return java.util.Collections.singletonMap("name", "\ud55c\uae00");
    }

    @GetMapping("/page")
    ResponseEntity<String> page() {
        return ok("text/html;charset=EUC-KR").body("<p>\ud55c\uae00</p>");
    }

    @GetMapping("/big")
    ResponseEntity<byte[]> big() {
        return ok("application/octet-stream").body(new byte[3000000]);
    }

    @PostMapping("/echo")
    byte[] echo(@RequestBody byte[] body) {
        return body;
    }

    @GetMapping("/stream")
    ResponseEntity<StreamingResponseBody> stream() {
        return slowly("text/plain", "one", "two", "three");
    }

    @GetMapping("/events")
    SseEmitter events() {
        SseEmitter e = new SseEmitter(5000L);
        new Thread(() -> {
            try {
                for (int i = 0; i < 3; i++) {
                    e.send("n" + i);
                    sleep(200);
                }
                e.complete();
            } catch (java.io.IOException x) {
                e.completeWithError(x);
            }
        }).start();
        return e;
    }

    @GetMapping("/late")
    DeferredResult<String> late() {
        return later("late");
    }

    @GetMapping("/late-404")
    DeferredResult<ResponseEntity<String>> lateNotFound() {
        return later(ResponseEntity.notFound().build());
    }

    @GetMapping("/status401")
    ResponseEntity<Void> refused() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    }

    @GetMapping("/redirect")
    ResponseEntity<Void> redirect() {
        return ResponseEntity.status(HttpStatus.FOUND).header("Location", "/hello").build();
    }

    @GetMapping("/boom")
    String boom() {
        throw new IllegalStateException("a made-up failure");
    }

    @GetMapping("/leak")
    ResponseEntity<String> leak() {
        return ok("application/json").body(LEAK);
    }

    /** As a view name "forward:..." does it, and the welcome page of every Spring Boot application. */
    @GetMapping("/leak-forward")
    ModelAndView leakForward() {
        return new ModelAndView("forward:/leak");
    }

    @GetMapping("/leak-late")
    DeferredResult<ResponseEntity<String>> leakLate() {
        return later(ok("application/json").body(LEAK));
    }

    @GetMapping("/leak-split")
    ResponseEntity<StreamingResponseBody> leakSplit() {
        return ok("application/json").body(out -> {
            for (char c : LEAK.toCharArray()) {
                out.write(c);
            }
        });
    }

    @GetMapping("/leak-stream")
    ResponseEntity<StreamingResponseBody> leakStream() {
        return slowly("application/json", LEAK.substring(0, 30), LEAK.substring(30, 45), LEAK.substring(45));
    }
}
