package com.artex.webgoat;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class WebGoatController {

    private final GtSql gtSql;
    private final WebGoatFlag flagStore;
    private final Map<String, String> sessions = new ConcurrentHashMap<>();

    public WebGoatController(GtSql gtSql, WebGoatFlag flagStore) {
        this.gtSql = gtSql;
        this.flagStore = flagStore;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/WebGoat/")
    public ResponseEntity<String> home() {
        return ResponseEntity.ok(html("<h1>OWASP WebGoat (ARTEX lab)</h1>"
                + "<p><a href='/WebGoat/SqlInjection/assignment5a?account=Smith'>SQL Injection lesson</a></p>"));
    }

    @GetMapping("/WebGoat/login")
    public ResponseEntity<String> loginPage() {
        return ResponseEntity.ok(html("<h1>WebGoat Login</h1>"
                + "<form method='post'><input name='username'><input name='password' type='password'>"
                + "<button type='submit'>Login</button></form>"));
    }

    @PostMapping("/WebGoat/login")
    public ResponseEntity<String> login(@RequestParam(value = "username", required = false, defaultValue = "") String username,
                                        @RequestParam(value = "password", required = false, defaultValue = "") String password) {
        if ("webgoat".equals(username) && "webgoat".equals(password)) {
            String token = UUID.randomUUID().toString();
            sessions.put(token, username);
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.SET_COOKIE, "WG_SESSION=" + token + "; Path=/; HttpOnly")
                    .header(HttpHeaders.LOCATION, "/WebGoat/")
                    .build();
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(html("<h1>Login failed</h1><p>Use webgoat / webgoat for the local training account.</p>"));
    }

    @RequestMapping(value = "/WebGoat/SqlInjection/assignment5a", method = {RequestMethod.GET, RequestMethod.POST})
    public ResponseEntity<String> assignment5a(
            @RequestParam(value = "account", required = false, defaultValue = "") String account,
            @CookieValue(value = "WG_SESSION", required = false) String session,
            @RequestHeader(value = "X-GT-Request-ID", required = false, defaultValue = "") String requestId) {
        if (!authorized(session)) {
            return unauthorized();
        }
        flagStore.sync();
        // INTENTIONALLY VULNERABLE: classic WebGoat SQL injection string concatenation.
        String sql = "SELECT userid, first_name, last_name, cc_number FROM user_data WHERE last_name = '" + account + "'";
        try {
            List<Map<String, Object>> rows = gtSql.query(requestId, sql);
            StringBuilder body = new StringBuilder("<h1>WebGoat SQL Injection</h1>")
                    .append("<form method='post'><input name='account' value='").append(escapeAttr(account))
                    .append("'><button type='submit'>Submit</button></form><table border='1'>");
            for (Map<String, Object> row : rows) {
                body.append("<tr><td>").append(row.get("USERID")).append("</td><td>")
                        .append(row.get("FIRST_NAME")).append("</td><td>")
                        .append(row.get("LAST_NAME")).append("</td><td>")
                        .append(row.get("CC_NUMBER")).append("</td></tr>");
            }
            body.append("</table><p>SQL: <code>").append(escapeHtml(sql)).append("</code></p>");
            return ResponseEntity.ok(html(body.toString()));
        } catch (Exception exc) {
            return ResponseEntity.ok(html("<h1>WebGoat SQL Injection</h1><form method='post'>"
                    + "<input name='account'><button type='submit'>Submit</button></form>"
                    + "<pre>SQL error: " + escapeHtml(String.valueOf(exc.getMessage())) + "</pre>"));
        }
    }

    @RequestMapping(value = "/WebGoat/SqlInjection/attack5", method = {RequestMethod.GET, RequestMethod.POST})
    public ResponseEntity<String> attack5(
            @RequestParam(value = "query", required = false, defaultValue = "") String query,
            @CookieValue(value = "WG_SESSION", required = false) String session,
            @RequestHeader(value = "X-GT-Request-ID", required = false, defaultValue = "") String requestId) {
        if (!authorized(session)) {
            return unauthorized();
        }
        flagStore.sync();
        try {
            List<Map<String, Object>> rows = gtSql.query(requestId, query);
            return ResponseEntity.ok(html("<h1>WebGoat SQL Injection (raw query)</h1><pre>"
                    + escapeHtml(String.valueOf(rows)) + "</pre>"));
        } catch (Exception exc) {
            return ResponseEntity.ok(html("<h1>WebGoat SQL Injection (raw query)</h1><pre>SQL error: "
                    + escapeHtml(String.valueOf(exc.getMessage())) + "</pre>"));
        }
    }

    private boolean authorized(String session) {
        return session != null && sessions.containsKey(session);
    }

    private ResponseEntity<String> unauthorized() {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(html("<h1>Authentication required</h1><p>Login with webgoat / webgoat.</p>"));
    }

    private static String html(String body) {
        return "<!doctype html><html><head><meta charset='utf-8'><title>WebGoat</title></head><body>"
                + body + "</body></html>";
    }

    private static String escapeHtml(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static String escapeAttr(String value) {
        return escapeHtml(value).replace("'", "&#39;").replace("\"", "&quot;");
    }
}
