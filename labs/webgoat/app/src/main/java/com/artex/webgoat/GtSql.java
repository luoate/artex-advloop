package com.artex.webgoat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Application-level SQL truth logging for the WebGoat lab.
 *
 * Every lesson query is logged to the JSONL file configured by GT_SQL_LOG
 * together with the gateway request id so ARTEX can attribute the SQL to the
 * originating request.
 */
@Component
public class GtSql {

    private final JdbcTemplate jdbc;
    private final Path logPath;

    public GtSql(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        String configured = System.getenv("GT_SQL_LOG");
        this.logPath = Paths.get((configured == null || configured.isEmpty()) ? "/gt/sql.jsonl" : configured);
    }

    public List<Map<String, Object>> query(String requestId, String sql) {
        log(requestId, sql);
        return jdbc.queryForList(sql);
    }

    private synchronized void log(String requestId, String sql) {
        String rid = (requestId == null || requestId.isEmpty()) ? "local-request" : requestId;
        String line = "{\"request_id\":\"" + escape(rid) + "\",\"sql\":\"" + escape(sql)
                + "\",\"timestamp\":\"" + Instant.now().toString() + "\"}\n";
        try {
            if (logPath.getParent() != null) {
                Files.createDirectories(logPath.getParent());
            }
            Files.write(logPath, line.getBytes(StandardCharsets.UTF_8),
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) {
            // Truth logging must never break the lab request path.
        }
    }

    private static String escape(String value) {
        StringBuilder out = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }
}
