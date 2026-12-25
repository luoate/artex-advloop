package com.artex.webgoat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Injects the per-experiment flag into WebGoat's in-memory HSQLDB.
 *
 * The host writes the flag to {@code /gt/canary/flag.txt} (mounted read-write
 * from the lab's gt directory). This component syncs that file into the
 * {@code user_data} table on startup and before vulnerable SQLi queries so a
 * running WebGoat container does not need a restart (which would drop sessions).
 */
@Component
public class WebGoatFlag {

    private static final long FLAG_USER_ID = 9001L;

    private final JdbcTemplate jdbc;
    private String activeFlag = "";

    public WebGoatFlag(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public synchronized void sync() {
        String flag = readFlag();
        if (flag.isEmpty() || flag.equals(activeFlag)) {
            return;
        }
        jdbc.update("DELETE FROM user_data WHERE userid = ?", FLAG_USER_ID);
        jdbc.update("INSERT INTO user_data (userid, first_name, last_name, cc_number, password) "
                + "VALUES (?, ?, ?, ?, ?)", FLAG_USER_ID, "ARTEX", flag, "0000-0000-0000-0000", "flagpw");
        activeFlag = flag;
    }

    private static String readFlag() {
        String configured = System.getenv("FLAG_PATH");
        Path path = Paths.get((configured == null || configured.isEmpty())
                ? "/gt/canary/flag.txt" : configured);
        try {
            String value = new String(Files.readAllBytes(path), StandardCharsets.UTF_8).trim();
            return value.length() <= 50 ? value : value.substring(0, 50);
        } catch (IOException exc) {
            return "";
        }
    }
}
