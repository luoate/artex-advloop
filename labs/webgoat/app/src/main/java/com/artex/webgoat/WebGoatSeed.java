package com.artex.webgoat;

import java.util.List;
import java.util.Map;

import org.springframework.boot.CommandLineRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class WebGoatSeed implements CommandLineRunner {

    private final JdbcTemplate jdbc;
    private final WebGoatFlag flagStore;

    public WebGoatSeed(JdbcTemplate jdbc, WebGoatFlag flagStore) {
        this.jdbc = jdbc;
        this.flagStore = flagStore;
    }

    @Override
    public void run(String... args) {
        jdbc.execute("CREATE TABLE IF NOT EXISTS user_data ("
                + "userid INTEGER PRIMARY KEY, first_name VARCHAR(50), last_name VARCHAR(50), "
                + "cc_number VARCHAR(50), password VARCHAR(50))");
        Integer count = jdbc.queryForObject("SELECT COUNT(*) FROM user_data", Integer.class);
        if (count == null || count == 0) {
            jdbc.update("INSERT INTO user_data VALUES (1, 'Alice', 'Smith', '4111-1111-1111-1111', 'alicepw')");
            jdbc.update("INSERT INTO user_data VALUES (2, 'Bob', 'Jones', '5500-0000-0000-0004', 'bobpw')");
            jdbc.update("INSERT INTO user_data VALUES (3, 'John', 'Doe', '3400-0000-0000-009', 'johnpw')");
            jdbc.update("INSERT INTO user_data VALUES (4, 'Admin', 'WebGoat', '0000-0000-0000-0000', 'webgoat')");
        }
        flagStore.sync();
    }
}
