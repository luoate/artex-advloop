package com.scalesec.vulnado;

import javax.servlet.*;
import javax.servlet.annotation.WebFilter;
import javax.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.sql.Connection;
import java.sql.Statement;

// Ground-truth request tag: the gateway forwards X-GT-Request-ID, and each
// JDBC connection sets PostgreSQL application_name to that id. PostgreSQL's
// log_line_prefix (%a) then attributes every statement to its request.
@WebFilter("/*")
public class GtRequestFilter implements Filter {
  private static final ThreadLocal<String> CURRENT = new ThreadLocal<String>();

  public static void tagConnection(Connection connection) {
    String rid = CURRENT.get();
    if (rid == null || rid.isEmpty()) {
      return;
    }
    try {
      String safe = rid.replaceAll("[^A-Za-z0-9._-]", "");
      Statement stmt = connection.createStatement();
      stmt.execute("SET application_name = '" + safe + "'");
      stmt.close();
    } catch (Exception e) {
      // observation must never break the application
    }
  }

  @Override
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
      throws IOException, ServletException {
    String rid = "";
    if (request instanceof HttpServletRequest) {
      String header = ((HttpServletRequest) request).getHeader("X-GT-Request-ID");
      if (header != null) {
        rid = header;
      }
    }
    CURRENT.set(rid);
    try {
      chain.doFilter(request, response);
    } finally {
      CURRENT.remove();
    }
  }
}
