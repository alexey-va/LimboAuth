/*
 * Copyright (C) 2021 - 2025 Elytrium
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package net.elytrium.limboauth.launcher;

import com.google.gson.JsonParser;
import com.j256.ormlite.jdbc.JdbcPooledConnectionSource;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import net.elytrium.limboauth.launcher.LauncherSessionService.Identity;
import org.slf4j.LoggerFactory;

public final class LauncherSessionCheck {

  private static final UUID SAVED = UUID.fromString("ee2612eb-f328-37fd-8a64-c8c5ac38f222");
  private static final UUID PREMIUM = UUID.fromString("37aa68c3-bc21-4751-9417-043fe8918165");
  private static final String NAME = "FixturePlayer";
  private static final HttpClient CLIENT = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();

  private LauncherSessionCheck() {
  }

  public static void main(String[] args) throws Exception {
    checkDispatcher();
    GtnhJoinCheck.run();
    String port = System.getenv("LIMBOAUTH_TEST_MYSQL_PORT");
    if (port != null) {
      checkMysql(Integer.parseInt(port));
    }
    System.out.println("Launcher session dispatcher checked" + (port == null ? "" : " with MySQL single-use, identity and factor checks"));
  }

  private static void checkDispatcher() throws Exception {
    AtomicInteger officialCount = new AtomicInteger();
    AtomicInteger lookups = new AtomicInteger();
    HttpServer official = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 8);
    official.createContext("/official", request -> {
      officialCount.incrementAndGet();
      String profile = "{\"id\":\"" + PREMIUM.toString().replace("-", "") + "\",\"name\":\"" + NAME + "\",\"properties\":["
          + "{\"name\":\"textures\",\"value\":\"fixture\"},{\"name\":\"" + LauncherSessionService.MARKER + "\",\"value\":\"untrusted\"}]}";
      byte[] bytes = profile.getBytes(StandardCharsets.UTF_8);
      try {
        request.sendResponseHeaders(200, bytes.length);
        request.getResponseBody().write(bytes);
      } finally {
        request.close();
      }
    });
    official.start();
    URI upstream = URI.create("http://127.0.0.1:" + official.getAddress().getPort() + "/official");
    try (LauncherSessionService service = new LauncherSessionService(upstream, (username, hash) -> {
      lookups.incrementAndGet();
      if (hash.equals("-1")) {
        throw new SQLException("Fixture database unavailable");
      }
      return hash.equals("abc") ? new Identity(NAME, SAVED) : null;
    }, true, LoggerFactory.getLogger("session-check"))) {
      int port = service.start(new InetSocketAddress("127.0.0.1", 0));
      checkOfficial(get(port, "username=" + NAME + "&serverId=abc"));
      check(lookups.get() == 0, "ordinary route never queries launcher storage");
      check(service.expectLauncher(NAME), "launcher enabled");
      String trusted = get(port, "username=" + NAME + "&serverId=abc").body();
      String marker = JsonParser.parseString(trusted).getAsJsonObject().getAsJsonArray("properties")
          .get(0).getAsJsonObject().get("value").getAsString();
      check(new Identity(NAME, SAVED).equals(service.consumeProof(marker)) && service.consumeProof(marker) == null, "one-use local marker");
      checkOfficial(get(port, "username=" + NAME + "&serverId=bc"));
      checkOfficial(get(port, "username=" + NAME + "&serverId=-1&ip=127.0.0.1"));
      check(get(port, "username=" + NAME + "&serverId=abc&serverId=def").statusCode() == 400 && officialCount.get() == 3, "ambiguous challenge denied");
    } finally {
      official.stop(0);
    }
  }

  private static void checkOfficial(HttpResponse<String> response) {
    check(response.statusCode() == 200 && response.body().contains(PREMIUM.toString().replace("-", ""))
        && response.body().contains("textures") && !response.body().contains(LauncherSessionService.MARKER), "ordinary Mojang profile");
  }

  private static HttpResponse<String> get(int port, String query) throws Exception {
    URI uri = URI.create("http://127.0.0.1:" + port + "/session/minecraft/hasJoined?" + query);
    return CLIENT.send(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(4)).GET().build(), HttpResponse.BodyHandlers.ofString());
  }

  private static void checkMysql(int port) throws Exception {
    String url = "jdbc:mysql://127.0.0.1:" + port + "/launcher_fixture?allowPublicKeyRetrieval=true&useSSL=false";
    byte[] key = new byte[32];
    Arrays.fill(key, (byte) 0x41);
    String user = System.getenv().getOrDefault("LIMBOAUTH_TEST_MYSQL_USER", "root");
    String password = System.getenv().getOrDefault("LIMBOAUTH_TEST_MYSQL_PASSWORD", "");
    try (Connection sql = DriverManager.getConnection(url, user, password);
        JdbcPooledConnectionSource pool = new JdbcPooledConnectionSource(url, user, password)) {
      try (var statement = sql.createStatement()) {
        // Require a new, isolated schema. An existing table aborts the fixture without changing it.
        statement.execute("CREATE TABLE AUTH (LOWERCASENICKNAME VARCHAR(16) PRIMARY KEY,NICKNAME VARCHAR(16),UUID VARCHAR(36),"
            + "PREMIUMUUID VARCHAR(36),HASH VARCHAR(100),TOTPTOKEN VARCHAR(64)) ENGINE=InnoDB");
        statement.execute("CREATE TABLE RC_LAUNCHER_JOIN (SERVERID VARBINARY(41) PRIMARY KEY,NICKNAME VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin,"
            + "UUID CHAR(36) CHARACTER SET ascii COLLATE ascii_bin,TOTPVERIFIED BOOLEAN,SIGNATURE BINARY(32),"
            + "EXPIRESAT DATETIME(3),CONSUMED BOOLEAN NOT NULL DEFAULT FALSE,INDEX(EXPIRESAT)) ENGINE=InnoDB");
      }
      LauncherJoinStore store = new LauncherJoinStore(() -> pool, Base64.getUrlEncoder().withoutPadding().encodeToString(key));
      insertAccount(sql, "fixtureplayer", NAME, SAVED.toString().replace("-", ""), PREMIUM.toString());
      insertJoin(sql, "a1", false, 30, key);
      check(new Identity(NAME, SAVED).equals(store.claim(NAME, "a1")) && store.claim(NAME, "a1") == null, "saved UUID and one-use claim");
      insertJoin(sql, "a2", false, -1, key);
      check(store.claim(NAME, "a2") == null, "expired challenge");
      insertJoin(sql, "a3", false, 30, new byte[32]);
      check(store.claim(NAME, "a3") == null, "invalid signature");
      insertJoin(sql, "a4", false, 30, key);
      check(store.claim("OtherUser", "a4") == null && store.claim(NAME, "a4") != null, "another username cannot consume a claim");
      try (var statement = sql.createStatement()) {
        statement.execute("UPDATE AUTH SET TOTPTOKEN='fixture' WHERE LOWERCASENICKNAME='fixtureplayer'");
      }
      insertJoin(sql, "a5", false, 30, key);
      check(store.claim(NAME, "a5") == null, "factor required");
      insertJoin(sql, "a6", true, 30, key);
      var workers = Executors.newFixedThreadPool(2);
      try {
        Callable<Identity> claim = () -> store.claim(NAME, "a6");
        var first = workers.submit(claim);
        var second = workers.submit(claim);
        int accepted = (first.get() == null ? 0 : 1) + (second.get() == null ? 0 : 1);
        check(accepted == 1, "concurrent claims have one winner");
      } finally {
        workers.shutdownNow();
      }
      insertAccount(sql, "otheruser", "OtherUser", SAVED.toString(), "");
      insertJoin(sql, "a7", true, 30, key);
      check(store.claim(NAME, "a7") == null, "ambiguous saved UUID");
      try (var statement = sql.createStatement();
           var result = statement.executeQuery("SELECT UUID,PREMIUMUUID,HASH FROM AUTH WHERE LOWERCASENICKNAME='fixtureplayer'")) {
        check(result.next() && SAVED.toString().replace("-", "").equals(result.getString(1))
            && PREMIUM.toString().equals(result.getString(2)) && result.getString(3).isEmpty(), "ordinary identity fields preserved");
      }
    }
  }

  private static void insertAccount(Connection sql, String lowercase, String name, String saved, String premium) throws SQLException {
    try (var insert = sql.prepareStatement("INSERT INTO AUTH VALUES (?,?,?,?,'','')")) {
      insert.setString(1, lowercase);
      insert.setString(2, name);
      insert.setString(3, saved);
      insert.setString(4, premium);
      insert.executeUpdate();
    }
  }

  private static void insertJoin(Connection sql, String serverId, boolean totp, int seconds, byte[] key) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(key, "HmacSHA256"));
    byte[] signature = mac.doFinal((serverId + "\nfixtureplayer\n" + SAVED + "\n" + (totp ? "1" : "0")).getBytes(StandardCharsets.UTF_8));
    try (var insert = sql.prepareStatement("INSERT INTO RC_LAUNCHER_JOIN "
        + "(SERVERID,NICKNAME,UUID,TOTPVERIFIED,SIGNATURE,EXPIRESAT) VALUES (?,'fixtureplayer',?,?,?,TIMESTAMPADD(SECOND,?,UTC_TIMESTAMP(3)))")) {
      insert.setString(1, serverId);
      insert.setString(2, SAVED.toString());
      insert.setBoolean(3, totp);
      insert.setBytes(4, signature);
      insert.setInt(5, seconds);
      insert.executeUpdate();
    }
  }

  private static void check(boolean success, String name) {
    if (!success) {
      throw new AssertionError(name);
    }
  }
}
