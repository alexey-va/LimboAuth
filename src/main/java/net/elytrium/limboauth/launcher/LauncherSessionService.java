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

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import com.google.common.net.InetAddresses;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;
import org.slf4j.Logger;

public final class LauncherSessionService implements AutoCloseable {

  public static final String LAUNCHER_HOST = "launcher-mc.rus-crafting.ru";
  public static final String MARKER = "ruscrafting:launcher_join";
  private static final String PATH = "/session/minecraft/hasJoined";
  private static final URI LOCAL = URI.create("http://127.0.0.1:25586" + PATH);
  private static final URI GTNH = URI.create("http://127.0.0.1:26023" + PATH);
  private static final URI MOJANG = URI.create("https://sessionserver.mojang.com" + PATH);
  private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9_]{1,16}");
  private static final Pattern SERVER_ID = Pattern.compile("-?[0-9a-f]{1,40}");
  private static final int PROFILE_LIMIT = 64 * 1024;

  private final URI mojang;
  private final ClaimLookup lookup;
  private final Logger logger;
  private final Semaphore claimRequests = new Semaphore(6);
  private final AtomicLong nextWarning = new AtomicLong();
  // Names only decide whether to look for a join. All admission is bound to the vanilla challenge.
  private final Cache<String, Boolean> pending = CacheBuilder.newBuilder().maximumSize(4096)
      .expireAfterWrite(60, TimeUnit.SECONDS).build();
  private final Cache<String, Identity> proofs = CacheBuilder.newBuilder().maximumSize(4096)
      .expireAfterWrite(30, TimeUnit.SECONDS).build();
  private final boolean launcherEnabled;

  private volatile HttpServer server;
  private ThreadPoolExecutor executor;

  public LauncherSessionService(LauncherJoinStore store, Logger logger) {
    this(MOJANG, store, store.enabled(), logger);
  }

  public LauncherSessionService(GtnhJoinStore store, Logger logger) {
    this(MOJANG, store, true, logger);
  }

  public String launcherHost() {
    return this.lookup instanceof GtnhJoinStore ? "launcher-gtnh.rus-crafting.ru" : LAUNCHER_HOST;
  }

  LauncherSessionService(URI mojang, ClaimLookup lookup, boolean launcherEnabled, Logger logger) {
    this.mojang = mojang;
    this.lookup = lookup;
    this.launcherEnabled = launcherEnabled;
    this.logger = logger;
  }

  public void startIfConfigured() throws IOException {
    URI local = this.lookup instanceof GtnhJoinStore ? GTNH : LOCAL;
    String configured = System.getProperty("mojang.sessionserver");
    if (GTNH.toString().equals(configured) != (local == GTNH)) {
      throw new IOException("Incomplete GTNH login configuration");
    }
    if (local.toString().equals(configured)) {
      this.start(new InetSocketAddress(local.getHost(), local.getPort()));
      this.logger.info("Local Minecraft session service started. Launcher authentication enabled={}", this.launcherEnabled);
    }
  }

  int start(InetSocketAddress address) throws IOException {
    this.server = HttpServer.create(address, 64);
    this.executor = new ThreadPoolExecutor(16, 16, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(64), runnable -> {
      Thread thread = new Thread(runnable, "limboauth-session");
      thread.setDaemon(true);
      return thread;
    });
    this.server.setExecutor(this.executor);
    this.server.createContext(PATH, this::handle);
    this.server.start();
    return this.server.getAddress().getPort();
  }

  public boolean expectLauncher(String username) {
    if (this.server == null || !this.launcherEnabled || !USERNAME.matcher(username).matches() || username.length() < 3) {
      return false;
    }
    this.pending.put(username.toLowerCase(Locale.ROOT), true);
    return true;
  }

  public Identity consumeProof(String marker) {
    return this.proofs.asMap().remove(marker);
  }

  private void handle(HttpExchange exchange) throws IOException {
    try {
      if (!exchange.getRemoteAddress().getAddress().isLoopbackAddress() || !exchange.getRequestMethod().equals("GET")
          || !PATH.equals(exchange.getRequestURI().getRawPath())) {
        send(exchange, 404, new byte[0]);
        return;
      }
      Map<String, String> query = parseQuery(exchange.getRequestURI().getRawQuery());
      if (query == null) {
        send(exchange, 400, new byte[0]);
        return;
      }
      String username = query.get("username");
      String serverId = query.get("serverId");
      if (this.pending.getIfPresent(username.toLowerCase(Locale.ROOT)) != null && this.claimRequests.tryAcquire()) {
        try {
          Identity identity = this.lookup.claim(username, serverId);
          if (identity != null) {
            String marker = UUID.randomUUID().toString();
            this.proofs.put(marker, identity);
            send(exchange, 200, profile(identity, marker).toString().getBytes(StandardCharsets.UTF_8));
            return;
          }
        } catch (IOException | SQLException | RuntimeException e) {
          this.warn("Launcher session lookup unavailable");
        } finally {
          this.claimRequests.release();
        }
      }
      // A Mojang response never carries a local proof. The dedicated host rejects it independently.
      this.forwardOfficial(exchange, query);
    } catch (IOException | RuntimeException e) {
      this.warn("Official Minecraft session lookup unavailable");
      if (exchange.getResponseCode() == -1) {
        send(exchange, 502, new byte[0]);
      }
    } finally {
      exchange.close();
    }
  }

  private void forwardOfficial(HttpExchange exchange, Map<String, String> query) throws IOException {
    String url = this.mojang + "?username=" + query.get("username") + "&serverId=" + query.get("serverId");
    if (query.containsKey("ip")) {
      url += "&ip=" + URLEncoder.encode(query.get("ip"), StandardCharsets.UTF_8);
    }
    HttpURLConnection remote = connection(URI.create(url), 5000);
    try {
      int code = remote.getResponseCode();
      if (code != 200) {
        send(exchange, code >= 300 && code < 400 ? 502 : code, new byte[0]);
        return;
      }
      byte[] original = read(remote, PROFILE_LIMIT);
      JsonObject profile = JsonParser.parseString(new String(original, StandardCharsets.UTF_8)).getAsJsonObject();
      JsonArray properties = profile.getAsJsonArray("properties");
      if (properties != null) {
        for (var iterator = properties.iterator(); iterator.hasNext(); ) {
          if (MARKER.equals(iterator.next().getAsJsonObject().get("name").getAsString())) {
            iterator.remove();
            original = null;
          }
        }
      }
      send(exchange, 200, original == null ? profile.toString().getBytes(StandardCharsets.UTF_8) : original);
    } finally {
      remote.disconnect();
    }
  }

  private static HttpURLConnection connection(URI uri, int timeout) throws IOException {
    HttpURLConnection connection = (HttpURLConnection) uri.toURL().openConnection();
    connection.setInstanceFollowRedirects(false);
    connection.setConnectTimeout(timeout);
    connection.setReadTimeout(timeout);
    connection.setUseCaches(false);
    return connection;
  }

  private static byte[] read(HttpURLConnection remote, int limit) throws IOException {
    try (InputStream input = remote.getInputStream()) {
      byte[] bytes = input.readNBytes(limit + 1);
      if (bytes.length > limit) {
        throw new IOException("Oversized session response");
      }
      return bytes;
    }
  }

  private static Map<String, String> parseQuery(String raw) {
    if (raw == null || raw.length() > 512) {
      return null;
    }
    Map<String, String> query = new HashMap<>();
    try {
      for (String item : raw.split("&", -1)) {
        int offset = item.indexOf('=');
        if (offset <= 0) {
          return null;
        }
        String key = item.substring(0, offset);
        String value = URLDecoder.decode(item.substring(offset + 1), StandardCharsets.UTF_8);
        if (query.put(key, value) != null) {
          return null;
        }
      }
    } catch (IllegalArgumentException e) {
      return null;
    }
    String ip = query.get("ip");
    return query.size() == (ip == null ? 2 : 3) && USERNAME.matcher(query.getOrDefault("username", "")).matches()
        && SERVER_ID.matcher(query.getOrDefault("serverId", "")).matches() && (ip == null || InetAddresses.isInetAddress(ip)) ? query : null;
  }

  private static JsonObject profile(Identity identity, String marker) {
    JsonObject property = new JsonObject();
    property.addProperty("name", MARKER);
    property.addProperty("value", marker);
    // Velocity's GameProfile.Property JSON codec accepts an empty signature for unsigned properties.
    property.addProperty("signature", "");
    JsonArray properties = new JsonArray();
    properties.add(property);
    JsonObject profile = new JsonObject();
    profile.addProperty("id", identity.uuid().toString().replace("-", ""));
    profile.addProperty("name", identity.username());
    profile.add("properties", properties);
    return profile;
  }

  private static void send(HttpExchange exchange, int status, byte[] bytes) throws IOException {
    exchange.getResponseHeaders().set("Cache-Control", "no-store");
    if (bytes.length > 0) {
      exchange.getResponseHeaders().set("Content-Type", "application/json");
    }
    exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
    if (bytes.length > 0) {
      exchange.getResponseBody().write(bytes);
    }
  }

  private void warn(String message) {
    long now = System.currentTimeMillis();
    long next = this.nextWarning.get();
    if (now >= next && this.nextWarning.compareAndSet(next, now + 60_000L)) {
      this.logger.warn(message);
    }
  }

  @Override
  public void close() {
    if (this.server != null) {
      this.server.stop(0);
      this.executor.shutdownNow();
      this.server = null;
    }
    this.pending.invalidateAll();
    this.proofs.invalidateAll();
  }

  public record Identity(String username, UUID uuid, GtnhJoinStore.Link pendingLink) {

    public Identity(String username, UUID uuid) {
      this(username, uuid, null);
    }

  }

  @FunctionalInterface
  public interface ClaimLookup {
    Identity claim(String username, String serverId) throws IOException, SQLException;
  }
}
