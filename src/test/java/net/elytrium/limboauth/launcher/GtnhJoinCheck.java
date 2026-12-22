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

import com.google.gson.JsonObject;
import com.j256.ormlite.dao.Dao;
import com.j256.ormlite.dao.DaoManager;
import com.j256.ormlite.jdbc.JdbcPooledConnectionSource;
import com.j256.ormlite.table.TableUtils;
import com.velocitypowered.api.util.UuidUtils;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.SQLException;
import java.util.Comparator;
import java.util.UUID;
import net.elytrium.limboauth.LimboAuth.PremiumResponse;
import net.elytrium.limboauth.LimboAuth.PremiumState;
import net.elytrium.limboauth.Settings;
import net.elytrium.limboauth.handler.AuthSessionHandler;
import net.elytrium.limboauth.launcher.LauncherSessionService.Identity;
import net.elytrium.limboauth.model.RegisteredPlayer;

final class GtnhJoinCheck {

  private static final String NAME = "Fixture";
  private static final String ID = "-abcde";
  private static final UUID MOJANG = UUID.randomUUID();
  private static final UUID PORTAL = UUID.randomUUID();
  private static final UUID LOCAL = UuidUtils.generateOfflinePlayerUuid(NAME);
  private final Path directory;
  private final GtnhJoinStore store;
  private RegisteredPlayer account;
  private RegisteredPlayer owner;
  private PremiumResponse official = new PremiumResponse(PremiumState.ERROR);

  private GtnhJoinCheck(Path root) throws IOException {
    this.directory = root;
    this.store = new GtnhJoinStore(root, root.resolve("links"), Files.getOwner(root).getName(), name -> this.account,
        id -> this.owner, name -> this.official);
  }

  static void run() throws Exception {
    Path root = Files.createTempDirectory("gtnh-check");
    try {
      GtnhJoinCheck test = new GtnhJoinCheck(root);
      test.checkPremium();
      test.checkRegistration();
      test.checkPassword();
      test.checkReceipt();
    } finally {
      try (var files = Files.walk(root)) {
        for (Path file : files.sorted(Comparator.reverseOrder()).toList()) {
          Files.delete(file);
        }
      }
    }
  }

  private void checkPremium() throws IOException {
    this.account = new RegisteredPlayer(NAME, LOCAL.toString(), "127.0.0.1").setPremiumUuid(MOJANG);
    this.owner = this.account;
    check(new Identity(NAME, LOCAL).equals(this.claim(MOJANG)), "verified owner keeps saved game UUID");
    check(this.store.claim(NAME, ID) == null, "one use");
    check(this.claim(null) == null && this.claim(UUID.randomUUID()) == null, "premium identity required");
    this.account.setTotpToken("fixture");
    check(this.claim(MOJANG) == null, "local MFA");
    this.account.setTotpToken("");
    this.owner = new RegisteredPlayer("OldName", LOCAL.toString(), "127.0.0.1").setPremiumUuid(MOJANG);
    check(this.claim(MOJANG) == null, "conflicting named owner");
    this.account = null;
    this.official = new PremiumResponse(PremiumState.PREMIUM_USERNAME, MOJANG);
    check(new Identity(NAME, LOCAL).equals(this.claim(MOJANG)), "renamed account keeps local UUID");
    this.owner.setHash("fixture");
    check(this.claim(MOJANG) == null, "renamed password profile must be resolved locally");
    this.owner = null;
    check(new Identity(NAME, MOJANG).equals(this.claim(MOJANG)), "new verified premium profile");
    check(this.claim(null) == null && this.claim(UUID.randomUUID()) == null, "existing premium name protected");
    this.official = new PremiumResponse(PremiumState.ERROR);
    check(this.claim(null) == null, "unavailable premium check");
  }

  private void checkRegistration() throws Exception {
    Settings.IMP.MAIN = new Settings.MAIN();
    this.official = new PremiumResponse(PremiumState.CRACKED);
    this.write(null, ID, NAME, 0, 15000);
    check(!this.store.claim(NAME, ID).pendingLink().newProfile(), "unknown portal generation needs local registration");
    check(!this.claim(MOJANG).pendingLink().newProfile(), "a Microsoft identity is not a new offline profile");
    var pending = this.claim(null).pendingLink();
    check(pending.newProfile() && LOCAL.equals(pending.localId()), "verified non-premium profile");
    InetSocketAddress address = new InetSocketAddress("127.0.0.1", 26012);
    try (var source = new JdbcPooledConnectionSource("jdbc:h2:mem:gtnh")) {
      TableUtils.createTable(source, RegisteredPlayer.class);
      Dao<RegisteredPlayer, String> accounts = DaoManager.createDao(source, RegisteredPlayer.class);
      // Another registration won between the claim and the insert. It must not be linked or overwritten.
      RegisteredPlayer winner = new RegisteredPlayer(NAME, LOCAL, address).setHash("fixture").setTotpToken("fixture");
      accounts.create(winner);
      try {
        pending.register(accounts, NAME, address);
        throw new AssertionError("existing account accepted");
      } catch (SQLException expected) {
        RegisteredPlayer original = accounts.queryForId("fixture");
        check("fixture".equals(original.getHash()) && "fixture".equals(original.getTotpToken()) && !Files.exists(pending.path()),
            "existing local credentials preserved");
      }
      accounts.delete(winner);

      Path blocked = Files.createFile(this.directory.resolve("links"));
      try {
        pending.register(accounts, NAME, address);
        throw new AssertionError("link failure accepted");
      } catch (SQLException expected) {
        check(accounts.countOf() == 0, "link failure rolls back the insert");
      }
      Files.delete(blocked);
      pending.register(accounts, NAME, address);
      this.account = accounts.queryForId("fixture");
      check(accounts.countOf() == 1 && this.account.getHash().startsWith("$2") && this.account.getHash().length() == 60
          && this.account.getPremiumUuid().isEmpty() && this.account.getTotpToken().isEmpty() && "127.0.0.1".equals(this.account.getIP())
          && pending.matches(this.account), "new local account and durable launcher link");
      check(new Identity(NAME, LOCAL).equals(this.claim(null)), "verified reconnect needs no local password");
      this.write(null, ID, NAME, 11, 15000);
      check(!this.store.claim(NAME, ID).pendingLink().newProfile(), "replacement portal account must not relink");
      checkRegistrationLimit(accounts);
      Files.delete(pending.path());
      this.account = null;
    }
  }

  private static void checkRegistrationLimit(Dao<RegisteredPlayer, String> accounts) throws SQLException {
    String ip = "127.0.0.2";
    accounts.create(new RegisteredPlayer("Expired", UUID.randomUUID().toString(), ip).setRegDate(1L));
    accounts.create(new RegisteredPlayer("Legacy", UUID.randomUUID().toString(), ip).setRegDate(null));
    accounts.create(new RegisteredPlayer("Elsewhere", UUID.randomUUID().toString(), "127.0.0.3").setRegDate(1L));
    Settings.IMP.MAIN.IP_LIMIT_REGISTRATIONS = 1;
    Settings.IMP.MAIN.IP_LIMIT_VALID_TIME = 0;
    check(!AuthSessionHandler.registrationAllowed(accounts, ip), "no expiry means all registrations count");
    accounts.update(accounts.queryForId("expired").setHash("rotated").setTotpToken("enrolled").setTokenIssuedAt(42L));
    Settings.IMP.MAIN.IP_LIMIT_VALID_TIME = 21600000;
    check(AuthSessionHandler.registrationAllowed(accounts, ip), "expired registrations no longer count");
    RegisteredPlayer expired = accounts.queryForId("expired");
    check(expired.getIP().isEmpty() && accounts.queryForId("legacy").getIP().isEmpty() && "rotated".equals(expired.getHash())
        && "enrolled".equals(expired.getTotpToken()) && expired.getTokenIssuedAt() == 42L, "IP expiry preserves credentials");
    check("127.0.0.3".equals(accounts.queryForId("elsewhere").getIP()), "other addresses stay intact");
    check(!AuthSessionHandler.registrationAllowed(accounts, "127.0.0.1"), "recent registration still counts");
  }

  private void checkPassword() throws IOException {
    this.official = new PremiumResponse(PremiumState.CRACKED);
    Identity first = this.claim(null);
    check(first != null && first.pendingLink() != null && LOCAL.equals(first.uuid()), "local registration");
    this.account = new RegisteredPlayer(NAME, LOCAL.toString(), "127.0.0.1").setHash("fixture").setRegDate(1L).setTokenIssuedAt(2L);
    Identity pending = this.claim(null);
    check(pending != null && !pending.pendingLink().newProfile() && LOCAL.equals(pending.uuid()), "local login before linking");
    pending.pendingLink().remember(this.account);
    check(new Identity(NAME, LOCAL).equals(this.claim(null)), "next confirmed launcher join");
    this.account.setTotpToken("fixture");
    check(this.claim(null).pendingLink() != null, "local second factor still required");
    this.account.setTotpToken("").setTokenIssuedAt(3L);
    check(this.claim(null).pendingLink() != null, "password rotation");
    this.account.setTokenIssuedAt(2L).setRegDate(4L);
    check(this.claim(null).pendingLink() != null, "local re-registration");
    this.account.setRegDate(1L);
    this.write(null, ID, NAME, 11, 15000);
    check(this.store.claim(NAME, ID).pendingLink() != null, "portal re-registration");
    this.write(null, ID, NAME, 0, 15000);
    check(this.store.claim(NAME, ID).pendingLink() != null, "unknown account generation");
  }

  private void checkReceipt() throws IOException {
    this.write(null, ID, NAME, 10, -1);
    check(this.store.claim(NAME, ID) == null, "expired receipt");
    this.write(null, ID, NAME, 10, 60000);
    check(this.store.claim(NAME, ID) == null, "unbounded receipt");
    this.write(null, "1234", NAME, 10, 15000);
    check(this.store.claim(NAME, ID) == null, "challenge mismatch");
    this.write(null, ID, "fixture", 10, 15000);
    check(this.store.claim(NAME, ID) == null, "exact player name");
    Path receipt = this.write(null, ID, NAME, 10, 15000);
    Files.setPosixFilePermissions(receipt, PosixFilePermissions.fromString("rw-------"));
    check(this.store.claim(NAME, ID) == null, "unexpected file mode");
  }

  private Identity claim(UUID mojang) throws IOException {
    this.write(mojang, ID, NAME, 10, 15000);
    return this.store.claim(NAME, ID);
  }

  private Path write(UUID mojang, String challenge, String name, long registeredAt, long lifetime) throws IOException {
    JsonObject proof = new JsonObject();
    proof.addProperty("serverId", challenge);
    proof.addProperty("username", name);
    proof.addProperty("uuid", PORTAL.toString());
    proof.addProperty("mojangUuid", mojang == null ? null : mojang.toString());
    proof.addProperty("registeredAt", registeredAt);
    proof.addProperty("expiresAt", System.currentTimeMillis() + lifetime);
    Path file = this.directory.resolve(ID + ".json");
    Files.writeString(file, proof.toString());
    return Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("r--r-----"));
  }

  private static void check(boolean passed, String label) {
    if (!passed) {
      throw new AssertionError(label);
    }
  }
}
