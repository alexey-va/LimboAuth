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
import com.velocitypowered.api.util.UuidUtils;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.UUID;
import net.elytrium.limboauth.LimboAuth.PremiumResponse;
import net.elytrium.limboauth.LimboAuth.PremiumState;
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

  static void run() throws IOException {
    Path root = Files.createTempDirectory("gtnh-check");
    try {
      GtnhJoinCheck test = new GtnhJoinCheck(root);
      test.checkPremium();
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

  private void checkPassword() throws IOException {
    this.official = new PremiumResponse(PremiumState.CRACKED);
    Identity first = this.claim(null);
    check(first != null && first.pendingLink() != null && LOCAL.equals(first.uuid()), "local registration");
    this.account = new RegisteredPlayer(NAME, LOCAL.toString(), "127.0.0.1").setHash("fixture").setRegDate(1L).setTokenIssuedAt(2L);
    Identity pending = this.claim(null);
    check(pending != null && pending.pendingLink() != null && LOCAL.equals(pending.uuid()), "local login before linking");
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
