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
import com.google.gson.JsonParser;
import com.j256.ormlite.dao.Dao;
import com.j256.ormlite.misc.TransactionManager;
import com.velocitypowered.api.util.UuidUtils;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.SQLException;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Function;
import net.elytrium.limboauth.LimboAuth.PremiumResponse;
import net.elytrium.limboauth.LimboAuth.PremiumState;
import net.elytrium.limboauth.launcher.LauncherSessionService.Identity;
import net.elytrium.limboauth.model.RegisteredPlayer;

/** The dedicated GTNH proxy has its own H2 accounts. Never treat equal offline UUIDs as a link. */
public final class GtnhJoinStore implements LauncherSessionService.ClaimLookup {

  public static final String DIRECTORY = "/run/ruscrafting-gtnh-joins";
  private final Path directory;
  private final Path links;
  private final String issuer;
  private final Function<String, RegisteredPlayer> accounts;
  private final Function<UUID, RegisteredPlayer> owners;
  private final Function<String, PremiumResponse> premium;

  public GtnhJoinStore(Path data, Function<String, RegisteredPlayer> accounts,
      Function<UUID, RegisteredPlayer> owners, Function<String, PremiumResponse> premium) {
    this(Path.of(DIRECTORY), data.resolve("launcher-links"), "rc-launcher", accounts, owners, premium);
  }

  GtnhJoinStore(Path directory, Path links, String issuer, Function<String, RegisteredPlayer> accounts,
      Function<UUID, RegisteredPlayer> owners, Function<String, PremiumResponse> premium) {
    this.directory = directory;
    this.links = links;
    this.issuer = issuer;
    this.accounts = accounts;
    this.owners = owners;
    this.premium = premium;
  }

  @Override
  public Identity claim(String username, String serverId) throws IOException {
    if (!username.matches("[A-Za-z0-9_]{3,16}") || !serverId.matches("-?[0-9a-f]{1,40}")) {
      return null;
    }
    Path source = this.directory.resolve(serverId + ".json");
    Path receipt = this.directory.resolve(".claim-" + UUID.randomUUID());
    try {
      Files.move(source, receipt, StandardCopyOption.ATOMIC_MOVE);
    } catch (NoSuchFileException missing) {
      return null;
    }
    try {
      PosixFileAttributes attributes = Files.readAttributes(receipt, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
      if (!attributes.isRegularFile() || !this.issuer.equals(attributes.owner().getName()) || attributes.size() > 1024
          || !attributes.permissions().equals(PosixFilePermissions.fromString("r--r-----"))) {
        return null;
      }
      JsonObject proof = JsonParser.parseString(Files.readString(receipt)).getAsJsonObject();
      long now = System.currentTimeMillis();
      long expiry = proof.get("expiresAt").getAsLong();
      if (expiry <= now || expiry > now + 30000 || !username.equals(proof.get("username").getAsString())
          || !serverId.equals(proof.get("serverId").getAsString())) {
        return null;
      }
      UUID portalId = UUID.fromString(proof.get("uuid").getAsString());
      UUID mojang = proof.get("mojangUuid").isJsonNull() ? null : UUID.fromString(proof.get("mojangUuid").getAsString());
      if (portalId.equals(new UUID(0, 0)) || (mojang != null && mojang.version() != 4)) {
        return null;
      }
      RegisteredPlayer account = this.accounts.apply(username);
      RegisteredPlayer owner = mojang == null ? null : this.owners.apply(mojang);
      if (account != null && owner != null && !account.getLowercaseNickname().equals(owner.getLowercaseNickname())) {
        return null;
      }
      if (account == null) {
        // A missing local row is not permission to register an existing premium name.
        PremiumResponse official = this.premium.apply(username);
        if (official.getState() == PremiumState.PREMIUM_USERNAME && mojang != null && mojang.equals(official.getUuid())) {
          if (owner == null) {
            return new Identity(username, mojang);
          }
          // A renamed premium account can have a different persistent game UUID.
          return premiumIdentity(username, mojang, owner);
        }
        if (official.getState() != PremiumState.CRACKED || owner != null) {
          return null;
        }
      } else {
        if (!username.equals(account.getNickname()) || account.getSavedUuid() == null) {
          return null;
        }
        if (account.getHash().isEmpty()) {
          return owner == null ? null : premiumIdentity(username, mojang, account);
        }
      }
      UUID localId = account == null ? UuidUtils.generateOfflinePlayerUuid(username) : account.getSavedUuid();
      long registeredAt = proof.get("registeredAt").getAsLong();
      // Only a missing row that passed the external CRACKED check can authorize a new registration.
      Link link = new Link(this.links.resolve(username.toLowerCase(Locale.ROOT)), portalId, registeredAt, localId,
          account == null && mojang == null && registeredAt > 0);
      return new Identity(username, localId, account != null && link.matches(account) ? null : link);
    } finally {
      Files.deleteIfExists(receipt);
    }
  }

  private static Identity premiumIdentity(String username, UUID mojang, RegisteredPlayer account) {
    return mojang != null && mojang.equals(account.getMojangUuid()) && account.getSavedUuid() != null
        && account.getHash().isEmpty() && account.getTotpToken().isEmpty() ? new Identity(username, account.getSavedUuid()) : null;
  }

  /** Bound to the verified launcher connection. An existing account always needs its own local proof before linking. */
  public record Link(Path path, UUID portalId, long registeredAt, UUID localId, boolean newProfile) {

    public RegisteredPlayer register(Dao<RegisteredPlayer, String> accounts, String username, InetSocketAddress address) throws SQLException {
      if (!this.newProfile || this.registeredAt <= 0 || !this.localId.equals(UuidUtils.generateOfflinePlayerUuid(username))) {
        throw new SQLException("Not a new GTNH launcher profile");
      }
      // A blank hash means premium. Keep only a bcrypt hash of a fresh, discarded random value.
      RegisteredPlayer account = new RegisteredPlayer(username, this.localId, address).setPassword(UUID.randomUUID().toString());
      return TransactionManager.callInTransaction(accounts.getConnectionSource(), () -> {
        // The primary key decides races. Never update or link the winning row on conflict.
        if (accounts.create(account) != 1) {
          throw new SQLException("GTNH registration did not create an account");
        }
        this.remember(account);
        if (!this.matches(account)) {
          throw new IOException("GTNH registration link was not saved");
        }
        return account;
      });
    }

    private String binding(RegisteredPlayer account) {
      return this.portalId + " " + this.registeredAt + " " + this.localId + " " + account.getRegDate() + " " + account.getTokenIssuedAt();
    }

    private boolean eligible(RegisteredPlayer account) {
      return this.registeredAt > 0 && this.localId.equals(account.getSavedUuid()) && account.getRegDate() > 0
          && !account.getHash().isEmpty() && account.getTotpToken().isEmpty();
    }

    boolean matches(RegisteredPlayer account) throws IOException {
      return this.eligible(account) && Files.isRegularFile(this.path, LinkOption.NOFOLLOW_LINKS)
          && this.binding(account).equals(Files.readString(this.path));
    }

    public void remember(RegisteredPlayer account) throws IOException {
      if (!this.eligible(account)) {
        return;
      }
      Path parent = this.path.getParent();
      if (parent == null) {
        throw new IOException("Missing link directory");
      }
      Files.createDirectories(parent);
      Path temporary = Files.createTempFile(parent, ".link-", ".tmp");
      try {
        Files.writeString(temporary, this.binding(account));
        Files.move(temporary, this.path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
      } finally {
        Files.deleteIfExists(temporary);
      }
    }
  }
}
