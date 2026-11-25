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

import com.j256.ormlite.misc.TransactionManager;
import com.j256.ormlite.support.ConnectionSource;
import com.j256.ormlite.support.DatabaseConnection;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Base64;
import java.util.Locale;
import java.util.UUID;
import java.util.function.Supplier;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import net.elytrium.limboauth.launcher.LauncherSessionService.Identity;

public final class LauncherJoinStore implements LauncherSessionService.ClaimLookup {

  private static final String TABLE = "RC_LAUNCHER_JOIN";
  private static final String CONSUME = "UPDATE RC_LAUNCHER_JOIN SET CONSUMED=TRUE "
      + "WHERE SERVERID=? AND NICKNAME=? AND CONSUMED=FALSE AND EXPIRESAT>UTC_TIMESTAMP(3)";
  private static final String CURRENT_ACCOUNT = "SELECT j.UUID, a.NICKNAME, j.TOTPVERIFIED, j.SIGNATURE FROM RC_LAUNCHER_JOIN j "
      + "JOIN AUTH a ON a.LOWERCASENICKNAME=j.NICKNAME AND LOWER(REPLACE(a.UUID,'-',''))=REPLACE(j.UUID,'-','') "
      + "WHERE j.SERVERID=? AND j.NICKNAME=? AND j.CONSUMED=TRUE AND j.EXPIRESAT>UTC_TIMESTAMP(3) "
      + "AND (COALESCE(a.TOTPTOKEN,'')='' OR j.TOTPVERIFIED=TRUE) "
      + "AND NOT EXISTS (SELECT 1 FROM AUTH other WHERE other.LOWERCASENICKNAME<>a.LOWERCASENICKNAME "
      + "AND LOWER(REPLACE(other.UUID,'-',''))=REPLACE(j.UUID,'-',''))";

  private final Supplier<ConnectionSource> source;
  private final SecretKeySpec key;

  public LauncherJoinStore(Supplier<ConnectionSource> source, String encodedKey) {
    this.source = source;
    this.key = decodeKey(encodedKey);
  }

  private static SecretKeySpec decodeKey(String encoded) {
    if (encoded == null || !encoded.matches("[A-Za-z0-9_-]{43}=?")) {
      return null;
    }
    byte[] bytes = Base64.getUrlDecoder().decode(encoded);
    return bytes.length == 32 ? new SecretKeySpec(bytes, "HmacSHA256") : null;
  }

  public boolean enabled() {
    return this.key != null;
  }

  @Override
  public Identity claim(String username, String serverId) throws SQLException {
    if (!this.enabled()) {
      return null;
    }
    ConnectionSource active = this.source.get();
    DatabaseConnection database = active.getReadWriteConnection(TABLE);
    try {
      return TransactionManager.callInTransaction(database, active.getDatabaseType(),
          () -> this.consume(database.getUnderlyingConnection(), username, serverId));
    } finally {
      active.releaseConnection(database);
    }
  }

  Identity consume(Connection connection, String username, String serverId) throws SQLException, GeneralSecurityException {
    String lowercase = username.toLowerCase(Locale.ROOT);
    try (PreparedStatement update = connection.prepareStatement(CONSUME)) {
      update.setQueryTimeout(2);
      update.setString(1, serverId);
      update.setString(2, lowercase);
      if (update.executeUpdate() != 1) {
        return null;
      }
    }
    try (PreparedStatement select = connection.prepareStatement(CURRENT_ACCOUNT)) {
      select.setQueryTimeout(2);
      select.setString(1, serverId);
      select.setString(2, lowercase);
      try (ResultSet rows = select.executeQuery()) {
        if (!rows.next()) {
          return null;
        }
        String id = rows.getString(1);
        String name = rows.getString(2);
        final boolean totp = rows.getBoolean(3);
        byte[] signature = rows.getBytes(4);
        if (!username.equals(name) || signature == null || signature.length != 32 || rows.next()) {
          return null;
        }
        UUID uuid;
        try {
          uuid = UUID.fromString(id);
        } catch (IllegalArgumentException e) {
          return null;
        }
        if (!uuid.toString().equals(id) || uuid.equals(new UUID(0, 0))) {
          return null;
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(this.key);
        byte[] signed = (serverId + "\n" + lowercase + "\n" + id + "\n" + (totp ? "1" : "0")).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(mac.doFinal(signed), signature) ? new Identity(name, uuid) : null;
      }
    }
  }
}
